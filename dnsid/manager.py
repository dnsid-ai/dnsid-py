"""IdentityManager — DNSid protocol core.

Responsibilities (spec-defined):
  - TXT record construction and signing (create_txt_record)
  - Domain verification (verify_domain)
  - JWKS publication helper (get_key_set)
  - Lifecycle log write (sign_and_write_event)
  - Registry publication workflow (publish_to_registry)
  - Cache management (evict_domain)
  - Domain log loading (load_domain_log)

Not responsibilities (handled by separate profile classes):
  - JWT / JWS creation and verification  → JoseProfile
  - HTTP Message Signatures              → HttpSignatureProfile
"""

from __future__ import annotations

import asyncio
import datetime
import logging
import threading
from collections.abc import Awaitable, Callable, Iterable, Iterator
from concurrent.futures import Future, ThreadPoolExecutor, wait
from contextlib import contextmanager
from dataclasses import dataclass, replace
from typing import TYPE_CHECKING, Any, TypeVar

import dns.exception
import dns.resolver
import httpx

from ._admission import RequiresIsolation, admission
from ._async_client_pool import _AsyncClientPool
from ._verification_budget import (
    async_run_concurrently,
    async_verification_operation,
    async_wait_for_verification,
    remaining_seconds,
    run_concurrently,
    track_verification_work,
    verification_operation,
    verification_work_context,
    wait_for_verification,
)

if TYPE_CHECKING:
    import httpcore

    from .interfaces import AbstractRegistryClient

from ._https_client import _create_https_client, async_fetch_agent_status, async_fetch_jwks
from ._utils import (
    _parse_ka_duration,
    b64url_decode_strict,
    normalize_fqdn,
)
from .enums import DNSSECMode, DNSSECState, EventType, LogSignerRole, VerificationCode
from .exceptions import (
    ArgumentError,
    NoActiveSigningKeyError,
    ValidationError,
    VerificationError,
)
from .interfaces import (
    AsyncDNSResolver,
    AsyncHTTPSFetcher,
    AsyncLogReader,
    DNSResolver,
    HTTPSFetcher,
    IdentityCache,
    KeyProvider,
    Log,
    LogReader,
    NoopLogReader,
)
from .models import (
    _V_DRAFT01,
    JWK,
    JWKS,
    DnsidConfig,
    DnsIdTxtRecord,
    DomainLog,
    IdentityConfig,
    KeyRotationEvent,
    KeyRotationResult,
    LogEvent,
    LoggedStateEvidence,
    LogRef,
    PublishedRecord,
    SubmissionResult,
    SubmissionSearch,
    TLSCertificate,
    TransportConfig,
    TrustedEntity,
    TXTRecord,
    VerificationConfig,
    VerifiedDomain,
)
from .registry import LogRegistry
from .safe_transport import (
    _async_resolve_addresses,
    _AsyncHttpcoreTransport,
    make_ssrf_safe_async_transport,
    validate_private_address_hosts,
)
from .safe_transport import make_ssrf_safe_transport as _make_sdk_transport

_ZERO_TIME = datetime.datetime.min.replace(tzinfo=datetime.UTC)
_log = logging.getLogger(__name__)
_T = TypeVar("_T")

KeyRotationPersistenceHook = Callable[[KeyRotationResult], None]
"""Persist a complete managed-key-rotation recovery state durably."""

ApplicationSigningPauseHook = Callable[[bool], None]
"""Pause or resume creation of new application signatures."""


@dataclass
class IdentityManagerDependencies:
    """Optional dependencies for IdentityManager.

    All fields default to None; the manager uses built-in defaults when omitted.
    Verification dependencies must be safe for concurrent use and honor the
    remaining verification budget. Blocking adapters run in workers even for
    synchronous callers. Optional AsyncDNSResolver, AsyncHTTPSFetcher and
    AsyncLogReader capabilities supplement the existing synchronous interfaces;
    adapters must also provide synchronous methods. Async-led cold verification,
    explicit refreshes, and stale-status refreshes await native capabilities,
    with worker fallback
    for sync-only adapters. Sync-led evidence remains worker-backed and is shared
    with async waiters. Injected dependencies remain caller-owned. Async adapters
    must support concurrent calls on the event loops used by the application;
    the manager does not move loop-bound clients between loops.

    Attributes:
        log_registry: Registry of log-method bindings.  Used to derive the
            local log for config.identity.log_ref and to construct readers for
            counterparty logs during verification.
        dns_resolver: DNS resolver used for _dnsid TXT lookups.  Omit to use
            the built-in default resolver: system DNS or a ``host:port``
            server (neither reports DNSSEC state), or DNS-over-HTTPS when
            config.transport.dns_server is an ``http(s)://`` URL (reports
            DNSSEC state from the AD bit).  System and ``host:port`` resolution
            report ``UNKNOWN``, which the default ``AUTO`` policy accepts and
            preserves.  Inject a DNSSEC-aware resolver for ``VALIDATED`` or
            ``REQUIRED`` policy.
        https_fetcher: HTTPS fetcher used for JWKS and status endpoint
            requests. Omit to use the SDK's default transport. An implementation
            of AsyncHTTPSFetcher is awaited for async-led key-set and status reads.
        cache: Cache for verified identities.  Defaults to an in-memory cache.
        entity_key_provider: Accountable-entity key provider, used only for
            _dnsid identity record signing and entity lifecycle events.  Keep
            separate from the agent key_provider; for draft 01 the current
            entity and agent public keys MUST be distinct.
    """

    log_registry: LogRegistry | None = None
    dns_resolver: DNSResolver | None = None
    https_fetcher: HTTPSFetcher | None = None
    cache: IdentityCache | None = None
    # Accountable-entity key provider, used only for _dnsid record signing and
    # entity lifecycle events.  Keep separate from the agent key_provider; for
    # draft 01 the current entity and agent public keys MUST be distinct.
    entity_key_provider: KeyProvider | None = None


class IdentityManager:
    """Primary SDK object.  All DNSid protocol operations flow through it.

    Log-writing methods — including sign_and_write_event, setup flows, key
    rotation, and revocation flows — require a write-capable Log to be
    derivable from deps.log_registry.  If this manager was constructed for
    verification-only use, these methods raise ArgumentError.
    """

    def __init__(
        self,
        config: DnsidConfig | None = None,
        key_provider: KeyProvider | None = None,
        deps: IdentityManagerDependencies | None = None,
    ) -> None:
        """Initialize the manager with configuration, keys, and dependencies.

        Args:
            config: Core configuration.  Omit ``config.identity`` (or *config*
                entirely) for a verification-only manager; ``verification`` and
                ``transport`` apply identically in either mode.  *domain* and
                *governance_id* are normalised with normalize_fqdn.  The
                configuration is validated and snapshotted before any network
                work; create a new manager to change policy or trust.
            key_provider: Operational key provider for the local identity.
                Required with ``config.identity``; rejected without it.
            deps: Optional dependency bundle.  Omit to use built-in defaults
                (in-memory cache, system/configured DNS resolver).

        Raises:
            ArgumentError: On invalid configuration, a key provider supplied
                to a verification-only manager, a missing operational key
                provider for a local identity, or a transport setting whose
                only SDK-managed consumer is an injected dependency.
        """
        import copy

        if deps is None:
            deps = IdentityManagerDependencies()
        config = copy.deepcopy(config) if config is not None else DnsidConfig()
        validate_dnsid_config(
            config,
            resolver_injected=deps.dns_resolver is not None,
            fetcher_injected=deps.https_fetcher is not None,
        )

        identity = config.identity
        if identity is None:
            if key_provider is not None or deps.entity_key_provider is not None:
                raise ArgumentError(
                    "key providers require config.identity; this manager is verification-only"
                )
        else:
            if key_provider is None:
                raise ArgumentError("config.identity requires a key_provider")
            identity.domain = normalize_fqdn(identity.domain, agent_fqdn=True)
            identity.governance_id = _maybe_normalize_fqdn(identity.governance_id)
        config.verification = _validate_verification_config(config.verification)

        self._config = config
        self._identity = identity
        self._key_provider = key_provider
        self._verification_only = identity is None
        self._entity_key_provider = deps.entity_key_provider
        self._log_registry = deps.log_registry
        self._isolate_logs = getattr(deps.log_registry, "_requires_isolation", False) is True
        self._owned_log_registry: LogRegistry | None = None
        self._transport_config = config.transport

        resolver = deps.dns_resolver or _default_dns_resolver(self._transport_config)
        self._dns_resolver: DNSResolver = resolver
        self._https_fetcher: HTTPSFetcher | None = deps.https_fetcher
        self._http_client = (
            _create_https_client(transport=_make_sdk_transport(self._transport_config))
            if self._https_fetcher is None
            else None
        )
        self._async_http_clients = _AsyncClientPool(lambda: httpx.AsyncClient(
            transport=make_ssrf_safe_async_transport(self._transport_config),
            follow_redirects=False, trust_env=False, timeout=10.0,
        ))
        self._closed = False
        self._closing = False
        self._verification_executor = ThreadPoolExecutor(thread_name_prefix="dnsid-verification")

        self._cache: IdentityCache = (
            _PrivateCache(deps.cache) if deps.cache is not None else _InMemoryCache()
        )
        self._coordination_lock = threading.Lock()
        self._status_generations: dict[str, int] = {}
        self._close_lock = threading.Lock()
        self._verification_futures: dict[str, Future[VerifiedDomain]] = {}
        self._refresh_futures: dict[str, Future[VerifiedDomain]] = {}
        self._status_futures: dict[str, Future[VerifiedDomain]] = {}
        self._async_verification_tasks: set[asyncio.Task[None]] = set()
        self._active_verifications: set[Future[None]] = set()
        self._verification_workers: set[Future[Any]] = set()

        # Derive the local log binding when a registry is available.  The
        # binding always provides canonicalization; it doubles as the local
        # write log only when it also implements Log (write-capable methods
        # raise otherwise — a read-only binding is valid for verification).
        self._local_log: Log | None = None
        self._local_log_binding: LogReader | Log | None = None
        if deps.log_registry is not None and identity is not None:
            reader = deps.log_registry.new_reader(identity.log_ref)
            self._local_log_binding = reader
            if isinstance(reader, Log):
                self._local_log = reader

    @classmethod
    def for_verification(
        cls,
        deps: IdentityManagerDependencies | None = None,
        *,
        verification: VerificationConfig | None = None,
        transport: TransportConfig | None = None,
    ) -> IdentityManager:
        """Construct a verifier without a local identity or keys.

        Alias for ``IdentityManager(DnsidConfig(verification=..., transport=...), deps=deps)``.
        """
        return cls(
            DnsidConfig(
                verification=verification or VerificationConfig(),
                transport=transport or TransportConfig(),
            ),
            deps=deps,
        )

    @property
    def config(self) -> DnsidConfig:
        """Return an independent copy of the manager's validated configuration."""
        import copy

        return copy.deepcopy(self._config)

    @property
    def local_domain(self) -> str:
        """Return the local identity FQDN, or ``""`` for a verification-only manager."""
        return self._identity.domain if self._identity is not None else ""

    @property
    def key_provider(self) -> KeyProvider | None:
        """Return the operational key provider, or ``None`` for a verification-only manager."""
        return self._key_provider

    @property
    def _local_identity(self) -> IdentityConfig:
        if self._identity is None:
            raise ArgumentError(
                "operation requires a local identity; this manager is verification-only"
            )
        return self._identity

    # ------------------------------------------------------------------
    # Core protocol methods
    # ------------------------------------------------------------------

    def canonicalize_log_event(self, event: LogEvent) -> bytes:
        """Return the log-method-specific canonical bytes all signatures cover.

        Requires a local log binding for config.identity.log_ref (Log or
        LogReader), but not write access.  Canonicalization excludes signature
        fields, so adding one signature never changes the bytes another covers.

        Args:
            event: The lifecycle log event to canonicalize.

        Returns:
            The canonical bytes that every signature over the event covers.

        Raises:
            ArgumentError: If no LogRegistry binding is available for
                config.identity.log_ref.
        """
        if self._local_log_binding is None:
            raise ArgumentError(
                "canonicalize_log_event requires a LogRegistry binding for config.identity.log_ref"
            )
        return self._local_log_binding.canonical(event)

    def required_log_signatures(self, event: LogEvent) -> list[LogSignerRole]:
        """Return the profile-owned signer roles required before writing *event*.

        Signer roles are event-type-owned:

        * ISSUANCE — Entity and OperationalCountersignature
        * KEY_ROTATION — PreviousOperational (signs by kid via
          KeyProvider.sign_key)
        * all other lifecycle events — Entity

        Entity signatures require deps.entity_key_provider; the other roles
        use the agent key_provider.  Concrete bindings enforce any
        method-owned additions without weakening these profile requirements.

        Args:
            event: The lifecycle log event to inspect.

        Returns:
            The signer roles whose signatures must be present before the event
            may be written.
        """
        return _required_log_signatures(event)

    def sign_event(self, event: LogEvent, role: LogSignerRole) -> LogEvent:
        """Add the signature for one role using this manager's matching provider.

        Entity signatures come from deps.entity_key_provider; Operational,
        OperationalCountersignature, and PreviousOperational signatures come
        from the agent key_provider.  Does not write to the log.

        Args:
            event: The lifecycle log event to sign; mutated in place.
            role: The signer role whose signature to add.

        Returns:
            The same event with the role's signature added.

        Raises:
            ArgumentError: If the Entity role is requested without
                deps.entity_key_provider, or no LogRegistry binding is
                available for config.identity.log_ref.
        """
        self._require_local_identity("sign_event")
        if role is LogSignerRole.ENTITY:
            provider = self._entity_key_provider
            if provider is None:
                raise ArgumentError("signing an Entity role requires deps.entity_key_provider")
        else:
            provider = self._require_operational_key_provider("sign_event")
        binding = self._local_log_binding
        if binding is None:
            raise ArgumentError(
                "sign_event requires a LogRegistry binding for config.identity.log_ref"
            )
        return sign_event_with_provider(event, role, provider, binding)

    def write_signed_event(self, event: LogEvent) -> LogRef:
        """Append an already-signed lifecycle event to the local log.

        Rejects events missing any required_log_signatures field.

        Args:
            event: The fully signed lifecycle event to append.

        Returns:
            The LogRef of the appended event.

        Raises:
            ArgumentError: If no write-capable local log is configured, or the
                event is missing a required signature.
        """
        self._require_local_identity("write_signed_event")
        if self._local_log is None:
            raise ArgumentError(
                "write_signed_event requires a LogRegistry with a Log implementation"
            )
        for role in self.required_log_signatures(event):
            if _role_signature_missing(event, role):
                raise ArgumentError(f"event is missing the required {role.value} signature")
        return self._local_log.write_event(event)

    def sign_and_write_event(self, event: LogEvent) -> LogRef:
        """Sign and append a lifecycle event to the identity's local log.

        Single-process convenience: the input may already carry some required
        signatures; only missing signatures for roles this manager is
        configured to produce are added, then the event is written.  If a
        required signature is still missing (e.g. an Entity role with no
        deps.entity_key_provider), this fails before writing.  Distributed
        flows call sign_event on each signing machine and write_signed_event
        once all required signatures are present.

        Args:
            event: The lifecycle event to sign and append; mutated in place.

        Returns:
            The LogRef of the appended event.

        Raises:
            ArgumentError: If no write-capable local log is configured, or a
                required signature is missing and this manager is not
                configured to produce it.
        """
        self._require_local_identity("sign_and_write_event")
        if self._local_log is None:
            raise ArgumentError(
                "sign_and_write_event requires a LogRegistry with a Log implementation"
            )
        for role in self.required_log_signatures(event):
            if _role_signature_missing(event, role) and self._configured_for_role(role):
                self.sign_event(event, role)
        return self.write_signed_event(event)

    def _configured_for_role(self, role: LogSignerRole) -> bool:
        if role is LogSignerRole.ENTITY:
            return self._entity_key_provider is not None
        return self._key_provider is not None

    def _require_operational_key_provider(self, operation: str) -> KeyProvider:
        provider = self._key_provider
        if provider is None:
            raise ArgumentError(
                f"{operation} requires a key_provider; this manager is verification-only"
            )
        return provider

    def _require_local_identity(self, operation: str) -> None:
        if self._verification_only:
            raise ArgumentError(
                f"{operation} requires a local identity; this manager is verification-only"
            )

    def get_key_set(self) -> JWKS:
        """Return the agent public key set for publication at the ku endpoint.

        Draft 01 live endpoints expose exactly one current operational key
        (retained keys are not published); the endpoint MUST be served over
        HTTPS with a valid TLS certificate whose host matches the identity
        FQDN.

        Returns:
            A JWKS containing exactly the current operational key.
        """
        provider = self._require_operational_key_provider("get_key_set")
        return JWKS(keys=[provider.signing_key()])

    @verification_operation
    def fetch_entity_key(self, governance_id: str, ek_url: str, publish_profile: str) -> JWK:
        """Revalidate the entity JWKS and return its current record-signing key.

        The HTTPS endpoint must be at or below the supplied governance domain.
        This does not authenticate an identity record or establish key continuity.
        """
        from .models import _parse_record_https_uri_host

        with self._verification_call():
            _parse_record_https_uri_host(ek_url, field_name="ek")
            host = _ek_pinning_host(governance_id, ek_url)
            keys, _ = self._fetch_key_set(ek_url, host, domain_boundary=True, revalidate=True)
            return keys.current_record_signing_key(publish_profile)

    def get_entity_key_set(self) -> JWKS:
        """Return the accountable-entity public key set for publication at the ek endpoint.

        Draft 01 live endpoints expose exactly one current key. The endpoint
        MUST be served over HTTPS with a valid TLS certificate whose host
        equals or is beneath gi.

        Returns:
            A JWKS containing exactly the current entity key.

        Raises:
            ArgumentError: If no entity key provider is configured.
        """
        self._require_local_identity("get_entity_key_set")
        if self._entity_key_provider is None:
            raise ArgumentError("get_entity_key_set requires deps.entity_key_provider")
        return JWKS(keys=[self._entity_key_provider.signing_key()])

    def create_txt_record(self) -> str:
        """Build and sign the _dnsid TXT record for publication at _dnsid.{domain}.

        The wire profile comes from IdentityConfig.publish_profile; draft 01 is
        the only publishable profile.  Draft 01 records require explicit
        IdentityConfig.ek_url and ku_url (the protocol defines no default
        endpoint paths), are signed by the accountable-entity key
        (deps.entity_key_provider), and carry a bare base64url sg value.

        The signature is computed over DnsIdTxtRecord.canonical(), not the
        serialized wire form: draft 01 sorts all tags (including the exact
        ``v=`` selector) alphabetically for signing, while the serialized wire
        form always puts ``v=`` first.

        Returns:
            The serialized, signed identity record TXT string including all
            required tags (v, gi, ek, ku, lr, su, sg).

        Raises:
            ArgumentError: If no entity key provider is configured, the entity
                and agent keys are not distinct, the configured publish
                profile is unsupported, or the record configuration is
                invalid.
        """
        record = _build_unsigned_txt_record(self._local_identity)
        canonical_bytes = record.canonical().encode("ascii")
        from ._utils import b64url_encode

        provider = self._require_entity_provider_for_publication()
        signing_key = provider.signing_key()
        signing_key.signature_alg()  # validates required alg/key binding
        record.sg = b64url_encode(provider.sign(canonical_bytes))
        return record.serialize()

    def _require_entity_provider_for_publication(self) -> KeyProvider:
        """Entity provider with the draft 01 entity/agent key distinctness check."""
        provider = self._entity_key_provider
        if provider is None:
            raise ArgumentError(
                "draft 01 publishing requires deps.entity_key_provider "
                "(the accountable-entity record-signing key)"
            )
        entity_key = provider.signing_key()
        agent_key = self._require_operational_key_provider("draft 01 publishing").signing_key()
        try:
            distinct = entity_key.thumbprint() != agent_key.thumbprint()
        except ValueError as exc:
            raise ArgumentError(f"cannot compute JWK thumbprint: {exc}") from exc
        if not distinct:
            raise ArgumentError("draft 01 entity and agent keys must be distinct")
        return provider

    def publish_client_controlled_record(
        self, registry_client: AbstractRegistryClient
    ) -> PublishedRecord:
        """Publish through a registry when this SDK controls the entity key.

        Two-step workflow per the design spec:
        1. Fetch the registry's canonical content and validate it exactly
           matches the unsigned record this identity would produce locally
           (same publish profile, same known tags, same active signing kid).
           Unknown registry-managed tags (e.g. expiry) are signed as-is.
        2. Sign the canonical bytes with the accountable-entity key and
           submit the bare base64url signature.

        Args:
            registry_client: Client for the registry publication API.

        Returns:
            The PublishedRecord reported by the registry.

        Raises:
            ValidationError: If the identity is not registered, the registry
                controls accountable-entity publication, or the registry
                canonical content does not match the local unsigned identity
                record.
            ArgumentError: If no entity key provider is configured or the
                entity and agent keys are not distinct.
        """
        self._require_local_identity("publish_client_controlled_record")
        from ._utils import b64url_encode
        from .exceptions import ValidationError
        from .models import DnsIdTxtRecord, publish_allowed_version
        from .registry_client import _require_registry_operation

        _require_registry_operation(registry_client, "canonical_record_content")
        registration = registry_client.get_registration(self._local_identity.domain)
        if registration is None:
            raise ValidationError("local identity is not registered")
        if registration.publication_authority != "client":
            raise ValidationError("registry controls accountable-entity publication")

        expected = _build_unsigned_txt_record(self._local_identity)
        provider = self._require_entity_provider_for_publication()
        signing_key = provider.signing_key()
        if not signing_key.kid:
            raise ValidationError("active record-signing key missing kid")

        # Step 1: fetch canonical content from registry.
        canonical_response = registry_client.canonical_record_content(
            self._local_identity.domain, signing_key.kid
        )

        # Validate the registry's signingKid matches our active key.
        if canonical_response.signing_kid != signing_key.kid:
            raise ValidationError(
                f"registry canonical content targets a different active signing kid: "
                f"{canonical_response.signing_kid!r} != {signing_key.kid!r}"
            )

        # Parse and semantically validate the registry-supplied canonical.
        try:
            registry_record = DnsIdTxtRecord.parse_unsigned_canonical(
                canonical_response.canonical,
                identity_fqdn=self._local_identity.domain,
            )
        except Exception as exc:
            raise ValidationError(f"registry canonical content is invalid: {exc}") from exc

        # The registry must echo a publishable profile and the exact version
        # this identity is configured to emit; profile IDs are never aliased
        # or normalized for comparison.
        if not publish_allowed_version(registry_record.v):
            raise ValidationError(
                f"registry canonical content uses an unsupported DNSid publish "
                f"profile: {registry_record.v!r}"
            )
        if registry_record.v != expected.v:
            raise ValidationError(
                f"registry canonical content uses an unexpected DNSid version: "
                f"{registry_record.v!r} != {expected.v!r}"
            )
        # Known tags must match; unknown registry-managed tags (e.g. exp) are
        # accepted as-is and included in the signed bytes without comparison.
        if registry_record.known_tags_canonical() != expected.known_tags_canonical():
            raise ValidationError(
                "registry canonical content does not match local unsigned DNSid record"
            )

        # Step 2: sign and submit.
        signing_key.signature_alg()  # validates required alg/key binding
        sig_bytes = provider.sign(canonical_response.canonical.encode("utf-8"))
        return registry_client.publish_signature(
            self._local_identity.domain, b64url_encode(sig_bytes)
        )

    def publish_to_registry(self, registry_client: AbstractRegistryClient) -> PublishedRecord:
        """Deprecated alias for :meth:`publish_client_controlled_record`."""
        return self.publish_client_controlled_record(registry_client)

    def await_registry_managed_publication(
        self,
        registry_client: AbstractRegistryClient,
        *,
        timeout: float = 120.0,
        interval: float = 5.0,
    ) -> PublishedRecord:
        """Wait for registry-owned publication, then verify the observed DNS record.

        Polls the registry until it reports the identity record published,
        then verifies the observed DNS record with the same protocol checks as
        verify_domain (but without counterparty acceptance; this confirms
        publication, it does not approve a counterparty) and checks the
        published record's version against the configured publish profile.

        Args:
            registry_client: Client for the registry publication API.
            timeout: Maximum seconds to wait for the registry to report
                publication.
            interval: Seconds between registry status polls.

        Returns:
            A PublishedRecord describing the verified published record.

        Raises:
            ValidationError: If the identity is not registered, the client
                controls publication, the registry fails or never confirms
                DNS publication, or the published record uses an unexpected
                version.
            VerificationError: If verification of the published identity
                fails; carries a VerificationCode.
        """
        self._require_local_identity("await_registry_managed_publication")
        from .exceptions import ValidationError
        from .models import PublishedRecord

        domain = self._local_identity.domain
        registration = registry_client.get_registration(domain)
        if registration is None:
            raise ValidationError("local identity is not registered")
        if registration.publication_authority != "registry":
            raise ValidationError("client controls accountable-entity publication")
        if registration.publication_config is not None and (
            registration.publication_config.log_ref != self._local_identity.log_ref
        ):
            raise ValidationError("local registration was replaced by another identity stream")
        registration_id = registration.id

        status = registry_client.wait_for_status(domain, timeout=timeout, interval=interval)
        if not status.published:
            raise ValidationError("registry did not report DNS publication complete")

        registration = registry_client.get_registration(domain)
        if registration is None:
            raise ValidationError("registry registration disappeared after publication")
        if registration.id != registration_id:
            raise ValidationError("registration was replaced while waiting for publication")
        if registration.publication_authority != "registry":
            raise ValidationError("registry publication authority changed while waiting")
        if registration.registry_status in {"REJECTED", "CANCELLED", "ERROR", "REVOKED", "RETIRED"}:
            raise ValidationError(f"registry publication failed: {registration.registry_status}")
        if registration.registry_status not in {"READY", "ACTIVE"} or (
            registration.dns_published is not True
        ):
            raise ValidationError("registry did not confirm ready DNS publication")

        verified = self._verify_publication_evidence(domain)
        from .models import IDENTITY_RECORD_VERSION

        expected_profile = self._local_identity.publish_profile or IDENTITY_RECORD_VERSION
        if verified.record.v != expected_profile:
            raise ValidationError(
                "published DNSid record uses an unexpected version: "
                f"{verified.record.v!r} != {expected_profile!r}"
            )
        return PublishedRecord(
            domain=verified.domain,
            owner_name=f"_dnsid.{verified.domain}",
            txt_record=verified.record.serialize(),
            ttl=verified.dns_ttl,
            publication_status=registration.registry_status,
            protocol_status=verified.registry_status,
            raw=registration.raw,
        )

    def rotate_operational_key(
        self,
        registry_client: AbstractRegistryClient,
        *,
        idempotency_key: str,
        persist_rotation: KeyRotationPersistenceHook,
        set_application_signing_paused: ApplicationSigningPauseHook,
        target_key_provider: KeyProvider | None = None,
        previous_provider_reference: str = "",
        target_provider_reference: str = "",
        target_algorithm: str | None = None,
    ) -> KeyRotationResult:
        """Rotate the managed operational key with mandatory recovery hooks.

        Complete signed entry bytes are persisted before submission, then new
        application signing is paused. Every submission and local activation
        transition is persisted. The exact bytes and idempotency key are
        reused by :meth:`resume_key_rotation` after a crash or indeterminate
        result. Signing resumes only after accepted submission, idempotent key
        activation/supersession, and durable activation state.

        Args:
            target_key_provider: Explicit target; defaults to the current provider.
            target_algorithm: Selected JOSE algorithm; defaults to the previous
                key's algorithm. Changing it requires an explicit value and a
                target provider configured to generate that algorithm.
            previous_provider_reference: Stable old-provider reference for cross-provider recovery.
            target_provider_reference: Stable target reference, saved before submission.
            registry_client: Client implementing the registry rotation API.
            idempotency_key: Caller-chosen stable recovery key on both APIs;
                sent as transport metadata only on v1. Reuse it for every retry
                of this rotation.
            persist_rotation: Mandatory durable persistence hook. It receives
                an isolated copy of every recoverable state transition.
            set_application_signing_paused: Mandatory hook that enforces the
                application-signing pause boundary.

        Returns:
            The latest durable recovery state.

        Raises:
            ArgumentError: If a mandatory hook, key, or idempotency key is invalid.
            ValidationError: If registry preparation is invalid.
            ManagedKeyRotationSubmissionError: If pausing, submission, or submission
                persistence fails; carries the latest recovery state.
            ManagedKeyRotationActivationError: If accepted local reconciliation,
                persistence, or pause release fails; carries recovery state.
        """
        from .c2sp_tlog.prepared import (
            C2spSignerRole,
            C2spVerificationContext,
            entry_bytes,
            parse_prepared_event,
            sign_prepared_event,
        )
        from .exceptions import ManagedKeyRotationSubmissionError, ValidationError
        from .models import KeyRotationPreparationRequest

        domain = self._local_identity.domain
        lr = self._local_identity.log_ref
        from .registry_client import _registry_target, _submission_search

        management = _registry_target(registry_client)
        search = _submission_search(registry_client, self._log_registry, lr, domain)
        self._validate_rotation_hooks(persist_rotation, set_application_signing_paused)
        self._validate_rotation_idempotency_key(idempotency_key)

        key_provider = self._require_operational_key_provider("rotate_operational_key")
        previous_key = key_provider.signing_key()
        if not previous_key.kid:
            raise ArgumentError("active operational key missing kid")
        target = target_key_provider or key_provider
        if target is not key_provider:
            import inspect

            if (
                not previous_provider_reference
                or not target_provider_reference
                or previous_provider_reference == target_provider_reference
            ):
                raise ArgumentError(
                    "cross-provider rotation requires both stable provider references"
                )
            if "allow_active" not in inspect.signature(key_provider.supersede).parameters:
                raise ArgumentError("previous provider cannot retire its active key")
        elif previous_provider_reference != target_provider_reference:
            raise ArgumentError("same-provider rotation requires matching provider references")
        selected_algorithm = (
            previous_key.signature_alg() if target_algorithm is None else target_algorithm
        )
        if target.generation_algorithm() != selected_algorithm:
            raise ArgumentError("target provider is not configured for the selected algorithm")
        new_kid = target.generate_key()
        new_key = target.jwk(new_kid)
        if new_key.signature_alg() != selected_algorithm:
            raise ValidationError("generated key does not use the selected algorithm")
        previous_thumbprint = previous_key.thumbprint()
        new_thumbprint = new_key.thumbprint()
        if previous_thumbprint == new_thumbprint:
            raise ValidationError("managed KEY_ROTATION requires a distinct pending key")

        request = KeyRotationPreparationRequest(
            previous_key_id=previous_thumbprint,
            public_key=new_key,
        )
        prepared_response = registry_client.prepare_key_rotation(domain, request, idempotency_key)
        context = C2spVerificationContext(
            previous_operational_key=previous_key,
            fqdn=domain,
        )
        prepared = parse_prepared_event(
            prepared_response.entry_bytes, lr, context
        )
        if prepared.envelope.get("type") != "KEY_ROTATION":
            raise ValidationError(
                "registry preparation returned a non-KEY_ROTATION envelope: "
                f"{prepared.envelope.get('type')!r}"
            )

        # Previous-key authorization, then the binding-owned proof of
        # possession.  sign_prepared_event matches the provider's key against
        # the envelope's keys by kid, alg, and RFC 7638 thumbprint, so an
        # envelope naming foreign key material fails closed here.
        prepared = sign_prepared_event(
            prepared, C2spSignerRole.PREVIOUS_OPERATIONAL, key_provider, context
        )
        prepared = sign_prepared_event(prepared, C2spSignerRole.NEW_OPERATIONAL, target, context)
        final_bytes = entry_bytes(prepared, context)
        import hashlib

        result = KeyRotationResult(
            previous_kid=previous_key.kid,
            new_kid=new_kid,
            entry_bytes=final_bytes,
            domain=domain,
            log_reference=lr,
            previous_thumbprint=previous_thumbprint,
            new_thumbprint=new_thumbprint,
            previous_public_key=previous_key,
            entry_hash=hashlib.sha256(final_bytes).hexdigest(),
            idempotency_key=idempotency_key,
            application_signing_paused=True,
            previous_provider_reference=previous_provider_reference,
            new_provider_reference=target_provider_reference,
            registry_url=management.registry_url, registry_api=management.api,
        )
        try:
            self._persist_rotation(persist_rotation, result)
        except Exception as exc:
            raise ManagedKeyRotationSubmissionError(
                "failed to persist prepared managed key rotation",
                self._clone_rotation(result),
                state="prepared",
                transient=True,
                retry_same_bytes=True,
                cause=exc,
            ) from exc
        try:
            set_application_signing_paused(True)
        except Exception as exc:
            raise ManagedKeyRotationSubmissionError(
                "failed to pause application signing before key-rotation submission",
                self._clone_rotation(result),
                state="prepared",
                transient=True,
                retry_same_bytes=True,
                cause=exc,
            ) from exc
        return self._submit_rotation(
            registry_client,
            result,
            persist_rotation,
            set_application_signing_paused,
            key_provider,
            target,
            search=search,
        )

    def resume_key_rotation(
        self,
        registry_client: AbstractRegistryClient,
        result: KeyRotationResult,
        *,
        persist_rotation: KeyRotationPersistenceHook,
        set_application_signing_paused: ApplicationSigningPauseHook,
        target_key_provider: KeyProvider | None = None,
        previous_provider_reference: str = "",
        target_provider_reference: str = "",
        previous_key_provider: KeyProvider | None = None,
    ) -> KeyRotationResult:
        """Resume an exact persisted managed key rotation safely.

        Validates the persisted bytes, hash, identity, log, and key bindings
        before any network or key mutation. Pending state reuses the exact
        bytes and idempotency key. Accepted state verifies fresh publication
        evidence, then performs idempotent local reconciliation.
        Activated-but-paused state restores the signer before releasing the
        signing pause and persisting completion, without network calls.
        Activated state with signing resumed is terminal: resume restores the
        signer and returns it unchanged. Archive it; the next rotation starts
        with a new state. For
        cross-provider recovery, construct the manager with the reopened saved
        source provider and pass the reopened saved target provider. For v2,
        reconciliation reads registration state before retrying. The configured
        log_registry builds a verified-history search for the saved reference,
        including when its head has advanced or the name was replaced. Without
        exact-byte inclusion, signing stays paused.
        Saved registry bindings must match before any request. Records without
        an API binding are v1. A v1 record without a URL uses the supplied v1
        client's URL. A saved URL is never replaced by this fallback.
        If the manager already uses the target, supply the reopened saved source as
        ``previous_key_provider``. Newly created provider state is not recovery.
        """
        from .exceptions import (
            ManagedKeyRotationActivationError,
            ManagedKeyRotationSubmissionError,
        )

        self._require_local_identity("resume_key_rotation")
        self._validate_rotation_hooks(persist_rotation, set_application_signing_paused)
        rotation = self._clone_rotation(result)
        self._validate_persisted_rotation(rotation)
        from .registry_client import _registry_target, _submission_search

        management = _registry_target(
            registry_client, (rotation.registry_url, rotation.registry_api),
        )
        rotation = replace(
            rotation, registry_url=management.registry_url, registry_api=management.api,
        )
        previous, target = self._rotation_target(
            rotation,
            previous_key_provider,
            target_key_provider,
            previous_provider_reference,
            target_provider_reference,
        )

        if rotation.activated:
            try:
                active = target.signing_key()
                if (
                    active.kid != rotation.new_kid
                    or active.thumbprint() != rotation.new_thumbprint
                ):
                    raise ValidationError("active target key does not match persisted rotation")
            except Exception as exc:
                raise ManagedKeyRotationActivationError(
                    "failed to restore the activated managed key rotation",
                    self._clone_rotation(rotation),
                    cause=exc,
                ) from exc
            # Publication was verified before activation was saved; no network work remains.
            self._key_provider = target
            if not rotation.application_signing_paused:
                return rotation
            try:
                set_application_signing_paused(False)
            except Exception as exc:
                raise ManagedKeyRotationActivationError(
                    "failed to resume application signing after key activation",
                    self._clone_rotation(rotation),
                    cause=exc,
                ) from exc
            completed = replace(rotation, application_signing_paused=False)
            try:
                self._persist_rotation(persist_rotation, completed)
            except Exception as exc:
                raise ManagedKeyRotationActivationError(
                    "failed to persist completed managed key rotation",
                    self._clone_rotation(rotation),
                    cause=exc,
                ) from exc
            return completed

        if rotation.submission is not None and rotation.submission.state == "rejected":
            raise ManagedKeyRotationSubmissionError(
                "registry rejected the prepared KEY_ROTATION",
                rotation,
                state="rejected",
                transient=False,
                retry_same_bytes=False,
            )
        try:
            self._persist_rotation(persist_rotation, rotation)
            set_application_signing_paused(True)
        except Exception as exc:
            state = rotation.submission.state if rotation.submission else "prepared"
            raise ManagedKeyRotationSubmissionError(
                "failed to persist recovery state or enforce application-signing pause",
                rotation,
                state=state,
                transient=True,
                retry_same_bytes=True,
                cause=exc,
            ) from exc

        if rotation.submission is not None and rotation.submission.accepted:
            return self._finish_accepted_rotation(
                rotation, persist_rotation, set_application_signing_paused, previous, target
            )
        return self._submit_rotation(
            registry_client,
            rotation,
            persist_rotation,
            set_application_signing_paused,
            previous,
            target,
            reconcile=True,
            search=_submission_search(
                registry_client, self._log_registry, rotation.log_reference, rotation.domain,
            ),
        )

    def _submit_rotation(
        self,
        registry_client: AbstractRegistryClient,
        rotation: KeyRotationResult,
        persist_rotation: KeyRotationPersistenceHook,
        set_application_signing_paused: ApplicationSigningPauseHook,
        previous: KeyProvider,
        target: KeyProvider,
        *, reconcile: bool = False, search: SubmissionSearch | None = None,
    ) -> KeyRotationResult:
        from .exceptions import ManagedKeyRotationSubmissionError

        try:
            # v1 injected clients retain their existing submission signature.
            submission = registry_client.submit_prepared_event(
                rotation.domain, rotation.entry_bytes, rotation.idempotency_key,
                **({"search": search} if search is not None else {}),
            )
        except Exception as exc:
            from .exceptions import ValidationError, VerificationError

            terminal = not reconcile and (isinstance(exc, (ArgumentError, ValidationError)) or (
                isinstance(exc, VerificationError) and not exc.transient
            ))
            if terminal:
                raise ManagedKeyRotationSubmissionError(
                    "managed key-rotation submission failed validation",
                    self._clone_rotation(rotation),
                    state="rejected",
                    transient=False,
                    retry_same_bytes=False,
                    cause=exc,
                ) from exc
            submission = SubmissionResult(
                state="pending",
                entry_hash=rotation.entry_hash,
                error_code="TLOG_SUBMISSION_INDETERMINATE",
            )
            candidate = replace(rotation, submission=submission)
            try:
                self._persist_rotation(persist_rotation, candidate)
            except Exception as persist_exc:
                exc = RuntimeError(f"{exc}; persistence also failed: {persist_exc}")
            raise ManagedKeyRotationSubmissionError(
                "managed key-rotation submission is indeterminate",
                self._clone_rotation(candidate),
                state="pending",
                transient=True,
                retry_same_bytes=True,
                cause=exc,
            ) from exc

        try:
            self._validate_rotation_submission(rotation, submission)
        except Exception as exc:
            raise ManagedKeyRotationSubmissionError(
                "registry returned an invalid managed key-rotation result",
                self._clone_rotation(rotation),
                state="rejected",
                transient=False,
                retry_same_bytes=False,
                cause=exc,
            ) from exc
        candidate = replace(rotation, submission=self._clone_submission(submission))
        try:
            self._persist_rotation(persist_rotation, candidate)
        except Exception as exc:
            raise ManagedKeyRotationSubmissionError(
                "failed to persist managed key-rotation submission state",
                self._clone_rotation(candidate),
                state=submission.state,
                transient=True,
                retry_same_bytes=submission.state != "rejected",
                cause=exc,
            ) from exc
        if submission.state == "rejected":
            raise ManagedKeyRotationSubmissionError(
                "registry rejected the prepared KEY_ROTATION",
                candidate,
                state="rejected",
                transient=False,
                retry_same_bytes=False,
            )
        if not submission.accepted:
            return candidate
        return self._finish_accepted_rotation(
            candidate, persist_rotation, set_application_signing_paused, previous, target
        )

    def _finish_accepted_rotation(
        self,
        rotation: KeyRotationResult,
        persist_rotation: KeyRotationPersistenceHook,
        set_application_signing_paused: ApplicationSigningPauseHook,
        previous: KeyProvider,
        target: KeyProvider,
    ) -> KeyRotationResult:
        from .exceptions import ManagedKeyRotationActivationError

        try:
            ku_url = self._rotation_publication(rotation)
        except Exception as exc:
            raise ManagedKeyRotationActivationError(
                "accepted managed key rotation is awaiting public confirmation",
                self._clone_rotation(rotation),
                retry_publication=True,
                cause=exc,
            ) from exc
        try:
            self._reconcile_rotation_keys(rotation, previous, target)
        except Exception as exc:
            raise ManagedKeyRotationActivationError(
                "accepted managed key rotation could not reconcile local keys",
                self._clone_rotation(rotation),
                cause=exc,
            ) from exc
        activated = replace(rotation, activated=True, application_signing_paused=True)
        try:
            self._persist_rotation(persist_rotation, activated)
        except Exception as exc:
            raise ManagedKeyRotationActivationError(
                "failed to persist activated managed key rotation",
                self._clone_rotation(rotation),
                cause=exc,
            ) from exc
        self._key_provider = target
        self._local_identity.ku_url = ku_url
        try:
            set_application_signing_paused(False)
        except Exception as exc:
            raise ManagedKeyRotationActivationError(
                "failed to resume application signing after key activation",
                self._clone_rotation(activated),
                cause=exc,
            ) from exc
        completed = replace(activated, application_signing_paused=False)
        try:
            self._persist_rotation(persist_rotation, completed)
        except Exception as exc:
            raise ManagedKeyRotationActivationError(
                "failed to persist completed managed key rotation",
                self._clone_rotation(activated),
                cause=exc,
            ) from exc
        return completed

    def _rotation_target(
        self,
        rotation: KeyRotationResult,
        previous: KeyProvider | None,
        target: KeyProvider | None,
        previous_reference: str,
        target_reference: str,
    ) -> tuple[KeyProvider, KeyProvider]:
        if (previous_reference, target_reference) != (
            rotation.previous_provider_reference,
            rotation.new_provider_reference,
        ):
            raise ValidationError("rotation provider references changed")
        if previous_reference != target_reference and target is None:
            raise ArgumentError("reopen the target provider from its saved reference")
        previous = previous or self._require_operational_key_provider("managed key rotation")
        target = target or previous
        if previous_reference != target_reference and target is previous:
            raise ArgumentError("reopen both saved providers before cross-provider reconciliation")
        if previous_reference == target_reference and target is not previous:
            raise ArgumentError("same-provider recovery requires one reopened saved provider")
        try:
            self._validate_rotation_keys(rotation, previous, target)
        except Exception as exc:
            from .exceptions import ManagedKeyRotationActivationError

            raise ManagedKeyRotationActivationError(
                "failed to validate saved rotation provider keys",
                self._clone_rotation(rotation),
                cause=exc,
            ) from exc
        return previous, target

    def _validate_rotation_keys(
        self, rotation: KeyRotationResult, previous: KeyProvider, target: KeyProvider
    ) -> bool:
        new_key = target.jwk(rotation.new_kid)
        if new_key.kid != rotation.new_kid or new_key.thumbprint() != rotation.new_thumbprint:
            raise ValidationError("target key does not match persisted rotation")
        try:
            active_target = target.signing_key()
        except NoActiveSigningKeyError:
            active_target = None
        target_is_active = (
            active_target is not None
            and active_target.kid == rotation.new_kid
            and active_target.thumbprint() == rotation.new_thumbprint
        )
        accepted = rotation.submission is not None and rotation.submission.accepted
        if rotation.activated and (not accepted or not target_is_active):
            raise ValidationError(
                "activated rotation requires acceptance and the saved active target key"
            )
        if rotation.previous_kid in previous.list_key_ids():
            old_key = previous.jwk(rotation.previous_kid)
            if (
                old_key.kid != rotation.previous_kid
                or old_key.thumbprint() != rotation.previous_thumbprint
            ):
                raise ValidationError("previous provider key changed")
            active_source = previous.signing_key()
            if previous is target and accepted and target_is_active:
                return target_is_active
            if (
                active_source.kid != rotation.previous_kid
                or active_source.thumbprint() != rotation.previous_thumbprint
            ):
                raise ValidationError("active source key does not match persisted previous key")
            return target_is_active
        if not accepted or not target_is_active:
            raise ValidationError("absent previous key requires saved acceptance and active target")
        if previous is not target:
            try:
                previous.signing_key()
            except NoActiveSigningKeyError:
                pass
            else:
                raise ValidationError("superseded source provider still has an active key")
        return target_is_active

    def _rotation_publication(self, rotation: KeyRotationResult) -> str:
        from .c2sp_tlog import C2spTlogReader

        observed = self.verify_local_publication()
        key = observed.jwks.current_operational_signing_key(observed.record.v)
        if (
            observed.record.gi != self._local_identity.governance_id
            or observed.record.lr != rotation.log_reference
            or key.kid != rotation.new_kid
            or key.thumbprint() != rotation.new_thumbprint
        ):
            raise ValidationError("published identity does not bind the accepted rotation")
        if not isinstance(observed.log_reader, C2spTlogReader):
            raise ValidationError("managed rotation requires a c2sp-tlog reader")
        if rotation.submission is None:
            raise ValidationError("accepted rotation requires a submission")
        entries = observed.log_reader.verified_stream_entries(rotation.domain, observed.signing_key)
        if not any(
            entry.index == rotation.submission.index and entry.data == rotation.entry_bytes
            for entry in entries
        ):
            raise ValidationError("accepted rotation does not match verified lifecycle entry")
        return observed.record.ku

    def _reconcile_rotation_keys(
        self, rotation: KeyRotationResult, previous: KeyProvider, target: KeyProvider
    ) -> None:
        if not self._validate_rotation_keys(rotation, previous, target):
            target.activate(rotation.new_kid)
        if rotation.previous_kid in previous.list_key_ids():
            if previous.jwk(rotation.previous_kid).thumbprint() != rotation.previous_thumbprint:
                raise ValidationError("previous provider key changed")
            if previous is target:
                previous.supersede(rotation.previous_kid)
            else:
                previous.supersede(rotation.previous_kid, allow_active=True)

    def _validate_persisted_rotation(self, rotation: KeyRotationResult) -> None:
        import hashlib

        from .c2sp_tlog import parse_c2sp_event_entry
        from .c2sp_tlog.prepared import C2spVerificationContext, parse_prepared_event
        from .exceptions import ArgumentError, ValidationError

        if (
            not rotation.domain
            or not rotation.log_reference
            or not rotation.previous_kid
            or not rotation.previous_thumbprint
            or not rotation.new_kid
            or not rotation.new_thumbprint
            or rotation.previous_public_key is None
            or not rotation.entry_bytes
            or not rotation.entry_hash
        ):
            raise ArgumentError("complete persisted key-rotation state is required")
        self._validate_rotation_idempotency_key(rotation.idempotency_key)
        if rotation.domain != self._local_identity.domain:
            raise ValidationError("persisted rotation belongs to a different domain")
        if rotation.log_reference != self._local_identity.log_ref:
            raise ValidationError("persisted rotation belongs to a different log reference")
        expected_hash = hashlib.sha256(rotation.entry_bytes).hexdigest()
        if rotation.entry_hash != expected_hash:
            raise ValidationError("persisted entry hash does not match entry bytes")
        if rotation.previous_public_key.thumbprint() != rotation.previous_thumbprint:
            raise ValidationError("persisted previous key does not match its thumbprint")
        parse_prepared_event(
            rotation.entry_bytes,
            rotation.log_reference,
            C2spVerificationContext(
                previous_operational_key=rotation.previous_public_key,
                fqdn=rotation.domain,
            ),
        )
        event = parse_c2sp_event_entry(rotation.entry_bytes)
        if not isinstance(event, KeyRotationEvent):
            raise ValidationError("persisted entry is not a KEY_ROTATION")
        if (
            event.domain != rotation.domain
            or event.previous_kid != rotation.previous_kid
            or event.previous_thumbprint != rotation.previous_thumbprint
            or event.new_kid != rotation.new_kid
            or event.new_thumbprint != rotation.new_thumbprint
            or event.new_public_key is None
            or event.new_public_key.thumbprint() != rotation.new_thumbprint
        ):
            raise ValidationError("persisted rotation metadata does not match entry bytes")
        if rotation.submission is not None:
            self._validate_rotation_submission(rotation, rotation.submission)

    @staticmethod
    def _validate_rotation_submission(
        rotation: KeyRotationResult, submission: SubmissionResult
    ) -> None:
        from .exceptions import ValidationError

        if submission.state not in SubmissionResult.VALID_STATES:
            raise ValidationError(f"unknown rotation submission state {submission.state!r}")
        prior = rotation.submission
        if (
            prior is not None
            and prior.entry_hash
            and submission.entry_hash
            and prior.entry_hash != submission.entry_hash
        ):
            raise ValidationError("registry reconciled a different rotation entry hash")
        if submission.entry_hash and submission.entry_hash != rotation.entry_hash:
            raise ValidationError("submission entry hash does not match persisted bytes")
        if submission.key_id and submission.key_id != rotation.new_kid:
            raise ValidationError("submission key_id does not match persisted new key")
        if submission.accepted:
            if not submission.entry_hash:
                raise ValidationError("accepted rotation submission is missing entry_hash")
            if submission.key_id != rotation.new_kid:
                raise ValidationError("accepted rotation key_id does not match persisted new key")
            if (
                type(submission.index) is not int
                or submission.index < 0
                or str(submission.log_ref) != f"{rotation.log_reference}@{submission.index}"
            ):
                raise ValidationError("accepted rotation has no matching final log reference")

    @staticmethod
    def _validate_rotation_hooks(
        persist_rotation: KeyRotationPersistenceHook,
        set_application_signing_paused: ApplicationSigningPauseHook,
    ) -> None:
        if not callable(persist_rotation):
            raise ArgumentError("managed key rotation persistence hook is required")
        if not callable(set_application_signing_paused):
            raise ArgumentError("application-signing pause hook is required")

    @staticmethod
    def _validate_rotation_idempotency_key(value: str) -> None:
        from .registry_client import _validate_tlog_idempotency_key

        _validate_tlog_idempotency_key(value)

    @classmethod
    def _persist_rotation(
        cls,
        persist_rotation: KeyRotationPersistenceHook,
        rotation: KeyRotationResult,
    ) -> None:
        persist_rotation(cls._clone_rotation(rotation))

    @staticmethod
    def _clone_submission(submission: SubmissionResult | None) -> SubmissionResult | None:
        if submission is None:
            return None
        return replace(submission, raw=dict(submission.raw))

    @classmethod
    def _clone_rotation(cls, rotation: KeyRotationResult) -> KeyRotationResult:
        previous_public_key = rotation.previous_public_key
        if previous_public_key is not None:
            previous_public_key = replace(previous_public_key, _raw=dict(previous_public_key._raw))
        return replace(
            rotation,
            entry_bytes=bytes(rotation.entry_bytes),
            previous_public_key=previous_public_key,
            submission=cls._clone_submission(rotation.submission),
        )

    @verification_operation
    def verify_domain(
        self,
        domain: str,
        peer_cert: TLSCertificate | None = None,
    ) -> VerifiedDomain:
        """Verify a DNSid identity, then enforce configured counterparty acceptance.

        This is the core trust-establishment operation; all profile Verify*
        methods call this internally.  The result is cached per
        VerificationConfig.status_check_interval.

        When ``VerificationConfig.trusted_entities`` is configured, the
        verified record's ``gi`` (and, if pinned, the current record-signing
        key's RFC 7638 thumbprint) must match one entry; otherwise a permanent
        COUNTERPARTY_NOT_ACCEPTED error is raised.  Acceptance runs on every
        invocation, including cache hits; verified evidence is cached before
        acceptance and denials are never cached.  Without ``trusted_entities``
        no acceptance decision is made.

        Draft 01 verification checks the record's ek/ku anchors against the
        logged lifecycle through the log binding itself — the bilateral
        ISSUANCE binding and operational-key continuity.  These checks run
        independently of the fl=logchk flag and fail closed: verifying a
        record without a registered log reader capable of the binding-level
        checks (such as the c2sp-tlog reader) raises VerificationError with
        LOG_ERROR.  Draft 01 also requires distinct ek and ku keys; a record
        whose entity and operational keys share an RFC 7638 thumbprint is
        rejected as RECORD_INVALID.

        Operation-level log policy (fl=logchk) is caller policy: this method
        records the flag but does not run automatic non-revocation checks —
        whether the caller's next operation is high-value or irreversible is
        not the SDK's decision. Callers can inspect
        ``result.requires_log_check()`` and call ``verify_log_evidence()``
        before such operations.

        Network and interrupted body-read failures raise JWKS_UNAVAILABLE for
        key endpoints or STATUS_UNAVAILABLE for status, both transient. Certificate,
        non-HTTPS, and host-redirect failures raise permanent TLS_ERROR. Address
        policy, URL credentials/fragments, and redirect-count exhaustion raise
        permanent FETCH_POLICY_DENIED. Unexpected HTTP
        responses raise HTTP_ERROR with ``http_status``; only 408, 429, and
        500–599 are transient. Invalid HTTP 200 documents raise RECORD_INVALID.

        After record authentication, runtime JWKS HTTP_ERROR and any transient
        identity failure wait for status within the invocation budget. A validated
        non-ACTIVE state takes precedence over these replaceable failures.
        Otherwise the identity error is retained. Observed permanent identity
        failures other than runtime HTTP_ERROR take precedence over status.
        Caller cancellation and deadline exhaustion take precedence over both.
        Any validated inactive status invalidates cached ACTIVE evidence,
        including evidence held by older workers, regardless of the returned error.

        When the record carries ``fl=mtls``, the current peer certificate is
        checked on every invocation, including identity-cache hits.

        Args:
            domain: FQDN of the identity to verify.
            peer_cert: TLS peer certificate from an mTLS connection.  Required
                when the verified record carries fl=mtls; raises
                VerificationError otherwise.

        Returns:
            A VerifiedDomain carrying the verified identity record, key sets,
            registry status, and a bound log reader.

        Raises:
            VerificationError: If any verification step fails — DNS
                resolution, DNSSEC, identity record parsing or validation,
                signature checks, key-set fetches, lifecycle-log checks, key
                age, policy flags, or status.  Carries a VerificationCode
                identifying the failing step.
        """
        return self._verify(domain, peer_cert, acceptance=True)

    @async_verification_operation
    async def async_verify_domain(
        self, domain: str, peer_cert: TLSCertificate | None = None
    ) -> VerifiedDomain:
        """Verify without blocking the event loop; enforce the same policy as verify_domain.

        Async-led cold verification awaits native TXT, key-set, status and log
        reads. Sync-only dependencies, substantial log validation, and atomic
        checkpoint stores use tracked workers. Fresh cache hits and shared waits
        need no worker. Sync callers retain synchronous evidence leaders; both
        APIs share whichever leader starts first. Shared work has its own
        30-second budget; caller cancellation
        or deadlines stop only that caller's wait. Use ``aclose()`` or ``async with``
        to drain work before closing resources. Keep participating event loops
        running until shutdown completes.
        """
        with self._verification_call():
            domain = normalize_fqdn(domain)
            if not self._isolate_logs:
                try:
                    result = await self._async_reusable_verification(domain)
                    return self._accept_verification(domain, result, peer_cert, acceptance=True)
                except RequiresIsolation:
                    self._isolate_logs = True
            return await self._async_isolated(domain, peer_cert, refresh=False)

    async def _async_reusable_verification(self, domain: str) -> VerifiedDomain:
        with self._coordination_lock:
            future = (
                self._refresh_futures.get(domain)
                or self._verification_futures.get(domain) or self._status_futures.get(domain)
            )
        leader = False
        if future is None:
            cached = self._cache.get(domain)
            if cached is not None and (
                _now() - cached.last_status_check_at
                < self._config.verification.status_check_interval
            ):
                return cached
            pending = self._status_futures if cached is not None else self._verification_futures
            with self._coordination_lock:
                future = (
                    self._refresh_futures.get(domain)
                    or self._verification_futures.get(domain)
                    or self._status_futures.get(domain)
                )
                if future is None:
                    future = Future()
                    pending[domain] = future
                    leader = True
            if leader:
                self._start_async_verification(
                    domain, pending, future,
                    (lambda: self._async_refresh_status(domain, cached))
                    if cached is not None else (
                        lambda: self._async_verify_domain_uncached(domain)
                    ),
                    independent=True,
                )
        result = await async_wait_for_verification(future)
        if leader or result.dns_ttl != 0:
            return result
        return await self._async_independent_verification(domain)

    async def _async_independent_verification(
        self, domain: str, *, revalidate: bool = False,
    ) -> VerifiedDomain:
        future: Future[VerifiedDomain] = Future()
        self._track_verification_worker(future)
        self._start_async_verification(
            domain, {}, future,
            (lambda: self._async_refresh_identity(domain, cache_result=False)) if revalidate
            else (lambda: self._async_verify_domain_uncached(domain, cache_result=False)),
            independent=True,
        )
        return await async_wait_for_verification(future)

    def _start_async_verification(
        self, domain: str, pending: dict[str, Future[VerifiedDomain]],
        future: Future[VerifiedDomain], work: Callable[[], Awaitable[VerifiedDomain]],
        *, independent: bool = False,
    ) -> None:
        native = self._complete_async_verification(domain, pending, future, work)
        try:
            context = verification_work_context(
                self._track_verification_worker, independent=independent,
            )
            task = asyncio.create_task(native, context=context)
            self._async_verification_tasks.add(task)

            def finished(task: asyncio.Task[None]) -> None:
                self._async_verification_tasks.discard(task)
                error = asyncio.CancelledError() if task.cancelled() else task.exception()
                if error is not None and not future.done():
                    self._finish_verification(domain, pending, future, error)

            task.add_done_callback(finished)
        except BaseException as exc:
            native.close()
            self._finish_verification(domain, pending, future, exc)
            raise

    @verification_operation
    def refresh_domain(
        self, domain: str, peer_cert: TLSCertificate | None = None,
    ) -> VerifiedDomain:
        """Fully verify fresh identity evidence, bypassing the cached identity result.

        Concurrent explicit refreshes share network work, not ordinary lookups.
        Each caller enforces its current peer, acceptance, and final freshness.
        Failure never falls back to cached evidence or extends its lifetime.
        Injected resource fetchers must revalidate their caches.
        """
        return self._verify(domain, peer_cert, acceptance=True, refresh=True)

    @async_verification_operation
    async def async_refresh_domain(
        self, domain: str, peer_cert: TLSCertificate | None = None,
    ) -> VerifiedDomain:
        """Fully verify fresh evidence asynchronously, bypassing the identity cache.

        Concurrent sync and async explicit refreshes share work, not ordinary
        lookups. Each caller enforces its current peer, acceptance, and final
        freshness. Zero-TTL evidence is not shared between callers. Failures
        never fall back to cached evidence or extend its lifetime. Injected
        HTTP fetchers must honor ``revalidate=True``. DNS caches may return
        answers with their remaining TTL.

        Native async adapters are awaited; sync-only dependencies use tracked
        workers. Shared work has an independent 30-second budget. Cancellation
        or a deadline stops only that caller's wait; ``aclose()`` drains work.
        """
        with self._verification_call():
            domain = normalize_fqdn(domain)
            if not self._isolate_logs:
                try:
                    result = await self._shared_refresh(domain)
                    return self._accept_verification(domain, result, peer_cert, acceptance=True)
                except RequiresIsolation:
                    self._isolate_logs = True
            return await self._async_isolated(domain, peer_cert, refresh=True)

    async def _shared_refresh(self, domain: str) -> VerifiedDomain:
        with self._coordination_lock:
            future = self._refresh_futures.get(domain)
            leader = future is None
            if future is None:
                future = Future()
                self._refresh_futures[domain] = future
        if leader:
            self._start_async_verification(
                domain, self._refresh_futures, future,
                lambda: self._async_refresh_identity(domain), independent=True,
            )
        result = await async_wait_for_verification(future)
        if not leader and result.dns_ttl == 0:
            result = await self._async_independent_verification(domain, revalidate=True)
        return result

    def _isolated_cached(self, domain: str, refresh: bool) -> VerifiedDomain | None:
        cached = None if refresh else self._cache.get(domain)
        if cached is not None and (
            _now() - cached.last_status_check_at < self._config.verification.status_check_interval
        ):
            return cached
        return None

    async def _async_isolated(
        self, domain: str, peer_cert: TLSCertificate | None, *, refresh: bool,
    ) -> VerifiedDomain:
        cached = self._isolated_cached(domain, refresh)
        if cached is not None:
            return self._accept_verification(domain, cached, peer_cert, acceptance=True)
        with admission() as scope, track_verification_work(self._track_verification_worker):
            with self._coordination_lock:
                generation = self._status_generations.get(domain, 0)
            result = await self._async_verify_domain_uncached(
                domain, revalidate=refresh, cache_result=False,
            )
            self._accept_verification(domain, result, peer_cert, acceptance=True)
            await scope.async_publish(result.record.lr, lambda: self._cache_verification(
                result, cache_result=False, status_generation=generation,
            ))
            return self._cache_verification(result, status_generation=generation)

    def verify_local_publication(self) -> VerifiedDomain:
        """Verify fresh local publication, without peer or counterparty acceptance checks."""
        self._require_local_identity("verify_local_publication")
        return self._verify_publication_evidence(self.local_domain, refresh=True)

    @verification_operation
    def _verify_publication_evidence(self, domain: str, *, refresh: bool = False) -> VerifiedDomain:
        """Verify local publication without application-peer or acceptance checks.

        ``refresh`` bypasses cached identity evidence, as ``refresh_domain`` does.
        """
        return self._verify(domain, None, acceptance=False, refresh=refresh)

    def _verify(
        self, domain: str, peer_cert: TLSCertificate | None, *, acceptance: bool,
        refresh: bool = False,
    ) -> VerifiedDomain:
        """Shared per-invocation verification boundary.

        Only local-publication validation passes ``acceptance=False``;
        counterparty verification always checks the current peer and acceptance policy.
        """
        with self._verification_call():
            domain = normalize_fqdn(domain)
            if not self._isolate_logs:
                try:
                    result = (
                        self._coalesce(domain, self._refresh_futures,
                                       lambda: self._refresh_identity(domain))
                        if refresh else self._reusable_verification(domain)
                    )
                    return self._accept_verification(
                        domain, result, peer_cert, acceptance=acceptance,
                    )
                except RequiresIsolation:
                    self._isolate_logs = True
            cached = self._isolated_cached(domain, refresh)
            if cached is not None:
                return self._accept_verification(domain, cached, peer_cert, acceptance=acceptance)
            with admission() as scope:
                with self._coordination_lock:
                    generation = self._status_generations.get(domain, 0)
                result = wait_for_verification(self._submit_verification(
                    lambda: self._verify_domain_uncached(
                        domain, revalidate=refresh, cache_result=False,
                    )
                ))
                self._accept_verification(domain, result, peer_cert, acceptance=acceptance)
                scope.publish(result.record.lr, lambda: self._cache_verification(
                    result, cache_result=False, status_generation=generation,
                ))
                return self._cache_verification(result, status_generation=generation)

    def _accept_verification(
        self, domain: str, result: VerifiedDomain, peer_cert: TLSCertificate | None,
        *, acceptance: bool
    ) -> VerifiedDomain:
        if acceptance:
            # Local publication validation has no application peer to authenticate.
            _enforce_mtls_policy(result.record, domain, peer_cert)
            self._enforce_counterparty_acceptance(result)
        self._require_fresh_evidence(result, fresh_dns_lookup=result.dns_ttl == 0)
        return result

    def _enforce_counterparty_acceptance(self, result: VerifiedDomain) -> None:
        """Apply trusted_entities to verified evidence; no network, no caching."""
        entities = self._config.verification.trusted_entities
        if entities is None:
            return
        gi = result.record.gi
        thumbprint = result.signing_key_thumbprint
        for entity in entities:
            if entity.governance_id != gi:
                continue
            if entity.entity_key_thumbprints is None or thumbprint in entity.entity_key_thumbprints:
                return
            reason = "entity key does not match a configured pin"
            break
        else:
            reason = "governance ID is not in the configured allowlist"
        # Message and fields carry only observed values, never the configured policy.
        raise VerificationError(
            VerificationCode.COUNTERPARTY_NOT_ACCEPTED,
            f"counterparty not accepted: {reason} "
            f"(gi={gi!r}, entity key thumbprint={thumbprint!r})",
            verified_governance_id=gi,
            verified_entity_key_thumbprint=thumbprint,
        )

    def _reusable_verification(self, domain: str) -> VerifiedDomain:
        """Return reusable verified evidence, coalescing same-domain network work."""
        with self._coordination_lock:
            full_future = (
                self._refresh_futures.get(domain) or self._verification_futures.get(domain)
            )
            status_future = self._status_futures.get(domain)
        future = full_future if full_future is not None else status_future
        if future is not None:
            result = wait_for_verification(future)
            return self._uncached_after_shared(domain, result)

        cached = self._cache.get(domain)
        if cached is not None:
            elapsed = _now() - cached.last_status_check_at
            if elapsed < self._config.verification.status_check_interval:
                return cached
            return self._coalesce(
                domain,
                self._status_futures,
                lambda: self._refresh_status(domain, cached),
            )

        return self._coalesce(
            domain,
            self._verification_futures,
            lambda: self._verify_domain_uncached(domain),
        )

    def _coalesce(
        self,
        domain: str,
        pending: dict[str, Future[VerifiedDomain]],
        work: Callable[[], VerifiedDomain | Future[VerifiedDomain]],
    ) -> VerifiedDomain:
        while True:
            with self._coordination_lock:
                future = (
                    self._refresh_futures.get(domain)
                    if pending is self._verification_futures else None
                ) or pending.get(domain)
                if future is None:
                    future = Future()
                    pending[domain] = future
                    previous = (self._verification_futures.get(domain)
                                if pending is self._refresh_futures else None)
                    break
            result = wait_for_verification(future)
            if result.dns_ttl != 0:
                return result
            # Zero-TTL evidence belongs only to its acquiring invocation.
            with self._coordination_lock:
                if pending.get(domain) is future:
                    del pending[domain]

        context = verification_work_context(self._track_verification_worker, independent=True)

        def start(_: Future[VerifiedDomain] | None = None) -> None:
            try:
                if previous is not None:
                    try:
                        previous.result()
                    except VerificationError:
                        pass
                context.run(self._submit_verification,
                            lambda: self._complete_verification(domain, pending, future, work))
            except BaseException as exc:
                self._finish_verification(domain, pending, future, exc)

        # A refresh must not occupy a worker needed by the lookup it awaits.
        if previous is None:
            start()
        else:
            previous.add_done_callback(start)
        return wait_for_verification(future)

    def _uncached_after_shared(self, domain: str, result: VerifiedDomain) -> VerifiedDomain:
        if result.dns_ttl == 0:
            return self._coalesce(
                domain, self._verification_futures, lambda: self._verify_domain_uncached(domain)
            )
        return result

    def _complete_verification(
        self, domain: str, pending: dict[str, Future[VerifiedDomain]],
        future: Future[VerifiedDomain],
        work: Callable[[], VerifiedDomain | Future[VerifiedDomain]],
    ) -> VerifiedDomain | None:
        try:
            remaining_seconds()
            result = work()
            remaining_seconds()
        except BaseException as exc:
            self._finish_verification(domain, pending, future, exc)
            raise
        if isinstance(result, Future):
            context = verification_work_context(self._track_verification_worker)

            def complete(joined: Future[VerifiedDomain]) -> None:
                try:
                    value = joined.result()
                    remaining_seconds()
                    if value.dns_ttl == 0:
                        self._submit_verification(
                            lambda: self._complete_verification(domain, pending, future, work),
                        )
                    else:
                        self._finish_verification(domain, pending, future, value)
                except BaseException as exc:
                    self._finish_verification(domain, pending, future, exc)

            # Joining refresh/cold work must release the current worker first.
            result.add_done_callback(lambda done: context.run(complete, done))
            return None
        self._finish_verification(domain, pending, future, result)
        return result

    def _refresh_identity(self, domain: str) -> VerifiedDomain:
        # Finish older lookups before refreshing so they cannot restore old evidence.
        with self._coordination_lock:
            previous = self._verification_futures.get(domain)
        if previous is not None:
            try:
                wait_for_verification(previous)
            except VerificationError:
                pass  # The refresh must acquire its own evidence even if the lookup failed.
        remaining_seconds()
        return self._verify_domain_uncached(domain, revalidate=True)

    @async_verification_operation
    async def _async_refresh_identity(
        self, domain: str, *, cache_result: bool = True,
    ) -> VerifiedDomain:
        # Wait for older lookups so they cannot overwrite refreshed evidence.
        with self._coordination_lock:
            previous = self._verification_futures.get(domain)
        if previous is not None:
            try:
                await async_wait_for_verification(previous)
            except VerificationError:
                pass  # A failed lookup does not replace the refresh's own evidence.
        remaining_seconds()
        if not cache_result:
            return await self._async_verify_domain_uncached(
                domain, revalidate=True, cache_result=False,
            )
        return await self._async_verify_domain_uncached(domain, revalidate=True)

    def _finish_verification(
        self, domain: str, pending: dict[str, Future[VerifiedDomain]],
        future: Future[VerifiedDomain], outcome: VerifiedDomain | BaseException,
    ) -> None:
        # Keep completion drainable after removal; callbacks must run outside the lock.
        self._track_verification_worker(future)
        with self._coordination_lock:
            if (isinstance(outcome, VerificationError)
                    and outcome.code == VerificationCode.STATUS_NOT_ACTIVE):
                self._cache.evict(domain)
            if pending.get(domain) is future:
                del pending[domain]
        if isinstance(outcome, BaseException):
            future.set_exception(outcome)
        else:
            future.set_result(outcome)

    async def _complete_async_verification(
        self, domain: str, pending: dict[str, Future[VerifiedDomain]],
        future: Future[VerifiedDomain], work: Callable[[], Awaitable[VerifiedDomain]],
    ) -> None:
        try:
            result = await work()
        except BaseException as exc:
            self._finish_verification(domain, pending, future, exc)
        else:
            self._finish_verification(domain, pending, future, result)

    @async_verification_operation
    async def _async_refresh_status(self, domain: str, cached: VerifiedDomain) -> VerifiedDomain:
        latest = self._cache.get(domain)
        if latest is None:
            with self._coordination_lock:
                future = (
                    self._refresh_futures.get(domain) or self._verification_futures.get(domain)
                )
                leader = future is None
                if future is None:
                    future = Future()
                    self._verification_futures[domain] = future
            if leader:
                self._start_async_verification(
                    domain, self._verification_futures, future,
                    lambda: self._async_verify_domain_uncached(domain),
                )
            result = await async_wait_for_verification(future)
            if leader or result.dns_ttl != 0:
                return result
            return await self._async_independent_verification(domain)
        if latest.last_status_check_at > cached.last_status_check_at:
            return latest
        status = await self._async_fetch_status(latest.record.su)
        return self._cache_refreshed_status(domain, latest, status)

    def _refresh_status(
        self, domain: str, cached: VerifiedDomain,
    ) -> VerifiedDomain | Future[VerifiedDomain]:
        # A refresh may have completed between the caller's cache read and its
        # leadership claim. Reuse that result even when the configured interval
        # is zero, because this call overlapped the completed refresh.
        latest = self._cache.get(domain)
        if latest is None:
            with self._coordination_lock:
                future = self._refresh_futures.get(domain) or self._verification_futures.get(domain)
                leader = future is None
                if future is None:
                    future = Future()
                    self._verification_futures[domain] = future
            if leader:
                self._complete_verification(
                    domain, self._verification_futures, future,
                    lambda: self._verify_domain_uncached(domain),
                )
            return future
        if latest.last_status_check_at > cached.last_status_check_at:
            return latest

        return self._cache_refreshed_status(domain, latest, self._fetch_status(latest.record.su))

    def _cache_refreshed_status(
        self, domain: str, cached: VerifiedDomain, status: Any,
    ) -> VerifiedDomain:
        import copy

        if status.state != "ACTIVE":
            self._invalidate_active_evidence(domain)
            raise VerificationError(
                VerificationCode.STATUS_NOT_ACTIVE,
                f"identity is not ACTIVE: {status.state}",
                agent_state=status.state,
            )
        refreshed = copy.copy(cached)
        refreshed.registry_status = status
        refreshed.last_status_check_at = _now()
        self._require_fresh_evidence(refreshed)
        with self._coordination_lock:
            current = self._cache.get(domain)
            if current is None:
                raise VerificationError(
                    VerificationCode.STATUS_UNAVAILABLE,
                    "identity invalidated during status refresh", transient=True,
                )
            if current != cached:
                return current
            self._cache.put(domain, refreshed)
        return refreshed

    @verification_operation
    def _verify_domain_uncached(
        self, domain: str, *, revalidate: bool = False, cache_result: bool = True,
    ) -> VerifiedDomain:
        with self._coordination_lock:
            status_generation = self._status_generations.get(domain, 0)
        # -- Step 1: Fetch and parse the _dnsid TXT record ----------------
        dns_acquired_at = _now()  # Lookup start conservatively bounds response acquisition.
        try:
            records, dnssec_state = self._dns_resolver.fetch_txt(f"_dnsid.{domain}")
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            records, dnssec_state = [], DNSSECState.UNKNOWN
        except dns.exception.ValidationFailure:
            records, dnssec_state = [], DNSSECState.FAILED
        except VerificationError:
            raise
        except Exception as exc:
            raise VerificationError(
                VerificationCode.DNS_RESOLUTION,
                f"DNS lookup failed for {domain!r}: {exc}",
                transient=True,
            ) from exc

        record, dns_ttl, dns_expires_at = self._record_from_dns(
            domain, records, dnssec_state, dns_acquired_at,
        )

        # -- Step 2: Fetch ek and authenticate the TXT record -------------
        ek_allowed_host = _ek_pinning_host(record.gi, record.ek)
        ek_jwks, ek_tls_cert = self._fetch_key_set(
            record.ek, allowed_host=ek_allowed_host, domain_boundary=True,
            revalidate=revalidate,
        )
        signing_key = self._authenticate_record(record, ek_jwks)

        # Follow record-derived locations only after sg authentication.
        # Runtime HTTP and transient failures wait for status; integrity failures win.
        (jwks, tls_cert, log_reader, key_bound_at), status = run_concurrently(
            lambda: self._verify_identity_evidence(
                domain, record, ek_jwks, signing_key, revalidate=revalidate,
            ),
            lambda: self._fetch_active_status(domain, record.su, revalidate=revalidate),
            status_precedence=True,
        )

        result = VerifiedDomain(
            domain=domain,
            record=record,
            jwks=jwks,
            signing_key=signing_key,
            tls_cert=tls_cert,
            registry_status=status,
            verified_at=_now(),
            dns_ttl=dns_ttl,
            dns_expires_at=dns_expires_at,
            key_bound_at=key_bound_at,
            last_status_check_at=_now(),
            dnssec_state=dnssec_state,
            log_reader=log_reader,
            record_signing_jwks=ek_jwks,
            record_signing_tls_cert=ek_tls_cert,
        )
        return self._cache_verification(result, cache_result=cache_result,
                                        status_generation=status_generation)

    @async_verification_operation
    async def _async_verify_domain_uncached(
        self, domain: str, *, revalidate: bool = False, cache_result: bool = True,
    ) -> VerifiedDomain:
        with self._coordination_lock:
            status_generation = self._status_generations.get(domain, 0)
        dns_acquired_at = _now()
        if isinstance(self._dns_resolver, AsyncDNSResolver):
            read = self._dns_resolver.async_fetch_txt(f"_dnsid.{domain}")
        else:
            future = self._submit_verification(
                lambda: self._dns_resolver.fetch_txt(f"_dnsid.{domain}"),
            )
            read = async_wait_for_verification(future)
        try:
            records, dnssec_state = await read
        except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
            records, dnssec_state = [], DNSSECState.UNKNOWN
        except dns.exception.ValidationFailure:
            records, dnssec_state = [], DNSSECState.FAILED
        except VerificationError:
            raise
        except Exception as exc:
            raise VerificationError(
                VerificationCode.DNS_RESOLUTION,
                f"DNS lookup failed for {domain!r}: {exc}",
                transient=True,
            ) from exc
        record, dns_ttl, dns_expires_at = self._record_from_dns(
            domain, records, dnssec_state, dns_acquired_at,
        )
        ek_jwks, ek_tls_cert = await self._async_fetch_key_set(
            record.ek, allowed_host=_ek_pinning_host(record.gi, record.ek), domain_boundary=True,
            revalidate=revalidate,
        )
        signing_key = self._authenticate_record(record, ek_jwks)
        (jwks, tls_cert, log_reader, key_bound_at), status = await async_run_concurrently(
            lambda: self._async_verify_identity_evidence(
                domain, record, ek_jwks, signing_key, revalidate=revalidate,
            ),
            lambda: self._async_fetch_active_status(domain, record.su, revalidate=revalidate),
            status_precedence=True,
        )
        return self._cache_verification(VerifiedDomain(
            domain=domain,
            record=record,
            jwks=jwks,
            signing_key=signing_key,
            tls_cert=tls_cert,
            registry_status=status,
            verified_at=_now(),
            dns_ttl=dns_ttl,
            dns_expires_at=dns_expires_at,
            key_bound_at=key_bound_at,
            last_status_check_at=_now(),
            dnssec_state=dnssec_state,
            log_reader=log_reader,
            record_signing_jwks=ek_jwks,
            record_signing_tls_cert=ek_tls_cert,
        ), cache_result=cache_result, status_generation=status_generation)

    def _record_from_dns(
        self, domain: str, records: list[TXTRecord], dnssec_state: DNSSECState,
        dns_acquired_at: datetime.datetime,
    ) -> tuple[DnsIdTxtRecord, int, datetime.datetime]:
        dnssec_mode = self._config.verification.dnssec_mode
        if not isinstance(dnssec_state, DNSSECState):
            raise VerificationError(
                VerificationCode.DNSSEC_FAILED,
                f"DNS resolver returned an invalid DNSSEC state: {dnssec_state!r}",
            )

        if dnssec_state == DNSSECState.FAILED:
            raise VerificationError(
                VerificationCode.DNSSEC_FAILED,
                f"DNSSEC validation failed for {domain}",
            )
        if dnssec_mode == DNSSECMode.VALIDATED and dnssec_state == DNSSECState.UNKNOWN:
            raise VerificationError(
                VerificationCode.DNSSEC_FAILED,
                "DNSSEC validation status is unknown; validated mode requires "
                "a DNSSEC-aware resolver",
            )
        if dnssec_mode == DNSSECMode.REQUIRED and dnssec_state != DNSSECState.VALID:
            raise VerificationError(
                VerificationCode.DNSSEC_FAILED,
                f"DNSSEC required but state is {dnssec_state.name}",
            )
        if not records:
            raise VerificationError(
                VerificationCode.RECORD_NOT_FOUND,
                "no _dnsid TXT record found",
            )
        if len(records) != 1:
            raise VerificationError(
                VerificationCode.RECORD_INVALID,
                f"expected exactly one _dnsid TXT record, got {len(records)}",
            )

        raw = records[0].concatenate_strings()
        dns_ttl = records[0].ttl
        if type(dns_ttl) is not int or dns_ttl < 0:
            raise VerificationError(VerificationCode.DNS_RESOLUTION, "invalid DNS TTL")
        try:
            dns_expires_at = dns_acquired_at + datetime.timedelta(seconds=dns_ttl)
        except OverflowError as exc:
            raise VerificationError(VerificationCode.DNS_RESOLUTION, "invalid DNS TTL") from exc

        try:
            record = DnsIdTxtRecord.parse(raw)
        except Exception as exc:
            raise VerificationError(
                VerificationCode.RECORD_INVALID,
                f"TXT record parse failed: {exc}",
                cause=exc,
            ) from exc

        record.identity_fqdn = domain

        try:
            record.validate()
        except Exception as exc:
            raise VerificationError(
                VerificationCode.RECORD_INVALID,
                f"TXT record validation failed: {exc}",
                cause=exc,
            ) from exc

        return record, dns_ttl, dns_expires_at

    @staticmethod
    def _authenticate_record(record: DnsIdTxtRecord, ek_jwks: JWKS) -> JWK:
        from ._utils import b64url_decode_strict

        signing_key = ek_jwks.current_record_signing_key(record.v)

        # Draft 01 sg is bare unpadded base64url raw signature bytes. The exact
        # v= selector remains in canonical_bytes and is never rewritten.
        canonical_bytes = record.canonical().encode("ascii")
        if ".." in record.sg or ":" in record.sg:
            raise VerificationError(
                VerificationCode.SIGNATURE_INVALID,
                "draft 01 sg must be bare unpadded base64url raw signature bytes",
            )
        try:
            sig_decoded = b64url_decode_strict(record.sg)
        except Exception as exc:
            raise VerificationError(
                VerificationCode.SIGNATURE_INVALID,
                "sg= value is not valid base64url",
            ) from exc
        if not signing_key.verify(canonical_bytes, sig_decoded):
            raise VerificationError(
                VerificationCode.SIGNATURE_INVALID,
                "_dnsid record signature invalid",
            )

        return signing_key

    def _cache_verification(
        self, result: VerifiedDomain, *, cache_result: bool = True,
        status_generation: int,
    ) -> VerifiedDomain:
        self._require_fresh_evidence(result, fresh_dns_lookup=True)
        with self._coordination_lock:
            if self._status_generations.get(result.domain, 0) != status_generation:
                raise VerificationError(
                    VerificationCode.STATUS_UNAVAILABLE,
                    "identity invalidated during verification", transient=True,
                )
            # Private zero-TTL retries must not overwrite a concurrent explicit refresh.
            if not cache_result:
                return result
            if result.dns_ttl > 0:
                self._cache.put(result.domain, result)
            else:
                self._cache.evict(result.domain)
        return result

    def _identity_log_reader(self, domain: str, record: DnsIdTxtRecord) -> LogReader:
        from ._utils import parse_ledger_ref

        # -- Step 3: Fetch the authenticated runtime key set --------------
        ku_host = _extract_host(record.ku)
        if normalize_fqdn(ku_host) != domain:
            raise VerificationError(
                VerificationCode.RECORD_INVALID,
                "ku host does not match identity domain",
            )
        # Construct bound LogReader for this counterparty's log method.
        if self._log_registry is not None:
            log_reader: LogReader = self._log_registry.new_reader(record.lr)
        else:
            method, _ = parse_ledger_ref(record.lr)
            log_reader = NoopLogReader(method=method)

        return log_reader

    @staticmethod
    def _separate_operational_key(
        record: DnsIdTxtRecord, ek_jwks: JWKS, jwks: JWKS, signing_key: JWK,
    ) -> JWK:
        operational_key = jwks.current_operational_signing_key(record.v)

        ek_thumbprints = {k.thumbprint() for k in ek_jwks.keys}
        ku_thumbprints = {k.thumbprint() for k in jwks.keys}
        if ek_thumbprints & ku_thumbprints:
            raise VerificationError(
                VerificationCode.RECORD_INVALID,
                "ek and ku JWK Sets share a key (RFC 7638 thumbprint collision)",
            )

        # -- Step 4: Lifecycle-log verification ----------------------------
        if signing_key.thumbprint() == operational_key.thumbprint():
            raise VerificationError(
                VerificationCode.RECORD_INVALID,
                "draft 01 ek and ku keys must be distinct",
            )
        return operational_key

    def _verify_identity_evidence(
        self, domain: str, record: DnsIdTxtRecord, ek_jwks: JWKS, signing_key: Any,
        *, revalidate: bool = False,
    ) -> tuple[JWKS, Any, LogReader, datetime.datetime]:
        """Post-sg identity branch: ku fetch, two-key separation, lifecycle binding, key age."""
        log_reader = self._identity_log_reader(domain, record)

        # The lifecycle history depends only on the sg-authenticated lr and the
        # ek signing key, not on ku contents, so readers that support it warm
        # their history concurrently with the ku fetch. Observed log integrity
        # failures take precedence over HTTP refusals and transient ku failures.
        preload = getattr(log_reader, "preload_history", None)
        (jwks, tls_cert), _ = run_concurrently(
            lambda: self._fetch_key_set(record.ku, allowed_host=domain, revalidate=revalidate),
            (lambda: preload(domain, signing_key)) if callable(preload) else lambda: None,
        )
        operational_key = self._separate_operational_key(record, ek_jwks, jwks, signing_key)
        binding = _require_log_method(log_reader, "verify_bilateral_binding")(
            record, signing_key, operational_key
        )
        _require_log_method(log_reader, "verify_operational_continuity")(
            domain,
            binding.initial_operational_thumbprint,
            operational_key.thumbprint(),
        )

        # -- Key age (ka tag): draft 01 pins the operational key's binding ---
        key_bound_at = _ZERO_TIME
        if record.ka:
            key_bound_at = log_reader.key_timestamp(domain, operational_key.thumbprint())
            self._check_key_age(record, key_bound_at)

        # -- Step 6: Policy flags are enforced per caller by verify_domain --
        # -- Step 8: Operation-level logchk is caller policy ---------------
        # VerifyDomain records the flag (via record.policy_flags()) but does
        # not decide whether the caller's next operation is high-value or
        # irreversible.  Callers that act on fl=logchk must enforce their own
        # operation-specific log-inclusion policy using result.log_reader
        # (e.g. verify_non_revocation) before such operations.
        return jwks, tls_cert, log_reader, key_bound_at

    async def _async_verify_identity_evidence(
        self, domain: str, record: DnsIdTxtRecord, ek_jwks: JWKS, signing_key: JWK,
        *, revalidate: bool = False,
    ) -> tuple[JWKS, Any, LogReader, datetime.datetime]:
        log_reader = self._identity_log_reader(domain, record)

        async def preload() -> None:
            if isinstance(log_reader, AsyncLogReader):
                await log_reader.async_preload_history(domain, signing_key)
            else:
                method = getattr(log_reader, "preload_history", None)
                if callable(method):
                    await self._async_run_blocking(lambda: method(domain, signing_key))

        (jwks, tls_cert), _ = await async_run_concurrently(
            lambda: self._async_fetch_key_set(
                record.ku, allowed_host=domain, revalidate=revalidate,
            ), preload,
        )
        operational_key = self._separate_operational_key(record, ek_jwks, jwks, signing_key)
        binding = await self._async_log_call(
            log_reader, "verify_bilateral_binding", record, signing_key, operational_key,
        )
        await self._async_log_call(
            log_reader, "verify_operational_continuity", domain,
            binding.initial_operational_thumbprint, operational_key.thumbprint(),
        )
        key_bound_at = _ZERO_TIME
        if record.ka:
            key_bound_at = await self._async_log_call(
                log_reader, "key_timestamp", domain, operational_key.thumbprint(),
            )
            self._check_key_age(record, key_bound_at)
        return jwks, tls_cert, log_reader, key_bound_at

    async def _async_log_call(self, log_reader: LogReader, name: str, *args: Any) -> Any:
        if isinstance(log_reader, AsyncLogReader):
            return await getattr(log_reader, "async_" + name)(*args)
        return await self._async_run_blocking(
            lambda: _require_log_method(log_reader, name)(*args),
        )

    @staticmethod
    def _check_key_age(record: DnsIdTxtRecord, key_bound_at: datetime.datetime) -> None:
        if _now() - key_bound_at > _parse_ka_duration(record.ka):
            raise VerificationError(
                VerificationCode.KEY_AGE_EXCEEDED,
                f"signing key exceeds maximum key age {record.ka}",
            )

    def _fetch_active_status(
        self, domain: str, su: str, *, revalidate: bool = False,
    ) -> Any:
        """Fetch validated status and invalidate older ACTIVE evidence if inactive."""
        return self._require_active_status(
            domain, self._fetch_status(su, revalidate=revalidate),
        )

    async def _async_fetch_active_status(
        self, domain: str, su: str, *, revalidate: bool = False,
    ) -> Any:
        return self._require_active_status(
            domain, await self._async_fetch_status(su, revalidate=revalidate),
        )

    def _invalidate_active_evidence(self, domain: str) -> None:
        with self._coordination_lock:
            self._status_generations[domain] = self._status_generations.get(domain, 0) + 1
            self._cache.evict(domain)

    def _require_active_status(self, domain: str, status: Any) -> Any:
        if status.state != "ACTIVE":
            self._invalidate_active_evidence(domain)
            raise VerificationError(
                VerificationCode.STATUS_NOT_ACTIVE,
                f"identity is not ACTIVE: {status.state}",
                agent_state=status.state,
            )
        return status

    def _require_fresh_evidence(
        self, result: VerifiedDomain, *, fresh_dns_lookup: bool = False
    ) -> None:
        remaining_seconds()
        try:
            result._require_fresh_evidence(_now(), fresh_dns_lookup=fresh_dns_lookup)
        except VerificationError:
            self._cache.evict(result.domain)
            raise

    def verify_log_evidence(
        self,
        vd: VerifiedDomain,
        at: datetime.datetime | None = None,
    ) -> LoggedStateEvidence:
        """Verify and return complete, fresh operation-level log evidence.

        This does not refresh the identity's protocol status.

        Args:
            vd: A result previously returned by ``verify_domain``.
            at: Operation time; defaults to the current time.

        Returns:
            The accepted log completeness, checkpoint, and freshness boundary.
        """
        return vd.log_reader.verify_non_revocation(vd.domain, at or _now())

    def evict_domain(self, domain: str) -> None:
        """Remove *domain* from the identity cache."""
        self._cache.evict(normalize_fqdn(domain))

    def load_domain_log(self, vd: VerifiedDomain) -> DomainLog:
        """Load the full verified event history for a domain from its lifecycle log.

        Args:
            vd: A VerifiedDomain previously returned by verify_domain.

        Returns:
            A DomainLog containing the rebuilt event history.
        """
        events = vd.log_reader.rebuild_history(vd.domain)
        return DomainLog(domain=vd.domain, events=list(events))

    def _fetch_key_set(
        self, uri: str, allowed_host: str, domain_boundary: bool = False,
        *, revalidate: bool = False,
    ) -> tuple[JWKS, Any]:
        """Fetch a JWKS pinned to an exact host or DNS domain boundary."""
        with _verification_fetch_boundary(VerificationCode.JWKS_UNAVAILABLE):
            if self._https_fetcher is not None:
                from ._https_client import _parse_jwks_document

                raw_jwks, tls_cert = self._https_fetcher.fetch_strict_json(
                    uri, allowed_host=allowed_host, domain_boundary=domain_boundary,
                    revalidate=revalidate,
                )
                return _parse_jwks_document(raw_jwks), tls_cert
            kwargs = {"domain_boundary": True} if domain_boundary else {}
            return _fetch_jwks(
                uri,
                allowed_host=allowed_host,
                transport=self._transport_config,
                client=self._http_client,
                revalidate=revalidate,
                **kwargs,
            )

    async def _async_fetch_key_set(
        self, uri: str, allowed_host: str, domain_boundary: bool = False,
        *, revalidate: bool = False,
    ) -> tuple[JWKS, Any]:
        with _verification_fetch_boundary(VerificationCode.JWKS_UNAVAILABLE):
            if isinstance(self._https_fetcher, AsyncHTTPSFetcher):
                from ._https_client import _parse_jwks_document

                raw, tls_cert = await self._https_fetcher.async_fetch_strict_json(
                    uri, allowed_host=allowed_host, domain_boundary=domain_boundary,
                    revalidate=revalidate,
                )
                return _parse_jwks_document(raw), tls_cert
            if self._https_fetcher is not None:
                return await self._async_run_blocking(
                    lambda: self._fetch_key_set(
                        uri, allowed_host, domain_boundary, revalidate=revalidate,
                    ),
                )
            return await async_fetch_jwks(
                uri, allowed_host=allowed_host, domain_boundary=domain_boundary,
                client=self._async_http_clients.get(),
                revalidate=revalidate,
            )

    async def _async_fetch_status(self, su: str, *, revalidate: bool = False) -> Any:
        if (self._https_fetcher is not None
                and not isinstance(self._https_fetcher, AsyncHTTPSFetcher)):
            return await self._async_run_blocking(
                lambda: self._fetch_status(su, revalidate=revalidate),
            )
        with _verification_fetch_boundary(VerificationCode.STATUS_UNAVAILABLE):
            if isinstance(self._https_fetcher, AsyncHTTPSFetcher):
                from ._https_client import _parse_agent_status_from_dict

                raw, _ = await self._https_fetcher.async_fetch_strict_json(
                    su, revalidate=revalidate,
                )
                status = _parse_agent_status_from_dict(raw)
            else:
                status = await async_fetch_agent_status(
                    su, client=self._async_http_clients.get(),
                    revalidate=revalidate,
                )
            status.validate()
        return status

    async def _async_run_blocking(self, work: Callable[[], _T]) -> _T:
        return await async_wait_for_verification(self._submit_verification(work))

    def _fetch_status(self, su: str, *, revalidate: bool = False) -> Any:
        """Fetch the status endpoint using the injected HTTPSFetcher or the default transport.

        Network and interrupted reads raise transient STATUS_UNAVAILABLE.
        HTTP_ERROR retains its HTTP status and retry mapping. TLS_ERROR and
        FETCH_POLICY_DENIED are permanent; malformed documents are RECORD_INVALID.
        Legacy injected DNS_RESOLUTION errors map to STATUS_UNAVAILABLE without
        changing HTTP or TLS failures into availability failures.
        """
        with _verification_fetch_boundary(VerificationCode.STATUS_UNAVAILABLE):
            if self._https_fetcher is not None:
                from ._https_client import _parse_agent_status_from_dict

                raw, _ = self._https_fetcher.fetch_strict_json(su, revalidate=revalidate)
                status = _parse_agent_status_from_dict(raw)
            else:
                status = _fetch_strict_json_status(
                    su, transport=self._transport_config, client=self._http_client,
                    revalidate=revalidate,
                )
            status.validate()
        return status

    @contextmanager
    def _verification_call(self) -> Iterator[None]:
        call: Future[None] = Future()
        with self._coordination_lock:
            if self._closing or self._closed:
                raise RuntimeError("IdentityManager is closing or closed")
            self._active_verifications.add(call)
        try:
            with admission(shared=True):
                yield
        finally:
            with self._coordination_lock:
                self._active_verifications.remove(call)
            call.set_result(None)

    def _track_verification_worker(self, future: Future[Any]) -> None:
        with self._coordination_lock:
            self._verification_workers.add(future)

        def finished(done: Future[Any]) -> None:
            with self._coordination_lock:
                self._verification_workers.discard(done)

        future.add_done_callback(finished)

    def _submit_verification(self, work: Callable[[], _T]) -> Future[_T]:
        context = verification_work_context(self._track_verification_worker)
        future = self._verification_executor.submit(context.run, work)
        self._track_verification_worker(future)
        return future

    def _pending_verification_work(self) -> set[Future[Any]]:
        return {
            future for future in (
                self._active_verifications | self._verification_workers
                | set(self._verification_futures.values()) | set(self._status_futures.values())
                | set(self._refresh_futures.values())
            ) if not future.done()
        }

    def close(self) -> None:
        """Drain owned verification work and close resources synchronously.

        Raises RuntimeError if async HTTP pools remain open or draining would
        block an event loop. After async reads, use ``await aclose()`` or
        ``async with``. Closing is idempotent. Injected dependencies remain
        caller-owned.
        """
        with self._close_lock:
            with self._coordination_lock:
                if self._closed:
                    return
                pending = self._pending_verification_work()
                if pending:
                    try:
                        asyncio.get_running_loop()
                    except RuntimeError:
                        pass
                    else:
                        raise RuntimeError("verification is active; await aclose() to drain it")
                self._closing = True
            while pending:
                wait(pending)
                with self._coordination_lock:
                    pending = self._pending_verification_work()
            self._async_http_clients.close()
            if self._owned_log_registry is not None:
                self._owned_log_registry.close()
            self._verification_executor.shutdown(wait=True)
            if self._http_client is not None:
                self._http_client.close()
            with self._coordination_lock:
                self._closed = True

    async def aclose(self) -> None:
        """Reject new verification calls, drain owned work, then close resources.

        Includes shared refreshes, workers and unfinished fan-out branches left
        after a caller cancels or fails. Existing calls keep their own deadlines.
        Injected blocking adapters must honor verification budgets. Cancellation
        of ``aclose()`` leaves the manager closing; await it again to finish.
        Injected dependencies remain caller-owned. HTTP pools are isolated per
        event loop; keep all participating loops running until shutdown completes.
        Closing is idempotent.
        """
        with self._coordination_lock:
            self._closing = True
        while True:
            with self._coordination_lock:
                pending = self._pending_verification_work()
            if not pending:
                break
            await asyncio.gather(
                *(async_wait_for_verification(future) for future in pending),
                return_exceptions=True,
            )
        await self._async_http_clients.aclose()
        if self._owned_log_registry is not None:
            await self._owned_log_registry.aclose()
        self.close()

    async def __aenter__(self) -> IdentityManager:
        """Return this manager for async context-manager use."""
        with self._coordination_lock:
            if self._closing or self._closed:
                raise RuntimeError("IdentityManager is closing or closed")
        return self

    async def __aexit__(self, *_: object) -> None:
        """Drain background verification and close owned resources on context exit."""
        await self.aclose()

    def __enter__(self) -> IdentityManager:
        """Return this manager for synchronous context-manager use."""
        return self

    def __exit__(self, *_: object) -> None:
        """Close manager-owned HTTP resources on context exit."""
        self.close()

    def create_dnsid_http_client(self) -> httpx.Client:
        """Return an httpx.Client scoped to this identity's transport config.

        Applies ca_bundle_path for TLS trust augmentation. A ``host:port``
        dns_server is used for hostname resolution; DoH URLs apply only to
        DNSid TXT lookups and this client uses the system hostname resolver.

        Returns:
            A new httpx.Client; the caller is responsible for closing it.
        """
        import httpx

        return httpx.Client(transport=_make_sdk_transport(self._transport_config))

    def create_dnsid_async_http_client(self) -> httpx.AsyncClient:
        """Return an httpx.AsyncClient scoped to this identity's transport config.

        Applies ca_bundle_path for TLS trust augmentation. A ``host:port``
        dns_server is used for hostname resolution; DoH URLs apply only to
        DNSid TXT lookups and this client uses the system hostname resolver.

        Returns:
            A new httpx.AsyncClient; the caller is responsible for closing it.
        """
        import httpx

        return httpx.AsyncClient(transport=_make_async_sdk_transport(self._transport_config))


# ---------------------------------------------------------------------------
# Event signing (provider-explicit primitive shared with the manager facade)
# ---------------------------------------------------------------------------


def sign_event_with_provider(
    event: LogEvent,
    role: LogSignerRole,
    key_provider: KeyProvider,
    log_binding: Log | LogReader,
) -> LogEvent:
    """Add the signature for one role to *event* using an explicit provider.

    Lower-level primitive behind IdentityManager.sign_event for processes that
    intentionally hold only one signer role.  The bound log binding, not
    caller-supplied bytes, determines canonical content.  Does not require
    providers for any other role and does not write to the log.

    Args:
        event: The lifecycle log event to sign; mutated in place.
        role: The signer role whose signature to add.
        key_provider: Provider holding the key material for the role.
        log_binding: Bound log binding that determines canonical content.

    Returns:
        The same event with the role's signature added.

    Raises:
        ArgumentError: If PreviousOperational signing is requested for an
            event that is not a KEY_ROTATION event with previous_kid set.
    """
    from ._utils import b64url_encode

    canonical = log_binding.canonical(event)
    if role is LogSignerRole.PREVIOUS_OPERATIONAL:
        if not isinstance(event, KeyRotationEvent) or not event.previous_kid:
            raise ArgumentError(
                "PreviousOperational signing requires a KEY_ROTATION event with previous_kid set"
            )
        event.signing_kid = event.previous_kid
        event.sig = b64url_encode(key_provider.sign_key(event.previous_kid, canonical))
    elif role is LogSignerRole.OPERATIONAL_COUNTERSIGNATURE:
        event.operational_countersig = b64url_encode(key_provider.sign(canonical))
    else:  # ENTITY or OPERATIONAL — primary sig slot, current active key
        event.signing_kid = key_provider.signing_key().kid
        event.sig = b64url_encode(key_provider.sign(canonical))
    return event


@contextmanager
def _verification_fetch_boundary(unavailable: VerificationCode) -> Iterator[None]:
    from ._https_client import _http_error, _transport_error

    try:
        yield
    except VerificationError as exc:
        if exc.code == VerificationCode.DNS_RESOLUTION:
            raise _transport_error("verification endpoint", exc, unavailable) from exc
        if exc.code in (VerificationCode.TLS_ERROR, VerificationCode.FETCH_POLICY_DENIED):
            exc.transient = False
        elif exc.code == VerificationCode.HTTP_ERROR and exc.http_status is not None:
            exc.transient = exc.http_status in (408, 429) or 500 <= exc.http_status <= 599
        raise
    except httpx.HTTPStatusError as exc:
        raise _http_error(str(exc.request.url), exc.response.status_code) from exc
    except (httpx.TransportError, OSError) as exc:
        raise _transport_error("verification endpoint", exc, unavailable) from exc
    except (ValidationError, ValueError, TypeError, AttributeError) as exc:
        raise VerificationError(
            VerificationCode.RECORD_INVALID, "invalid verification response", cause=exc,
        ) from exc


def _required_log_signatures(event: LogEvent) -> list[LogSignerRole]:
    event_type = event.event_type
    if event_type == EventType.ISSUANCE:
        return [LogSignerRole.ENTITY, LogSignerRole.OPERATIONAL_COUNTERSIGNATURE]
    if event_type == EventType.KEY_ROTATION:
        return [LogSignerRole.PREVIOUS_OPERATIONAL]
    return [LogSignerRole.ENTITY]


def _role_signature_missing(event: LogEvent, role: LogSignerRole) -> bool:
    if role is LogSignerRole.OPERATIONAL_COUNTERSIGNATURE:
        return not event.operational_countersig
    return not event.sig


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------


def _now() -> datetime.datetime:
    return datetime.datetime.now(datetime.UTC)


def _maybe_normalize_fqdn(s: str) -> str:
    from ._utils import is_domain_name

    if is_domain_name(s):
        return normalize_fqdn(s, agent_fqdn=False)
    return s


def validate_dnsid_config(
    config: DnsidConfig, *, resolver_injected: bool = False, fetcher_injected: bool = False
) -> None:
    """Run every static ``DnsidConfig`` check the IdentityManager constructor runs.

    Raises ArgumentError without touching the network, key files, or trust
    policy. Configuration loaders call this before wiring dependencies.
    """
    if not isinstance(config, DnsidConfig):
        raise ArgumentError(
            f"config must be a DnsidConfig, got {type(config).__name__}; "
            "wrap identity settings as DnsidConfig(identity=IdentityConfig(...))"
        )
    if config.identity is not None:
        _validate_identity_config(config.identity)
    _validate_verification_config(config.verification)
    _validate_transport_config(
        config.transport, resolver_injected=resolver_injected, fetcher_injected=fetcher_injected
    )


def _validate_verification_config(cfg: VerificationConfig) -> VerificationConfig:
    """Validate and return an immutable snapshot of verification settings."""
    if not isinstance(cfg, VerificationConfig):
        raise ArgumentError("config.verification must be a VerificationConfig")
    interval = cfg.status_check_interval
    if not isinstance(interval, datetime.timedelta) or interval < datetime.timedelta(0):
        raise ArgumentError("status_check_interval must be a non-negative timedelta")
    mode = cfg.dnssec_mode if cfg.dnssec_mode is not None else DNSSECMode.AUTO
    if not isinstance(mode, DNSSECMode):
        raise ArgumentError(f"invalid DNSSEC mode: {mode!r}")
    entities = cfg.trusted_entities
    if entities is None:
        return VerificationConfig(status_check_interval=interval, dnssec_mode=mode)
    if isinstance(entities, str | bytes) or not isinstance(entities, list | tuple):
        raise ArgumentError("trusted_entities must be a list of TrustedEntity or None")
    normalized: list[TrustedEntity] = []
    seen: set[str] = set()
    for entity in entities:
        if not isinstance(entity, TrustedEntity):
            raise ArgumentError("trusted_entities entries must be TrustedEntity")
        try:
            gi = normalize_fqdn(entity.governance_id)
        except ValidationError as exc:
            raise ArgumentError(f"invalid trusted entity governance_id: {exc}") from exc
        if gi in seen:
            raise ArgumentError(f"duplicate trusted entity: {gi!r}")
        seen.add(gi)
        pins = entity.entity_key_thumbprints
        if pins is not None:
            if isinstance(pins, str) or not pins:
                raise ArgumentError(f"entity_key_thumbprints for {gi!r} must be a non-empty list")
            pins = tuple(pins)
            if len(set(pins)) != len(pins):
                raise ArgumentError(f"duplicate entity_key_thumbprints for {gi!r}")
            for pin in pins:
                try:
                    ok = isinstance(pin, str) and len(b64url_decode_strict(pin)) == 32
                except ValueError:
                    ok = False
                if not ok:
                    raise ArgumentError(
                        f"invalid entity key thumbprint for {gi!r}: expected unpadded "
                        "base64url SHA-256 RFC 7638 thumbprint"
                    )
        normalized.append(TrustedEntity(governance_id=gi, entity_key_thumbprints=pins))
    return VerificationConfig(
        status_check_interval=interval,
        dnssec_mode=mode,
        trusted_entities=tuple(normalized),
    )


def _validate_identity_config(cfg: IdentityConfig) -> None:
    """Type-check identity fields and reject unusable profile/ka/URL values early."""
    from dataclasses import fields

    from ._utils import PERMITTED_KA_VALUES
    from .models import _parse_https_uri_host, publish_allowed_version

    if not isinstance(cfg, IdentityConfig):
        raise ArgumentError("config.identity must be an IdentityConfig")
    for f in fields(IdentityConfig):
        if not isinstance(getattr(cfg, f.name), str):
            raise ArgumentError(f"identity.{f.name} must be a string")
    for name in ("domain", "governance_id", "log_ref", "status_url"):
        if not getattr(cfg, name):
            raise ArgumentError(f"identity.{name} is required")
    try:
        normalize_fqdn(cfg.domain, agent_fqdn=True)
        _maybe_normalize_fqdn(cfg.governance_id)
    except ValidationError as exc:
        raise ArgumentError(str(exc)) from exc
    if cfg.publish_profile and not publish_allowed_version(cfg.publish_profile):
        raise ArgumentError(f"unsupported DNSid publish profile: {cfg.publish_profile!r}")
    if cfg.max_key_age and cfg.max_key_age not in PERMITTED_KA_VALUES:
        raise ArgumentError(f"identity.max_key_age must be one of: {sorted(PERMITTED_KA_VALUES)}")
    for name in ("status_url", "ek_url", "ku_url", "capabilities_url"):
        value = getattr(cfg, name)
        if value:
            try:
                _parse_https_uri_host(value, field_name=f"identity.{name}")
            except ValidationError as exc:
                raise ArgumentError(str(exc)) from exc


def _validate_transport_config(
    cfg: TransportConfig, *, resolver_injected: bool, fetcher_injected: bool
) -> None:
    """Type-check transport settings and reject those whose only consumers are injected."""
    if not isinstance(cfg, TransportConfig):
        raise ArgumentError("config.transport must be a TransportConfig")
    for name in ("dns_server", "ca_bundle_path"):
        if not isinstance(getattr(cfg, name), str):
            raise ArgumentError(f"transport.{name} must be a string")
    if not isinstance(cfg.private_address_hosts, frozenset | set | list | tuple):
        raise ArgumentError("transport.private_address_hosts must be a set of strings")
    if cfg.dns_server and resolver_injected and fetcher_injected:
        raise ArgumentError(
            "transport.dns_server has no SDK-managed consumer: both dns_resolver "
            "and https_fetcher are injected"
        )
    if cfg.ca_bundle_path and fetcher_injected:
        raise ArgumentError(
            "transport.ca_bundle_path has no SDK-managed consumer: https_fetcher is injected"
        )
    validate_private_address_hosts(cfg.private_address_hosts)
    if cfg.private_address_hosts and fetcher_injected:
        raise ArgumentError(
            "transport.private_address_hosts has no SDK-managed consumer: https_fetcher is injected"
        )


def _default_dns_resolver(transport_config: TransportConfig) -> DNSResolver:
    from ._default_resolver import DefaultDNSResolver

    return DefaultDNSResolver(dns_server=transport_config.dns_server)


def _extract_host(uri: str) -> str:
    from urllib.parse import urlparse

    return urlparse(uri).hostname or ""


def _enforce_mtls_policy(
    record: DnsIdTxtRecord,
    domain: str,
    peer_cert: TLSCertificate | None,
) -> None:
    """Enforce fl=mtls against the certificate for the current connection."""
    if "mtls" not in record.policy_flags():
        return
    if peer_cert is None:
        raise VerificationError(
            VerificationCode.TLS_ERROR,
            "fl=mtls requires a peer certificate but none was supplied",
            transient=False,
        )
    try:
        peer_cert.validate_against_fqdn(domain)
    except Exception as exc:
        raise VerificationError(
            VerificationCode.TLS_ERROR,
            f"fl=mtls peer certificate does not match {domain}",
            transient=False,
            cause=exc,
        ) from exc


def _ek_pinning_host(gi: str, ek_uri: str) -> str:
    """Return the TLS-pinning host for the ek JWKS fetch, anchored to *gi*.

    Draft 01 permits the ek host at or beneath gi. The fetch remains pinned to
    that DNS-label boundary rather than trusting the raw ek host.
    """
    from ._utils import is_domain_name

    ek_host = normalize_fqdn(_extract_host(ek_uri))
    if not is_domain_name(gi):
        raise VerificationError(
            VerificationCode.RECORD_INVALID,
            "draft 01 gi must be a lowercase ASCII DNS domain",
        )
    gi_domain = normalize_fqdn(gi)
    if ek_host != gi_domain and not ek_host.endswith("." + gi_domain):
        raise VerificationError(
            VerificationCode.RECORD_INVALID,
            "ek host must equal or be beneath gi",
        )
    return gi_domain


def _fetch_jwks(
    ku: str,
    allowed_host: str,
    transport: TransportConfig | None = None,
    domain_boundary: bool = False,
    client: httpx.Client | None = None,
    *, revalidate: bool = False,
) -> tuple[JWKS, Any]:
    from ._https_client import fetch_jwks

    sdk_transport = _make_sdk_transport(transport) if client is None else None
    return fetch_jwks(
        ku,
        allowed_host,
        verify=True,
        transport=sdk_transport,
        domain_boundary=domain_boundary,
        client=client,
        revalidate=revalidate,
    )


def _fetch_strict_json_status(
    su: str,
    transport: TransportConfig | None = None,
    client: httpx.Client | None = None,
    *, revalidate: bool = False,
) -> Any:
    from ._https_client import fetch_agent_status

    sdk_transport = _make_sdk_transport(transport) if client is None else None
    return fetch_agent_status(
        su, verify=True, transport=sdk_transport, client=client, revalidate=revalidate
    )


def _make_async_sdk_transport(config: TransportConfig | None) -> httpx.AsyncBaseTransport:
    import httpx

    if config is None:
        return httpx.AsyncHTTPTransport()

    import ssl

    import httpcore

    ssl_ctx: ssl.SSLContext | None = None
    if config.ca_bundle_path:
        ssl_ctx = ssl.create_default_context()
        ssl_ctx.load_verify_locations(cafile=config.ca_bundle_path)

    dns_backend: httpcore.AsyncNetworkBackend | None = None
    dns_server = config.dns_server or ""
    if dns_server and not dns_server.startswith("http"):
        raw_host, _, port_str = dns_server.rpartition(":")
        dns_host = raw_host or dns_server
        dns_port = int(port_str) if port_str else 53
        dns_backend = _AsyncDnsRoutingBackend(dns_host, dns_port)

    if ssl_ctx is None and dns_backend is None:
        return httpx.AsyncHTTPTransport()

    pool = httpcore.AsyncConnectionPool(
        ssl_context=ssl_ctx,
        network_backend=dns_backend,
    )
    return _AsyncHttpcoreTransport(pool)


def _AsyncDnsRoutingBackend(dns_host: str, dns_port: int) -> httpcore.AsyncNetworkBackend:
    import httpcore
    from httpcore._backends.base import SOCKET_OPTION

    _h = dns_host
    _p = dns_port

    class _Backend(httpcore.AsyncNetworkBackend):
        def __init__(self) -> None:
            self._delegate = httpcore.AnyIOBackend()

        async def connect_tcp(
            self,
            host: str,
            port: int,
            timeout: float | None = None,
            local_address: str | None = None,
            socket_options: Iterable[SOCKET_OPTION] | None = None,
        ) -> httpcore.AsyncNetworkStream:
            addresses = await _async_resolve_addresses(host, _h, _p)
            return await self._delegate.connect_tcp(
                addresses[0], port, timeout, local_address, socket_options
            )

        async def connect_unix_socket(
            self,
            path: str,
            timeout: float | None = None,
            socket_options: Iterable[SOCKET_OPTION] | None = None,
        ) -> httpcore.AsyncNetworkStream:
            return await self._delegate.connect_unix_socket(path, timeout, socket_options)

        async def sleep(self, seconds: float) -> None:
            await self._delegate.sleep(seconds)

    return _Backend()


def _build_unsigned_txt_record(config: IdentityConfig) -> DnsIdTxtRecord:
    from .models import publish_allowed_version

    profile = config.publish_profile or _V_DRAFT01
    if not publish_allowed_version(profile):
        raise ArgumentError(f"unsupported DNSid publish profile: {profile!r}")

    # Draft 01 defines no default endpoint paths; both JWKS URLs
    # must be configured explicitly.
    if not config.ek_url or not config.ku_url:
        raise ArgumentError("draft 01 publishing requires ek_url and ku_url")
    ek = config.ek_url
    ku = config.ku_url
    record = DnsIdTxtRecord(
        v=profile,
        gi=config.governance_id,
        ek=ek,
        ku=ku,
        lr=config.log_ref,
        su=config.status_url,
        fl=config.policy_flags,
        ka=config.max_key_age,
        cu=config.capabilities_url,
        identity_fqdn=config.domain,
    )
    try:
        record.validate()
    except Exception as exc:
        raise ArgumentError(f"invalid TXT record configuration: {exc}") from exc
    return record


def _require_log_method(log_reader: LogReader, name: str) -> Any:
    """Return the named optional log-binding method, or fail closed.

    Draft 01 verification requires binding-level lifecycle checks (bilateral
    binding, operational continuity) that not every LogReader implements.
    """
    method = getattr(log_reader, name, None)
    if method is None or not callable(method):
        raise VerificationError(
            VerificationCode.LOG_ERROR,
            f"log method does not support {name} required by draft 01 verification",
        )
    return method


class _PrivateCache(IdentityCache):
    """Manager-private namespace even when the storage backend is shared."""

    def __init__(self, backend: IdentityCache) -> None:
        import uuid

        self._backend = backend
        self._prefix = uuid.uuid4().hex + ":"

    def get(self, domain: str) -> VerifiedDomain | None:
        result = self._backend.get(self._prefix + domain)
        if result is not None and (result.dns_ttl <= 0 or _now() >= result.expiry()):
            self.evict(domain)
            return None
        return result

    def put(self, domain: str, result: VerifiedDomain) -> None:
        if result.dns_ttl <= 0 or _now() >= result.expiry():
            self.evict(domain)
        else:
            self._backend.put(self._prefix + domain, result)

    def evict(self, domain: str) -> None:
        self._backend.evict(self._prefix + domain)


class _InMemoryCache(IdentityCache):
    def __init__(self) -> None:
        import threading

        self._lock = threading.Lock()
        self._store: dict[str, VerifiedDomain] = {}

    def get(self, domain: str) -> VerifiedDomain | None:
        with self._lock:
            entry = self._store.get(domain)
            if entry is None:
                return None
            if entry.dns_ttl <= 0 or _now() >= entry.expiry():
                del self._store[domain]
                return None
            return entry

    def put(self, domain: str, result: VerifiedDomain) -> None:
        with self._lock:
            if result.dns_ttl <= 0 or _now() >= result.expiry():
                self._store.pop(domain, None)
            else:
                self._store[domain] = result

    def evict(self, domain: str) -> None:
        with self._lock:
            self._store.pop(domain, None)
