"""RegistryClient — operator-side client for DNSid registry workflows."""

from __future__ import annotations

import asyncio
import re
from collections.abc import Generator
from dataclasses import replace
from typing import Any, TypeVar, cast
from urllib.parse import urlencode, urlsplit

import httpx

from ._bounded_response import ACCEPT_ENCODING
from ._verification_budget import async_verification_operation, remaining_seconds
from .enums import RegistryRevocationReason
from .interfaces import AbstractRegistryClient
from .models import (
    JWK,
    AgentListResponse,
    AgentRegistration,
    AgentRegistrationInput,
    AgentStatus,
    CanonicalRecordContentResponse,
    KeyRotationPreparationRequest,
    LifecycleResult,
    ListAgentsOptions,
    LiveAgentRegistrationInput,
    LiveChallengeTranscript,
    LiveProofReissueRequest,
    LiveProofReissueResponse,
    LiveProofRequest,
    LiveProofResponse,
    LiveProvisioningResponse,
    PreparedRegistryEvent,
    PublicationConfig,
    PublishedRecord,
    RegistryAgentStatus,
    RegistryConfig,
    SubmissionResult,
    SubmissionSearch,
    TransportConfig,
)
from .registry import LogRegistry


def _is_ready_for_publication(status: str, api: str) -> bool:
    return status == "VERIFIED" or (api == "v2" and status == "ACTIVE")


def _is_failed_status(status: str) -> bool:
    return status in ("ERROR", "REJECTED", "CANCELLED")


def _is_terminal_status(status: str) -> bool:
    return status in ("RETIRED", "REVOKED", "REJECTED", "CANCELLED")


_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
_T = TypeVar("_T")


class _RegistryCall:
    def __init__(self, method: str, *args: Any, **kwargs: Any) -> None:
        self.method = method
        self.args = args
        self.kwargs = kwargs


def _buffer_response(response: httpx.Response, body: bytes) -> httpx.Response:
    headers = response.headers.copy()
    # The body is decoded; do not decode it again or retain its compressed length.
    headers.pop("content-encoding", None)
    headers.pop("content-length", None)
    return httpx.Response(
        response.status_code, headers=headers, content=body, request=response.request,
    )


class RegistryClient(AbstractRegistryClient):
    """Operator-side client for managing the local agent's own registration.

    Select ``api="v1"`` (default) for the Identity Digital API under ``/api/v1``.
    Select ``api="v2"`` with an explicit base URL for the open DNSid Server,
    contract 0.3.0, under ``/v2``. There is no route probing or fallback.
    v2 supports managed registration, issuance, rotation, and instance-safe
    lifecycle calls; product-only operations raise ``UnsupportedRegistry``.

    The v1 routes are:

    * ``POST /api/v1/agent`` — register an agent
    * ``POST /api/v1/agent/{fqdn}/verify`` — request verification
    * ``POST /api/v1/agent/{fqdn}/challenge`` — submit the signed challenge nonce
    * ``POST /api/v1/agent/{fqdn}/proof`` — submit managed Live proof
    * ``POST /api/v1/agent/{fqdn}/proof/reissue`` — reissue managed Live proof
    * ``GET  /api/v1/agent/{fqdn}/status`` — fetch lifecycle state
    * ``POST /api/v1/agent/{fqdn}/record`` — fetch canonical record content
    * ``POST /api/v1/agent/{fqdn}/signature`` — submit signature for publication
    * ``POST /api/v1/agent/{fqdn}/retire`` — retire an agent
    * ``DELETE /api/v1/agent/{fqdn}`` — unregister

    NOT used by VerifyDomain; protocol verification always fetches the signed su endpoint.

    Hosted mutation calls require owner credentials (an organization session or
    API key), supplied as ``api_key`` and sent as an ``Authorization: Bearer``
    header. Loopback registry calls do not require credentials. An agent bearer
    token is not sufficient. Legacy status reads are public, but Live status
    requires the same owner authentication because it
    may expose a proof challenge. A configured credential is sent on all reads.
    The credential is never included in ``repr()``/``str()``, exceptions, or logs.
    Requests share a protected connection pool, including when transport settings
    are omitted. Every registry operation has an ``async_`` variant using
    native async HTTP and the same validation, credentials and error handling.
    Use a ``with`` block or ``close()`` for synchronous use; use ``async with``
    or ``await aclose()`` after async use. Async requests share a separate pool
    on one event loop. Finish outstanding requests before closing either pool.
    Cancellation stops the local request, not mutations already accepted by
    the server. Reconcile uncertain results before retrying with the same
    request and idempotency key; methods never retry mutations automatically.

    Restore/reactivation operations (un-retiring or un-revoking an agent) are
    deliberately not exposed: the registry treats RETIRED and REVOKED as
    terminal, so recovery is an operator/registry-console action, not an SDK
    call.  The signed ``_dnsid`` TXT record is authoritative in DNS, not in
    the registry API — read the effective published values (e.g. ku/su) by
    resolving and verifying the record with ``IdentityManager.verify_domain``.
    """

    def __init__(self, base_url: str | None = None, *, api_key: str | None = None,
                 api: str = "", transport_config: TransportConfig | None = None) -> None:
        """Initialize the client with a registry base URL and optional credential.

        Args:
            base_url: HTTPS registry base URL, or HTTP loopback URL for the
                local registry; defaults to ``DEFAULT_REGISTRY_URL`` (the local
                registry from ``dnsid local up``). Hosted use requires an explicit
                URL; see :func:`dnsid.registry_client_from_environment`.
                A trailing slash is stripped.
            api: Management API: ``v1`` (default) or ``v2`` (contract 0.3.0).
                v2 requires an explicit base URL; there is no route probing or fallback.
            transport_config: Effective DNS/TLS settings for SDK-managed requests.
            api_key: Owner session or organization API-key credential sent as
                an ``Authorization: Bearer`` header. Whitespace-only values are
                treated as absent; without one hosted clients can only read legacy status.
                The loopback registry does not require a credential.
                Constructors never read the environment themselves.

        Raises:
            ValueError: If *base_url* is not a safe HTTPS or loopback HTTP URL,
                or *api_key* contains control characters that could corrupt the
                Authorization header.
        """
        from ._registry_adapters import V1Adapter, V2Adapter
        from .exceptions import ArgumentError
        from .models import DEFAULT_REGISTRY_URL

        RegistryConfig(api=api)
        self._adapter = V2Adapter() if api == "v2" else V1Adapter()
        if self._adapter.api == "v2" and not base_url:
            raise ArgumentError("registry v2 requires an explicit base_url")
        resolved = base_url if base_url else DEFAULT_REGISTRY_URL
        try:
            parsed = urlsplit(resolved)
            # Accessing port also rejects malformed port syntax.
            parsed.port
        except ValueError as exc:
            raise ValueError("base_url must be an HTTPS URL") from exc
        is_loopback = parsed.hostname in _LOOPBACK_HOSTS
        if not parsed.hostname or (
            parsed.scheme != "https" and not (parsed.scheme == "http" and is_loopback)
        ):
            raise ValueError("base_url must be HTTPS (or HTTP on loopback)")
        if parsed.username is not None or parsed.password is not None:
            raise ValueError("base_url must not include userinfo")
        if parsed.query or parsed.fragment:
            raise ValueError("base_url must not include query or fragment")
        self._base_url = resolved.rstrip("/")
        self._is_loopback = is_loopback
        # ponytail: one Bearer credential covers owner API keys and session tokens;
        # add other schemes only if the registry ever needs them.
        # Strip so whitespace-only keys fail the missing-auth check locally
        # instead of sending "Authorization: Bearer    " on a live request.
        stripped = (api_key or "").strip() or None
        # Reject control characters (CR/LF/NUL/other C0 + DEL) before they reach
        # HTTPX: it raises LocalProtocolError echoing the illegal header value,
        # which _post() would wrap into VerificationError and leak the credential.
        if stripped is not None and any(c < "\x20" or c == "\x7f" for c in stripped):
            raise ValueError("api_key contains illegal control characters")
        import copy

        from .manager import validate_dnsid_config
        from .models import DnsidConfig

        transport_config = transport_config if transport_config is not None else TransportConfig()
        validate_dnsid_config(DnsidConfig(transport=transport_config))
        self._api_key = stripped
        self._transport_config = copy.deepcopy(transport_config)
        self._http_client: httpx.Client | None = None
        self._async_http_client: httpx.AsyncClient | None = None
        self._async_loop: asyncio.AbstractEventLoop | None = None

    @property
    def registry_config(self) -> RegistryConfig:
        """Return the resolved management URL and API, including through wrappers."""
        return RegistryConfig(self._base_url, self._adapter.api)

    @property
    def registry_url(self) -> str:
        """Return the base URL without the management prefix."""
        return self._base_url

    @property
    def api(self) -> str:
        """Return the management API, not a DNSid protocol version."""
        return self._adapter.api

    def require_supported(self, operation: str) -> None:
        """Reject unavailable operations before requests or key generation."""
        self._adapter.require_supported(operation)

    def __repr__(self) -> str:
        """Return a repr that reports whether a credential is set, never its value."""
        # Never leak the credential; only report whether one is set.
        return (
            f"RegistryClient(base_url={self._base_url!r}, "
            f"authenticated={self._api_key is not None})"
        )

    __str__ = __repr__

    def close(self) -> None:
        """Close synchronous connections; use aclose after async requests."""
        if self._async_http_client is not None and not self._async_http_client.is_closed:
            raise RuntimeError("async registry connections are open; use await aclose()")
        if self._http_client is not None:
            self._http_client.close()

    def __enter__(self) -> RegistryClient:
        """Return this client for use in a ``with`` block."""
        return self

    def __exit__(self, *args: Any) -> None:
        """Close pooled connections on leaving a ``with`` block."""
        self.close()

    async def aclose(self) -> None:
        """Close both pools after the last request, on the async pool's event loop."""
        if self._async_http_client is not None:
            self._require_async_loop()
        try:
            if self._async_http_client is not None:
                await self._async_http_client.aclose()
        finally:
            if self._http_client is not None:
                await asyncio.to_thread(self._http_client.close)

    async def __aenter__(self) -> RegistryClient:
        """Return this client for native async registry operations."""
        return self

    async def __aexit__(self, *args: Any) -> None:
        """Close registry connections on leaving an async context."""
        await self.aclose()

    def _require_async_loop(self) -> None:
        loop = asyncio.get_running_loop()
        if self._async_loop is not None and self._async_loop is not loop:
            raise RuntimeError("async registry client must remain on one event loop")
        self._async_loop = loop

    def _run_registry(self, steps: Generator[_RegistryCall, Any, _T]) -> _T:
        # Resume outside exception handlers so redacted errors cannot inherit credentials.
        try:
            call = next(steps)
            while True:
                failure: Exception | None = None
                try:
                    result = getattr(self, call.method)(*call.args, **call.kwargs)
                except Exception as exc:
                    failure = exc
                if failure is not None:
                    call = steps.throw(failure)
                else:
                    call = steps.send(result)
        except StopIteration as done:
            return cast(_T, done.value)
        finally:
            steps.close()

    async def _async_run_registry(self, steps: Generator[_RegistryCall, Any, _T]) -> _T:
        try:
            call = next(steps)
            while True:
                method = (
                    "_async_" + call.method[1:] if call.method.startswith("_")
                    else "async_" + call.method
                )
                failure: Exception | None = None
                try:
                    result = await getattr(self, method)(*call.args, **call.kwargs)
                except Exception as exc:
                    failure = exc
                if failure is not None:
                    call = steps.throw(failure)
                else:
                    call = steps.send(result)
        except StopIteration as done:
            return cast(_T, done.value)
        finally:
            steps.close()

    @async_verification_operation
    async def _async_http_request(
        self, method: str, url: str, **kwargs: Any,
    ) -> httpx.Response:
        from ._https_client import _async_read_limited
        from .enums import VerificationCode
        from .safe_transport import make_ssrf_safe_async_transport

        self._require_async_loop()
        kwargs["timeout"] = remaining_seconds(kwargs.pop("timeout", 10.0))
        if self._async_http_client is None:
            self._async_http_client = httpx.AsyncClient(
                transport=make_ssrf_safe_async_transport(
                    self._transport_config,
                    allow_loopback_host=urlsplit(self._base_url).hostname
                    if self._is_loopback else None,
                ),
                trust_env=False,
                follow_redirects=False,
            )
        kwargs["headers"] = {"Accept-Encoding": ACCEPT_ENCODING, **kwargs.get("headers", {})}
        async with self._async_http_client.stream(method, url, **kwargs) as response:
            body = await _async_read_limited(
                response, 4 * 1024 * 1024, VerificationCode.LOG_ERROR,
                "registry response resource limit exceeded",
            )
            return _buffer_response(response, body)

    def _http_request(self, method: str, url: str, **kwargs: Any) -> httpx.Response:
        from ._https_client import _read_limited
        from .enums import VerificationCode
        from .safe_transport import make_ssrf_safe_transport

        kwargs["timeout"] = remaining_seconds(kwargs.pop("timeout", 10.0))
        if self._http_client is None:
            self._http_client = httpx.Client(
                transport=make_ssrf_safe_transport(
                    self._transport_config,
                    allow_loopback_host=urlsplit(self._base_url).hostname
                    if self._is_loopback
                    else None,
                ),
                trust_env=False,
                follow_redirects=False,
            )
        kwargs["headers"] = {"Accept-Encoding": ACCEPT_ENCODING, **kwargs.get("headers", {})}
        with self._http_client.stream(method, url, **kwargs) as response:
            body = _read_limited(
                response, 4 * 1024 * 1024, VerificationCode.LOG_ERROR,
                "registry response resource limit exceeded",
            )
            return _buffer_response(response, body)

    def _auth_headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self._api_key}"} if self._api_key else {}

    def _sanitize(self, text: str) -> str:
        # Defense in depth: HTTPX transport exceptions (e.g. LocalProtocolError,
        # SSL/proxy errors) can echo the illegal header value or request metadata
        # carrying the Bearer credential. Strip it before the text reaches a
        # VerificationError surfaced to callers or logs.
        if self._api_key and self._api_key in text:
            return text.replace(self._api_key, "***")
        return text

    def _transport_detail(self, exc: Exception) -> str:
        """Describe a transport failure without the credential, with a local hint.

        A refused connection to the loopback default almost always means the
        local registry is not running, so say so instead of echoing the socket error.
        """
        import httpx

        if isinstance(exc, httpx.ConnectError) and self._is_loopback:
            host = urlsplit(self._base_url).netloc
            return f"no registry at {host}; run `dnsid local up` or set DNSID_REGISTRY_URL"
        return self._sanitize(str(exc))

    def _require_auth(self, operation: str) -> None:
        self.require_supported(operation)
        # The local registry (``dnsid local up``) ignores Authorization, so a
        # loopback client needs no credential; the hosted registry does.
        if not self._api_key and not self._is_loopback:
            from .exceptions import ArgumentError

            raise ArgumentError(
                f"{operation} requires registry credentials; construct RegistryClient(api_key=...)"
            )

    # ------------------------------------------------------------------
    # Registration lifecycle
    # ------------------------------------------------------------------

    def register_agent(
        self, input: AgentRegistrationInput, idempotency_key: str | None = None
    ) -> AgentRegistration:
        """Create an identity without automatic retries.

        v1 accepts exact-domain, GI/root, or public-key-only input and HTTP 201.
        Omitted v1 selectors generate a sandbox name. The registry resolves hosting;
        an exact domain does not imply client-controlled publication. Explicit
        legacy selectors are sent unchanged. Managed Live uses register_live_agent.
        A v1 idempotency key is transport metadata; retain the same request and key.

        v2 requires domain and public_key_jwk, rejects an idempotency key, and
        accepts HTTP 201 or a pre-issuance HTTP 200 replay. Replay must retain the
        FQDN, public key (including kid), name, and capabilities URL. After ISSUANCE
        submission, read status instead. Cancellation or name reuse can make a
        repeated POST create a replacement: compare any known stream ID before
        accepting recovery. Without a known ID, replay cannot prove recovery of
        the original registration.
        SDK errors retain registration_request, registration_idempotency_key, and
        registration_response (known creation facts), without exposing credentials.
        The returned publication snapshot does not establish counterparty trust.
        """
        return self._run_registry(self._register_agent_steps(input, idempotency_key))

    async def async_register_agent(
        self, input: AgentRegistrationInput, idempotency_key: str | None = None
    ) -> AgentRegistration:
        """Async variant of :meth:`register_agent` with the same validation and errors."""
        return await self._async_run_registry(self._register_agent_steps(input, idempotency_key))

    def _register_agent_steps(
        self, input: AgentRegistrationInput, idempotency_key: str | None = None
    ) -> Generator[_RegistryCall, Any, AgentRegistration]:
        self._require_auth("register_agent")
        from copy import deepcopy

        from ._utils import normalize_fqdn
        from .exceptions import ArgumentError, DNSidError, ValidationError
        from .models import _parse_https_uri_host

        self._adapter.validate_registration(input, idempotency_key)
        if input.environment and input.environment not in {"production", "sandbox"}:
            raise ArgumentError('environment must be "production" or "sandbox"')
        if input.domain and input.root_domain:
            raise ArgumentError("domain and root_domain cannot both be supplied")
        if input.zone_id and input.domain:
            raise ArgumentError("zone_id and domain cannot both be supplied")
        if (not input.domain or input.managed or input.zone_id) and input.public_key_jwk is None:
            raise ArgumentError("assigned or managed registration requires public_key_jwk")
        if input.tier == "live":
            raise ArgumentError("use register_live_agent for managed Live registration")
        if idempotency_key is not None and input.idempotency_key:
            if idempotency_key != input.idempotency_key:
                raise ArgumentError("conflicting idempotency keys")
        key = input.idempotency_key if idempotency_key is None else idempotency_key
        if key:
            _validate_tlog_idempotency_key(key)
        elif idempotency_key is not None and self.api == "v1":
            raise ArgumentError("idempotency_key must not be empty")

        body: dict[str, Any] = {}
        for name in ("domain", "governance_domain", "root_domain"):
            value = getattr(input, name)
            if value:
                try:
                    body[name] = normalize_fqdn(value, agent_fqdn=name == "domain")
                except (ValidationError, ValueError) as exc:
                    raise ArgumentError(f"invalid {name}: {exc}") from exc
        if input.public_key_jwk is not None:
            body["public_key"] = _public_jwk_dict(input.public_key_jwk)
        for name in ("environment", "tier", "zone_id"):
            value = getattr(input, name)
            if value:
                body[name] = value
        if input.managed:
            body["managed"] = True
        if input.capabilities_url:
            try:
                _parse_https_uri_host(input.capabilities_url, field_name="capabilities_url")
            except ValidationError as exc:
                raise ArgumentError(str(exc)) from exc
            body["capabilities_url"] = input.capabilities_url
        if input.name:
            name = input.name.strip()
            if len(name) > 255:
                raise ArgumentError("name must be at most 255 characters after trimming")
            body["name"] = name

        data: dict[str, Any] | None = None
        try:
            data = yield _RegistryCall(
                "_post",
                self._adapter.route("register_agent"),
                self._adapter.registration_body(body),
                extra_headers=self._adapter.idempotency_headers(key),
                expected_status=self._adapter.registration_status,
            )
            created = self._adapter.created_registration(
                body.get("domain", ""), self._base_url, data,
            )
            if created is not None:
                return created
            created_id = _require_str(data, "id", "registry register response")
            domain = normalize_fqdn(
                _require_str(data, "domain", "registry register response"), agent_fqdn=True
            )
            if body.get("domain") and domain != body["domain"]:
                raise ValidationError("registry returned a different domain")
            if body.get("root_domain") and not domain.endswith("." + body["root_domain"]):
                raise ValidationError("registry domain is not beneath root_domain")
            publication_config = _publication_config_from_response(data)
            if publication_config is None:
                raise ValidationError("registry register response is missing publication_config")
            _validate_publication_config(publication_config, domain)
            if body.get("governance_domain") and (
                publication_config.governance_id != body["governance_domain"]
            ):
                raise ValidationError("registry returned a different governance domain")
            issuer = data.get("oidc_issuer_url", "")
            if not isinstance(issuer, str):
                raise ValidationError("registry register response has invalid oidc_issuer_url")
            if issuer:
                _parse_https_uri_host(issuer, field_name="oidc_issuer_url")
            registration: AgentRegistration | None = (
                yield _RegistryCall(
                    "get_agent_detail", domain,
                )
            )
            if registration is None:
                raise ValidationError("registry created the agent but returned no registration")
            if registration.domain != domain:
                raise ValidationError("registry detail names a different domain")
            if registration.id and registration.id != created_id:
                raise ValidationError(
                    "registry detail names a different agent than the one created"
                )
            if registration.publication_authority not in {"client", "registry"}:
                raise ValidationError("registry registration has unknown publication authority")
            return replace(
                registration,
                id=created_id,
                publication_config=publication_config,
                oidc_issuer_url=issuer,
            )
        except DNSidError as exc:
            exc.registration_request = deepcopy(self._adapter.registration_body(body))
            exc.registration_idempotency_key = key
            exc.registration_registry_url = self._base_url
            exc.registration_registry_api = self.api
            exc.registration_response = deepcopy(data or exc.registration_response)
            raise

    def register_live_agent(
        self, input: LiveAgentRegistrationInput, idempotency_key: str
    ) -> LiveProvisioningResponse:
        """Start managed Live registration and return the assigned identity.

        ``POST /api/v1/agent`` sends fixed ``tier="live"`` and ``managed=true``
        discriminators. No registration nonce/proof exchange is needed: continue
        from :attr:`LiveProvisioningResponse.agent_id` and ``domain`` to bilateral
        ISSUANCE. ``challenge`` and ``challenge_message`` are optional compatibility
        metadata from older registries and are not validated unless they are the
        only source of the domain.
        """
        return self._run_registry(self._register_live_agent_steps(input, idempotency_key))

    async def async_register_live_agent(
        self, input: LiveAgentRegistrationInput, idempotency_key: str
    ) -> LiveProvisioningResponse:
        """Async variant of :meth:`register_live_agent` with the same validation and errors."""
        return await self._async_run_registry(
            self._register_live_agent_steps(input, idempotency_key),
        )

    def _register_live_agent_steps(
        self, input: LiveAgentRegistrationInput, idempotency_key: str
    ) -> Generator[_RegistryCall, Any, LiveProvisioningResponse]:
        self._require_auth("register_live_agent")
        from copy import deepcopy

        from .exceptions import ArgumentError, DNSidError

        if input.environment not in {"", "production"}:
            raise ArgumentError('live registration environment must be "production" or omitted')
        _validate_tlog_idempotency_key(idempotency_key)
        public_key = _live_public_jwk_dict(input.public_key_jwk)
        body: dict[str, Any] = {
            "public_key": public_key,
            "environment": "production",
            "tier": "live",
            "managed": True,
        }
        if input.capabilities_url:
            body["capabilities_url"] = input.capabilities_url
        if input.name:
            body["name"] = input.name
        data: dict[str, Any] | None = None
        try:
            data = yield _RegistryCall(
                "_post",
                self._adapter.route("register_agent"),
                body,
                extra_headers={"Idempotency-Key": idempotency_key},
                expected_status=202,
            )
            return _live_provisioning_from_response(data, input.public_key_jwk)
        except DNSidError as exc:
            exc.registration_request = deepcopy(body)
            exc.registration_idempotency_key = idempotency_key
            exc.registration_response = deepcopy(data or exc.registration_response)
            raise

    def verify_agent(self, domain: str) -> AgentRegistration:
        """Request registry verification for a registered self-managed agent.

        ``POST /api/v1/agent/{domain}/verify``
        """
        return self._run_registry(self._verify_agent_steps(domain))

    async def async_verify_agent(self, domain: str) -> AgentRegistration:
        """Async variant of :meth:`verify_agent` with the same validation and errors."""
        return await self._async_run_registry(self._verify_agent_steps(domain))

    def _verify_agent_steps(self, domain: str) -> Generator[_RegistryCall, Any, AgentRegistration]:
        self._require_auth("verify_agent")

        data = yield _RegistryCall("_post", self._adapter.route("verify", domain))
        # fqdn is optional in the verify response; fall back to the requested
        # domain when the registry omits it.
        raw_fqdn = data.get("fqdn")
        fqdn = raw_fqdn if isinstance(raw_fqdn, str) and raw_fqdn else domain
        registration: AgentRegistration | None = (yield _RegistryCall("get_registration", fqdn))
        if registration is None:
            from .exceptions import ValidationError

            raise ValidationError("registry accepted verification but returned no registration")
        return registration

    def revoke_agent(
        self,
        domain: str,
        agent_id: str,
        reason: RegistryRevocationReason,
    ) -> LifecycleResult:
        """Revoke an agent through the registry-owned terminal lifecycle flow.

        ``POST /api/v1/agent/{domain}/revoke``

        The registry owns persistence and the transparency-log append; this
        convenience method does not prepare or append a second local event.

        Args:
            domain: Agent FQDN to revoke.
            agent_id: Immutable registry agent ID for safe retries after domain
                re-registration.
            reason: Typed owner-authorized registry revocation reason.

        Returns:
            The registry lifecycle transition result.

        Raises:
            ArgumentError: If *reason* is not a ``RegistryRevocationReason``.
        """
        return self._run_registry(self._revoke_agent_steps(domain, agent_id, reason))

    async def async_revoke_agent(
        self,
        domain: str,
        agent_id: str,
        reason: RegistryRevocationReason,
    ) -> LifecycleResult:
        """Async variant of :meth:`revoke_agent` with the same validation and errors."""
        return await self._async_run_registry(self._revoke_agent_steps(domain, agent_id, reason))

    def _revoke_agent_steps(
        self,
        domain: str,
        agent_id: str,
        reason: RegistryRevocationReason,
    ) -> Generator[_RegistryCall, Any, LifecycleResult]:
        self._require_auth("revoke_agent")

        from .exceptions import ArgumentError

        if not isinstance(reason, RegistryRevocationReason):
            raise ArgumentError("revocation reason must be a RegistryRevocationReason")
        data = yield from self._lifecycle_steps("revoke", domain, agent_id, reason.value)
        return self._adapter.lifecycle_result(domain, data)

    def retire_agent(self, domain: str, agent_id: str) -> LifecycleResult:
        """Retire an agent while retaining its key for historical verification.

        ``POST /api/v1/agent/{domain}/retire`` with the immutable *agent_id*.
        """
        return self._run_registry(self._retire_agent_steps(domain, agent_id))

    async def async_retire_agent(self, domain: str, agent_id: str) -> LifecycleResult:
        """Async variant of :meth:`retire_agent` with the same validation and errors."""
        return await self._async_run_registry(self._retire_agent_steps(domain, agent_id))

    def _retire_agent_steps(
        self, domain: str, agent_id: str,
    ) -> Generator[_RegistryCall, Any, LifecycleResult]:
        self._require_auth("retire_agent")

        data = yield from self._lifecycle_steps("retire", domain, agent_id)
        return self._adapter.lifecycle_result(domain, data)

    def cancel_agent(self, domain: str, agent_id: str = "") -> LifecycleResult:
        """Cancel an agent that is still inside the registration workflow.

        ``POST /api/v1/agent/{domain}/cancel``. A PENDING agent cannot be
        revoked (the registry answers 409 ``INVALID_TRANSITION``); cancelling
        is the transition that removes it. Mirrors ``cancelAgent`` in the
        TypeScript SDK and ``CancelAgent`` in Go. For v2, *agent_id* is required
        and must be the saved registration ID (``stream_id``); cancellation
        applies only before ISSUANCE submission and deletes the registration,
        so a retried cancel that answers 404 with ``error="not_found"`` is done.
        """
        return self._run_registry(self._cancel_agent_steps(domain, agent_id))

    async def async_cancel_agent(self, domain: str, agent_id: str = "") -> LifecycleResult:
        """Async variant of :meth:`cancel_agent` with the same validation and errors."""
        return await self._async_run_registry(self._cancel_agent_steps(domain, agent_id))

    def _cancel_agent_steps(
        self, domain: str, agent_id: str = "",
    ) -> Generator[_RegistryCall, Any, LifecycleResult]:
        self._require_auth("cancel_agent")

        from .exceptions import RegistryRequestError

        try:
            data = yield from self._lifecycle_steps("cancel", domain, agent_id)
        except RegistryRequestError as exc:
            # A v2 cancel deletes the registration, so a retried cancel is 404.
            if (
                self._adapter.api == "v2" and exc.status_code == 404
                and exc.error_code == "not_found"
            ):
                return LifecycleResult(id=agent_id, state="")
            raise
        return self._adapter.lifecycle_result(domain, data)

    def _lifecycle_steps(
        self, operation: str, domain: str, agent_id: str, reason: str = "",
    ) -> Generator[_RegistryCall, Any, dict[str, Any]]:
        from .exceptions import DNSidError

        try:
            return cast(dict[str, Any], (yield _RegistryCall(
                "_post", *self._adapter.lifecycle_request(operation, domain, agent_id, reason),
            )))
        except DNSidError as exc:
            yield from self._adapter.lifecycle_failure_steps(self, domain, agent_id, exc)
            raise

    def submit_challenge_signature(
        self, domain: str, nonce: str, signature: bytes | str
    ) -> LifecycleResult:
        """Submit the signed verification challenge to prove key possession.

        ``POST /api/v1/agent/{domain}/challenge``

        During the ``VERIFICATION`` lifecycle state the registry exposes a
        challenge nonce on the status document (``raw["challenge"]``).  The
        agent signs the base64url-decoded nonce bytes with its active signing
        key and submits the signature here.  The registry accepts the
        challenge and completes verification asynchronously; use
        :meth:`wait_for_status` with ``target_state="VERIFIED"`` afterwards.
        The nonce is single-use — a fresh one must be fetched before retrying.

        Args:
            domain: Agent FQDN.
            nonce: Challenge nonce exactly as returned by the status endpoint.
            signature: Raw signature bytes (base64url-encoded automatically),
                or an already base64url-encoded signature string.
        """
        return self._run_registry(self._submit_challenge_signature_steps(domain, nonce, signature))

    async def async_submit_challenge_signature(
        self, domain: str, nonce: str, signature: bytes | str
    ) -> LifecycleResult:
        """Async variant of :meth:`submit_challenge_signature`."""
        return await self._async_run_registry(
            self._submit_challenge_signature_steps(domain, nonce, signature),
        )

    def _submit_challenge_signature_steps(
        self, domain: str, nonce: str, signature: bytes | str
    ) -> Generator[_RegistryCall, Any, LifecycleResult]:
        self._require_auth("submit_challenge_signature")

        import httpx

        from ._utils import b64url_encode

        sig_text = signature if isinstance(signature, str) else b64url_encode(signature)
        url = self._base_url + self._adapter.route("challenge", domain)
        _transport_err: Exception | None = None
        try:
            resp = yield _RegistryCall(
                "_http_request",
                "POST", url,
                json={"nonce": nonce, "signature": sig_text},
                headers=self._auth_headers(),
                timeout=10.0,
            )
        except httpx.TransportError as exc:
            from .enums import VerificationCode
            from .exceptions import VerificationError

            _transport_err = VerificationError(
                VerificationCode.LOG_ERROR,
                f"Registry challenge request failed for {domain!r}: {self._transport_detail(exc)}",
                transient=True,
            )
        if _transport_err is not None:
            raise _transport_err from None
        if not resp.is_success:
            from .enums import VerificationCode
            from .exceptions import VerificationError

            raise VerificationError(
                VerificationCode.LOG_ERROR,
                f"Registry challenge returned HTTP {resp.status_code} for {domain!r}",
                transient=resp.status_code >= 500,
            )

        # The registry may reply 202 with an empty body; a JSON body with
        # id/status is optional and parsed when present.
        try:
            data = resp.json()
        except Exception:
            data = None
        if not isinstance(data, dict):
            data = {}
        raw_status = data.get("status")
        state = ""
        if isinstance(raw_status, str) and raw_status:
            state = str(raw_status).upper()
        return LifecycleResult(
            id=str(data.get("id") or ""),
            state=state,
            status_note=str(data.get("status_note") or ""),
            raw=data,
        )

    def submit_live_proof(
        self, domain: str, request: LiveProofRequest
    ) -> LiveProofResponse:
        """Submit signed proof for managed Live provisioning.

        .. deprecated:: 0.38
            The registry no longer needs a registration proof; continue from the
            assigned identity to ISSUANCE. Removal is tracked by dnsid#3638.

        ``POST /api/v1/agent/{domain}/proof`` requires owner/session/API-key
        credentials, not an agent bearer token. ``request.request_id`` is sent
        as the required ``Idempotency-Key`` header.
        """
        _warn_live_proof_deprecated("submit_live_proof")
        return self._run_registry(self._submit_live_proof_steps(domain, request))

    async def async_submit_live_proof(
        self, domain: str, request: LiveProofRequest
    ) -> LiveProofResponse:
        """Async variant of :meth:`submit_live_proof` with the same validation and errors."""
        _warn_live_proof_deprecated("async_submit_live_proof")
        return await self._async_run_registry(self._submit_live_proof_steps(domain, request))

    def _submit_live_proof_steps(
        self, domain: str, request: LiveProofRequest
    ) -> Generator[_RegistryCall, Any, LiveProofResponse]:
        self._require_auth("submit_live_proof")
        _validate_tlog_idempotency_key(request.request_id)

        data = yield _RegistryCall(
            "_post",
            self._adapter.route("proof", domain),
            {
                "request_id": request.request_id,
                "challenge": request.challenge,
                "public_key": _live_public_jwk_dict(request.public_key_jwk),
                "signature": request.signature,
            },
            extra_headers={"Idempotency-Key": request.request_id},
            expected_status=202,
        )
        return LiveProofResponse(
            request_id=_require_str(data, "request_id", "registry Live proof response"),
            agent_id=_require_str(data, "agent_id", "registry Live proof response"),
            status=_require_str(data, "status", "registry Live proof response"),
            raw=data,
        )

    def reissue_live_proof(
        self, domain: str, request: LiveProofReissueRequest
    ) -> LiveProofReissueResponse:
        """Request a replacement challenge for an expired managed Live proof.

        .. deprecated:: 0.38
            The registry no longer needs a registration proof; continue from the
            assigned identity to ISSUANCE. Removal is tracked by dnsid#3638.

        ``POST /api/v1/agent/{domain}/proof/reissue`` requires owner/session/API-key
        credentials, not an agent bearer token. ``request.request_id`` is sent
        as the required ``Idempotency-Key`` header. The original public key is
        validated locally and binds the replacement transcript, but is not sent.
        The replacement challenge supersedes every earlier challenge; only the
        latest message may be signed.
        """
        _warn_live_proof_deprecated("reissue_live_proof")
        return self._run_registry(self._reissue_live_proof_steps(domain, request))

    async def async_reissue_live_proof(
        self, domain: str, request: LiveProofReissueRequest
    ) -> LiveProofReissueResponse:
        """Async variant of :meth:`reissue_live_proof` with the same validation and errors."""
        _warn_live_proof_deprecated("async_reissue_live_proof")
        return await self._async_run_registry(self._reissue_live_proof_steps(domain, request))

    def _reissue_live_proof_steps(
        self, domain: str, request: LiveProofReissueRequest
    ) -> Generator[_RegistryCall, Any, LiveProofReissueResponse]:
        self._require_auth("reissue_live_proof")
        _validate_tlog_idempotency_key(request.request_id)
        _live_public_jwk_dict(request.public_key_jwk)
        expected_key_id = request.public_key_jwk.thumbprint()

        data = yield _RegistryCall(
            "_post",
            self._adapter.route("proof/reissue", domain),
            {"request_id": request.request_id},
            extra_headers={"Idempotency-Key": request.request_id},
            expected_status=202,
        )
        return _live_proof_reissue_from_response(data, domain, expected_key_id)

    def get_status(self, domain: str) -> str | None:
        """Fetch the raw lifecycle status string from the registry.

        ``GET /api/v1/agent/{domain}/status``

        Returns the uppercased status string (e.g. ``"ACTIVE"``, ``"VERIFIED"``),
        or ``None`` if the agent is not registered (HTTP 404). Live status
        requires owner/session/API-key authentication; legacy status is public.
        """
        return self._run_registry(self._get_status_steps(domain))

    async def async_get_status(self, domain: str) -> str | None:
        """Async variant of :meth:`get_status` with the same validation and errors."""
        return await self._async_run_registry(self._get_status_steps(domain))

    def _get_status_document_steps(
        self, domain: str,
    ) -> Generator[_RegistryCall, Any, dict[str, Any] | None]:

        import httpx

        self._adapter.require_status_auth(self)
        path = self._adapter.route("get_registration", domain)
        url = f"{self._base_url}{path}"
        _transport_err: Exception | None = None
        try:
            resp = (
                yield _RegistryCall(
                    "_http_request", "GET", url, headers=self._auth_headers(), timeout=10.0,
                )
            )
        except httpx.TransportError as exc:
            from .enums import VerificationCode
            from .exceptions import VerificationError

            _transport_err = VerificationError(
                VerificationCode.LOG_ERROR,
                f"Registry status request failed for {domain!r}: {self._transport_detail(exc)}",
                transient=True,
            )
        if _transport_err is not None:
            raise _transport_err from None
        if resp.status_code == 404 and (
            self._adapter.api == "v1" or _registry_error_code(resp) == "not_found"
        ):
            return None
        if not resp.is_success:
            raise self._adapter.status_error(path, resp, domain)

        return self._adapter.status_document(
            _parse_json(resp, f"registry status response for {domain!r}")
        )

    def _get_status_steps(self, domain: str) -> Generator[_RegistryCall, Any, str | None]:
        data = yield from self._get_status_document_steps(domain)
        if data is None:
            return None
        raw = data.get("status") or data.get("state")
        return str(raw).upper() if raw is not None else None

    def get_agent_status(self, domain: str) -> RegistryAgentStatus | None:
        """Fetch registry lifecycle state.

        ``GET /api/v1/agent/{domain}/status``

        Returns ``None`` if the agent is not registered (HTTP 404). Live status
        requires owner/session/API-key authentication; legacy status is public.
        Returns a :class:`RegistryAgentStatus` with computed boolean flags that
        mirror the TypeScript ``RegistryAgentStatus`` interface.
        """
        return self._run_registry(self._get_agent_status_steps(domain))

    async def async_get_agent_status(self, domain: str) -> RegistryAgentStatus | None:
        """Async variant of :meth:`get_agent_status` with the same validation and errors."""
        return await self._async_run_registry(self._get_agent_status_steps(domain))

    def _get_agent_status_steps(
        self, domain: str,
    ) -> Generator[_RegistryCall, Any, RegistryAgentStatus | None]:
        data = yield from self._get_status_document_steps(domain)
        if data is None:
            return None
        raw_status = str(data.get("status") or data.get("state") or "").upper()
        raw_dns_published = data.get("dns_published", data.get("dnsPublished"))
        dns_published = raw_dns_published if isinstance(raw_dns_published, bool) else None
        protocol_status = _protocol_status_from_response(data)
        return RegistryAgentStatus(
            registry_status=raw_status,
            dns_published=dns_published,
            protocol_status=protocol_status,
            ready_for_publication=_is_ready_for_publication(raw_status, self._adapter.api)
            or (raw_status == "READY" and dns_published is False),
            published=dns_published is True,
            failed=_is_failed_status(raw_status),
            terminal=_is_terminal_status(raw_status),
            publication_config=_publication_config_from_response(data),
            raw=data,
        )

    def get_organization_onboarding(
        self, *, expected_org_id: str | None = None, expected_gi: str | None = None
    ) -> dict[str, Any]:
        """Read account/GI proofs and delegation using authenticated effective transport.

        Compare saved/configured IDs when supplied; derive ``bindings_ready``
        only from matching verified GI proof and verified entity delegation.
        Pending proofs are not ready bindings. This read supplies no entity JWKS
        URL and makes no claim about named creation or permanent replay support.
        """
        return self._run_registry(self._get_organization_onboarding_steps(
            expected_org_id=expected_org_id, expected_gi=expected_gi,
        ))

    async def async_get_organization_onboarding(
        self, *, expected_org_id: str | None = None, expected_gi: str | None = None
    ) -> dict[str, Any]:
        """Async variant of :meth:`get_organization_onboarding`."""
        return await self._async_run_registry(self._get_organization_onboarding_steps(
            expected_org_id=expected_org_id, expected_gi=expected_gi,
        ))

    def _get_organization_onboarding_steps(
        self, *, expected_org_id: str | None = None, expected_gi: str | None = None
    ) -> Generator[_RegistryCall, Any, dict[str, Any]]:
        import httpx

        from .enums import VerificationCode
        from .exceptions import RegistryRequestError, VerificationError

        self._require_auth("get_organization_onboarding")
        path = self._adapter.route("get_organization_onboarding")
        try:
            response = yield _RegistryCall(
                "_http_request",
                "GET",
                f"{self._base_url}{path}",
                headers=self._auth_headers(),
            )
        except httpx.TransportError as error:
            raise VerificationError(
                VerificationCode.LOG_ERROR,
                f"Organization onboarding unavailable: {self._transport_detail(error)}",
                transient=True,
            ) from None
        if not response.is_success:
            raise RegistryRequestError(path, response.status_code, _registry_error_code(response))
        data = _parse_json(response, "organization onboarding")
        from ._utils import normalize_fqdn
        from .exceptions import ValidationError

        org_id = data.get("org_id")
        if not isinstance(org_id, str) or not org_id.strip():
            raise ValidationError("onboarding org_id must be nonempty")
        if expected_org_id is not None and org_id != expected_org_id:
            raise ValidationError("onboarding organization ID changed")
        governance = data.get("governance_domain")
        if governance is not None and not isinstance(governance, str):
            raise ValidationError("onboarding governance_domain must be a domain")
        gi = normalize_fqdn(governance) if governance is not None else None
        if expected_gi is not None and gi != normalize_fqdn(expected_gi):
            raise ValidationError("onboarding governance ID changed")
        proof = data.get("gi")
        delegation = data.get("ek")
        if proof is not None and not isinstance(proof, dict):
            raise ValidationError("onboarding gi must be an object")
        if delegation is not None and not isinstance(delegation, dict):
            raise ValidationError("onboarding ek must be an object")
        if proof and proof.get("domain") is not None:
            if not isinstance(proof["domain"], str):
                raise ValidationError("onboarding gi.domain must be a domain")
            proof_domain = normalize_fqdn(proof["domain"])
            if gi is not None and proof_domain != gi:
                raise ValidationError("onboarding governance proof domain mismatch")
        data["bindings_ready"] = bool(
            gi
            and proof
            and proof.get("domain")
            and proof.get("state") == "verified"
            and proof.get("gate_authorized") is True
            and delegation
            and delegation.get("status") == "verified"
        )
        return data

    def list_agents(self, options: ListAgentsOptions | None = None) -> AgentListResponse:
        """List registrations using the server's default page size unless specified.

        Routes are GET /api/v1/agent (v1) and GET /v2/agent (v2).
        Pass next_cursor unchanged as options.cursor. v2 defaults to registrations
        that have not ended; each page is a fresh query, not a snapshot. Identify
        v2 rows by stream ID, not domain. A short v2 page can still have next_cursor;
        continue until it is empty. Environment and updated_at remain unset on v2
        because the server does not supply them.
        """
        return self._run_registry(self._list_agents_steps(options))

    async def async_list_agents(
        self, options: ListAgentsOptions | None = None,
    ) -> AgentListResponse:
        """Async variant of :meth:`list_agents` with the same validation and errors."""
        return await self._async_run_registry(self._list_agents_steps(options))

    def _list_agents_steps(
        self, options: ListAgentsOptions | None,
    ) -> Generator[_RegistryCall, Any, AgentListResponse]:
        from .enums import VerificationCode
        from .exceptions import ArgumentError, RegistryRequestError, VerificationError

        self._require_auth("list_agents")
        params: dict[str, str | int] = {}
        if options is not None:
            if type(options.limit) is not int or options.limit < 0:
                raise ArgumentError("list limit must be a nonnegative integer")
            if not isinstance(options.cursor, str):
                raise ArgumentError("list cursor must be a string")
            if options.limit:
                params["limit"] = options.limit
            if options.cursor:
                params[self._adapter.list_cursor] = options.cursor
        path = self._adapter.route("list_agents")
        if params:
            path += "?" + urlencode(params)
        try:
            response = yield _RegistryCall(
                "_http_request", "GET", self._base_url + path,
                headers=self._auth_headers(), timeout=10.0,
            )
        except httpx.TransportError as exc:
            raise VerificationError(
                VerificationCode.LOG_ERROR,
                f"Registry agent list request failed: {self._transport_detail(exc)}",
                transient=True,
            ) from None
        if not response.is_success:
            raise RegistryRequestError(path, response.status_code, _registry_error_code(response))
        return self._adapter.agent_list(_parse_json(response, "registry agent list"))

    def get_registration(self, domain: str) -> AgentRegistration | None:
        """Read authenticated management status without conflating status namespaces.

        Owner credentials are required on hosted registries. Failed authenticated
        reads are never retried anonymously. This is not the public protocol su route.
        """
        return self._run_registry(self._get_registration_steps(domain))

    async def async_get_registration(self, domain: str) -> AgentRegistration | None:
        """Async variant of :meth:`get_registration` with the same validation and errors."""
        return await self._async_run_registry(self._get_registration_steps(domain))

    def _get_registration_steps(
        self, domain: str,
    ) -> Generator[_RegistryCall, Any, AgentRegistration | None]:
        self._require_auth("get_registration")

        import httpx

        path = self._adapter.route("get_registration", domain)
        url = f"{self._base_url}{path}"
        try:
            resp = (
                yield _RegistryCall(
                    "_http_request", "GET", url, headers=self._auth_headers(), timeout=10.0,
                )
            )
        except httpx.TransportError as exc:
            from .enums import VerificationCode
            from .exceptions import VerificationError

            raise VerificationError(
                VerificationCode.LOG_ERROR,
                f"Registry registration request failed for {domain!r}: "
                f"{self._transport_detail(exc)}",
                transient=True,
            ) from None
        if resp.status_code == 404 and (
            self._adapter.api == "v1" or _registry_error_code(resp) == "not_found"
        ):
            return None
        if not resp.is_success:
            from .exceptions import RegistryRequestError

            raise RegistryRequestError(
                path,
                resp.status_code,
                _registry_error_code(resp),
            )
        data = _parse_json(resp, f"registry registration response for {domain!r}")
        return self._adapter.registration(domain, self._base_url, data)

    def get_agent_detail(self, domain: str) -> AgentRegistration | None:
        """Read authenticated management detail to obtain publication authority.

        The product exposes agent detail on the management status route, not
        GET /api/v1/agent/{domain}. This does not read the public protocol su URL.
        """
        return self.get_registration(domain)

    async def async_get_agent_detail(self, domain: str) -> AgentRegistration | None:
        """Async variant of :meth:`get_agent_detail` with the same validation and errors."""
        return await self.async_get_registration(domain)

    def wait_for_status(
        self,
        domain: str,
        *,
        timeout: float = 120.0,
        interval: float = 5.0,
        target_state: str | None = None,
    ) -> RegistryAgentStatus:
        """Poll the registry until the agent reaches a settled or target state.

        Returns when the agent is READY/ACTIVE with DNS published, failed, or
        terminal, or when *target_state* (a raw registry status string such as
        ``"VERIFIED"``) is reached. Raises :exc:`VerificationError(LOG_ERROR)`
        on timeout or if a failed/terminal state is reached before *target_state*.

        Args:
            domain: Agent FQDN.
            timeout: Maximum seconds to wait before raising.
            interval: Seconds between status polls.
            target_state: Raw registry status string to wait for specifically.
        """
        import time

        from .enums import VerificationCode
        from .exceptions import VerificationError

        deadline = time.monotonic() + timeout
        while True:
            status = self.get_agent_status(domain)
            if status is None:
                raise VerificationError(
                    VerificationCode.LOG_ERROR,
                    f"Agent {domain!r} not found in registry",
                )
            if target_state and status.registry_status == target_state:
                return status
            if (
                status.published and status.registry_status in {"READY", "ACTIVE"}
            ) or status.failed or status.terminal:
                if target_state and not status.published:
                    raise VerificationError(
                        VerificationCode.LOG_ERROR,
                        f"Agent {domain!r} reached state {status.registry_status!r} "
                        f"before target {target_state!r}",
                    )
                return status
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise VerificationError(
                    VerificationCode.LOG_ERROR,
                    f"Timed out waiting for {domain!r} "
                    + (f"to reach {target_state!r} " if target_state else "")
                    + f"(current: {status.registry_status!r})",
                    transient=True,
                )
            time.sleep(min(interval, remaining))

    async def async_wait_for_status(
        self,
        domain: str,
        *,
        timeout: float = 120.0,
        interval: float = 5.0,
        target_state: str | None = None,
    ) -> RegistryAgentStatus:
        """Async variant of :meth:`wait_for_status`.

        Uses native async HTTP and sleeps without blocking the event loop.
        Cancellation closes the current response and stops polling.
        """
        import asyncio
        import time

        from .enums import VerificationCode
        from .exceptions import VerificationError

        deadline = time.monotonic() + timeout
        while True:
            status = await self.async_get_agent_status(domain)
            if status is None:
                raise VerificationError(
                    VerificationCode.LOG_ERROR,
                    f"Agent {domain!r} not found in registry",
                )
            if target_state and status.registry_status == target_state:
                return status
            if (
                status.published and status.registry_status in {"READY", "ACTIVE"}
            ) or status.failed or status.terminal:
                if target_state and not status.published:
                    raise VerificationError(
                        VerificationCode.LOG_ERROR,
                        f"Agent {domain!r} reached state {status.registry_status!r} "
                        f"before target {target_state!r}",
                    )
                return status
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise VerificationError(
                    VerificationCode.LOG_ERROR,
                    f"Timed out waiting for {domain!r} "
                    + (f"to reach {target_state!r} " if target_state else "")
                    + f"(current: {status.registry_status!r})",
                    transient=True,
                )
            await asyncio.sleep(min(interval, remaining))

    def unregister_agent(self, domain: str) -> None:
        """Best-effort unregister. Silently ignores 404 and 405.

        ``DELETE /api/v1/agent/{domain}``
        """
        return self._run_registry(self._unregister_agent_steps(domain))

    async def async_unregister_agent(self, domain: str) -> None:
        """Async variant of :meth:`unregister_agent` with the same validation and errors."""
        return await self._async_run_registry(self._unregister_agent_steps(domain))

    def _unregister_agent_steps(self, domain: str) -> Generator[_RegistryCall, Any, None]:
        self._require_auth("unregister_agent")

        import httpx

        url = self._base_url + self._adapter.route("unregister_agent", domain)
        _transport_err: Exception | None = None
        try:
            resp = (
                yield _RegistryCall(
                    "_http_request", "DELETE", url, headers=self._auth_headers(), timeout=10.0,
                )
            )
        except httpx.TransportError as exc:
            from .enums import VerificationCode
            from .exceptions import VerificationError

            _transport_err = VerificationError(
                VerificationCode.LOG_ERROR,
                f"Registry unregister request failed for {domain!r}: {self._transport_detail(exc)}",
                transient=True,
            )
        if _transport_err is not None:
            raise _transport_err from None
        if not resp.is_success and resp.status_code not in (404, 405):
            from .enums import VerificationCode
            from .exceptions import VerificationError

            raise VerificationError(
                VerificationCode.LOG_ERROR,
                f"Registry unregister returned HTTP {resp.status_code} for {domain!r}",
                transient=resp.status_code >= 500,
            )

    # ------------------------------------------------------------------
    # Publication
    # ------------------------------------------------------------------

    def canonical_record_content(
        self, domain: str, signing_kid: str
    ) -> CanonicalRecordContentResponse:
        """Fetch the registry's canonical TXT record content for signing.

        ``POST /api/v1/agent/{domain}/record``

        Returns a :class:`CanonicalRecordContentResponse` with the canonical
        byte string and the registry's view of the active signing key ID.
        The SDK MUST validate both before signing; this response is not trusted input.
        """
        return self._run_registry(self._canonical_record_content_steps(domain, signing_kid))

    async def async_canonical_record_content(
        self, domain: str, signing_kid: str
    ) -> CanonicalRecordContentResponse:
        """Async variant of :meth:`canonical_record_content` with the same validation and errors."""
        return await self._async_run_registry(
            self._canonical_record_content_steps(domain, signing_kid),
        )

    def _canonical_record_content_steps(
        self, domain: str, signing_kid: str
    ) -> Generator[_RegistryCall, Any, CanonicalRecordContentResponse]:
        self._require_auth("canonical_record_content")

        data = (
            yield _RegistryCall(
                "_post", self._adapter.route("record", domain), {"signingKid": signing_kid},
            )
        )
        canonical = _require_str(data, "canonicalContent", "registry record response")
        registry_kid = _require_str(data, "signingKid", "registry record response")
        return CanonicalRecordContentResponse(canonical=canonical, signing_kid=registry_kid)

    def publish_signature(self, domain: str, sig: str) -> PublishedRecord:
        """Submit the record signature to complete the publish workflow.

        ``POST /api/v1/agent/{domain}/signature``

        *sig* MUST be the profile-owned sg value.  For draft 01 this is the bare
        unpadded base64url signature bytes.
        """
        return self._run_registry(self._publish_signature_steps(domain, sig))

    async def async_publish_signature(self, domain: str, sig: str) -> PublishedRecord:
        """Async variant of :meth:`publish_signature` with the same validation and errors."""
        return await self._async_run_registry(self._publish_signature_steps(domain, sig))

    def _publish_signature_steps(
        self, domain: str, sig: str,
    ) -> Generator[_RegistryCall, Any, PublishedRecord]:
        self._require_auth("publish_signature")

        data = (
            yield _RegistryCall(
                "_post", self._adapter.route("signature", domain), {"signature": sig},
            )
        )
        return _published_record_from_response(domain, data)

    # ------------------------------------------------------------------
    # Managed key rotation (c2sp-tlog submission adapter)
    # ------------------------------------------------------------------

    def prepare_issuance(self, domain: str, idempotency_key: str = "") -> PreparedRegistryEvent:
        """Fetch exact raw ISSUANCE bytes for operational countersigning.

        v1 uses ``GET /api/v1/agent/{domain}/tlog/issuance/prepare``;
        v2 uses ``GET /v2/agent/{domain}/prepare/issuance`` without an
        idempotency header. v1 requires a key of 1–200 UTF-8 bytes without
        surrounding whitespace. On v2 the parameter is optional and any supplied
        value is ignored without validation. Neither sends a body. The response is untrusted. Use
        ``dnsid.c2sp_tlog.parse_prepared_issuance`` with the expected identity
        and keys to validate them against the entry's signed ``lr`` before
        countersigning.
        """
        return self._run_registry(self._prepare_issuance_steps(domain, idempotency_key))

    async def async_prepare_issuance(
        self, domain: str, idempotency_key: str = "",
    ) -> PreparedRegistryEvent:
        """Async variant of :meth:`prepare_issuance` with the same validation and errors."""
        return await self._async_run_registry(self._prepare_issuance_steps(domain, idempotency_key))

    def _prepare_issuance_steps(
        self, domain: str, idempotency_key: str,
    ) -> Generator[_RegistryCall, Any, PreparedRegistryEvent]:
        self._require_auth("prepare_issuance")
        if self.api == "v1":
            _validate_tlog_idempotency_key(idempotency_key)

        import httpx

        from .enums import VerificationCode
        from .exceptions import VerificationError

        path = self._adapter.route("prepare_issuance", domain)
        try:
            response = yield _RegistryCall(
                "_http_request",
                "GET", f"{self._base_url}{path}",
                headers={
                    **self._auth_headers(),
                    "Content-Type": "application/json",
                    **self._adapter.idempotency_headers(idempotency_key),
                },
                timeout=10.0,
            )
        except httpx.TransportError as exc:
            raise VerificationError(
                VerificationCode.LOG_ERROR,
                f"Registry request to {path!r} failed: {self._transport_detail(exc)}",
                transient=True,
            ) from None
        if not response.is_success:
            from .exceptions import RegistryRequestError

            raise RegistryRequestError(path, response.status_code, _registry_error_code(response))
        return PreparedRegistryEvent(entry_bytes=bytes(response.content))

    def prepare_key_rotation(
        self,
        domain: str,
        request: KeyRotationPreparationRequest,
        idempotency_key: str = "",
    ) -> PreparedRegistryEvent:
        """Request a registry-prepared KEY_ROTATION envelope.

        v1 uses ``POST /api/v1/agent/{domain}/tlog/key-rotation/prepare``;
        v2 uses ``POST /v2/agent/{domain}/prepare/key-rotation`` without an
        idempotency header or reservation. On v2 the parameter is optional and
        any supplied value is ignored without validation. v1 requires a key of
        1–200 UTF-8 bytes without surrounding whitespace. Do not prepare a
        replacement while earlier completed bytes remain unresolved.

        This operation requires owner/session/API-key credentials, not an
        agent bearer token. For v1, the idempotency key travels as transport metadata
        (``Idempotency-Key`` header); reusing it with different key material fails server-side, as
        does a second preparation against the same previous key.  Only public
        JWK members are sent — a *request.public_key* carrying private
        material is rejected locally before any request.

        Returns the exact prepared-envelope bytes as UNTRUSTED input. The
        caller must parse them against the identity's verified log reference
        (``dnsid.c2sp_tlog.parse_prepared_event``), independently reproduce
        the signed bytes, and verify domain, previous key, new key, log
        context, and stream-chain fields before adding any signature.
        """
        return self._run_registry(
            self._prepare_key_rotation_steps(domain, request, idempotency_key),
        )

    async def async_prepare_key_rotation(
        self,
        domain: str,
        request: KeyRotationPreparationRequest,
        idempotency_key: str = "",
    ) -> PreparedRegistryEvent:
        """Async variant of :meth:`prepare_key_rotation` with the same validation and errors."""
        return await self._async_run_registry(
            self._prepare_key_rotation_steps(domain, request, idempotency_key),
        )

    def _prepare_key_rotation_steps(
        self,
        domain: str,
        request: KeyRotationPreparationRequest,
        idempotency_key: str,
    ) -> Generator[_RegistryCall, Any, PreparedRegistryEvent]:
        self._require_auth("prepare_key_rotation")

        from .exceptions import ArgumentError
        from .models import _PRIVATE_JWK_MEMBERS

        if self.api == "v1":
            _validate_tlog_idempotency_key(idempotency_key)
        raw_jwk = dict(request.public_key._raw)
        private_members = _PRIVATE_JWK_MEMBERS & raw_jwk.keys()
        if private_members:
            raise ArgumentError(
                f"public_key contains private JWK members: {sorted(private_members)}"
            )
        if not raw_jwk.get("kid") or not raw_jwk.get("alg"):
            raise ArgumentError("public_key must include kid and alg")

        import httpx

        from .enums import VerificationCode
        from .exceptions import VerificationError

        path = self._adapter.route("prepare_key_rotation", domain)
        try:
            response = yield _RegistryCall(
                "_http_request",
                "POST", f"{self._base_url}{path}",
                json={
                    "previous_key_id": request.previous_key_id,
                    "public_key": raw_jwk,
                },
                headers={
                    **self._auth_headers(),
                    **self._adapter.idempotency_headers(idempotency_key),
                },
                timeout=10.0,
            )
        except httpx.TransportError as exc:
            raise VerificationError(
                VerificationCode.LOG_ERROR,
                f"Registry request to {path!r} failed: {self._transport_detail(exc)}",
                transient=True,
            ) from None
        if not response.is_success:
            from .exceptions import RegistryRequestError

            raise RegistryRequestError(path, response.status_code, _registry_error_code(response))
        return PreparedRegistryEvent(entry_bytes=bytes(response.content))

    def submit_prepared_event(
        self,
        domain: str,
        entry_bytes: bytes,
        idempotency_key: str = "",
        *,
        search: SubmissionSearch | None = None,
    ) -> SubmissionResult:
        """Submit exact complete canonical entry bytes for append.

        ``POST /api/v1/agent/{domain}/tlog/events``

        The bytes are sent unchanged as application/json. v1 retries use the
        same bytes and idempotency key (1–200 UTF-8 bytes, no surrounding
        whitespace). On v2 the key is optional and any supplied value is ignored
        without validation or transmission. Managed operations still retain a
        durable operation identifier and exact signed bytes on both APIs.
        v2 reads the registration first and sends the bytes only when the server has not
        taken them. When a later entry has passed the saved bytes, v2 needs a
        ``search`` of the saved stream's verified lifecycle history. Managed
        issuance and rotation build it from their configured log binding. Without
        one, or if the bytes are absent, the result stays indeterminate. A search
        failure is retained in the result's ``cause``. Keep signing paused and leave
        recovery to the application or operator; do not prepare another event.
        No write is retried automatically.
        """
        return self._run_registry(
            self._adapter.submit_steps(self, domain, entry_bytes, idempotency_key, search),
        )

    async def async_submit_prepared_event(
        self,
        domain: str,
        entry_bytes: bytes,
        idempotency_key: str = "",
        *,
        search: SubmissionSearch | None = None,
    ) -> SubmissionResult:
        """Async variant of :meth:`submit_prepared_event` with the same validation and errors."""
        return await self._async_run_registry(
            self._adapter.submit_steps(self, domain, entry_bytes, idempotency_key, search),
        )

    def _submit_prepared_event_steps(
        self,
        domain: str,
        entry_bytes: bytes,
        idempotency_key: str,
    ) -> Generator[_RegistryCall, Any, SubmissionResult]:
        self._require_auth("submit_prepared_event")

        from .exceptions import ArgumentError

        if self.api == "v1":
            _validate_tlog_idempotency_key(idempotency_key)
        if not entry_bytes:
            raise ArgumentError("submit_prepared_event requires non-empty entry bytes")

        import httpx

        from .exceptions import VerificationError

        path = self._adapter.route("submit_prepared_event", domain)
        try:
            response = yield _RegistryCall(
                "_http_request",
                "POST", f"{self._base_url}{path}",
                content=entry_bytes,
                headers={
                    **self._auth_headers(),
                    "Content-Type": "application/json",
                    **self._adapter.idempotency_headers(idempotency_key),
                },
                timeout=10.0,
            )
        except httpx.TransportError:
            # The registry may have accepted the bytes before the connection
            # failed. Preserve an indeterminate result so callers retain and
            # retry this exact entry with this exact idempotency key.
            return self._adapter.transport_failure()
        except VerificationError as exc:
            return self._adapter.transport_failure(exc)

        return self._adapter.submission(response, entry_bytes)

    def _search_submission(
        self, search: SubmissionSearch, data: bytes,
    ) -> SubmissionResult | None:
        return search(data)

    async def _async_search_submission(
        self, search: SubmissionSearch, data: bytes,
    ) -> SubmissionResult | None:
        return await asyncio.to_thread(search, data)

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    def _post(
        self,
        path: str,
        body: dict[str, Any] | None = None,
        extra_headers: dict[str, str] | None = None,
        expected_status: int | tuple[int, ...] | None = None,
    ) -> dict[str, Any]:
        return self._run_registry(self._post_steps(path, body, extra_headers, expected_status))

    async def _async_post(
        self,
        path: str,
        body: dict[str, Any] | None = None,
        extra_headers: dict[str, str] | None = None,
        expected_status: int | tuple[int, ...] | None = None,
    ) -> dict[str, Any]:
        return await self._async_run_registry(
            self._post_steps(path, body, extra_headers, expected_status),
        )

    def _post_steps(
        self,
        path: str,
        body: dict[str, Any] | None = None,
        extra_headers: dict[str, str] | None = None,
        expected_status: int | tuple[int, ...] | None = None,
    ) -> Generator[_RegistryCall, Any, dict[str, Any]]:
        import httpx

        from .enums import VerificationCode
        from .exceptions import VerificationError

        url = f"{self._base_url}{path}"
        headers = self._auth_headers()
        if extra_headers:
            headers = {**headers, **extra_headers}
        _transport_err: Exception | None = None
        try:
            if body is not None:
                resp = (
                    yield _RegistryCall(
                        "_http_request", "POST", url, json=body, headers=headers, timeout=10.0,
                    )
                )
            else:
                resp = (
                    yield _RegistryCall(
                        "_http_request", "POST", url, headers=headers, timeout=10.0,
                    )
                )
        except httpx.TransportError as exc:
            _transport_err = VerificationError(
                VerificationCode.LOG_ERROR,
                f"Registry request to {path!r} failed: {self._transport_detail(exc)}",
                transient=True,
            )
        if _transport_err is not None:
            raise _transport_err from None
        if not resp.is_success:
            # ponytail: authenticated path sends Authorization: Bearer, and an
            # error body may echo request metadata back — never surface resp.text.
            # The registry's short error code is the one safe, useful token.
            from .exceptions import RegistryRequestError

            error = RegistryRequestError(path, resp.status_code, _registry_error_code(resp))
            if path == self._adapter.route("register_agent"):
                error.registration_response = _creation_facts(resp)
            raise error
        statuses = (expected_status,) if isinstance(expected_status, int) else expected_status
        if statuses is not None and resp.status_code not in statuses:
            status_error = VerificationError(
                VerificationCode.RECORD_INVALID,
                f"Registry request to {path!r} expected HTTP {expected_status}, "
                f"received {resp.status_code}",
            )
            status_error.status_code = resp.status_code
            status_error.error_code = _registry_error_code(resp)
            if path == self._adapter.route("register_agent"):
                status_error.registration_response = _creation_facts(resp)
            raise status_error
        from .exceptions import DNSidError

        try:
            return _parse_json(resp, f"registry response for {path!r}")
        except DNSidError as exc:
            exc.status_code = resp.status_code
            raise


# ------------------------------------------------------------------
# Module-level helpers
# ------------------------------------------------------------------


def _registry_target(
    client: Any, saved: tuple[str, str] | None = None,
) -> RegistryConfig:
    """Require an explicit target through wrappers and reject changed recovery targets."""
    from .exceptions import ArgumentError

    config = getattr(client, "registry_config", None)
    if not isinstance(config, RegistryConfig) or not config.registry_url or (
        config.api not in {"v1", "v2"}
    ):
        raise ArgumentError("registry client must report its resolved registry_config URL and API")
    if saved is not None:
        url, api = saved
        # Legacy v1 records may lack both target fields; v2 must never inherit a URL.
        if api == "":
            api = "v1"
        if api == "v1" and url == "":
            url = config.registry_url
        if (url, api) != (config.registry_url, config.api):
            raise ArgumentError("saved registry URL or API differs from the recovery client")
    return config


def _submission_search(
    client: Any, log_registry: LogRegistry | None, reference: str, domain: str,
    entity_key: JWK | None = None,
) -> SubmissionSearch | None:
    """Bind managed v2 recovery to the configured verified log, never registry answers."""
    if _registry_target(client).api == "v1":
        return None
    from ._utils import normalize_fqdn
    from .c2sp_tlog.reader import C2spTlogReader
    from .exceptions import ArgumentError

    if log_registry is None:
        raise ArgumentError("managed v2 submission requires a configured log_registry")
    domain = normalize_fqdn(domain, agent_fqdn=True)

    def search(data: bytes) -> SubmissionResult | None:
        reader = log_registry.new_reader(reference)
        if not isinstance(reader, C2spTlogReader) or (
            reader.parsed.lr != reference or reader.parsed.entry_index is not None
        ):
            raise ArgumentError("managed v2 search requires a reader bound to the saved stream")
        return reader.confirm_submission(domain, data, entity_key=entity_key)

    return search


def _require_registry_operation(client: Any, operation: str) -> None:
    from ._registry_adapters import V1Adapter, V2Adapter

    target = _registry_target(client)
    adapter = V2Adapter() if target.api == "v2" else V1Adapter()
    adapter.require_supported(operation)


def _creation_facts(resp: Any) -> dict[str, Any] | None:
    try:
        data = resp.json()
    except (ValueError, TypeError):
        return None
    if not isinstance(data, dict):
        return None
    return {
        name: data[name]
        for name in (
            "id", "agent_id", "request_id", "domain", "status",
            "publication_config", "oidc_issuer_url", "fqdn", "stream_id", "record", "state",
        )
        if name in data
    }


_ERROR_CODE_RE = re.compile(r"^[A-Za-z0-9_]{1,64}$")


def _registry_error_code(resp: Any) -> str:
    """Return the registry's ``error`` code from an error body, or ``""``.

    Only a bare identifier token is accepted, so free text can never leak
    through this path.
    """
    try:
        data = resp.json()
    except Exception:  # noqa: BLE001 — any non-JSON body means no code
        return ""
    code = data.get("error") if isinstance(data, dict) else None
    return code if isinstance(code, str) and _ERROR_CODE_RE.fullmatch(code) else ""


def _parse_json(resp: object, label: str) -> dict[str, Any]:
    _parse_err: Exception | None = None
    try:
        data = resp.json()  # type: ignore[attr-defined]
    except Exception:
        from .enums import VerificationCode
        from .exceptions import VerificationError

        _parse_err = VerificationError(
            VerificationCode.LOG_ERROR,
            f"{label}: non-JSON response",
        )
    if _parse_err is not None:
        raise _parse_err from None
    if not isinstance(data, dict):
        from .enums import VerificationCode
        from .exceptions import VerificationError

        raise VerificationError(
            VerificationCode.LOG_ERROR,
            f"{label}: expected JSON object",
        )
    return data


def _require_string(data: dict[str, Any], field: str, label: str) -> str:
    value = data.get(field)
    if not isinstance(value, str):
        from .enums import VerificationCode
        from .exceptions import VerificationError

        raise VerificationError(
            VerificationCode.RECORD_INVALID,
            f"{label}: {field!r} must be a string",
        )
    return value


def _warn_live_proof_deprecated(method: str) -> None:
    import warnings

    warnings.warn(
        f"RegistryClient.{method} is deprecated: Live registration no longer needs a "
        "nonce/proof exchange; continue from the assigned identity to ISSUANCE",
        DeprecationWarning,
        stacklevel=3,
    )


def _optional_string(data: dict[str, Any], field: str, label: str) -> str:
    return "" if data.get(field) is None else _require_string(data, field, label)


def _require_str(data: dict[str, Any], field: str, label: str) -> str:
    value = _require_string(data, field, label)
    if not value:
        from .enums import VerificationCode
        from .exceptions import VerificationError

        raise VerificationError(
            VerificationCode.RECORD_INVALID,
            f"{label}: {field!r} must be a non-empty string",
        )
    return value


def _validate_tlog_idempotency_key(key: str) -> None:
    """Enforce the product's exact tlog Idempotency-Key constraints."""
    from .exceptions import ArgumentError

    try:
        valid = (
            isinstance(key, str) and bool(key)
            and key == key.strip()
            and len(key.encode("utf-8")) <= 200
            and not any(c < "\x20" or c == "\x7f" for c in key)
        )
    except UnicodeEncodeError:
        valid = False
    if not valid:
        raise ArgumentError("idempotency_key must be 1 to 200 bytes without surrounding whitespace")


def _public_jwk_dict(key: JWK) -> dict[str, Any]:
    from .exceptions import ArgumentError
    from .models import _PRIVATE_JWK_MEMBERS

    if not isinstance(key, JWK) or not isinstance(key._raw, dict):
        raise ArgumentError("public_key_jwk must be a JWK")

    def private_fields(value: Any) -> set[str]:
        if isinstance(value, dict):
            return (set(value) & _PRIVATE_JWK_MEMBERS).union(
                *(private_fields(item) for item in value.values())
            )
        if isinstance(value, list):
            return set().union(*(private_fields(item) for item in value))
        return set()

    private_members = private_fields(key._raw)
    if private_members:
        raise ArgumentError(
            f"public_key_jwk contains private JWK members: {sorted(private_members)}"
        )
    return key.to_dict()


def _live_public_jwk_dict(key: JWK) -> dict[str, Any]:
    from cryptography.hazmat.primitives.asymmetric import ed25519

    from ._crypto import compute_thumbprint
    from ._utils import b64url_decode_strict
    from .exceptions import ArgumentError

    raw = _public_jwk_dict(key)
    try:
        if (raw.get("kty"), raw.get("crv"), raw.get("alg")) != (
            "OKP",
            "Ed25519",
            "EdDSA",
        ):
            raise ValueError
        if raw.get("use", "") not in {"", "sig"}:
            raise ValueError
        x = raw.get("x")
        kid = raw.get("kid")
        if not isinstance(x, str) or not isinstance(kid, str) or not kid:
            raise ValueError
        ed25519.Ed25519PublicKey.from_public_bytes(b64url_decode_strict(x))
        if kid != compute_thumbprint(raw):
            raise ValueError
    except (TypeError, ValueError):
        raise ArgumentError(
            "live public_key_jwk must be a valid public OKP/Ed25519 JWK "
            "with alg='EdDSA' and a matching kid"
        ) from None
    return raw


def _lifecycle_result_from_response(data: dict[str, Any]) -> LifecycleResult:
    raw_status = data.get("status") or data.get("state")
    return LifecycleResult(
        id=str(data.get("id") or ""),
        state=str(raw_status).upper() if raw_status is not None else "",
        status_note=str(data.get("status_note") or ""),
        raw=data,
    )


def _live_challenge_from_response(
    *,
    label: str,
    agent_id: str,
    challenge: str,
    challenge_message: str,
    expected_key_id: str | None = None,
    expected_domain: str | None = None,
) -> tuple[str, LiveChallengeTranscript]:
    import datetime
    import json

    from ._utils import b64url_decode_strict, normalize_fqdn
    from .enums import VerificationCode
    from .exceptions import VerificationError

    try:
        raw = json.loads(b64url_decode_strict(challenge_message).decode("utf-8"))
        if not isinstance(raw, dict):
            raise ValueError

        def text(name: str) -> str:
            value = raw.get(name)
            if not isinstance(value, str) or not value:
                raise ValueError
            return value

        protocol = text("protocol")
        org_id = text("org_id")
        transcript_agent_id = text("agent_id")
        fqdn = text("fqdn")
        key_id = text("key_id")
        nonce = text("nonce")
        expires = text("expires_at")
        if protocol != "dnsid-live-provisioning-pop/v1":
            raise ValueError
        if transcript_agent_id != agent_id or nonce != challenge:
            raise ValueError
        if expected_key_id is not None and key_id != expected_key_id:
            raise ValueError
        domain = normalize_fqdn(fqdn, agent_fqdn=True)
        if expected_domain is not None and domain != normalize_fqdn(
            expected_domain, agent_fqdn=True
        ):
            raise ValueError
        expires_at = datetime.datetime.fromisoformat(expires.replace("Z", "+00:00"))
        if expires_at.tzinfo is None:
            raise ValueError
    except Exception:
        raise VerificationError(
            VerificationCode.RECORD_INVALID,
            f"{label}: invalid challenge transcript",
        ) from None
    return domain, LiveChallengeTranscript(
        protocol=protocol,
        org_id=org_id,
        agent_id=transcript_agent_id,
        fqdn=fqdn,
        key_id=key_id,
        nonce=nonce,
        expires_at=expires_at,
    )


def _live_provisioning_from_response(
    data: dict[str, Any], public_key: JWK
) -> LiveProvisioningResponse:
    label = "registry Live provisioning response"
    request_id = _require_str(data, "request_id", label)
    agent_id = _require_str(data, "agent_id", label)
    status = _require_str(data, "status", label)
    # The nonce/proof exchange is retired: challenge members are optional
    # compatibility metadata and are never required, signed or submitted.
    challenge = _optional_string(data, "challenge", label)
    challenge_message = _optional_string(data, "challenge_message", label)
    domain = ""
    transcript = None
    if data.get("domain") not in (None, ""):
        from ._utils import normalize_fqdn
        from .exceptions import ValidationError

        wire_domain = data["domain"]
        if not isinstance(wire_domain, str):
            raise ValidationError("Live provisioning domain must be a valid agent domain")
        domain = normalize_fqdn(wire_domain, agent_fqdn=True)
    elif status == "challenge_pending" and challenge and challenge_message:
        # ponytail: older registries name the domain only in the transcript;
        # drop this fallback with the compatibility transcript (dnsid#3638).
        domain, transcript = _live_challenge_from_response(
            label=label,
            agent_id=agent_id,
            challenge=challenge,
            challenge_message=challenge_message,
            expected_key_id=public_key.thumbprint(),
        )
    return LiveProvisioningResponse(
        request_id=request_id,
        agent_id=agent_id,
        status=status,
        challenge=challenge,
        challenge_message=challenge_message,
        domain=domain,
        challenge_transcript=transcript,
        raw=data,
    )


def _live_proof_reissue_from_response(
    data: dict[str, Any], expected_domain: str, expected_key_id: str
) -> LiveProofReissueResponse:
    label = "registry Live proof reissue response"
    request_id = _require_str(data, "request_id", label)
    agent_id = _require_str(data, "agent_id", label)
    status = _require_str(data, "status", label)
    challenge = _require_str(data, "challenge", label)
    challenge_message = _require_str(data, "challenge_message", label)
    domain, transcript = _live_challenge_from_response(
        label=label,
        agent_id=agent_id,
        challenge=challenge,
        challenge_message=challenge_message,
        expected_key_id=expected_key_id,
        expected_domain=expected_domain,
    )
    return LiveProofReissueResponse(
        request_id=request_id,
        agent_id=agent_id,
        status=status,
        challenge=challenge,
        challenge_message=challenge_message,
        domain=domain,
        challenge_transcript=transcript,
        raw=data,
    )


def _submission_result_from_response(data: dict[str, Any]) -> SubmissionResult:
    from .enums import VerificationCode
    from .exceptions import VerificationError
    from .models import LogRef

    state = str(data.get("state") or "").strip().lower()
    if state not in SubmissionResult.VALID_STATES:
        raise VerificationError(
            VerificationCode.LOG_ERROR,
            f"registry submission response: unknown state {state!r}",
        )
    index_raw = data.get("index")
    index = index_raw if isinstance(index_raw, int) and not isinstance(index_raw, bool) else None
    log_ref: LogRef | None = None
    log_ref_raw = data.get("lr") or data.get("logRef") or data.get("log_ref")
    if isinstance(log_ref_raw, str) and log_ref_raw:
        try:
            log_ref = LogRef.parse(log_ref_raw)
        except Exception:
            log_ref = None
    return SubmissionResult(
        state=state,
        entry_hash=str(data.get("entryHash") or data.get("entry_hash") or ""),
        index=index,
        log_ref=log_ref,
        key_id=str(data.get("keyId") or data.get("key_id") or ""),
        error_code=str(data.get("errorCode") or data.get("error_code") or ""),
        raw=data,
    )


def _published_record_from_response(domain: str, data: dict[str, Any]) -> PublishedRecord:
    publication_status = _require_str(data, "status", "registry publication response")
    protocol_status = _protocol_status_from_response(data)

    records = data.get("records")
    if isinstance(records, list) and records:
        first = records[0]
        if isinstance(first, dict):
            return PublishedRecord(
                domain=data.get("fqdn") or domain,
                owner_name=first.get("name", ""),
                txt_record=first.get("value", ""),
                ttl=int(first.get("ttl", 300)),
                publication_status=publication_status,
                protocol_status=protocol_status,
                raw=data,
            )
    return PublishedRecord(
        domain=data.get("fqdn") or domain,
        owner_name=data.get("ownerName", ""),
        txt_record=data.get("txtRecord", ""),
        ttl=int(data.get("ttl", 300)),
        publication_status=publication_status,
        protocol_status=protocol_status,
        raw=data,
    )


def _protocol_status_from_response(data: dict[str, Any]) -> AgentStatus | None:
    """Parse an authoritative complete protocolStatus object when supplied."""
    import datetime

    from .exceptions import ValidationError

    raw = data.get("protocolStatus", data.get("protocol_status"))
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise ValidationError("registry protocolStatus must be an object")
    state = raw.get("state")
    transition = raw.get("lastTransitionAt", raw.get("last_transition_at"))
    if not isinstance(state, str) or not isinstance(transition, str):
        raise ValidationError("registry protocolStatus is incomplete")
    try:
        parsed_transition = datetime.datetime.fromisoformat(transition.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValidationError("registry protocolStatus has invalid lastTransitionAt") from exc
    result = AgentStatus(
        state=state,
        last_transition_at=parsed_transition,
        revocation_reason=str(raw.get("revocationReason", raw.get("revocation_reason", ""))),
    )
    result.validate()
    return result


def _registration_from_response(
    requested_domain: str, registry_url: str, data: dict[str, Any]
) -> AgentRegistration:
    from ._utils import normalize_fqdn
    from .exceptions import ValidationError

    domain_value = data.get("domain") or data.get("fqdn") or requested_domain
    if not isinstance(domain_value, str) or not domain_value:
        raise ValidationError("registry registration is missing domain")
    domain_value = normalize_fqdn(domain_value, agent_fqdn=True)
    if domain_value != normalize_fqdn(requested_domain, agent_fqdn=True):
        raise ValidationError("registry registration names a different domain")
    managed = data.get("managed")
    if managed == "dnsid":
        authority = "registry"
    elif managed == "self":
        authority = "client"
    else:
        raise ValidationError("registry registration has unknown publication authority")
    raw_status = data.get("serverStatus", data.get("registryStatus", data.get("status")))
    if not isinstance(raw_status, str) or not raw_status:
        raise ValidationError("registry registration is missing registry status")
    raw_dns_published = data.get("dns_published", data.get("dnsPublished"))
    dns_published = raw_dns_published if isinstance(raw_dns_published, bool) else None
    publication_config = _publication_config_from_response(data)
    if publication_config is not None:
        _validate_publication_config(publication_config, domain_value)
    raw_id = data.get("id")
    return AgentRegistration(
        domain=domain_value,
        publication_authority=authority,
        registry_status=raw_status,
        registry_url=registry_url,
        registry_api="v1",
        dns_published=dns_published,
        protocol_status=_protocol_status_from_response(data),
        publication_config=publication_config,
        oidc_issuer_url=(
            _require_string(data, "oidc_issuer_url", "registry registration response")
            if "oidc_issuer_url" in data
            else ""
        ),
        id=raw_id if isinstance(raw_id, str) else "",
        raw=data,
    )


def _validate_publication_config(config: PublicationConfig, domain: str) -> None:
    from ._utils import is_valid_tag_value
    from .exceptions import ValidationError
    from .models import DnsIdTxtRecord, publish_allowed_version

    if not publish_allowed_version(config.publish_profile):
        raise ValidationError("registry returned unsupported publish_profile")
    values = vars(config).values()
    if any(not is_valid_tag_value(value) for value in values):
        raise ValidationError("registry publication_config contains invalid record values")
    DnsIdTxtRecord(
        v=config.publish_profile,
        gi=config.governance_id,
        ku=config.ku_url,
        ek=config.ek_url,
        lr=config.log_ref,
        su=config.status_url,
        cu=config.capabilities_url,
        ka=config.max_key_age,
        identity_fqdn=domain,
    ).validate()


def _publication_config_from_response(data: dict[str, Any]) -> PublicationConfig | None:
    raw = data.get("publication_config", data.get("publicationConfig"))
    if raw is None:
        return None
    if not isinstance(raw, dict):
        from .exceptions import ValidationError

        raise ValidationError("registry publication_config must be an object")

    from .exceptions import ValidationError

    def required_field(name: str) -> str:
        value = raw.get(name)
        if not isinstance(value, str) or not value:
            raise ValidationError(f"registry publication_config is missing {name}")
        return value

    def optional_field(name: str) -> str:
        value = raw.get(name, "")
        if not isinstance(value, str):
            raise ValidationError(f"registry publication_config field {name} must be a string")
        return value

    return PublicationConfig(
        publish_profile=required_field("publish_profile"),
        governance_id=required_field("governance_id"),
        ku_url=required_field("ku_url"),
        ek_url=required_field("ek_url"),
        log_ref=required_field("log_ref"),
        status_url=required_field("status_url"),
        capabilities_url=optional_field("capabilities_url"),
        max_key_age=optional_field("max_key_age"),
    )
