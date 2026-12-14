"""Safe convenience setup for ordinary c2sp-tlog verification."""

from __future__ import annotations

from dataclasses import dataclass, replace
from urllib.parse import urlsplit

from ..exceptions import ArgumentError
from ..models import TransportConfig
from ..registry import LogRegistry
from .checkpoint_store import CheckpointStore, InMemoryCheckpointStore
from .errors import C2spTlogError, C2spTlogParseError, C2spTlogVerificationError
from .lr import checkpoint_origin, parse_c2sp_tlog_lr
from .policy import normalized_origin_policy, parse_c2sp_policy_file
from .reader import (
    C2spMigrationVerificationLimits,
    C2spTlogReader,
    C2spTlogReaderOptions,
)
from .resource_fetcher import (
    C2spBoundedResourceFetcher,
    SafeC2spResourceFetcher,
    fetch_bounded_bytes,
    validate_resource_fetcher_capabilities,
)
from .signed_note import SignedNoteKey
from .stream_source import _DEFAULT_MAX_ENTRY_BUNDLE_BYTES, C2spScanLimits
from .trust_profile import (
    C2spTlogTrustProfile,
    validate_c2sp_bundle_verifier_keys,
    validate_c2sp_tlog_trust_profile,
)

_DEFAULT_MAX_POLICY_BYTES = 1_048_576
_DEFAULT_MAX_BUNDLE_LIFETIME_MS = 300_000
_DEFAULT_MAX_STREAM_BUNDLE_BYTES = 8 * 1024 * 1024
_DEFAULT_MAX_STREAM_BUNDLE_EVENTS = 10_000


@dataclass
class C2spTlogVerificationOptions:
    """Configure :func:`create_c2sp_tlog_verification_registry`.

    Choose :attr:`discovery`, :attr:`trust_profiles` (or a single :attr:`trust_profile`),
    :attr:`policy_document`, or :attr:`policy_url`. A policy URL is independently trusted caller
    configuration and is never inferred from an identity record or log prefix.

    ``resource_fetcher`` is shared by policy and standard C2SP reads. Custom
    fetchers must implement the bounded-fetch and explicit security-capability
    contract. ``transport_config`` instead applies a custom DNS server and CA
    bundle to the built-in fetcher; pass the same ``DnsidConfig.transport``
    given to the IdentityManager when verifying against a private registry
    such as ``dnsid local``. It is mutually exclusive with ``resource_fetcher``.
    The built-in fetcher requires HTTPS and HTTP 200, rejects redirects and
    unsafe destinations, pins connections to validated DNS results, bounds
    decoded bytes during reads, and uses finite deadlines.

    Discovery trusts the authenticated record's HTTPS log for the current policy
    and bundle keys. It requires a positive bundle lifetime. Pinned profiles
    never use discovery. A profile with keys or direct bundle keys enables verified
    per-domain stream bundles. Unavailable endpoints fall back to the bounded
    complete scanner. Growing checkpoints use candidate-authenticated hash tiles,
    never a consistency-related scan fallback.
    ``require_stream_bundle`` disables availability fallback, not tile reads. A positive
    ``max_bundle_lifetime_ms`` is required whenever bundle keys are configured;
    bundle byte and event limits retain finite defaults.

    ``migration_limits`` has finite defaults for recursive depth, cumulative
    history events, and cumulative response bytes. Predecessor references are
    dispatched through the returned registry; additional registered methods
    must implement the method-neutral verified-cutoff contract.
    ``checkpoint_freshness_ms``
    intentionally has no default. Non-revocation therefore fails closed unless
    the application chooses a positive maximum age. The default checkpoint
    store is process-lifetime only; inject durable storage when rollback
    protection must survive restarts.
    """

    policy_document: bytes | None = None
    policy_url: str | None = None
    trust_profile: C2spTlogTrustProfile | None = None
    bundle_verifier_keys: list[SignedNoteKey] | None = None
    resource_fetcher: C2spBoundedResourceFetcher | None = None
    transport_config: TransportConfig | None = None
    scan_limits: C2spScanLimits | None = None
    migration_limits: C2spMigrationVerificationLimits | None = None
    trusted_checkpoint_store: CheckpointStore | None = None
    max_policy_bytes: int = _DEFAULT_MAX_POLICY_BYTES
    checkpoint_freshness_ms: int | None = None
    max_clock_skew_ms: int = 0
    max_bundle_lifetime_ms: int | None = None
    max_stream_bundle_bytes: int = _DEFAULT_MAX_STREAM_BUNDLE_BYTES
    max_stream_bundle_events: int = _DEFAULT_MAX_STREAM_BUNDLE_EVENTS
    require_stream_bundle: bool = False
    trust_profiles: list[C2spTlogTrustProfile] | None = None
    discovery: bool | None = None


def create_c2sp_tlog_verification_registry(
    options: C2spTlogVerificationOptions,
) -> LogRegistry:
    """Create a ready-to-inject registry for standard c2sp-tlog verification."""
    if not isinstance(options, C2spTlogVerificationOptions):
        raise ArgumentError("options must be C2spTlogVerificationOptions")
    has_profile = options.trust_profile is not None
    has_document = options.policy_document is not None
    has_url = options.policy_url is not None
    catalog = options.trust_profiles is not None
    discovery = options.discovery is not None
    if discovery and options.discovery is not True:
        raise ArgumentError("discovery must be true when present")
    if sum((has_profile, has_document, has_url, catalog, discovery)) != 1:
        raise ArgumentError(
            "exactly one c2sp-tlog discovery, trust profile, policy_document, "
            "or policy_url is required"
        )
    if options.trust_profile is not None:
        try:
            validate_c2sp_tlog_trust_profile(options.trust_profile)
        except C2spTlogError as exc:
            raise ArgumentError(f"invalid c2sp-tlog trust profile: {exc}") from exc
    if (has_profile or catalog or discovery) and options.bundle_verifier_keys is not None:
        raise ArgumentError(
            "profile or discovery trust is mutually exclusive with direct bundle_verifier_keys"
        )
    if options.bundle_verifier_keys is not None:
        _validate_direct_bundle_verifier_keys(options.bundle_verifier_keys)
    bundle_keys = (
        options.trust_profile.bundle_verifier_keys
        if options.trust_profile is not None
        else options.bundle_verifier_keys or []
    )
    has_bundle_trust = bool(bundle_keys)
    _positive_integer(options.max_policy_bytes, "max_policy_bytes")
    if options.max_bundle_lifetime_ms is not None:
        _positive_integer(options.max_bundle_lifetime_ms, "max_bundle_lifetime_ms")
    if (has_bundle_trust or discovery) and options.max_bundle_lifetime_ms is None:
        raise ArgumentError(
            "c2sp-tlog bundle verifier keys require max_bundle_lifetime_ms"
        )
    _positive_integer(options.max_stream_bundle_bytes, "max_stream_bundle_bytes")
    _positive_integer(options.max_stream_bundle_events, "max_stream_bundle_events")
    if type(options.require_stream_bundle) is not bool:
        raise ArgumentError("c2sp-tlog require_stream_bundle must be a boolean")
    if options.require_stream_bundle and not (has_bundle_trust or discovery or catalog):
        raise ArgumentError(
            "c2sp-tlog require_stream_bundle requires bundle verifier keys"
        )
    _non_negative_integer(options.max_clock_skew_ms, "max_clock_skew_ms")
    if options.checkpoint_freshness_ms is not None:
        _positive_integer(options.checkpoint_freshness_ms, "checkpoint_freshness_ms")
    if options.scan_limits is not None and not isinstance(options.scan_limits, C2spScanLimits):
        raise ArgumentError("c2sp-tlog scan_limits must be C2spScanLimits")
    if (options.scan_limits is not None
            and options.scan_limits.max_entry_bundle_bytes > _DEFAULT_MAX_ENTRY_BUNDLE_BYTES):
        raise ArgumentError("max_entry_bundle_bytes exceeds 16,777,472 bytes")
    if options.migration_limits is not None and not isinstance(
        options.migration_limits, C2spMigrationVerificationLimits
    ):
        raise ArgumentError(
            "c2sp-tlog migration_limits must be C2spMigrationVerificationLimits"
        )

    if options.resource_fetcher is not None and options.transport_config is not None:
        raise ArgumentError(
            "c2sp-tlog transport_config is mutually exclusive with resource_fetcher"
        )
    fetcher: C2spBoundedResourceFetcher = (
        options.resource_fetcher
        if options.resource_fetcher is not None
        else SafeC2spResourceFetcher(transport_config=options.transport_config)
    )
    # The registry can later construct a public reader even when the policy was
    # supplied as bytes, so reject an insufficient custom fetcher at creation.
    validate_resource_fetcher_capabilities(fetcher)

    checkpoint_store = options.trusted_checkpoint_store
    if checkpoint_store is None:
        checkpoint_store = InMemoryCheckpointStore()
    registry = LogRegistry()
    if options.resource_fetcher is None and isinstance(fetcher, SafeC2spResourceFetcher):
        registry._owned_resources.append(fetcher)
    if catalog or discovery:
        shared = replace(options, resource_fetcher=fetcher, transport_config=None,
                         trusted_checkpoint_store=checkpoint_store, trust_profiles=None,
                         discovery=None)
        try:
            if discovery:
                from ._discovery import register_discovery

                register_discovery(registry, shared, fetcher, checkpoint_store)
            else:
                entries: dict[tuple[str, str], LogRegistry] = {}
                _add_profiles(entries, options.trust_profiles, shared)
                _register_catalog(registry, entries)
        except BaseException:
            registry.close()
            raise
        return registry

    if options.trust_profile is not None:
        document = options.trust_profile.policy_document
    elif options.policy_url is not None:
        _validate_policy_url(options.policy_url)
        document = fetch_bounded_bytes(fetcher, options.policy_url, options.max_policy_bytes)
    else:
        if not isinstance(options.policy_document, bytes):
            raise ArgumentError("c2sp-tlog policy_document must be bytes")
        document = options.policy_document

    try:
        policy_text = document.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise C2spTlogVerificationError("c2sp-tlog policy document must be UTF-8") from exc
    policy = parse_c2sp_policy_file(policy_text)
    if options.bundle_verifier_keys:
        checkpoint_keys = []
        for origin in policy.origins:
            origin_policy = normalized_origin_policy(policy, origin)
            checkpoint_keys.extend(origin_policy.log_keys)
            checkpoint_keys.extend(
                key for key in policy.origins[origin].witness_keys if isinstance(key, SignedNoteKey)
            )
        _validate_direct_bundle_verifier_keys(bundle_keys, checkpoint_keys)
    max_bundle_lifetime_ms = (
        options.max_bundle_lifetime_ms or _DEFAULT_MAX_BUNDLE_LIFETIME_MS
    )
    reader_options = C2spTlogReaderOptions(
        policy=policy,
        transport=fetcher,
        scan_limits=options.scan_limits,
        migration_limits=(
            options.migration_limits or C2spMigrationVerificationLimits()
        ),
        checkpoint_store=checkpoint_store,
        checkpoint_freshness_ms=options.checkpoint_freshness_ms,
        max_clock_skew_ms=options.max_clock_skew_ms,
        bundle_policy_document=document if has_bundle_trust else None,
        bundle_keys=list(bundle_keys),
        bundle_checkpoint_freshness_ms=(
            options.checkpoint_freshness_ms or max_bundle_lifetime_ms
        ),
        max_bundle_lifetime_ms=max_bundle_lifetime_ms,
        max_bundle_bytes=options.max_stream_bundle_bytes,
        max_bundle_events=options.max_stream_bundle_events,
        require_stream_bundle=options.require_stream_bundle,
    )
    trusted_scope = options.trust_profile.scope if options.trust_profile else None
    trusted_log_prefix = options.trust_profile.log_prefix if options.trust_profile else None

    def reader(lr: str) -> C2spTlogReader:
        if trusted_scope is not None:
            reference = parse_c2sp_tlog_lr(lr)
            if reference.scope != trusted_scope or reference.log_prefix != trusted_log_prefix:
                raise C2spTlogVerificationError(
                    "c2sp-tlog reference is not accepted by the trust profile"
                )
        return C2spTlogReader(lr, reader_options)

    registry.register("c2sp-tlog", reader)
    reader_options.migration_reader_factory = registry.new_reader
    return registry


def _add_profiles(
    entries: dict[tuple[str, str], LogRegistry],
    profiles: list[C2spTlogTrustProfile] | None,
    options: C2spTlogVerificationOptions,
) -> None:
    if not isinstance(profiles, list) or not profiles:
        raise ArgumentError("trust profiles must be a nonempty list")
    origins = {checkpoint_origin(prefix) for _, prefix in entries}
    for profile in profiles:
        if not isinstance(profile, C2spTlogTrustProfile):
            raise ArgumentError("invalid trust profile")
        child = create_c2sp_tlog_verification_registry(replace(options, trust_profile=profile))
        origin = checkpoint_origin(profile.log_prefix)
        if origin in origins:
            raise ArgumentError("duplicate trust selector or checkpoint origin")
        origins.add(origin)
        entries[profile.scope, profile.log_prefix] = child


def _register_catalog(
    registry: LogRegistry, entries: dict[tuple[str, str], LogRegistry], *, managed: bool = False,
) -> None:
    def reader(lr: str) -> C2spTlogReader:
        reference = parse_c2sp_tlog_lr(lr)
        selected = entries.get((reference.scope, reference.log_prefix))
        if selected is None:
            if managed:
                raise C2spTlogParseError("unknown DNSid managed trust selector")
            raise C2spTlogVerificationError("reference is not accepted by any trust profile")
        bound = selected.new_reader(lr)
        if not isinstance(bound, C2spTlogReader):
            raise C2spTlogVerificationError("incompatible catalog reader")
        bound._options.migration_reader_factory = registry.new_reader
        return bound

    registry.register("c2sp-tlog", reader)


def _validate_direct_bundle_verifier_keys(
    keys: list[SignedNoteKey], checkpoint_keys: list[SignedNoteKey] | None = None
) -> None:
    try:
        validate_c2sp_bundle_verifier_keys(keys, checkpoint_keys)
    except C2spTlogParseError as exc:
        raise ArgumentError(f"invalid c2sp-tlog bundle_verifier_keys: {exc}") from exc


def _validate_policy_url(url: str) -> None:
    try:
        parsed = urlsplit(url)
        parsed.port
    except (TypeError, ValueError) as exc:
        raise ArgumentError("c2sp-tlog policy_url must be a valid HTTPS URL") from exc
    if (
        parsed.scheme != "https"
        or parsed.hostname is None
        or parsed.username is not None
        or parsed.password is not None
        or parsed.fragment
    ):
        raise ArgumentError(
            "c2sp-tlog policy_url must be an absolute HTTPS URL without userinfo or fragment"
        )


def _positive_integer(value: object, name: str) -> int:
    if type(value) is not int or value < 1:
        raise ArgumentError(f"c2sp-tlog {name} must be a positive integer")
    return value


def _non_negative_integer(value: object, name: str) -> int:
    if type(value) is not int or value < 0:
        raise ArgumentError(f"c2sp-tlog {name} must be a non-negative integer")
    return value


__all__ = [
    "C2spTlogVerificationOptions",
    "create_c2sp_tlog_verification_registry",
]
