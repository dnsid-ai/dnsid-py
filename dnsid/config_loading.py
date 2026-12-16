"""Configuration loading: environment variables, deployment files, DNSid CLI directories.

Loaders parse; constructors default. Each loader returns a :class:`LoadedConfig`
holding only the fields present in its source: empty or whitespace-only values
are absent, nothing is defaulted or derived, and no second source is consulted.
:func:`merge_loaded_config` combines partial results field-wise (later wins; lists replace;
``log_trust`` and operational ``key_source`` are atomic).
:func:`construct_identity_manager` fills the dependencies the caller
did not supply from ``log_trust`` and ``key_source``, then calls the ordinary
:class:`~dnsid.IdentityManager` constructor, which applies every default and
validation.

Presence is "differs from the dataclass default". In :func:`merge_loaded_config`,
an overlay cannot clear a loaded value using defaults: ``""`` for all identity
strings, ``transport.dns_server``, ``transport.ca_bundle_path``, and
``registry.registry_url``; zero ``verification.status_check_interval``; empty
``transport.private_address_hosts``; or ``None`` for ``key_source`` paths and
``verification.dnssec_mode``. To clear one, set it on the merged config before
calling :func:`construct_identity_manager`. ``dnssec_mode=AUTO`` explicitly
replaces another mode; ``trusted_entities=[]`` is present and denies all.
"""

from __future__ import annotations

import datetime
import json
import math
import os
import re
from collections.abc import Mapping
from dataclasses import MISSING, dataclass, field, fields, is_dataclass, replace
from pathlib import Path
from typing import TYPE_CHECKING, Any, TypeVar

from .enums import DNSSECMode
from .exceptions import ArgumentError
from .models import (
    DnsidConfig,
    IdentityConfig,
    RegistryConfig,
    TransportConfig,
    TrustedEntity,
    VerificationConfig,
)

if TYPE_CHECKING:
    from .aws_kms_key_provider import AwsKmsKeyState
    from .c2sp_tlog import C2spTlogTrustProfile
    from .interfaces import KeyProvider
    from .manager import IdentityManager, IdentityManagerDependencies
    from .registry import LogRegistry
    from .registry_client import RegistryClient


@dataclass
class LogTrust:
    """Lifecycle-log trust used to build ``deps.log_registry`` when the caller supplies none.

    Choose one variant, or combine managed trust with additional profiles. Under
    :func:`merge_loaded_config` the section is replaced as a whole when the overlay sets any
    variant.
    """

    managed: bool | None = None
    """``True`` selects the embedded DNSid-managed trust catalog."""
    profiles: list[C2spTlogTrustProfile] | None = None
    """Exact log trust profiles, optionally added to the managed catalog."""
    policy_document: bytes | None = None
    """Independently trusted C2SP ``tlog-policy`` bytes."""
    policy_url: str | None = None
    """Independently trusted C2SP ``tlog-policy`` HTTPS URL."""
    discovery: bool | None = None
    """Trust the profile served by the authenticated record's HTTPS log."""


@dataclass
class KeySource:
    """Select an operational provider using non-secret deployment settings.

    CLI/key-store selections cannot combine with cloud providers or ``key_ref``.
    ``cli_directory``
    wins over ``key_store_path``; ``entity_key_path`` is independent.
    """

    cli_directory: str | None = None
    """DNSid CLI identity directory holding ``private.jwk`` or ``<domain>/private.jwk``."""
    entity_key_path: str | None = None
    """Accountable-entity private JWK file."""
    key_store_path: str | None = None
    """:meth:`LocalKeyProvider.load` key-store file; used only without ``cli_directory``."""

    provider: str | None = None
    """Known provider name: file, aws-kms, google-kms, or azure-key-vault."""
    key_ref: str | None = None
    """Stable existing operational key reference."""
    settings: dict[str, Any] | None = None
    """Non-secret provider settings; authentication uses ambient credentials."""


@dataclass
class FoundryConfig:
    """Optional Known Foundry account expectations; not identity selectors or trust.

    The Foundry workflow is excluded from published packages until server
    acceptance passes. These expectations have no effect in released versions
    until that gate clears.
    """

    organization_id: str | None = None
    governance_id: str | None = None


@dataclass
class LoadedConfig:
    """Partial configuration from one source, or the merge of several.

    Sections are always present as values; a field equal to its default is absent.
    """

    dnsid: DnsidConfig = field(default_factory=DnsidConfig)
    log_trust: LogTrust = field(default_factory=LogTrust)
    registry: RegistryConfig = field(default_factory=RegistryConfig)
    key_source: KeySource = field(default_factory=KeySource)
    foundry: FoundryConfig = field(default_factory=FoundryConfig)


# ---------------------------------------------------------------------------
# Environment
# ---------------------------------------------------------------------------

_IDENTITY_VARIABLES = {
    "DNSID_DOMAIN": "domain",
    "DNSID_GOVERNANCE_ID": "governance_id",
    "DNSID_STATUS_URL": "status_url",
    "DNSID_LOG_REF": "log_ref",
    "DNSID_EK_URL": "ek_url",
    "DNSID_KU_URL": "ku_url",
    "DNSID_PUBLISH_PROFILE": "publish_profile",
    "DNSID_CAPABILITIES_URL": "capabilities_url",
}


def _parse_profile(data: bytes) -> C2spTlogTrustProfile:
    from .c2sp_tlog import C2spTlogError, parse_c2sp_tlog_trust_profile

    try:
        return parse_c2sp_tlog_trust_profile(data)
    except C2spTlogError as exc:
        raise ArgumentError(f"invalid log trust profile: {exc}") from exc


def load_environment(env: Mapping[str, str] | None = None) -> LoadedConfig:
    """Read the ``DNSID_*`` environment schema into a :class:`LoadedConfig`.

    Values are trimmed; unset, empty, or whitespace-only variables are absent.
    Unknown ``DNSID_*`` variables (deployment tooling such as ``DNSID_PUBLIC_URL``)
    are ignored. ``DNSID_LOG_POLICY_FILE`` is read as bytes and
    ``DNSID_LOG_TRUST_PROFILE_FILE`` is read and parsed here. The secret
    ``DNSID_API_KEY`` is read only by :func:`registry_client_from_environment`.

    Args:
        env: Environment mapping. Defaults to ``os.environ``.

    Raises:
        ArgumentError: ``DNSID_DNSSEC_MODE`` is not ``auto``, ``validated``, or ``required``.
    """
    source = os.environ if env is None else env

    def get(name: str) -> str | None:
        return (source.get(name) or "").strip() or None

    identity_fields = {f: v for var, f in _IDENTITY_VARIABLES.items() if (v := get(var))}
    mode = get("DNSID_DNSSEC_MODE")
    try:
        dnssec_mode = DNSSECMode(mode) if mode else None
    except ValueError:
        raise ArgumentError(
            f"invalid DNSID_DNSSEC_MODE {mode!r}; expected one of: "
            + ", ".join(m.value for m in DNSSECMode)
        ) from None
    hosts = [h.strip() for h in (get("DNSID_PRIVATE_HOSTS") or "").split(",") if h.strip()]

    policy_file = get("DNSID_LOG_POLICY_FILE")
    profile_file = get("DNSID_LOG_TRUST_PROFILE_FILE")
    profiles = [_parse_profile(Path(profile_file).read_bytes())] if profile_file else None

    return LoadedConfig(
        dnsid=DnsidConfig(
            identity=IdentityConfig(**identity_fields) if identity_fields else None,
            verification=VerificationConfig(dnssec_mode=dnssec_mode),
            transport=TransportConfig(
                dns_server=get("DNSID_DNS_SERVER") or "",
                ca_bundle_path=get("DNSID_CA_BUNDLE") or "",
                private_address_hosts=frozenset(hosts),
            ),
        ),
        log_trust=LogTrust(
            profiles=profiles,
            policy_document=Path(policy_file).read_bytes() if policy_file else None,
            policy_url=get("DNSID_LOG_POLICY_URL"),
        ),
        registry=RegistryConfig(
            registry_url=get("DNSID_REGISTRY_URL") or "", api=get("DNSID_REGISTRY_API") or "",
        ),
        key_source=KeySource(
            cli_directory=get("DNSID_CONFIG_DIR"), key_store_path=get("DNSID_KEY_STORE")
        ),
    )


# ---------------------------------------------------------------------------
# Deployment file
# ---------------------------------------------------------------------------


def load_file(path: Path | str) -> LoadedConfig:
    """Read camelCase deployment sections, including non-secret ``keySource`` settings.

    Registry credentials and private keys are never part of loaded configuration.
    Unknown members, mistyped values, and duplicate members are rejected with
    ArgumentError; ``dnsid``
    contents are otherwise validated by the IdentityManager constructor.
    """
    source = str(path)
    return load_document(_json_object(Path(path).read_bytes(), source), source)


def load_document(document: object, source: str = "deployment") -> LoadedConfig:
    """Validate a decoded JSON object using the same rules as ``load_file``.

    The source label is only used in diagnostics. Check for duplicate members
    when decoding the JSON, before building the dictionary.
    """
    root = _object(document, source)
    _reject_unknown(root, source, ("dnsid", "logTrust", "registry", "keySource", "foundry"))
    loaded = LoadedConfig()

    if "dnsid" in root:
        loaded.dnsid = _dnsid_from_json(_object(root["dnsid"], f"{source}: dnsid"), source)

    if "logTrust" in root:
        trust = _object(root["logTrust"], f"{source}: logTrust")
        _reject_unknown(trust, f"{source}: logTrust",
                        ("managed", "profiles", "discovery", "policyUrl"))
        documents = _typed(trust, "profiles", list, f"{source}: logTrust")
        if documents == []:
            raise ArgumentError("logTrust.profiles must be nonempty")
        loaded.log_trust = LogTrust(
            managed=_typed(trust, "managed", bool, f"{source}: logTrust"),
            discovery=_typed(trust, "discovery", bool, f"{source}: logTrust"),
            profiles=[_parse_profile(json.dumps(doc).encode()) for doc in documents]
            if documents else None,
            policy_url=_typed(trust, "policyUrl", str, f"{source}: logTrust"),
        )
        if not _has_trust(loaded.log_trust):
            raise ArgumentError(
                f"{source}: logTrust requires one of discovery, managed, profiles, policyUrl"
            )

    if "registry" in root:
        registry = _object(root["registry"], f"{source}: registry")
        _reject_unknown(registry, f"{source}: registry", ("registryUrl", "api"))
        loaded.registry = RegistryConfig(
            registry_url=_typed(registry, "registryUrl", str, f"{source}: registry") or "",
            api=_typed(registry, "api", str, f"{source}: registry") or "",
        )
    if "foundry" in root:
        raw = _object(root["foundry"], f"{source}: foundry")
        _reject_unknown(raw, f"{source}: foundry", ("organizationId", "governanceId"))
        loaded.foundry = FoundryConfig(
            organization_id=_present_string(raw, "organizationId", source),
            governance_id=_present_string(raw, "governanceId", source),
        )
    if "keySource" in root:
        raw = _object(root["keySource"], f"{source}: keySource")
        _reject_unknown(
            raw,
            source,
            (
                "provider",
                "keyRef",
                "settings",
                "cliDirectory",
                "entityKeyPath",
                "keyStorePath",
            ),
        )
        loaded.key_source = KeySource(
            **_snake_keys(
                {
                    name: (_typed(raw, name, str, source) or "").strip() or None
                    for name in (
                        "provider",
                        "keyRef",
                        "cliDirectory",
                        "entityKeyPath",
                        "keyStorePath",
                    )
                }
            ),
            settings=_object(raw["settings"], source) if "settings" in raw else None,
        )
    return loaded


def _dnsid_from_json(raw: dict[str, Any], source: str) -> DnsidConfig:
    """Type-check file members; leave semantic validation to the constructor."""
    data = _snake_keys(raw)
    identity = data.pop("identity", None)
    verification = data.pop("verification", None)
    transport = data.pop("transport", None)
    config = DnsidConfig(**data)  # rejects unknown sections
    if "identity" in raw:
        identity = _object(identity, f"{source}: dnsid.identity")
        for f in fields(IdentityConfig):
            _typed(identity, f.name, str, f"{source}: dnsid.identity")
        config.identity = IdentityConfig(**identity)
    if "verification" in raw:
        v = _object(verification, f"{source}: dnsid.verification")
        if "dnssec_mode" in v:
            try:
                v["dnssec_mode"] = DNSSECMode(v["dnssec_mode"])
            except ValueError:
                raise ArgumentError(
                    f"{source}: dnsid.verification.dnssecMode {v['dnssec_mode']!r} is invalid"
                ) from None
        if "status_check_interval" in v:
            seconds = v["status_check_interval"]
            if (
                isinstance(seconds, bool)
                or not isinstance(seconds, int | float)
                or (isinstance(seconds, float) and not math.isfinite(seconds))
            ):
                raise ArgumentError(
                    f"{source}: dnsid.verification.statusCheckInterval must be a number"
                )
            try:
                v["status_check_interval"] = datetime.timedelta(seconds=seconds)
            except OverflowError as exc:
                raise ArgumentError(
                    f"{source}: dnsid.verification.statusCheckInterval is out of range"
                ) from exc
        if "trusted_entities" in v:
            entities = v["trusted_entities"]
            if not isinstance(entities, list):
                raise ArgumentError(f"{source}: dnsid.verification.trustedEntities must be a list")
            parsed = []
            for entity in entities:
                entry = _object(entity, f"{source}: dnsid.verification.trustedEntities")
                _typed(entry, "governance_id", str, f"{source}: dnsid.verification.trustedEntities")
                if "entity_key_thumbprints" in entry:
                    pins = entry["entity_key_thumbprints"]
                    if not isinstance(pins, list) or any(type(pin) is not str for pin in pins):
                        raise ArgumentError(
                            f"{source}: dnsid.verification.entityKeyThumbprints "
                            "must be a list of strings"
                        )
                parsed.append(TrustedEntity(**entry))
            v["trusted_entities"] = parsed
        config.verification = VerificationConfig(**v)
    if "transport" in raw:
        t = _object(transport, f"{source}: dnsid.transport")
        for name in ("dns_server", "ca_bundle_path"):
            _typed(t, name, str, f"{source}: dnsid.transport")
        if "private_address_hosts" in t:
            hosts = t["private_address_hosts"]
            if not isinstance(hosts, list) or not all(isinstance(h, str) for h in hosts):
                raise ArgumentError(
                    f"{source}: dnsid.transport.privateAddressHosts must be a list of strings"
                )
            t["private_address_hosts"] = frozenset(hosts)
        config.transport = TransportConfig(**t)
    return config


# ---------------------------------------------------------------------------
# DNSid CLI directory
# ---------------------------------------------------------------------------

_CLI_IDENTITY_FIELDS = (
    "domain",
    "governance_id",
    "status_url",
    "log_ref",
    "ek_url",
    "ku_url",
    "capabilities_url",
    "publish_profile",
    "max_key_age",
)


def load_cli_directory(directory: Path | str | None = None) -> LoadedConfig:
    """Read ``<directory>/config.json`` written by the DNSid CLI.

    *directory* defaults to ``~/.dnsid``; ``DNSID_CONFIG_DIR`` is not consulted
    here (:func:`load_environment` carries it as ``key_source.cli_directory``).
    Persisted snake_case publication fields map into ``dnsid.identity`` exactly
    as written: ``status_url`` is never derived from ``server_url`` and no log
    reference is substituted. The directory becomes ``key_source.cli_directory``
    and a relative ``entity_key_path`` resolves against the directory of the
    ``config.json`` that carries it.

    The CLI treats a root ``config.json`` as the current-identity pointer: when
    it names a ``domain`` and ``<directory>/<domain>/config.json`` exists, that
    per-identity file is read instead. A leaf identity directory (no such
    subdirectory) is read as-is.

    Raises:
        FileNotFoundError: ``config.json`` does not exist.
        ArgumentError: ``config.json`` is not a JSON object or a field is not a string.
    """
    base = Path(directory) if directory is not None else Path.home() / ".dnsid"
    config_path = base / "config.json"
    try:
        raw = _json_object(config_path.read_bytes(), str(config_path))
    except FileNotFoundError:
        raise FileNotFoundError(
            f"DNSid CLI config not found: {config_path}; "
            "run the DNSid CLI to register your domain first"
        ) from None
    pointer = raw.get("domain")
    if isinstance(pointer, str) and pointer:
        from ._utils import normalize_fqdn

        identity_path = base / normalize_fqdn(pointer, agent_fqdn=True) / "config.json"
        if identity_path.is_file():
            config_path = identity_path
            raw = _json_object(config_path.read_bytes(), str(config_path))

    def get(key: str) -> str | None:
        return (_typed(raw, key, str, str(config_path)) or "").strip() or None

    identity_fields = {f: v for f in _CLI_IDENTITY_FIELDS if (v := get(f))}
    entity_key_path = get("entity_key_path")
    if entity_key_path is not None:
        entity_key_path = str(config_path.parent / Path(entity_key_path).expanduser())
    return LoadedConfig(
        dnsid=DnsidConfig(identity=IdentityConfig(**identity_fields) if identity_fields else None),
        key_source=KeySource(cli_directory=str(base), entity_key_path=entity_key_path),
    )


# ---------------------------------------------------------------------------
# Merge
# ---------------------------------------------------------------------------

_T = TypeVar("_T")


def merge_loaded_config(base: LoadedConfig, overlay: LoadedConfig) -> LoadedConfig:
    """Apply *overlay* onto *base* field-wise; a present overlay field wins.

    Presence, not truthiness: ``trusted_entities=[]`` replaces a loaded list.
    Lists replace, never concatenate. ``log_trust`` is replaced as a whole when
    the overlay sets any variant. Operational ``key_source`` fields replace as
    a group; ``entity_key_path`` merges independently. See the module docstring
    for the default values that cannot express presence.
    """
    source = overlay.key_source
    operational_source = source if any(
        getattr(source, f.name) is not None
        for f in fields(source) if f.name != "entity_key_path"
    ) else base.key_source
    return LoadedConfig(
        dnsid=_merge_fields(base.dnsid, overlay.dnsid),
        log_trust=replace(overlay.log_trust if _has_trust(overlay.log_trust) else base.log_trust),
        registry=_merge_fields(base.registry, overlay.registry),
        foundry=_merge_fields(base.foundry, overlay.foundry),
        key_source=replace(
            operational_source,
            entity_key_path=source.entity_key_path
            if source.entity_key_path is not None else base.key_source.entity_key_path,
        ),
    )


def _merge_fields(base: _T, overlay: _T) -> _T:
    values: dict[str, Any] = {}
    for f in fields(base):  # type: ignore[arg-type]
        b, o = getattr(base, f.name), getattr(overlay, f.name)
        if is_dataclass(o) and is_dataclass(b) and not isinstance(o, type):
            values[f.name] = _merge_fields(b, o)
        else:
            default = f.default_factory() if f.default_factory is not MISSING else f.default
            values[f.name] = o if o != default else b
    return type(base)(**values)


def _has_trust(trust: LogTrust) -> bool:
    return any(getattr(trust, f.name) is not None for f in fields(trust))


# ---------------------------------------------------------------------------
# Construction
# ---------------------------------------------------------------------------

_LOG_TRUST_FRESHNESS_MS = 10 * 60 * 1000


def construct_identity_manager(
    loaded: LoadedConfig,
    key_provider: KeyProvider | None = None,
    deps: IdentityManagerDependencies | None = None,
) -> IdentityManager:
    """Build an :class:`~dnsid.IdentityManager` from a merged :class:`LoadedConfig`.

    Caller dependencies win: ``deps.log_registry`` is built from ``log_trust``
    only when absent (the trust section is then not inspected), and key
    providers are built from ``key_source`` only when ``dnsid.identity`` is
    present and the corresponding provider is absent. ``loaded.dnsid`` is
    validated first so invalid configuration never reads a key file or fetches
    a policy. Selected providers are opened before policy fetch/discovery and
    matched against verified local publication before return. Adds no values.
    """
    from ._utils import normalize_fqdn
    from .manager import IdentityManager, IdentityManagerDependencies, validate_dnsid_config

    deps = replace(deps) if deps is not None else IdentityManagerDependencies()
    validate_dnsid_config(
        loaded.dnsid,
        resolver_injected=deps.dns_resolver is not None,
        fetcher_injected=deps.https_fetcher is not None,
    )
    identity, source = loaded.dnsid.identity, loaded.key_source
    configured_operational = configured_entity = False
    if identity is not None and any(getattr(source, f.name) for f in fields(source)):
        from .local_key_provider import LocalKeyProvider

        if key_provider is None:
            key_provider = operational_key_provider(source, identity.domain)
            configured_operational = key_provider is not None
        if deps.entity_key_provider is None and source.entity_key_path:
            deps.entity_key_provider = LocalKeyProvider.from_private_jwk(source.entity_key_path)
            configured_entity = True
    owned_registry = None
    if deps.log_registry is None:
        if not isinstance(loaded.log_trust, LogTrust):
            raise ArgumentError("loaded.log_trust must be a LogTrust")
        if _has_trust(loaded.log_trust):
            owned_registry = log_registry_from_trust(loaded.log_trust, loaded.dnsid.transport)
            deps.log_registry = owned_registry
    try:
        manager = IdentityManager(loaded.dnsid, key_provider, deps)
    except BaseException:
        if owned_registry is not None:
            owned_registry.close()
        raise
    manager._owned_log_registry = owned_registry
    if configured_operational or configured_entity:
        try:
            if identity is None:
                raise ArgumentError("configured signers require an identity")
            observed = manager._verify_publication_evidence(manager.local_domain)
            from .exceptions import ValidationError

            if (observed.record.gi, observed.record.lr) != (
                normalize_fqdn(identity.governance_id),
                identity.log_ref,
            ):
                raise ValidationError("configured identity does not match local publication")
            selected = []
            if configured_operational:
                selected.append(
                    (key_provider, observed.jwks.current_operational_signing_key(observed.record.v))
                )
            if configured_entity:
                selected.append((deps.entity_key_provider, observed.signing_key))
            for provider, published in selected:
                if provider is None:
                    raise ArgumentError("configured signer requires a key provider")
                key = provider.signing_key()
                if (key.kid, key.alg, key.thumbprint()) != (
                    published.kid,
                    published.alg,
                    published.thumbprint(),
                ):
                    raise ValidationError("configured signer does not match local publication")
        except BaseException:
            manager.close()
            raise
    return manager


def log_registry_from_trust(trust: LogTrust, transport: TransportConfig) -> LogRegistry:
    """Build a verification registry from explicit log trust and transport settings.

    The caller must close the registry when finished, or use it as a context manager.
    """
    from .c2sp_tlog import (
        C2spTlogVerificationOptions,
        create_c2sp_tlog_verification_registry,
        create_dnsid_managed_verification_registry,
    )

    variants = [f.name for f in fields(trust) if getattr(trust, f.name) is not None]
    if len(variants) != 1 and set(variants) != {"managed", "profiles"}:
        raise ArgumentError(
            "log_trust requires exactly one of discovery, managed, profiles, policy_document, "
            f"policy_url; got {variants or 'none'}"
        )
    if trust.managed is not None:
        if trust.managed is not True:
            raise ArgumentError("log_trust.managed must be true when present")
        from .c2sp_tlog import DnsidManagedVerificationOptions, SafeC2spResourceFetcher

        fetcher = SafeC2spResourceFetcher(transport_config=transport)
        try:
            registry = create_dnsid_managed_verification_registry(DnsidManagedVerificationOptions(
                resource_fetcher=fetcher, additional_profiles=trust.profiles,
            ))
        except BaseException:
            fetcher.close()
            raise
        registry._owned_resources.append(fetcher)
        return registry
    if trust.policy_document is not None:
        if not isinstance(trust.policy_document, bytes) or not trust.policy_document.strip():
            raise ArgumentError("log_trust.policy_document must be nonempty bytes")
    if trust.policy_url is not None:
        if not isinstance(trust.policy_url, str) or not trust.policy_url.strip():
            raise ArgumentError("log_trust.policy_url must be a nonempty HTTPS URL")
    return create_c2sp_tlog_verification_registry(
        C2spTlogVerificationOptions(
            trust_profiles=trust.profiles,
            discovery=trust.discovery,
            policy_document=trust.policy_document,
            policy_url=trust.policy_url,
            transport_config=transport,
            checkpoint_freshness_ms=_LOG_TRUST_FRESHNESS_MS,
            max_bundle_lifetime_ms=_LOG_TRUST_FRESHNESS_MS,
            max_clock_skew_ms=0,
        )
    )


_CLOUD_PACKAGES = {
    "aws-kms": ("boto3", "dnsid[aws]"),
    "google-kms": ("dnsid.google_kms_key_provider", "dnsid[gcp]"),
    "azure-key-vault": ("dnsid_azure_key_vault", "dnsid-azure-key-vault"),
}


def validate_key_source(source: KeySource) -> None:
    """Check operational key selection and availability of the selected provider.

    Imports the selected cloud adapter when needed. Does not open or generate a key.
    """
    _resolve_key_factory(source)


def _resolve_key_factory(source: KeySource) -> Any:
    """Resolve only the selected factory, before discovery or key generation."""
    import importlib

    if any(
        value is not None and (not isinstance(value, str) or not value.strip())
        for value in (
            source.provider,
            source.key_ref,
            source.cli_directory,
            source.key_store_path,
        )
    ) or (source.settings is not None and not isinstance(source.settings, dict)):
        raise ArgumentError("invalid key_source selection")
    provider = source.provider or "file"
    if provider not in {"file", *_CLOUD_PACKAGES}:
        raise ArgumentError("unknown key_source.provider")
    if (source.cli_directory or source.key_store_path) and (provider != "file" or source.key_ref):
        raise ArgumentError("CLI/key_store_path cannot combine with provider key selection")
    if provider == "file":
        if source.settings:
            raise ArgumentError("file provider has no settings")
        return None
    if not source.key_ref:
        raise ArgumentError(f"{provider} requires key_ref")
    module, remedy = _CLOUD_PACKAGES[provider]
    try:
        factory = importlib.import_module(module)
        if provider == "google-kms":
            importlib.import_module("google.cloud.kms_v1")
            importlib.import_module("google_crc32c")
    except ImportError:
        raise ArgumentError(f"{provider} unavailable; install {remedy}") from None
    if provider == "aws-kms":
        settings = source.settings or {}
        if set(settings) - {"region", "profile", "algorithm"} or any(
            not isinstance(value, str) or not value for value in settings.values()
        ):
            raise ArgumentError("aws-kms settings require non-secret region/profile/algorithm")
        if settings.get("algorithm", "EdDSA") not in {"EdDSA", "ES256"}:
            raise ArgumentError("aws-kms algorithm must be EdDSA or ES256")
    else:
        if not callable(getattr(factory, "key_provider_from_config", None)) or not callable(
            getattr(factory, "validate_config", None)
        ):
            raise ArgumentError(f"{provider} factory unavailable; install {remedy}")
        factory.validate_config(source)
    return factory


def operational_key_provider(
    source: KeySource, domain: str, *, aws_state: AwsKmsKeyState | None = None,
) -> KeyProvider | None:
    """Open an existing operational key without generating one.

    Use domain to select a CLI identity, or an empty string for a single identity
    directory. Pass aws_state to restore saved AWS KMS key references. Returns
    None if no operational key source was selected.
    """
    from .local_key_provider import LocalKeyProvider

    factory = _resolve_key_factory(source)
    if source.provider == "aws-kms":
        from .aws_kms_key_provider import AwsKmsConfig, AwsKmsKeyProvider, BotoKmsFacade

        settings = source.settings or {}
        session = factory.Session(profile_name=settings.get("profile"))
        return AwsKmsKeyProvider.load(
            BotoKmsFacade(session.client("kms", region_name=settings.get("region"))),
            AwsKmsConfig(
                active_key_id=source.key_ref or "",
                state=aws_state,
                algorithm="ECDSA_SHA_256"
                if settings.get("algorithm") == "ES256"
                else "ED25519_SHA_512",
            ),
        )
    if factory is not None:
        from .interfaces import KeyProvider

        provider = factory.key_provider_from_config(source)
        if not isinstance(provider, KeyProvider):
            raise ArgumentError(
                f"{source.provider} factory returned no KeyProvider; no file fallback"
            )
        return provider
    if source.key_ref or source.cli_directory or source.key_store_path:
        import warnings

        warnings.warn(
            "Local file keys are unsuitable for production; configure keySource.provider "
            "with a cloud provider and keyRef.",
            UserWarning,
            stacklevel=3,
        )
    if source.key_ref:
        return LocalKeyProvider.load(source.key_ref)
    if source.cli_directory:
        base = Path(source.cli_directory)
        if not domain or (base / "private.jwk").exists() or (base / "private.pem").exists():
            return LocalKeyProvider.from_cli_directory(base)
        return LocalKeyProvider.from_domain(domain, base)
    if source.key_store_path:
        return LocalKeyProvider.load(source.key_store_path)
    return None


# ---------------------------------------------------------------------------
# Convenience constructors: Load → Merge → Construct, nothing else.
# ---------------------------------------------------------------------------


def identity_manager_from_environment(
    env: Mapping[str, str] | None = None,
    overlay: DnsidConfig | None = None,
    key_provider: KeyProvider | None = None,
    deps: IdentityManagerDependencies | None = None,
) -> IdentityManager:
    """Load → Merge → Construct over ``load_environment(env)``.

    Without ``DNSID_DOMAIN`` the result is a verification-only manager; under
    ``dnsid local run``, ``DNSID_CONFIG_DIR`` supplies the key files.
    """
    return construct_identity_manager(
        merge_loaded_config(load_environment(env), _overlay(overlay)), key_provider, deps
    )


def identity_manager_from_dnsid(
    directory: Path | str | None = None,
    overlay: DnsidConfig | None = None,
    key_provider: KeyProvider | None = None,
    deps: IdentityManagerDependencies | None = None,
) -> IdentityManager:
    """Load → Merge → Construct over ``load_cli_directory(directory)``."""
    return construct_identity_manager(
        merge_loaded_config(load_cli_directory(directory), _overlay(overlay)), key_provider, deps
    )


def identity_manager_from_file(
    path: Path | str,
    overlay: DnsidConfig | None = None,
    key_provider: KeyProvider | None = None,
    deps: IdentityManagerDependencies | None = None,
) -> IdentityManager:
    """Load → Merge → Construct over ``load_file(path)``."""
    return construct_identity_manager(
        merge_loaded_config(load_file(path), _overlay(overlay)), key_provider, deps
    )


def _overlay(overlay: DnsidConfig | None) -> LoadedConfig:
    return LoadedConfig(dnsid=overlay) if overlay is not None else LoadedConfig()


def registry_client_from_environment(
    env: Mapping[str, str] | None = None, *,
    base_url: str | None = None, api: str | None = None, api_key: str | None = None,
) -> RegistryClient:
    """Construct from registry URL/API and a separate API-key environment secret.

    Explicit base_url, api, and api_key override loaded values individually.
    Omitted API defaults to v1; v2 requires an explicit URL. Loaders never probe.
    """
    from .registry_client import RegistryClient

    loaded = load_environment(env)
    source = os.environ if env is None else env
    return RegistryClient(
        base_url if base_url is not None else loaded.registry.registry_url or None,
        api=api if api is not None else loaded.registry.api,
        api_key=api_key if api_key is not None else source.get("DNSID_API_KEY"),
        transport_config=loaded.dnsid.transport,
    )


# ---------------------------------------------------------------------------
# JSON helpers
# ---------------------------------------------------------------------------


def _json_object(data: bytes, source: str) -> dict[str, Any]:
    def no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        out: dict[str, Any] = {}
        for key, value in pairs:
            if key in out:
                raise ArgumentError(f"{source}: duplicate JSON member {key!r}")
            out[key] = value
        return out

    try:
        value = json.loads(data.decode("utf-8"), object_pairs_hook=no_duplicates)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ArgumentError(f"{source}: invalid JSON: {exc}") from exc
    return _object(value, source)


def _object(value: Any, source: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ArgumentError(f"{source} must be a JSON object, got {type(value).__name__}")
    return value


def _reject_unknown(raw: Mapping[str, Any], source: str, allowed: tuple[str, ...]) -> None:
    for key in raw:
        if key not in allowed:
            raise ArgumentError(f"{source} has unknown member {key!r}")


def _present_string(raw: Mapping[str, Any], key: str, source: str) -> str | None:
    value = _typed(raw, key, str, source)
    return value if value is not None and value.strip() else None


def _typed(raw: Mapping[str, Any], key: str, kind: type[_T], source: str) -> _T | None:
    if key not in raw:
        return None
    value = raw[key]
    if type(value) is not kind:
        raise ArgumentError(f"{source}.{key} must be a {kind.__name__}")
    return value


def _snake_keys(value: Any) -> Any:
    """Map camelCase JSON members to snake_case dataclass fields, recursively."""
    if isinstance(value, list):
        return [_snake_keys(v) for v in value]
    if not isinstance(value, dict):
        return value
    out = {}
    for key, v in value.items():
        if "_" in key:
            raise ArgumentError(f"deployment file member {key!r} must be camelCase")
        out[re.sub(r"(?<!^)(?=[A-Z])", "_", key).lower()] = _snake_keys(v)
    return out
