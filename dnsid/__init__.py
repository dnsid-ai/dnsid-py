"""DNSid Python SDK.

Implements the DNSid Protocol for identity management and verification.

Protocol layer (spec-defined):
    IdentityManager            — primary entry point; all protocol operations flow through it
    IdentityManagerDependencies — optional dependency bundle for IdentityManager
    DnsidConfig                — core configuration: identity, verification, transport
    IdentityConfig             — local identity publication settings
    VerificationConfig         — verification policy and counterparty acceptance
    TrustedEntity              — one counterparty allowlist entry (gi + optional key pins)
    TransportConfig            — optional deployment/runtime DNS and TLS controls
    RegistryConfig             — optional registry control-plane configuration
    DnsIdTxtRecord             — _dnsid TXT record parsing, validation, serialization
    JWKS / JWK                 — key set wrapper and individual key type
    check_ek_ku_distinctness  — RFC 7638 thumbprint distinctness check (ek vs ku key sets)
    AgentStatus                — status endpoint response
    VerifiedDomain             — result of a successful verify_domain call
    DomainLog                  — verified event history for a domain
    DomainSnapshot             — materialized domain state at a point in time
    LogRegistry                — factory registry for log method implementations
    RegistryClient             — operator-side registry workflows

Application profiles (not part of the DNSid protocol):
    JoseProfile / JoseConfig   — JWT and JWS helpers (dnsid.jose)
    HttpSignatureProfile / HttpMessageSignatureConfig
                               — RFC 9421 HTTP Message Signatures (dnsid.http_signatures)
    OIDCProfile / OIDCConfig   — OIDC token minting and verification (dnsid.oidc)

Key management:
    LocalKeyProvider           — file-backed EdDSA/ES256 KeyProvider with key rotation lifecycle
    AwsKmsKeyProvider          — AWS KMS-backed KeyProvider (optional dep: boto3)
    GoogleKmsKeyProvider       — Google Cloud KMS-backed KeyProvider (optional extra: gcp)
    GoogleKmsBootstrapResult   — immutable initial version and ready signing provider
    create_or_reuse_google_kms_key_provider — explicit named initial-key bootstrap
    AwsKmsConfig               — configuration for AwsKmsKeyProvider
    AwsKmsKeyState             — mutable lifecycle state for AwsKmsKeyProvider
    BotoKmsFacade              — boto3 adapter for AwsKmsKeyProvider
    AwsKmsFacade               — abstract facade for testing without AWS
    AwsKmsBootstrapFacade      — explicit alias acquisition and native exception types
    AwsKmsBootstrapConfig      — exact alias and algorithm for explicit bootstrap
    AwsKmsBootstrapResult      — canonical reference and locally active provider
    create_or_reuse_aws_kms_key_provider — explicit nondestructive initial key bootstrap

Configuration loading (loaders parse; constructors default):
    load_environment / load_file / load_document / load_cli_directory → LoadedConfig
    LoadedConfig, LogTrust, KeySource — partial configuration shape shared by every source
    merge_loaded_config        — field-wise merge of partial configurations (later wins)
    construct_identity_manager — LoadedConfig + caller deps → IdentityManager
    identity_manager_from_environment / identity_manager_from_dnsid / identity_manager_from_file
    registry_client_from_environment — RegistryClient from DNSID_REGISTRY_URL / DNSID_API_KEY

Interfaces (implement to integrate your own backends):
    IdentityResolver  — minimal protocol satisfied by IdentityManager; accepted by profiles
    KeyProvider       — key management (local files, KMS, HSM)
    Log               — log write interface
    LogReader         — log read/verify interface
    IdentityCache     — verified domain cache
    DNSResolver       — DNS resolver

Errors:
    ParseError        — structurally malformed TXT record
    ValidationError   — semantic constraint violation
    VerificationError — live verification failure (carries VerificationCode)
    ArgumentError     — invalid caller-supplied argument

Enumerations:
    VerificationCode includes RECORD_NOT_FOUND for non-transient TXT absence.
    DNSSECState, DNSSECMode, VerificationCode, AgentState, RevocationReason,
    RegistryRevocationReason, EventType
"""

from ._response_middleware import ResponseSigningMiddleware
from ._utils import normalize_fqdn
from ._verification_budget import (
    BudgetExhausted,
    recovery_write_budget,
    remaining_seconds,
    verification_budget,
)
from .agent_status import active_status_document
from .aws_kms_key_provider import (
    AwsKmsBootstrapConfig as AwsKmsBootstrapConfig,
)
from .aws_kms_key_provider import (
    AwsKmsBootstrapFacade as AwsKmsBootstrapFacade,
)
from .aws_kms_key_provider import (
    AwsKmsBootstrapResult as AwsKmsBootstrapResult,
)
from .aws_kms_key_provider import (
    AwsKmsConfig as AwsKmsConfig,
)
from .aws_kms_key_provider import (
    AwsKmsFacade as AwsKmsFacade,
)
from .aws_kms_key_provider import (
    AwsKmsKeyProvider as AwsKmsKeyProvider,
)
from .aws_kms_key_provider import (
    AwsKmsKeyState as AwsKmsKeyState,
)
from .aws_kms_key_provider import (
    BotoKmsFacade as BotoKmsFacade,
)
from .aws_kms_key_provider import (
    create_or_reuse_aws_kms_key_provider as create_or_reuse_aws_kms_key_provider,
)
from .config_loading import (
    KeySource,
    LoadedConfig,
    LogTrust,
    construct_identity_manager,
    identity_manager_from_dnsid,
    identity_manager_from_environment,
    identity_manager_from_file,
    load_cli_directory,
    load_document,
    load_environment,
    load_file,
    log_registry_from_trust,
    merge_loaded_config,
    operational_key_provider,
    registry_client_from_environment,
    validate_key_source,
)
from .conformance import SDK_CONFORMANCE, SDKConformance
from .dpop import (
    DPoPPolicy,
    DPoPProof,
    DPoPRequest,
    DPoPResourceState,
    DPoPTokenEvidence,
    VerifiedDPoPProof,
    attach_dpop_proof,
    create_dpop_proof,
    read_dpop_nonce,
    read_dpop_resource_response,
    verify_dpop_proof,
)
from .enums import (
    AgentState,
    DNSSECMode,
    DNSSECState,
    EventType,
    LifecycleErrorCategory,
    LogSignerRole,
    RegistryRevocationReason,
    RevocationReason,
    VerificationCode,
)
from .exceptions import (
    ArgumentError,
    DNSidError,
    LifecycleVerificationError,
    ManagedKeyRotationActivationError,
    ManagedKeyRotationSubmissionError,
    NoActiveSigningKeyError,
    ParseError,
    RegistryRequestError,
    UnsupportedRegistry,
    ValidationError,
    VerificationError,
)
from .google_kms_key_provider import (
    GoogleKmsBootstrapResult as GoogleKmsBootstrapResult,
)
from .google_kms_key_provider import GoogleKmsKeyProvider
from .google_kms_key_provider import (
    create_or_reuse_google_kms_key_provider as create_or_reuse_google_kms_key_provider,
)
from .http_signatures import HttpMessageSignatureConfig, HttpSignatureProfile
from .interfaces import (
    AbstractRegistryClient,
    AsyncDNSResolver,
    AsyncHTTPSFetcher,
    AsyncIdentityResolver,
    AsyncLogReader,
    DNSResolver,
    HTTPSFetcher,
    IdentityCache,
    IdentityResolver,
    KeyProvider,
    Log,
    LogReader,
    NoopLogReader,
    RefreshingIdentityResolver,
)
from .jose import JoseConfig, JoseProfile
from .local_key_provider import LocalKeyProvider
from .manager import (
    ApplicationSigningPauseHook,
    IdentityManager,
    IdentityManagerDependencies,
    KeyRotationPersistenceHook,
    sign_event_with_provider,
)
from .models import (
    DEFAULT_REGISTRY_URL,
    IDENTITY_RECORD_VERSION,
    JWK,
    JWKS,
    AgentListItem,
    AgentListResponse,
    AgentRegistration,
    AgentRegistrationInput,
    AgentStatus,
    AnyLogEvent,
    CanonicalRecordContentResponse,
    DelegationEvent,
    DnsidConfig,
    DnsIdTxtRecord,
    DomainLog,
    DomainSnapshot,
    HttpRequest,
    HttpSigningOptions,
    HttpVerificationOptions,
    IdentityConfig,
    IssuanceEvent,
    JWTOptions,
    KeyRotationEvent,
    KeyRotationPreparationRequest,
    KeyRotationResult,
    LifecycleResult,
    ListAgentsOptions,
    LiveAgentRegistrationInput,
    LiveProvisioningResponse,
    LogEvent,
    LoggedStateEvidence,
    LogRef,
    MigrationEvent,
    PreparedRegistryEvent,
    PublicationConfig,
    PublishedRecord,
    RegistryAgentStatus,
    RegistryConfig,
    ResponseSignatureOptions,
    RetirementEvent,
    RevocationEvent,
    SignatureParams,
    SubmissionResult,
    SubmissionSearch,
    TLSCertificate,
    TransportConfig,
    TrustedEntity,
    TXTRecord,
    VerificationConfig,
    VerifiedCutoffHistory,
    VerifiedDomain,
    check_ek_ku_distinctness,
    publish_allowed_version,
)
from .oidc import (
    NetworkError,
    OAuthError,
    OIDCAssertionOptions,
    OIDCConfig,
    OIDCDiscoveryDocument,
    OIDCDPoPOptions,
    OIDCProfile,
    OIDCTokenExchangeOptions,
    OIDCTokenResponse,
    VerifiedOIDCSubject,
    VerifyOIDCTokenOptions,
)
from .registry import LogRegistry
from .registry_client import RegistryClient, live_public_jwk_dict, validate_publication_config
from .retry import async_retry_transient, retry_transient
from .wba_signer import (
    WBADirectoryResponse,
    WBAHttpSigner,
    WBAVariant,
    WebBotAuthConfig,
    WebBotAuthSigningOptions,
    serve_http_message_signatures_directory,
)
from .wba_verifier import WBAHttpVerifier, WebBotAuthVerificationOptions
from .web_bot_auth import (
    BotAuthConfig,
    BotIdentity,
    VerifiedBotRequest,
    WebBotAuthProfile,
)

PROTOCOL_VERSION: str = IDENTITY_RECORD_VERSION
"""Wire version string for the DNSid protocol implemented by this SDK.

Alias of IDENTITY_RECORD_VERSION — the current numbered publish profile.
"""

__all__ = [
    # Core
    "IdentityManager",
    "IdentityManagerDependencies",
    # Config
    "DnsidConfig",
    "IdentityConfig",
    "VerificationConfig",
    "TrustedEntity",
    "TransportConfig",
    "RegistryConfig",
    # DNS record
    "DnsIdTxtRecord",
    "TXTRecord",
    # Keys
    "AwsKmsBootstrapConfig",
    "AwsKmsBootstrapFacade",
    "AwsKmsBootstrapResult",
    "create_or_reuse_aws_kms_key_provider",
    "JWK",
    "JWKS",
    "check_ek_ku_distinctness",
    # Status / TLS
    "AgentStatus",
    "TLSCertificate",
    # Verification result
    "VerifiedDomain",
    # Log
    "DomainLog",
    "DomainSnapshot",
    "LoggedStateEvidence",
    "VerifiedCutoffHistory",
    "LogRef",
    "LogEvent",
    "AnyLogEvent",
    "IssuanceEvent",
    "KeyRotationEvent",
    "RevocationEvent",
    "RetirementEvent",
    "MigrationEvent",
    "DelegationEvent",
    "LifecycleErrorCategory",
    "LifecycleVerificationError",
    "ManagedKeyRotationActivationError",
    "ManagedKeyRotationSubmissionError",
    "LogSignerRole",
    "sign_event_with_provider",
    # Registry
    "LogRegistry",
    "RegistryClient",
    "live_public_jwk_dict",
    "validate_publication_config",
    "AgentRegistrationInput",
    "AgentRegistration",
    "ListAgentsOptions",
    "AgentListItem",
    "AgentListResponse",
    "LifecycleResult",
    "LiveAgentRegistrationInput",
    "LiveProvisioningResponse",
    "RegistryAgentStatus",
    "CanonicalRecordContentResponse",
    "PublishedRecord",
    "PreparedRegistryEvent",
    "KeyRotationPreparationRequest",
    "KeyRotationResult",
    "KeyRotationPersistenceHook",
    "ApplicationSigningPauseHook",
    "SubmissionResult",
    "SubmissionSearch",
    # Application-layer option types
    "JWTOptions",
    "HttpRequest",
    "HttpSigningOptions",
    "ResponseSignatureOptions",
    "ResponseSigningMiddleware",
    "HttpVerificationOptions",
    "SignatureParams",
    # JOSE / HTTP signatures profiles
    "JoseProfile",
    "JoseConfig",
    "HttpSignatureProfile",
    "HttpMessageSignatureConfig",
    # DPoP profile
    "DPoPPolicy",
    "DPoPProof",
    "DPoPRequest",
    "DPoPResourceState",
    "DPoPTokenEvidence",
    "VerifiedDPoPProof",
    "create_dpop_proof",
    "verify_dpop_proof",
    "attach_dpop_proof",
    "read_dpop_nonce",
    "read_dpop_resource_response",
    # OIDC profile
    "OIDCDPoPOptions",
    "OIDCProfile",
    "OIDCConfig",
    "OIDCAssertionOptions",
    "OIDCTokenExchangeOptions",
    "OIDCTokenResponse",
    "OIDCDiscoveryDocument",
    "VerifyOIDCTokenOptions",
    "VerifiedOIDCSubject",
    # Key management
    "LocalKeyProvider",
    "GoogleKmsKeyProvider",
    "GoogleKmsBootstrapResult",
    "create_or_reuse_google_kms_key_provider",
    # Configuration loading
    "LoadedConfig",
    "LogTrust",
    "KeySource",
    "validate_key_source",
    "operational_key_provider",
    "log_registry_from_trust",
    "load_environment",
    "load_file",
    "load_document",
    "load_cli_directory",
    "merge_loaded_config",
    "construct_identity_manager",
    "identity_manager_from_environment",
    "identity_manager_from_dnsid",
    "identity_manager_from_file",
    "registry_client_from_environment",
    # Agent status helpers
    "active_status_document",
    # Interfaces
    "AbstractRegistryClient",
    "IdentityResolver",
    "RefreshingIdentityResolver",
    "AsyncIdentityResolver",
    "AsyncDNSResolver",
    "AsyncHTTPSFetcher",
    "AsyncLogReader",
    "KeyProvider",
    "Log",
    "LogReader",
    "NoopLogReader",
    "IdentityCache",
    "DNSResolver",
    "HTTPSFetcher",
    # Retry helpers
    "retry_transient",
    "async_retry_transient",
    # Conformance
    "SDKConformance",
    "SDK_CONFORMANCE",
    "BudgetExhausted",
    "recovery_write_budget",
    "verification_budget",
    "remaining_seconds",
    "normalize_fqdn",
    "PROTOCOL_VERSION",
    "PublicationConfig",
    "DEFAULT_REGISTRY_URL",
    "IDENTITY_RECORD_VERSION",
    "publish_allowed_version",
    # Web Bot Auth profile
    "WBAHttpSigner",
    "WBAHttpVerifier",
    "WebBotAuthVerificationOptions",
    "WBAVariant",
    "WBADirectoryResponse",
    "WebBotAuthConfig",
    "WebBotAuthSigningOptions",
    "serve_http_message_signatures_directory",
    "WebBotAuthProfile",
    "BotAuthConfig",
    "BotIdentity",
    "VerifiedBotRequest",
    # Errors
    "DNSidError",
    "ParseError",
    "ValidationError",
    "RegistryRequestError",
    "UnsupportedRegistry",
    "VerificationError",
    "ArgumentError",
    "NoActiveSigningKeyError",
    "NetworkError",
    "OAuthError",
    # Enumerations
    "DNSSECState",
    "DNSSECMode",
    "VerificationCode",
    "AgentState",
    "RevocationReason",
    "RegistryRevocationReason",
    "EventType",
]
