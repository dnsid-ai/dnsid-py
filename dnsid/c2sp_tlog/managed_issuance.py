"""Durable coordination of registry-prepared, split-signed ISSUANCE.

The caller owns exclusive storage and publication. This coordinator never appends
locally or enables ACTIVE before exact-byte acceptance and public convergence.
"""

from __future__ import annotations

import copy
import hashlib
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from typing import Protocol

from .._utils import normalize_fqdn
from .._verification_budget import remaining_seconds
from ..exceptions import ArgumentError, DNSidError, RegistryRequestError, VerificationError
from ..interfaces import KeyProvider
from ..models import (
    JWK,
    JWKS,
    PreparedRegistryEvent,
    RegistryConfig,
    SubmissionResult,
    SubmissionSearch,
)
from ..registry import LogRegistry
from .lr import parse_c2sp_tlog_lr
from .prepared import (
    C2spSignerRole,
    C2spVerificationContext,
    entry_bytes,
    parse_prepared_issuance,
    sign_prepared_event,
)


@dataclass(frozen=True)
class ManagedIssuanceState:
    """Recovery record bound to operation_id, registry, keys, and exact bytes.

    operation_id is required on both APIs and remains fixed through recovery.
    idempotency_key is separate transport metadata required only on v1.
    """

    domain: str
    governance_id: str
    log_reference: str
    entity_public_key: JWK
    operational_public_key: JWK
    idempotency_key: str = ""
    prepared_entry_bytes: bytes = field(default=b"", repr=False)
    entry_bytes: bytes = field(default=b"", repr=False)
    entry_hash: str = ""
    submission: SubmissionResult | None = None
    last_error_code: str = ""
    terminal_failure: bool = False
    complete: bool = False
    activation_blocked: bool = True
    registry_url: str = ""
    registry_api: str = ""
    operation_id: str = ""


class ManagedIssuanceStore(Protocol):
    """Exclusive durable storage for one operation per identity instance."""

    def create_managed_issuance(self, initial: ManagedIssuanceState) -> ManagedIssuanceState | None:
        """Persist initial atomically, or return the existing operation."""
        ...

    def load_managed_issuance(self, domain: str) -> ManagedIssuanceState | None:
        """Load the authoritative operation."""
        ...

    def persist_managed_issuance(self, state: ManagedIssuanceState) -> None:
        """Durably save a transition while holding exclusive ownership."""
        ...


class ManagedIssuanceRegistry(Protocol):
    """Registry preparation and exact-byte submission surface.

    Low-level keys are required on v1 and optional/unused on v2. Managed
    coordinators persist a separate operation_id on both APIs, with the exact
    signed bytes and registry/stream/key bindings. v2 needs no idempotency_key.
    """

    @property
    def registry_config(self) -> RegistryConfig:
        """Return the resolved management URL and API, including through wrappers."""
        ...

    def prepare_issuance(self, domain: str, idempotency_key: str = "") -> PreparedRegistryEvent:
        """Return untrusted, partially signed bytes."""
        ...

    def submit_prepared_event(
        self, domain: str, entry_bytes: bytes, idempotency_key: str = "",
        *, search: SubmissionSearch | None = None,
    ) -> SubmissionResult:
        """Submit exactly the persisted bytes."""
        ...


class ManagedIssuanceOperationError(DNSidError):
    """Preparation, submission, or persistence failed with retained progress."""

    def __init__(
        self, message: str, issuance: ManagedIssuanceState, *,
        state: str, transient: bool = False, retry_same_bytes: bool = False,
        cause: BaseException | None = None,
    ) -> None:
        """Retain state and structured retry semantics."""
        super().__init__(message)
        self.issuance = copy.deepcopy(issuance)
        self.state = state
        self.transient = transient
        self.retry_same_bytes = retry_same_bytes
        self.error_code = getattr(cause, "error_code", "") or (
            issuance.submission.error_code if issuance.submission else issuance.last_error_code
        )
        self.status_code = getattr(cause, "status_code", None) or (
            issuance.submission.status_code if issuance.submission else None
        )
        self.__cause__ = cause


class ManagedIssuanceInProgressError(DNSidError):
    """A durable operation already owns this identity, including completion."""

    def __init__(self, issuance: ManagedIssuanceState) -> None:
        """Retain the existing operation for explicit resume."""
        super().__init__("managed issuance already exists; resume the durable operation")
        self.issuance = copy.deepcopy(issuance)


def issuance_rejected(error_code: str, status_code: int | None) -> bool:
    """Distinguish explicit issuance-byte rejection from other request failures."""
    return status_code not in {401, 403, 404} and error_code in {
        "IDEMPOTENCY_MISMATCH",
        "TLOG_PREPARATION_MISMATCH",
        "TLOG_INVALID_ENTRY",
        "invalid_entry", "preparation_mismatch", "signature_invalid", "not_found",
    }


def begin_managed_issuance(
    *, domain: str, governance_id: str, log_reference: str, entity_public_key: JWK,
    key_provider: KeyProvider, registry_client: ManagedIssuanceRegistry,
    operation_id: str = "", idempotency_key: str = "", store: ManagedIssuanceStore,
    set_activation_blocked: Callable[[bool], None],
    log_registry: LogRegistry | None = None,
) -> ManagedIssuanceState:
    """Persist intent, validate preparation, countersign, persist, and submit.

    The caller holds exclusive storage ownership across the entire invocation.
    operation_id is required on both APIs, independently of idempotency_key.
    v1 additionally requires a valid transport key; v2 does not.
    An existing operation must be resumed, never prepared under a new identifier.
    v2 requires log_registry to build a verified search of the saved stream.
    """
    _dependencies(store, registry_client, key_provider, set_activation_blocked)
    from ..registry_client import _registry_target, _submission_search

    target = _registry_target(registry_client)
    search = _submission_search(
        registry_client, log_registry, log_reference, domain, entity_public_key,
    )
    operational = key_provider.signing_key()
    state = ManagedIssuanceState(
        normalize_fqdn(domain, agent_fqdn=True), normalize_fqdn(governance_id),
        log_reference, entity_public_key, operational, idempotency_key,
        registry_url=target.registry_url, registry_api=target.api,
        operation_id=operation_id,
    )
    _validate(state, entity_public_key, log_reference)
    existing = store.create_managed_issuance(copy.deepcopy(state))
    if existing is not None:
        raise ManagedIssuanceInProgressError(existing)
    set_activation_blocked(True)
    return _prepare(state, key_provider, registry_client, store, search=search)


def resume_managed_issuance(
    *, domain: str, log_reference: str, entity_public_key: JWK,
    key_provider: KeyProvider, registry_client: ManagedIssuanceRegistry,
    store: ManagedIssuanceStore, set_activation_blocked: Callable[[bool], None],
    log_registry: LogRegistry | None = None,
) -> ManagedIssuanceState:
    """Resume authoritative state, without re-signing fixed bytes.

    Completed historical bytes can be recovered without the initial private key.
    The caller separately validates the current application signing binding.
    Resume rejects a different registry URL or API before any request. Missing
    API bindings mean v1; v1 records may inherit a missing URL from the supplied
    v1 client. v2 reads
    registration state before retrying. log_registry builds the verified search
    for the saved stream on every v2 submission. Unresolved bytes stay blocked.
    """
    _dependencies(store, registry_client, key_provider, set_activation_blocked)
    domain = normalize_fqdn(domain, agent_fqdn=True)
    state = store.load_managed_issuance(domain)
    if state is None or state.domain != domain:
        raise ArgumentError("no durable managed issuance exists for this domain")
    _validate(state, entity_public_key, log_reference)
    from ..registry_client import _registry_target, _submission_search

    target = _registry_target(registry_client, (state.registry_url, state.registry_api))
    if (state.registry_url, state.registry_api) != (target.registry_url, target.api):
        state = _persist(store, replace(
            state, registry_url=target.registry_url, registry_api=target.api,
        ))
    if state.complete:
        if state.activation_blocked:
            return complete_managed_issuance(domain, store, set_activation_blocked)
        return state
    set_activation_blocked(True)
    if state.submission is not None and state.submission.accepted:
        return state
    if state.terminal_failure or (state.submission and state.submission.state == "rejected"):
        raise ManagedIssuanceOperationError(
            "managed issuance was rejected", state, state="rejected",
        )
    search = _submission_search(
        registry_client, log_registry, state.log_reference, state.domain, state.entity_public_key,
    )
    if state.entry_bytes:
        return _submit(state, registry_client, store, reconcile=True, search=search)
    key = key_provider.signing_key()
    if key.to_dict() != state.operational_public_key.to_dict():
        raise ArgumentError("managed issuance provider no longer matches the persisted key")
    return _prepare(state, key_provider, registry_client, store, search=search)


def complete_managed_issuance(
    domain: str, store: ManagedIssuanceStore, set_activation_blocked: Callable[[bool], None],
) -> ManagedIssuanceState:
    """Release activation only after the caller verifies public convergence."""
    if store is None or not callable(set_activation_blocked):
        raise ArgumentError("managed issuance requires storage and activation control")
    state = store.load_managed_issuance(normalize_fqdn(domain, agent_fqdn=True))
    if state is None or state.domain != normalize_fqdn(domain, agent_fqdn=True):
        raise ArgumentError("no durable managed issuance exists for this domain")
    _validate(state, state.entity_public_key, state.log_reference)
    if state.submission is None or not state.submission.accepted:
        raise ArgumentError("managed issuance cannot complete before acceptance")
    if state.complete and not state.activation_blocked:
        return state
    state = _persist(store, replace(state, complete=True, activation_blocked=True))
    try:
        set_activation_blocked(False)
    except Exception as cause:
        raise ManagedIssuanceOperationError(
            "accepted issuance activation is incomplete", state,
            state="accepted", transient=True, cause=cause,
        ) from cause
    return _persist(store, replace(state, activation_blocked=False))


def _dependencies(
    store: ManagedIssuanceStore, registry: ManagedIssuanceRegistry,
    provider: KeyProvider, activation: Callable[[bool], None],
) -> None:
    if store is None or registry is None or provider is None or not callable(activation):
        raise ArgumentError(
            "managed issuance requires store, registry, provider, activation control"
        )


def _context(state: ManagedIssuanceState) -> C2spVerificationContext:
    return C2spVerificationContext(
        fqdn=state.domain, gi=state.governance_id, entity_key=state.entity_public_key,
        operational_key=state.operational_public_key,
    )


def _validate(state: ManagedIssuanceState, entity: JWK, reference: str) -> None:
    from ..exceptions import ValidationError
    from ..registry_client import _validate_tlog_idempotency_key

    if not isinstance(state.registry_url, str) or state.registry_api not in ("", "v1", "v2") or (
        state.registry_url != "" and not state.registry_url.strip()
    ) or (state.registry_api == "v2" and state.registry_url == ""):
        raise ArgumentError("saved registry URL or API is missing or invalid")
    if not isinstance(state.operation_id, str) or not state.operation_id.strip():
        raise ArgumentError("managed issuance requires operation_id")
    if state.registry_api != "v2":
        _validate_tlog_idempotency_key(state.idempotency_key)
    if normalize_fqdn(state.domain, agent_fqdn=True) != state.domain or (
        normalize_fqdn(state.governance_id) != state.governance_id
    ):
        raise ValidationError("managed issuance identity is not normalized")
    parsed = parse_c2sp_tlog_lr(state.log_reference)
    if parsed.entry_index is not None or parsed.lr != reference:
        raise ValidationError("managed issuance log reference mismatch")
    JWKS([state.entity_public_key]).validate_record_signing()
    JWKS([state.operational_public_key]).validate_operational()
    if state.entity_public_key.thumbprint() != entity.thumbprint() or (
        entity.thumbprint() == state.operational_public_key.thumbprint()
    ):
        raise ValidationError("managed issuance key binding mismatch")
    if not state.activation_blocked and not state.complete:
        raise ValidationError("incomplete issuance must remain activation-blocked")
    if state.prepared_entry_bytes:
        prepared = parse_prepared_issuance(state.prepared_entry_bytes, _context(state))
        if prepared.reference.lr != reference:
            raise ValidationError("managed issuance preparation reference mismatch")
    if not state.entry_bytes:
        if state.entry_hash or state.submission or state.complete:
            raise ValidationError("managed issuance has outcome without completed bytes")
        return
    if hashlib.sha256(state.entry_bytes).hexdigest() != state.entry_hash:
        raise ValidationError("managed issuance entry hash mismatch")
    prepared = parse_prepared_issuance(state.entry_bytes, _context(state))
    if state.prepared_entry_bytes and parse_prepared_issuance(
        state.prepared_entry_bytes, _context(state),
    ).signed_bytes != prepared.signed_bytes:
        raise ValidationError("completed issuance differs from its persisted preparation")
    if prepared.reference.lr != reference or entry_bytes(prepared, _context(state)) != (
        state.entry_bytes
    ):
        raise ValidationError("managed issuance completed bytes mismatch")
    if state.submission is not None:
        _validate_submission(state, state.submission)
    if state.complete and (state.submission is None or not state.submission.accepted):
        raise ValidationError("completed managed issuance requires acceptance")


def _prepare(
    state: ManagedIssuanceState, provider: KeyProvider,
    registry: ManagedIssuanceRegistry, store: ManagedIssuanceStore,
    *, search: SubmissionSearch | None = None,
) -> ManagedIssuanceState:
    try:
        remaining_seconds()
        raw = PreparedRegistryEvent(state.prepared_entry_bytes) if state.prepared_entry_bytes else (
            registry.prepare_issuance(state.domain, state.idempotency_key)
        )
        remaining_seconds()
    except Exception as cause:
        transient = not issuance_rejected(
            getattr(cause, "error_code", ""), getattr(cause, "status_code", None),
        )
        transient = transient and (
            not isinstance(cause, VerificationError)
            or isinstance(cause, RegistryRequestError)
            or cause.transient
        )
        state = _persist(store, replace(
            state, last_error_code=getattr(cause, "error_code", ""),
            terminal_failure=not transient,
        ))
        raise ManagedIssuanceOperationError(
            "managed issuance preparation failed", state,
            state="rejected" if state.terminal_failure else "prepared",
            transient=transient, cause=cause,
        ) from cause
    try:
        context = _context(state)
        prepared = parse_prepared_issuance(raw.entry_bytes, context)
        if prepared.reference.lr != state.log_reference or (
            C2spSignerRole.ENTITY in prepared.missing_signatures()
        ):
            raise ArgumentError("issuance preparation has wrong log or no entity signature")
    except Exception as cause:
        transient = isinstance(cause, VerificationError) and cause.transient
        state = _persist(store, replace(state, terminal_failure=not transient))
        raise ManagedIssuanceOperationError(
            "managed issuance preparation failed validation", state,
            state="prepared" if transient else "rejected", transient=transient, cause=cause,
        ) from cause
    state = _persist(store, replace(state, prepared_entry_bytes=raw.entry_bytes))
    try:
        remaining_seconds()
        prepared = sign_prepared_event(
            prepared, C2spSignerRole.OPERATIONAL_COUNTERSIGNATURE, provider, context,
        )
        remaining_seconds()
        completed = entry_bytes(prepared, context)
    except Exception as cause:
        raise ManagedIssuanceOperationError(
            "managed issuance countersigning failed", state,
            state="prepared", transient=True, cause=cause,
        ) from cause
    state = _persist(store, replace(
        state, entry_bytes=completed, entry_hash=hashlib.sha256(completed).hexdigest(),
        last_error_code="", terminal_failure=False,
    ))
    return _submit(state, registry, store, search=search)


def _submit(
    state: ManagedIssuanceState, registry: ManagedIssuanceRegistry, store: ManagedIssuanceStore,
    *, reconcile: bool = False, search: SubmissionSearch | None = None,
) -> ManagedIssuanceState:
    # Persist uncertainty before the request can reach the registry.
    state = _persist(store, replace(state, submission=SubmissionResult(
        state="pending", entry_hash=state.entry_hash,
    )))
    try:
        remaining_seconds()
        # v1 injected clients retain their existing submission signature.
        result = registry.submit_prepared_event(
            state.domain, state.entry_bytes, state.idempotency_key,
            **({"search": search} if search is not None else {}),
        )
        remaining_seconds()
    except Exception as cause:
        retry = not issuance_rejected(
            getattr(cause, "error_code", ""), getattr(cause, "status_code", None),
        )
        retry = retry and (
            reconcile or not isinstance(cause, VerificationError)
            or isinstance(cause, RegistryRequestError)
            or cause.transient
        )
        state = _persist(store, replace(
            state, submission=SubmissionResult(
                state="pending" if retry else "rejected", entry_hash=state.entry_hash,
                error_code=getattr(cause, "error_code", ""),
                status_code=getattr(cause, "status_code", None),
            ), terminal_failure=not retry,
        ))
        raise ManagedIssuanceOperationError(
            "managed issuance submission failed", state,
            state="rejected" if state.terminal_failure else "indeterminate", transient=retry,
            retry_same_bytes=retry, cause=cause,
        ) from cause
    try:
        _validate_submission(state, result)
    except Exception as cause:
        raise ManagedIssuanceOperationError(
            "managed issuance receipt failed validation", state,
            state="indeterminate", retry_same_bytes=True, cause=cause,
        ) from cause
    resumable_failure = result.state == "rejected" and not issuance_rejected(
        result.error_code, result.status_code,
    )
    if resumable_failure:
        result = replace(result, state="pending")
    state = _persist(store, replace(
        state, submission=copy.deepcopy(result), last_error_code=result.error_code,
        terminal_failure=result.state == "rejected",
    ))
    if result.state == "rejected" or resumable_failure:
        raise ManagedIssuanceOperationError(
            "registry did not accept managed issuance bytes", state,
            state="indeterminate" if resumable_failure else "rejected",
            transient=resumable_failure, retry_same_bytes=resumable_failure,
        )
    return state


def _validate_submission(state: ManagedIssuanceState, result: SubmissionResult) -> None:
    from ..exceptions import ValidationError

    if not isinstance(result, SubmissionResult) or result.state not in result.VALID_STATES:
        raise ValidationError("invalid managed issuance submission state")
    if result.entry_hash and result.entry_hash != state.entry_hash:
        raise ValidationError("registry receipt refers to different issuance bytes")
    if not result.accepted:
        return
    if result.entry_hash != state.entry_hash or (
        type(result.index) is not int or result.index < 0 or result.log_ref is None
    ):
        raise ValidationError("accepted issuance lacks exact-byte acceptance facts")
    if str(result.log_ref) != f"{state.log_reference}@{result.index}" or (
        result.key_id and result.key_id != state.operational_public_key.kid
    ):
        raise ValidationError("accepted issuance reference or key mismatch")


def _persist(store: ManagedIssuanceStore, state: ManagedIssuanceState) -> ManagedIssuanceState:
    try:
        remaining_seconds()
        store.persist_managed_issuance(copy.deepcopy(state))
        remaining_seconds()
    except Exception as cause:
        raise ManagedIssuanceOperationError(
            "failed to persist managed issuance", state,
            state=state.submission.state if state.submission else "prepared",
            transient=True, retry_same_bytes=bool(state.entry_bytes), cause=cause,
        ) from cause
    return state
