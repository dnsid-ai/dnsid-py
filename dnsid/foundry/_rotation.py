"""Durable Foundry adapter for the shared operational-key rotation transaction."""

from __future__ import annotations

import copy
import threading
import uuid
from dataclasses import dataclass, fields
from typing import TYPE_CHECKING, Any

from .._utils import b64url_decode_strict, b64url_encode
from .._verification_budget import remaining_seconds, verification_budget
from ..c2sp_tlog.errors import C2spTlogParseError, C2spTlogVerificationError
from ..exceptions import (
    ArgumentError,
    ManagedKeyRotationActivationError,
    ManagedKeyRotationSubmissionError,
    RegistryRequestError,
    ValidationError,
)
from ..models import JWK, KeyRotationResult, LogRef, SubmissionResult
from ._signing import WorkflowKeyProvider, provider_call
from .errors import FoundryError, FoundryStateError, UnsupportedContract

if TYPE_CHECKING:
    from ..manager import IdentityManager
    from ._workflow import FoundryIdentity


@dataclass(frozen=True)
class RotationResult:
    """Confirmed rotation; the operator may now disable old_kid in the provider."""

    success: bool
    new_kid: str
    old_kid: str


def encode_rotation(state: KeyRotationResult) -> dict[str, Any]:
    """Save only public bindings and exact signed bytes, never provider secrets."""
    result = {field.name: getattr(state, field.name) for field in fields(state)}
    result["entry_bytes"] = b64url_encode(state.entry_bytes)
    if state.previous_public_key is not None:
        result["previous_public_key"] = state.previous_public_key.to_dict()
    if state.submission is not None:
        result["submission"] = {
            field.name: getattr(state.submission, field.name)
            for field in fields(state.submission)
            if field.name not in {"raw", "log_ref"}
        }
        result["submission"]["log_ref"] = (
            str(state.submission.log_ref) if state.submission.log_ref else None
        )
    return result


def decode_rotation(raw: dict[str, Any]) -> KeyRotationResult:
    """Decode saved state; the coordinator validates its bindings before mutation."""
    values = dict(raw)
    values["entry_bytes"] = b64url_decode_strict(values["entry_bytes"])
    if values.get("previous_public_key") is not None:
        values["previous_public_key"] = JWK.from_dict(values["previous_public_key"])
    if values.get("submission") is not None:
        submission = dict(values["submission"])
        if submission.get("log_ref"):
            submission["log_ref"] = LogRef.parse(submission["log_ref"])
        values["submission"] = SubmissionResult(**submission)
    return KeyRotationResult(**values)


def _restore_old_binding(
    identity: FoundryIdentity,
    operation: dict[str, Any],
    manager: IdentityManager,
    cause: Exception,
) -> None:
    """Abandon only a definitive failure, and only while the old binding is still public."""
    try:
        selected = provider_call(identity._facade.provider.signing_key)
        expected = JWK.from_dict(operation.get("currentPublicKey", operation["initialPublicKey"]))
        if (selected.kid, selected.thumbprint()) != (expected.kid, expected.thumbprint()):
            raise FoundryStateError("cannot restore a changed provider key")
        observed = manager.verify_local_publication()
        identity._facade.check_public(operation, observed, selected)
        if manager.verify_log_evidence(observed).logged_state != "ACTIVE":
            raise FoundryStateError("cannot restore a terminal lifecycle")
        restored = copy.deepcopy(operation)
        if "rotation" in restored:
            restored["lastRotation"] = restored.pop("rotation")
        restored["lastRotationIntent"] = restored.pop("rotationIntent")
        restored["signingPaused"] = False
        identity._facade.save(identity._key, restored)
        operation.clear()
        operation.update(restored)
        identity._signer.enable(selected)
    except Exception as restore_error:
        error = FoundryError(
            "old signing binding could not be restored; retry rotate() after verification recovers",
            operation=operation,
            resumable=True,
            cause=cause,
        )
        error.add_note(f"restoration failed: {restore_error}")
        raise error from cause


def rotate(
    identity: FoundryIdentity,
    *,
    timeout: float,
    cancelled: threading.Event | None,
) -> RotationResult:
    from ._workflow import _error, _registry_outcome, _sleep

    facade, key = identity._facade, identity._key
    operation = identity._operation
    try:
        with verification_budget(timeout, cancelled=cancelled):
            with facade.locked_operation(key, identity._signer) as operation:
                if not operation or operation.get("domain") != identity.domain:
                    raise FoundryStateError("saved identity is missing or changed")
                identity._operation = operation
                if operation["phase"] != "complete":
                    raise UnsupportedContract("call active() before rotate()")
                org, gi = facade.onboarding()
                facade.bindings(operation, org, gi)
                _registry_outcome(operation)
                if "rotation" not in operation:
                    facade.signing_key(operation)
                identity._signer.pause_and_drain()
                operation["signingPaused"] = True
                intent = operation.setdefault("rotationIntent", {"id": str(uuid.uuid4())})
                facade.save(key, operation)

                class RotationProvider(WorkflowKeyProvider):
                    def generation_algorithm(self) -> str:
                        return provider_call(self.provider.generation_algorithm)

                    def generate_key(self) -> str:
                        if "kid" not in intent:
                            intent["kid"] = provider_call(self.provider.generate_key)
                            facade.save(key, operation)
                        return str(intent["kid"])

                    def activate(self, kid: str) -> None:
                        provider_call(self.provider.activate, kid)

                    def supersede(self, kid: str, *, allow_active: bool = False) -> None:
                        # Retain old key material for operator-controlled disablement.
                        pass

                provider = RotationProvider(facade.provider)

                def persist(state: KeyRotationResult) -> None:
                    operation["rotation"] = encode_rotation(state)
                    facade.save(key, operation)

                def pause(paused: bool) -> None:
                    operation["signingPaused"] = paused
                    if not paused:
                        selected = provider.signing_key()
                        operation["currentPublicKey"] = selected.to_dict()
                    facade.save(key, operation)
                    if paused:
                        identity._signer.pause_and_drain()
                    else:
                        identity._signer.enable(selected)

                with facade.manager(operation, provider) as manager:
                    delay = 1.0
                    while True:
                        remaining_seconds()
                        try:
                            if "rotation" in operation:
                                state = manager.resume_key_rotation(
                                    facade.registry,
                                    decode_rotation(operation["rotation"]),
                                    persist_rotation=persist,
                                    set_application_signing_paused=pause,
                                )
                            else:
                                state = manager.rotate_operational_key(
                                    facade.registry,
                                    idempotency_key=intent["id"],
                                    persist_rotation=persist,
                                    set_application_signing_paused=pause,
                                )
                            if state.activated and not state.application_signing_paused:
                                selected = provider.signing_key()
                                operation["currentPublicKey"] = selected.to_dict()
                                operation["signingPaused"] = False
                                operation["lastRotation"] = operation.pop("rotation")
                                operation.pop("rotationIntent", None)
                                facade.save(key, operation)
                                identity._signer.enable(selected)
                                return RotationResult(True, state.new_kid, state.previous_kid)
                        except ManagedKeyRotationSubmissionError as cause:
                            if not cause.retry_same_bytes:
                                # Invalid or indeterminate receipts are not proof of rejection.
                                saved_submission = operation.get("rotation", {}).get("submission")
                                if saved_submission and saved_submission.get("state") == "rejected":
                                    _restore_old_binding(identity, operation, manager, cause)
                                raise
                        except RegistryRequestError as cause:
                            if not cause.transient and "rotation" not in operation:
                                _restore_old_binding(identity, operation, manager, cause)
                            raise
                        except (
                            ArgumentError,
                            ValidationError,
                            C2spTlogParseError,
                            C2spTlogVerificationError,
                        ) as cause:
                            # Completed bytes are saved before any submission can be attempted.
                            if "rotation" not in operation:
                                _restore_old_binding(identity, operation, manager, cause)
                            raise
                        except ManagedKeyRotationActivationError as cause:
                            # Local failures need operator action, not visibility polling.
                            if not cause.retry_publication:
                                raise
                        delay = _sleep(delay)
    except Exception as cause:
        error = _error(cause, operation)
        if error is cause:
            raise
        raise error from cause
