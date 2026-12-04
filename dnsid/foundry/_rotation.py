"""Durable Foundry adapter for the shared operational-key rotation transaction."""

from __future__ import annotations

import threading
import uuid
from dataclasses import dataclass, fields
from typing import TYPE_CHECKING, Any

from .._utils import b64url_decode_strict, b64url_encode
from .._verification_budget import remaining_seconds, verification_budget
from ..exceptions import ManagedKeyRotationActivationError, ManagedKeyRotationSubmissionError
from ..models import JWK, KeyRotationResult, LogRef, SubmissionResult
from ._signing import WorkflowKeyProvider, provider_call
from .errors import FoundryStateError, UnsupportedContract

if TYPE_CHECKING:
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
                identity._signer.paused = True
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
                        identity._signer.paused = True
                    else:
                        identity._signer.enable(selected)

                with facade.manager(operation, provider) as manager:
                    delay = 1.0
                    while True:
                        remaining_seconds()
                        try:
                            hooks = dict(
                                persist_rotation=persist,
                                set_application_signing_paused=pause,
                            )
                            if "rotation" in operation:
                                state = manager.resume_key_rotation(
                                    facade.registry,
                                    decode_rotation(operation["rotation"]),
                                    **hooks,
                                )
                            else:
                                state = manager.rotate_operational_key(
                                    facade.registry,
                                    idempotency_key=intent["id"],
                                    **hooks,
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
                                raise
                        except ManagedKeyRotationActivationError:
                            # Acceptance alone is insufficient: ku and verified inclusion may lag.
                            pass
                        delay = _sleep(delay)
    except Exception as cause:
        error = _error(cause, operation)
        if error is cause:
            raise
        raise error from cause
