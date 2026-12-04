"""Structured Foundry workflow failures; wire codes are never renamed."""

from __future__ import annotations

from ..exceptions import FoundryError as FoundryError
from ..exceptions import UnsupportedRegistry as UnsupportedRegistry


class KeyMissing(FoundryError):
    """The provider has no signing key; the operator must create it first."""

    category = "KEY_MISSING"


class KeyMismatch(FoundryError):
    """The provider does not match the established identity binding."""

    category = "KEY_MISMATCH"


class KeyRevoked(FoundryError):
    """The registry explicitly reported a revoked organization credential."""

    category = "KEY_REVOKED"


class SigningPaused(FoundryError):
    """Application signing awaits verified setup or binding recovery."""

    category = "signing_paused"


class UnsupportedContract(FoundryError):
    """A response or configuration cannot satisfy the supported contract."""

    category = "unsupported_contract"


class UnsupportedAlgorithm(FoundryError):
    """Named Live creation requires Ed25519 with EdDSA."""

    category = "unsupported_algorithm"


class FoundryBusy(FoundryError):
    """Another caller owns this operation until the caller's deadline."""

    category = "busy"


class FoundryDeadline(FoundryError):
    """The finite invocation budget ended; persisted progress remains."""

    category = "deadline"


class WorkflowOutcome(FoundryError):
    """The registry requires customer action or reports an error outcome."""

    category = "workflow_outcome"


class TerminalIdentity(FoundryError):
    """A revoked or retired identity cannot be replaced through create."""

    category = "terminal"


class FoundryStateError(FoundryError):
    """Missing, corrupt, or conflicting recovery state prevents mutation."""

    category = "state"
