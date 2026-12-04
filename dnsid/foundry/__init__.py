"""Known Foundry named creation, separate from generic DNSid APIs.

``create(name)`` loads SDK environment configuration. Applications composing file
and code configuration pass ``config=LoadedConfig(...)`` and a separate credential.
Call ``identity.active()`` to complete public readiness; no background task runs.
Create the provider's signing key first; create never provisions or selects a key.

After active(), ``result = identity.rotate(timeout=600, cancelled=event)`` generates
in the configured provider and uses the existing dual-signed KEY_ROTATION flow.
Success waits for fresh signed ku publication and verified inclusion of the exact
accepted rotation. ``result.success``, ``result.new_kid``, and ``result.old_kid``
identify the confirmed cutover. The old key is retained for operator-controlled
disablement; this method never disables or destroys a cloud key.

Submission and visibility checks back off from one to fifteen seconds under the
whole-call deadline. Interrupted rotation keeps signing paused and saves the
pending key, exact signed bytes, and idempotency key. Reopen with create and call
rotate again to resume. Active refuses to bypass pending rotation. Preserve both
the Foundry recovery store and the provider's key state.
Foundry create rejects configuration with ordinary identity fields, including
``DNSID_DOMAIN`` and ``DNSID_GOVERNANCE_ID`` environment variables. Set Foundry's
expected GI through ``foundry.governanceId`` in file/code configuration.

The module stays source-only until the server's named-Live requirements are
released. It is excluded from wheels and sdists. No server revision is certified
for this adapter; ordinary 24-hour registration replay retention is not sufficient.
"""

from ._rotation import RotationResult
from ._workflow import FoundryIdentity, create
from .errors import (
    FoundryBusy,
    FoundryDeadline,
    FoundryError,
    FoundryStateError,
    KeyMismatch,
    KeyMissing,
    KeyRevoked,
    SigningPaused,
    TerminalIdentity,
    UnsupportedAlgorithm,
    UnsupportedContract,
    UnsupportedRegistry,
    WorkflowOutcome,
)
from .store import FileFoundryStore, FoundryStore

__all__ = [
    "FileFoundryStore",
    "FoundryBusy",
    "FoundryDeadline",
    "FoundryError",
    "FoundryIdentity",
    "FoundryStateError",
    "FoundryStore",
    "KeyMismatch",
    "KeyMissing",
    "KeyRevoked",
    "RotationResult",
    "SigningPaused",
    "TerminalIdentity",
    "UnsupportedAlgorithm",
    "UnsupportedContract",
    "UnsupportedRegistry",
    "WorkflowOutcome",
    "create",
]
