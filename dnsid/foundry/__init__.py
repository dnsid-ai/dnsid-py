"""Known Foundry named creation, separate from generic DNSid APIs.

``create(name)`` loads SDK environment configuration. Applications composing file
and code configuration pass ``config=LoadedConfig(...)`` and a separate credential.
When neither ``config.log_trust`` nor ``deps.log_registry`` is supplied, ``create()``
defaults to DNSid-managed log trust (``LogTrust(managed=True)``).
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
rotate again to resume. Active refuses to bypass pending rotation. A definitive
rejection or pre-submission validation failure restores signing only after fresh
public verification confirms the old provider key is still current and ACTIVE.
Failed state is archived; an accepted or uncertain submission is never abandoned.
If that verification is unavailable, signing stays paused and the failure is kept
for a later retry. Preserve both the Foundry store and the provider's key state.

The pause and drain cover this handle and profiles using its identity_manager(),
not other handles or processes. Use one signing handle per identity, or quiesce
all other signers before rotating and reopen them after confirmation. A shared
recovery store serializes workflows; it does not coordinate application signing
across replicas. Retaining the old key does not keep it current in public ku.

For config-loaded AWS KMS, the store saves canonical active, pending, and retained
KMS key references after lifecycle changes. Create reopens that state using the
same configured key source, so keyRef need not be changed after rotation. Back up
this non-secret recovery state; it does not contain or recreate private keys.
Injected providers remain responsible for reopening their own lifecycle state.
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
