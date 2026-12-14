"""Persisted trusted-checkpoint state for append-only consistency.

A checkpoint verified in isolation proves nothing about history: a forked or
rolled-back log can serve a validly-signed checkpoint that silently drops a
rotation or revocation.  The reader remembers the highest checkpoint it has
accepted per log origin and requires every later checkpoint to extend it (the
old tree must be a prefix of the new one), rejecting a shrunk or divergent
tree.

The store is shared across reader instances (a fresh reader is built per
verification), so it must outlive a single ``verify_domain`` call.  Register
one store via :class:`C2spTlogReaderOptions` and reuse the options across all
readers so the trusted state accumulates.
"""

from __future__ import annotations

import datetime
import threading
from abc import ABC, abstractmethod
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass

from .._verification_budget import remaining_seconds
from .errors import (
    C2spCheckpointConsistencyError,
    C2spCheckpointStoreError,
    C2spLifecycleErrorCategory,
    C2spTlogParseError,
)
from .lr import validate_scope
from .merkle import sha256


@dataclass(frozen=True)
class TrustedCheckpoint:
    """The highest checkpoint accepted for one log origin."""

    origin: str
    tree_size: int
    root_hash: bytes
    witness_time: datetime.datetime
    discovery_scope: str | None = None


def _checkpoint_snapshot(checkpoint: TrustedCheckpoint) -> TrustedCheckpoint:
    """Validate caller input and retain only immutable values, with a fixed UTC zone."""
    if not isinstance(checkpoint, TrustedCheckpoint):
        raise ValueError("checkpoint must be a TrustedCheckpoint")
    _validate_origin(checkpoint.origin)
    if type(checkpoint.tree_size) is not int or checkpoint.tree_size < 0:
        raise ValueError("checkpoint tree size must be a non-negative integer")
    if type(checkpoint.root_hash) is not bytes or len(checkpoint.root_hash) != 32:
        raise ValueError("checkpoint root must be a 32-byte SHA-256 hash")
    if checkpoint.tree_size == 0 and checkpoint.root_hash != sha256():
        raise ValueError("empty checkpoint root must be SHA-256 of the empty string")
    if (
        not isinstance(checkpoint.witness_time, datetime.datetime)
        or checkpoint.witness_time.utcoffset() is None
    ):
        raise ValueError("checkpoint witness time must be timezone-aware")
    try:
        instant = checkpoint.witness_time.astimezone(datetime.UTC)
    except OverflowError as exc:
        raise ValueError("checkpoint witness time is outside the supported range") from exc
    if checkpoint.discovery_scope is not None:
        validate_scope(checkpoint.discovery_scope)
    return TrustedCheckpoint(checkpoint.origin, checkpoint.tree_size, checkpoint.root_hash, instant,
                             checkpoint.discovery_scope)


def _stored_checkpoint(
    checkpoint: TrustedCheckpoint | None, origin: str, scope: str | None = None,
) -> TrustedCheckpoint | None:
    snapshot = _snapshot_for_origin(checkpoint, origin)
    if snapshot is not None and snapshot.discovery_scope != scope:
        raise C2spCheckpointStoreError("checkpoint discovery scope mismatch")
    return snapshot


def _snapshot_for_origin(
    checkpoint: TrustedCheckpoint | None, origin: str,
) -> TrustedCheckpoint | None:
    if checkpoint is None:
        return None
    try:
        snapshot = _checkpoint_snapshot(checkpoint)
        if snapshot.origin != origin:
            raise ValueError("stored checkpoint origin mismatch")
        return snapshot
    except (ValueError, TypeError, OverflowError, C2spTlogParseError) as exc:
        raise C2spCheckpointStoreError("malformed stored checkpoint") from exc


def _validate_origin(origin: str) -> None:
    if not isinstance(origin, str) or not origin.strip():
        raise ValueError("checkpoint origin must be nonempty")


@contextmanager
def _checkpoint_lock(lock: threading.Lock) -> Iterator[None]:
    while not lock.acquire(timeout=remaining_seconds(0.05)):
        pass
    try:
        remaining_seconds()
        yield
    finally:
        lock.release()


class CheckpointStore(ABC):
    """Record of the highest trusted checkpoint per origin.

    Implementations MUST be safe for concurrent use.  Consistency enforcement
    and advancement MUST be atomic per origin (see :meth:`verify_and_advance`):
    checking a new checkpoint against the trusted one and recording it cannot
    be split, or two concurrent verifications could each accept a different
    forked extension of the same trusted checkpoint.
    """

    # Discovery stores must atomically enforce this finite limit and scope ownership.
    max_discovery_origins: int | None = None

    @abstractmethod
    def get(self, origin: str) -> TrustedCheckpoint | None:
        """Return the trusted checkpoint for *origin*, or None if unseen."""

    @abstractmethod
    def put(self, checkpoint: TrustedCheckpoint) -> None:
        """Unconditionally record *checkpoint* if it advances *origin*.

        Bypasses consistency checking; intended for seeding trusted state, not
        for the verification path (use :meth:`verify_and_advance`).
        """

    @abstractmethod
    def verify_and_advance(
        self,
        candidate: TrustedCheckpoint,
        verify: Callable[[TrustedCheckpoint | None], None],
    ) -> None:
        """Atomically check consistency and advance the trusted checkpoint.

        Under the per-origin lock: load the trusted checkpoint, call *verify*
        with it (which MUST raise if *candidate* is a rollback or fork of that
        trusted state), then record *candidate* if it advances the tree.
        Implementations must validate inputs and stored records, return immutable
        snapshots, and check the invocation budget before publication and while
        waiting for locks. Storage failures raise C2spCheckpointStoreError;
        callback failures retain their original type and cause.

        Holding the lock across verify and advance serializes concurrent
        verifications of one origin, so an equivocating log cannot get two
        forked extensions accepted against the same trusted checkpoint.
        """


class InMemoryCheckpointStore(CheckpointStore):
    """Process-lifetime trusted-checkpoint store (the default).

    Resists rollback and fork only while this same store instance is retained.
    Creating a new store or registry loses remembered trust even without a
    process restart; the next checkpoint is trusted on first contact. A verifier
    that must resist cross-restart rollback MUST inject a deployment-provided
    durable ``CheckpointStore``; the SDK supplies only in-memory storage. It does
    not emit a runtime warning when this default is selected.
    """

    max_discovery_origins: int

    def __init__(self, *, max_discovery_origins: int = 4096) -> None:
        """Set a finite discovery capacity. Pinned checkpoints do not consume it."""
        if type(max_discovery_origins) is not int or max_discovery_origins < 1:
            raise ValueError("max_discovery_origins must be a positive integer")
        self.max_discovery_origins = max_discovery_origins
        self._discovery_count = 0
        self._by_origin: dict[str, TrustedCheckpoint] = {}
        self._meta = threading.Lock()
        # Untrusted prefixes must not allocate permanent locks before admission.
        self._origin_locks = [threading.Lock() for _ in range(256)]

    def _lock_for(self, origin: str) -> threading.Lock:
        return self._origin_locks[hash(origin) % len(self._origin_locks)]

    @contextmanager
    def _locked(self, origin: str) -> Iterator[None]:
        _validate_origin(origin)
        with _checkpoint_lock(self._lock_for(origin)):
            yield

    def get(self, origin: str) -> TrustedCheckpoint | None:
        """Return the immutable trusted checkpoint for *origin*, or None if unseen."""
        with self._locked(origin):
            return _snapshot_for_origin(self._by_origin.get(origin), origin)

    def put(self, checkpoint: TrustedCheckpoint) -> None:
        """Seed advancing state without proof checks; reject equal-size conflicts."""
        self.verify_and_advance(checkpoint, lambda stored: None)

    def verify_and_advance(
        self,
        candidate: TrustedCheckpoint,
        verify: Callable[[TrustedCheckpoint | None], None],
    ) -> None:
        """Run *verify* and record *candidate* under the per-origin lock.

        Exceptions raised by *verify* propagate and leave the trusted
        checkpoint for the origin unchanged.
        """
        candidate = _checkpoint_snapshot(candidate)
        with self._locked(candidate.origin):
            current = _stored_checkpoint(self._by_origin.get(candidate.origin), candidate.origin,
                                         candidate.discovery_scope)
            verify(current)
            if current is None and candidate.discovery_scope is not None:
                with _checkpoint_lock(self._meta):
                    if self._discovery_count >= self.max_discovery_origins:
                        raise C2spCheckpointStoreError("discovery origin capacity exhausted")
                    remaining_seconds()
                    self._advance_locked(candidate)
                    self._discovery_count += 1
            else:
                remaining_seconds()
                self._advance_locked(candidate)

    def _advance_locked(self, checkpoint: TrustedCheckpoint) -> None:
        current = self._by_origin.get(checkpoint.origin)
        if (
            current is not None
            and checkpoint.tree_size == current.tree_size
            and checkpoint.root_hash != current.root_hash
        ):
            raise C2spCheckpointConsistencyError(
                "equal-size checkpoint has a conflicting root",
                category=C2spLifecycleErrorCategory.LOG_FORK,
                trusted=current,
                observed=checkpoint,
            )
        if current is None or checkpoint.tree_size >= current.tree_size:
            self._by_origin[checkpoint.origin] = checkpoint
