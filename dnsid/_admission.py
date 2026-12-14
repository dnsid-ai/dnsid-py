"""Invocation-local admission for advertised logs, propagated to verification workers."""

from __future__ import annotations

import asyncio
import threading
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from typing import TYPE_CHECKING

from ._verification_budget import async_run_blocking, remaining_seconds, verification_budget

if TYPE_CHECKING:
    from .c2sp_tlog._discovery import Discovery, StagedStore
    from .c2sp_tlog.reader import C2spTlogReader
    from .registry import LogRegistry


class RequiresIsolation(Exception):
    """Retry shared manager acquisition privately before reading advertised trust."""


class Admission:
    def __init__(self, *, shared: bool = False) -> None:
        self.token = object()
        self.shared = shared
        self.closed = False
        self.catalog: dict[tuple[Discovery, str, str], LogRegistry] = {}
        self.readers: dict[C2spTlogReader, C2spTlogReader] = {}
        self.stores: dict[tuple[int, str], StagedStore] = {}
        self.target: str | None = None
        self.chain: set[str] = set()

    def _check_evidence(self) -> None:
        from .c2sp_tlog.errors import C2spTlogVerificationError

        remaining_seconds()
        if self.closed:
            raise C2spTlogVerificationError("discovery admission scope closed")
        for store in self.stores.values():
            store.check_evidence(self.chain)

    def publish(self, target: str, check_identity: Callable[[], object] | None = None) -> None:
        from .c2sp_tlog.errors import C2spTlogError
        from .c2sp_tlog.reader import _adapt_c2sp_error

        try:
            for store in self.stores.values():
                remaining_seconds()
                store.check()
            # Continuity rechecks can block. Validate the entire chain after them.
            if check_identity is not None:
                check_identity()
            if self.stores and target != self.target:
                raise C2spTlogError("missing verified discovery target")
            self._check_evidence()
            for store in self.stores.values():
                remaining_seconds()
                store.publish(self._check_evidence)
            for reader in self.readers:
                reader._admission_token = None
        except C2spTlogError as exc:
            raise _adapt_c2sp_error(exc) from exc

    async def async_publish(
        self, target: str, check_identity: Callable[[], object] | None = None,
    ) -> None:
        # Deliver cancellation already requested before dispatching a worker.
        await asyncio.sleep(0)
        cancel = threading.Event()
        try:
            with verification_budget(cancelled=cancel):
                await async_run_blocking(self.publish, target, check_identity)
        finally:
            cancel.set()


current: ContextVar[Admission | None] = ContextVar("log_admission", default=None)


@contextmanager
def admission(*, shared: bool = False) -> Iterator[Admission]:
    scope = Admission(shared=shared)
    token = current.set(scope)
    try:
        yield scope
    finally:
        scope.closed = True
        current.reset(token)
