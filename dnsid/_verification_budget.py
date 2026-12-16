"""One cooperative, monotonic budget shared by nested verification operations.

Injected blocking dependencies must honor ``remaining_seconds()`` and check
cancellation between reads; Python cannot forcibly interrupt arbitrary callbacks.
"""

import asyncio
import contextvars
import math
import threading
import time
from collections.abc import Awaitable, Callable, Iterator
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import contextmanager, nullcontext
from contextvars import ContextVar
from functools import wraps
from typing import Any, ParamSpec, TypeVar

import httpx

from .enums import VerificationCode
from .exceptions import ArgumentError, VerificationError

_budget: ContextVar[tuple[float, tuple[threading.Event, ...]] | None] = ContextVar(
    "dnsid_verification_budget", default=None
)
_background_work: ContextVar[Callable[[Future[Any]], None] | None] = ContextVar(
    "dnsid_background_work", default=None
)
P = ParamSpec("P")
T = TypeVar("T")
U = TypeVar("U")

# Process-owned; managers drain their tracked futures, not other managers' work.
_blocking_executor = ThreadPoolExecutor(thread_name_prefix="dnsid-blocking")


class BudgetExhausted(VerificationError):
    """The invocation deadline passed or a sibling cancelled this work.

    Never a definitive verification result; concurrent branches use it to
    tell "cancelled because my sibling failed" apart from a real failure.
    """

    def __init__(self) -> None:
        super().__init__(
            VerificationCode.DEADLINE_EXCEEDED,
            "verification deadline exceeded or cancelled",
            transient=True,
        )


def remaining_seconds(maximum: float = 30.0) -> float:
    """Return a child timeout without restarting the invocation's clock."""
    if (
        isinstance(maximum, bool)
        or not isinstance(maximum, int | float)
        or not math.isfinite(maximum)
        or maximum < 0
    ):
        raise ArgumentError("child timeout must be finite and non-negative")
    current = _budget.get()
    if current is None:
        return maximum
    deadline, cancelled = current
    remaining = deadline - time.monotonic()
    if remaining <= 0 or any(event.is_set() for event in cancelled):
        raise BudgetExhausted()
    return min(maximum, remaining)


@contextmanager
def verification_budget(
    timeout: float = 30.0, *, cancelled: threading.Event | None = None
) -> Iterator[None]:
    """Limit this caller; nested budgets cannot extend their parent.

    Exceeding the budget raises VerificationError with DEADLINE_EXCEEDED and
    transient=True. Shared identity evidence has a separate 30-second budget;
    ending this caller's wait does not end work needed by another caller.
    """
    if (
        isinstance(timeout, bool)
        or not isinstance(timeout, int | float)
        or not math.isfinite(timeout)
        or timeout <= 0
    ):
        raise ArgumentError("verification timeout must be a finite positive number")
    parent = _budget.get()
    deadline = time.monotonic() + timeout
    events: tuple[threading.Event, ...] = (cancelled,) if cancelled is not None else ()
    if parent is not None:
        deadline = min(deadline, parent[0])
        events += parent[1]
    token = _budget.set((deadline, events))
    try:
        remaining_seconds()
        yield
        remaining_seconds()
    finally:
        _budget.reset(token)


@contextmanager
def recovery_write_budget() -> Iterator[None]:
    """Allow five seconds to persist recovery state after cancellation or timeout.

    Only use this for required cleanup. The caller's deadline and cancellation
    are restored on exit. Writes must cooperate by checking remaining_seconds();
    this cannot interrupt blocking filesystem calls.
    """
    token = _budget.set((time.monotonic() + 5.0, ()))
    try:
        yield
    finally:
        _budget.reset(token)


@contextmanager
def track_verification_work(track: Callable[[Future[Any]], None]) -> Iterator[None]:
    """Keep private async work drainable after its caller is cancelled."""
    token = _background_work.set(track)
    try:
        yield
    finally:
        _background_work.reset(token)


def verification_work_context(
    track_work: Callable[[Future[Any]], None], *, independent: bool = False,
) -> contextvars.Context:
    """Track worker branches and optionally detach the shared-work budget."""
    context = contextvars.copy_context()
    if independent:
        context.run(_budget.set, (time.monotonic() + 30.0, ()))
    context.run(_background_work.set, track_work)
    return context


def submit_blocking(
    function: Callable[P, T], *args: P.args, **kwargs: P.kwargs,
) -> Future[T]:
    """Submit budgeted, tracked work to the process-owned bounded pool."""
    context = contextvars.copy_context()

    def run() -> T:
        remaining_seconds()
        return function(*args, **kwargs)

    future = _blocking_executor.submit(context.run, run)
    track_work = _background_work.get()
    if track_work is not None:
        track_work(future)
    return future


async def async_run_blocking(function: Callable[P, T], *args: P.args, **kwargs: P.kwargs) -> T:
    """Offload to a process-owned bounded pool; track work through cancellation."""
    return await async_wait_for_verification(submit_blocking(function, *args, **kwargs))


async def async_wait_for_verification(future: Future[T]) -> T:
    """Await shared work without cancelling it; observe failures after cancellation."""
    waiter = asyncio.wrap_future(future)
    waiter.add_done_callback(lambda done: None if done.cancelled() else done.exception())
    return await asyncio.shield(waiter)


def wait_for_verification(future: Future[T]) -> T:
    """Wait using this caller's budget, without cancelling another caller's work."""
    while True:
        try:
            return future.result(timeout=remaining_seconds(0.05))
        except TimeoutError:
            if future.done():
                raise


class _BranchCancellation(threading.Event):
    """Internal sibling cancellation, not cancellation of the caller's invocation."""


def _require_invocation_budget() -> None:
    current = _budget.get()
    if current is not None:
        deadline, events = current
        if time.monotonic() >= deadline or any(
            event.is_set() for event in events if not isinstance(event, _BranchCancellation)
        ):
            raise BudgetExhausted()


def _replaceable_identity_failure(error: BaseException | None) -> bool:
    return isinstance(error, VerificationError) and (
        error.code != VerificationCode.DEADLINE_EXCEEDED
        and (error.code == VerificationCode.HTTP_ERROR or error.transient)
    )


def _inactive_status(error: BaseException | None) -> bool:
    return (
        isinstance(error, VerificationError)
        and error.code == VerificationCode.STATUS_NOT_ACTIVE
        and error.agent_state is not None
    )


def _secondary_precedes(
    primary: BaseException | None, secondary: BaseException | None, *, status: bool,
) -> bool:
    if not _replaceable_identity_failure(primary):
        return False
    if status:
        return _inactive_status(secondary)
    # A history preload's observed integrity failure must survive a ku HTTP refusal.
    return (
        isinstance(secondary, VerificationError)
        and secondary.code in {
            VerificationCode.TLS_ERROR, VerificationCode.FETCH_POLICY_DENIED,
            VerificationCode.RECORD_INVALID, VerificationCode.SIGNATURE_INVALID,
            VerificationCode.KEY_AGE_EXCEEDED, VerificationCode.LOG_ERROR,
        } and not secondary.transient
    )


def run_concurrently(
    primary: Callable[[], T], secondary: Callable[[], U], *, status_precedence: bool = False,
) -> tuple[T, U]:
    """Run branches within one budget, preserving identity failures over status.

    With status_precedence, runtime HTTP and transient identity failures wait
    for status and yield to a validated inactive state. Integrity failures win.
    Cancelled blocking adapters must finish on their own bounded timeout.
    """
    cancel = _BranchCancellation()
    context = contextvars.copy_context()

    def guarded_secondary() -> U:
        try:
            with verification_budget(cancelled=cancel):
                return secondary()
        except BaseException as exc:
            if not status_precedence or _inactive_status(exc):
                cancel.set()
            raise

    pool = ThreadPoolExecutor(max_workers=1)
    future: Future[U] = pool.submit(context.run, guarded_secondary)
    pool.shutdown(wait=False)
    track_work = _background_work.get()
    if track_work is not None:
        track_work(future)
    try:
        with verification_budget(cancelled=cancel):
            primary_result = primary()
    except BudgetExhausted:
        _require_invocation_budget()
        if cancel.is_set():
            secondary_error = future.exception()
            if secondary_error is not None and not isinstance(secondary_error, BudgetExhausted):
                raise secondary_error
        cancel.set()
        raise
    except BaseException as primary_error:
        _require_invocation_budget()
        if status_precedence and _replaceable_identity_failure(primary_error):
            try:
                wait_for_verification(future)
            except BaseException as secondary_error:
                _require_invocation_budget()
                if _secondary_precedes(primary_error, secondary_error, status=True):
                    raise secondary_error
            _require_invocation_budget()
        else:
            cancel.set()
            if future.done() and not future.cancelled():
                observed_error = future.exception()
                if _secondary_precedes(primary_error, observed_error, status=False):
                    assert observed_error is not None  # noqa: S101
                    raise observed_error
        raise
    _require_invocation_budget()
    return primary_result, wait_for_verification(future)


async def async_run_concurrently(
    primary: Callable[[], Awaitable[T]], secondary: Callable[[], Awaitable[U]],
    *, status_precedence: bool = False,
) -> tuple[T, U]:
    """Await branches with the synchronous failure precedence and cancellation rules."""
    cancel = _BranchCancellation()
    tasks: list[asyncio.Task[Any]] = []
    cancelled: asyncio.CancelledError | None = None

    async def guarded(work: Callable[[], Awaitable[Any]], identity: bool) -> Any:
        try:
            with verification_budget(cancelled=cancel):
                return await work()
        except BaseException as exc:
            if not status_precedence or (
                identity and not _replaceable_identity_failure(exc)
            ) or (not identity and _inactive_status(exc)):
                cancel.set()
            raise

    try:
        for index, work in enumerate((primary, secondary)):
            coroutine = guarded(work, index == 0)
            try:
                tasks.append(asyncio.create_task(coroutine))
            except BaseException:
                coroutine.close()
                raise
        pending = set(tasks)
        while pending:
            done, pending = await asyncio.wait(pending, return_when=asyncio.FIRST_COMPLETED)
            if cancel.is_set() or any(task.cancelled() for task in done):
                break
    except asyncio.CancelledError as exc:
        cancelled = exc
    finally:
        for task in tasks:
            if not task.done():
                cancel.set()
                task.cancel()
        try:
            await asyncio.gather(*tasks, return_exceptions=True)
        except asyncio.CancelledError as exc:
            cancelled = exc
    _require_invocation_budget()
    current = _budget.get()
    sibling_cancelled = current is not None and any(
        isinstance(event, _BranchCancellation) and event.is_set() for event in current[1]
    )
    if cancelled is not None and not sibling_cancelled:
        raise cancelled
    errors = [asyncio.CancelledError() if task.cancelled() else task.exception() for task in tasks]
    if len(errors) == 2 and _secondary_precedes(
        errors[0], errors[1], status=status_precedence,
    ):
        error = errors[1]
        assert error is not None  # noqa: S101
        raise error
    for error in errors:
        if error is not None and not isinstance(error, (BudgetExhausted, asyncio.CancelledError)):
            raise error
    if cancelled is not None:
        raise cancelled
    for error in errors:
        if error is not None:
            raise error
    return tasks[0].result(), tasks[1].result()


def bounded_http_timeout(timeout: float | httpx.Timeout | None = None) -> httpx.Timeout:
    """Clamp every HTTP phase to the remaining invocation budget."""
    value = httpx.Timeout(timeout) if timeout is not None else httpx.Timeout(10.0)
    return httpx.Timeout(
        **{
            name: remaining_seconds(limit if limit is not None else 30.0)
            for name, limit in value.as_dict().items()
        }
    )


def async_verification_operation(
    function: Callable[P, Awaitable[T]],
) -> Callable[P, Awaitable[T]]:
    """Apply the shared verification budget without blocking the event loop."""

    @wraps(function)
    async def bounded(*args: P.args, **kwargs: P.kwargs) -> T:
        with verification_budget() if _budget.get() is None else nullcontext():
            remaining_seconds()
            current = _budget.get()
            if current is None:
                raise BudgetExhausted()
            try:
                async with asyncio.timeout(current[0] - time.monotonic()):
                    result = await function(*args, **kwargs)
                    remaining_seconds()
                    return result
            except TimeoutError as exc:
                raise BudgetExhausted() from exc

    return bounded


def verification_operation(function: Callable[P, T]) -> Callable[P, T]:
    """Start the default 30-second budget only at the outermost entry point."""

    @wraps(function)
    def bounded(*args: P.args, **kwargs: P.kwargs) -> T:
        if _budget.get() is not None:
            remaining_seconds()
            result = function(*args, **kwargs)
            remaining_seconds()
            return result
        with verification_budget():
            return function(*args, **kwargs)

    return bounded
