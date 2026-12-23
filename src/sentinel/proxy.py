"""Execution proxy: the only component that invokes tool callables (C-10).

Implements decision record C1.4 rules 2, 3 and 5 (binding, invocation,
single-use claim, D-25), C2.7 (path re-resolution), C3.5 rule 8 with D-27 and
D-31 (the ``tool_call_id`` guard), the C1.6 interruption handling (D-14) and
the D-19 output-filter failure rule. It is two-phase (interpretation I-12),
matching the C4.3 audit order:

1. ``ExecutionProxy.claim(request, decision, context, mode=...)`` checks that
   the ALLOW decision is bound to this exact request (else ``ACTION_MISMATCH``,
   I-13), resolves the tool in the registry (the only source of the callable
   and of ``path_args``), claims the decision once (``DECISION_ALREADY_USED``,
   keyed by the action digest, I-14) and claims the guard key
   ``(agent_id, session_id, tool_call_id)`` if a ``tool_call_id`` is present
   (``DUPLICATE_TOOL_CALL`` / ``GUARD_CAPACITY_EXHAUSTED``). It returns a
   ``ProxyRun``; a refused run carries its ``outcome`` and never executes.
2. The pipeline (C-11) commits ``EXECUTION_STARTED``.
3. ``run.execute()`` (sync tools) or ``await run.execute_async()`` (async
   tools) re-resolves every path argument with ``paths.reverify``
   (``RESTRICTED_PATH`` if any changed), sets ``entered``, calls the
   registered callable with a fresh copy of ``decision.action.arguments``,
   applies the output filter, and retires the guard entry.

Outcomes report facts, never decisions: ``error_code``, a truthful
``execution`` state, whether the filtered output is released, and structured
diagnostics (D-29 fields only: exception type, module, function, line,
stage; never message text or file paths). A ``BaseException`` after
``entered`` sets ``run.state == "interrupted"`` and propagates unchanged.

Coroutine finalization (K3, K4; owner 2026-11-18): when ``execute_async``'s
coroutine is closed outside its own Task's step (garbage collection of a
pending task, or an explicit ``close()``), the handler may run on any thread
at any point, possibly while that thread holds a Sentinel lock. It then takes
no blocking lock: the run is marked as usual (``not_started`` /
``interrupted``) and its guard entry is queued with
``ToolCallGuard.retire_deferred``, which the guard applies at its next
``claim`` or ``len``. ``ProxyRun.abandon_deferred`` is the matching
non-blocking abandon for a claimed run whose owner is being finalized.

Not done here: validation, identity, detection, policy, audit and the mapping
to ``PipelineResult`` (C-11). Re-resolution narrows but does not close the
window before the tool's own ``open`` (C2). Both guards are process-local.
This module is internal.
"""

from __future__ import annotations

import asyncio
import inspect
import math
import queue
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from sentinel.action import AuthorizedAction, action_digest
from sentinel.exceptions import ConfigurationError, InvalidRequestError
from sentinel.models import (
    ACTION_MISMATCH,
    DECISION_ALREADY_USED,
    DUPLICATE_TOOL_CALL,
    GUARD_CAPACITY_EXHAUSTED,
    INTERNAL_ERROR,
    INVALID_DELEGATION,
    OUTPUT_BLOCKED,
    OUTPUT_FILTER_FAILED,
    RESTRICTED_PATH,
    TOOL_DEFINITION_CHANGED,
    TOOL_FAILED,
    TOOL_TIMEOUT,
    Decision,
    Execution,
    SecurityContext,
    SecurityDecision,
    SecurityRequest,
)
from sentinel.output import Mediated, OutputBlocked
from sentinel.paths import reverify
from sentinel.registry import RegisteredTool, ToolRegistry

__all__ = [
    "DEFAULT_GUARD_CAPACITY",
    "DEFAULT_GUARD_TTL_SECONDS",
    "Diagnostics",
    "ExecutionProxy",
    "ProxyOutcome",
    "ProxyRun",
    "ToolCallGuard",
    "pass_through_filter",
]

#: D-31 defaults (rev. 11): TTL counted from the terminal state, and capacity.
DEFAULT_GUARD_TTL_SECONDS = 300.0
DEFAULT_GUARD_CAPACITY = 10_000

_MODES = ("sync", "async")


def pass_through_filter(output: Any) -> Any:
    """Return ``output`` unchanged. Not a security filter (filtering is C-14)."""
    return output


def _finite_real(value: object) -> bool:
    """Whether ``value`` is a finite ``int`` or ``float`` (``bool`` excluded)."""
    return type(value) in (int, float) and math.isfinite(value)


#: The event loop and Task a coroutine runs in, captured when it starts.
_Owner = tuple[asyncio.AbstractEventLoop, "asyncio.Task[Any] | None"]


def _task_owner() -> _Owner:
    """The running loop and current Task; call at the top of a coroutine."""
    loop = asyncio.get_running_loop()
    return loop, asyncio.current_task(loop)


def _outside_own_step(owner: _Owner) -> bool:
    """Whether code runs outside its own Task's step (K3; owner 2026-11-18).

    True for coroutine finalization and an explicit ``close()``: the
    coroutine is then not being stepped by the Task it started in. An
    exception raised by tool or Sentinel code inside the step (including a
    ``GeneratorExit``) gives ``False``. Lock-free (a dict lookup), so it is
    safe on any thread. If the Task is unknown, or the check itself fails
    (for example during interpreter teardown), it answers ``True``: the
    caller then does no blocking work, which fails safe.
    """
    loop, task = owner
    if task is None:
        return True
    try:
        return asyncio.current_task(loop) is not task
    except Exception:
        return True


# ------------------------------------------------------------------ guard


class ToolCallGuard:
    """At-most-once guard per ``(agent_id, session_id, tool_call_id)`` (D-31).

    An entry is in flight from its claim until ``retire``; in-flight entries
    never expire. ``retire`` sets expiry to terminal time + TTL. Expired
    entries are purged before each claim. An unexpired entry is never evicted:
    a full guard refuses new claims. Process-local; not shared across
    workers or hosts.
    """

    def __init__(
        self,
        *,
        ttl_seconds: float = DEFAULT_GUARD_TTL_SECONDS,
        capacity: int = DEFAULT_GUARD_CAPACITY,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        """Create an empty guard.

        Args:
            ttl_seconds: lifetime of an entry after its request's terminal
                state; a positive, finite number.
            capacity: maximum number of entries; a positive ``int``.
            clock: a monotonic clock returning finite numbers (injectable).

        Raises:
            ConfigurationError: any setting is invalid.
        """
        if not _finite_real(ttl_seconds) or ttl_seconds <= 0:
            raise ConfigurationError("ttl_seconds must be a positive finite number")
        if type(capacity) is not int or capacity <= 0:
            raise ConfigurationError("capacity must be a positive int")
        if not callable(clock):
            raise ConfigurationError("clock must be callable")
        first = clock()
        if not _finite_real(first):
            raise ConfigurationError("clock must return a finite number")
        self._ttl = float(ttl_seconds)
        self._capacity = capacity
        self._clock = clock
        self._last = first
        self._entries: dict[tuple[str, str, str], float | None] = {}
        self._lock = threading.Lock()
        # Retirements queued from finalizers (K4). ``SimpleQueue.put`` is
        # documented as reentrant and safe in ``__del__``: it never takes a
        # lock that a finalizer's thread might already hold.
        self._deferred: queue.SimpleQueue[tuple[str, str, str]] = queue.SimpleQueue()

    @property
    def ttl_seconds(self) -> float:
        """Lifetime of an entry after its request's terminal state."""
        return self._ttl

    @property
    def capacity(self) -> int:
        """Maximum number of entries."""
        return self._capacity

    def __len__(self) -> int:
        """Number of entries currently held (in flight or unexpired).

        Applies queued deferred retirements first.
        """
        with self._lock:
            now = self._valid_now()
            if now is not None:
                self._drain(now)
            return len(self._entries)

    def _now(self) -> float:
        """Read the clock; refuse invalid values (I-16). Call under the lock."""
        now = self._clock()
        if not _finite_real(now):
            raise RuntimeError("guard clock returned an invalid value")
        return now

    def claim(self, key: tuple[str, str, str]) -> str | None:
        """Claim ``key``; return ``None`` or the refusal's error code.

        Raises:
            RuntimeError: the clock returned an invalid value or moved
                backwards (I-16); nothing is claimed.
        """
        with self._lock:
            now = self._now()
            if now < self._last:
                raise RuntimeError("guard clock moved backwards")
            self._last = now
            self._drain(now)
            expired = [
                k
                for k, expiry in self._entries.items()
                if expiry is not None and expiry <= now
            ]
            for k in expired:
                del self._entries[k]
            if key in self._entries:
                return DUPLICATE_TOOL_CALL
            if len(self._entries) >= self._capacity:
                return GUARD_CAPACITY_EXHAUSTED
            self._entries[key] = None
            return None

    def retire(self, key: tuple[str, str, str]) -> None:
        """Mark ``key``'s request terminal: it expires TTL from now.

        Never raises. If the clock is invalid or moved backwards, the entry
        stays in flight (it never expires), which fails closed (I-16).
        """
        with self._lock:
            if key not in self._entries or self._entries[key] is not None:
                return
            now = self._valid_now()
            if now is not None:
                self._entries[key] = now + self._ttl

    def retire_deferred(self, key: tuple[str, str, str]) -> None:
        """Queue ``key``'s retirement without taking any lock (K4).

        For finalizers, which may run on a thread that already holds this
        guard's lock. The entry stays in flight until the next ``claim`` or
        ``len`` applies the queue under the lock; its TTL starts then, which
        is never earlier than the terminal state (D-31). Never raises.
        """
        self._deferred.put(key)

    def _valid_now(self) -> float | None:
        """A valid, non-decreasing clock reading, or ``None`` (I-16).

        Call under the lock. Advances the last reading.
        """
        try:
            now = self._now()
        except RuntimeError:
            return None
        if now < self._last:
            return None
        self._last = now
        return now

    def _drain(self, now: float) -> None:
        """Apply queued deferred retirements at ``now``. Call under the lock."""
        while True:
            try:
                key = self._deferred.get_nowait()
            except queue.Empty:
                return
            if self._entries.get(key, 0.0) is None:
                self._entries[key] = now + self._ttl


# --------------------------------------------------------------- outcomes


@dataclass(frozen=True, slots=True)
class Diagnostics:
    """Structured failure diagnostics (D-29): no message text, no paths."""

    exception_type: str
    module: str
    function: str
    line: int
    stage: str


def _diagnostics(exc: BaseException, stage: str) -> Diagnostics:
    """Describe where ``exc`` was raised, without its message or file path."""
    cls = type(exc)
    tb = exc.__traceback__
    module, function, line = "?", "?", 0
    if tb is not None:
        while tb.tb_next is not None:
            tb = tb.tb_next
        frame = tb.tb_frame
        module = str(frame.f_globals.get("__name__", "?"))
        function = frame.f_code.co_name
        line = tb.tb_lineno
    return Diagnostics(
        exception_type=f"{cls.__module__}.{cls.__qualname__}",
        module=module,
        function=function,
        line=line,
        stage=stage,
    )


@dataclass(frozen=True, slots=True)
class ProxyOutcome:
    """Execution facts for C-11. Not a decision and not a ``PipelineResult``.

    ``output_released`` means the filter stage released ``output``; the
    pipeline may still withhold it (for example if the audit fails).
    """

    error_code: str | None
    execution: Execution
    output_released: bool = False
    output: Any = field(default=None, repr=False)
    diagnostics: Diagnostics | None = None
    #: The output filter's audit detail (counts and fixed names only, C-14).
    detail: dict[str, Any] | None = None

    def __post_init__(self) -> None:
        """Keep output only on a clean, successful, released run."""
        if self.output_released:
            if self.execution is not Execution.SUCCEEDED or self.error_code:
                raise ValueError("only a clean successful run releases output")
        elif self.output is not None:
            raise ValueError("output present but not released")


def _refused(code: str) -> ProxyOutcome:
    return ProxyOutcome(error_code=code, execution=Execution.NOT_STARTED)


# -------------------------------------------------------------------- run


class ProxyRun:
    """One claimed (or refused) execution. Executes at most once.

    ``state``: ``refused`` (see ``outcome``), ``claimed``, ``executing``
    (re-resolution in progress), ``not_started``, ``entered``, ``completed``,
    ``failed`` or ``interrupted``. A claimed run must end in ``execute``,
    ``execute_async``, ``abandon`` or ``abandon_deferred``, so its guard
    entry is retired (at once, or at the guard's next operation).
    """

    def __init__(
        self,
        *,
        outcome: ProxyOutcome | None = None,
        tool: RegisteredTool | None = None,
        action: AuthorizedAction | None = None,
        prefixes: tuple[str, ...] = (),
        mode: str = "sync",
        output_filter: Callable[[Any], Any] = pass_through_filter,
        guard: ToolCallGuard | None = None,
        guard_key: tuple[str, str, str] | None = None,
        timeout: float | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        """Create a run; only ``ExecutionProxy.claim`` does this."""
        self._tool = tool
        self._action = action
        self._prefixes = prefixes
        self._mode = mode
        self._filter = output_filter
        self._guard = guard
        self._guard_key = guard_key
        self._lock = threading.Lock()
        self.outcome = outcome
        self.state = "refused" if outcome is not None else "claimed"
        #: M-6: the per-call time limit, and a callback run once when the run
        #: ends (``on_end(may_have_run)``), never earlier: a sync tool when it
        #: returns, an async tool when its coroutine has unwound.
        self.timeout = timeout
        self._clock = clock
        self.on_end: Callable[[bool], None] | None = None
        #: M-7: checked immediately before entry; False refuses the run
        #: (``INVALID_DELEGATION``, not started). Never raises into the run.
        self.precheck: Callable[[], bool] | None = None
        #: M-8: the definition snapshot still matches (pins and, for a strict
        #: MCP binding, a re-listing); False refuses with
        #: ``TOOL_DEFINITION_CHANGED``. Checked first, immediately before entry.
        self.integrity_check: Callable[[], bool] | None = None

    def _start(self, mode: str) -> tuple[RegisteredTool, AuthorizedAction]:
        """Move from ``claimed`` to ``executing`` exactly once."""
        with self._lock:
            if self.state != "claimed" or self._tool is None or self._action is None:
                raise RuntimeError("this run cannot be executed")
            if mode != self._mode:
                raise RuntimeError("this run was claimed for the other mode")
            self.state = "executing"
            return self._tool, self._action

    def abandon(self) -> None:
        """Give up a claimed run without executing it (not started).

        For C-11 when a step between claim and execution fails (for example
        the ``EXECUTION_STARTED`` audit write). The decision stays used; the
        guard entry is retired (terminal: not-started after the claim).
        """
        with self._lock:
            if self.state != "claimed":
                raise RuntimeError("only a claimed run can be abandoned")
            self.state = "not_started"
        self._retire()

    def abandon_deferred(self) -> bool:
        """``abandon`` for a finalizer: never blocks (K4; owner 2026-11-18).

        Used when the coroutine that owns a claimed run is closed outside its
        Task's step, possibly on a thread that holds a Sentinel lock. Tries
        the run's lock without blocking; if the run is still ``claimed`` it
        becomes ``not_started`` and its guard entry is queued for retirement
        (``ToolCallGuard.retire_deferred``). Returns whether it abandoned the
        run. If the lock is busy or the run is not claimed, nothing changes:
        a still-claimed run then keeps its guard entry in flight, which fails
        closed.
        """
        if not self._lock.acquire(blocking=False):
            return False
        try:
            if self.state != "claimed":
                return False
            self.state = "not_started"
        finally:
            self._lock.release()
        self._retire_deferred()
        return True

    def _interrupted(self) -> None:
        """Record a ``BaseException``: entered → interrupted; else not started."""
        if self.state == "entered":
            self.state = "interrupted"
        elif self.state == "executing":
            self.state = "not_started"

    def _finish(self, state: str, outcome: ProxyOutcome) -> ProxyOutcome:
        self.state = state
        self.outcome = outcome
        return outcome

    def _ended(self) -> None:
        callback, self.on_end = self.on_end, None
        if callback is None:
            return
        try:
            callback(self.state != "not_started")
        except Exception:  # noqa: BLE001, S110
            # Accounting never changes what is reported about the execution;
            # a failed release leaves capacity held (the safe direction).
            pass

    def _retire(self) -> None:
        try:
            if self._guard is not None and self._guard_key is not None:
                self._guard.retire(self._guard_key)
        finally:
            self._ended()

    def _retire_deferred(self) -> None:
        try:
            if self._guard is not None and self._guard_key is not None:
                self._guard.retire_deferred(self._guard_key)
        finally:
            self._ended()  # the callback never blocks (M-6)

    def _paths_unchanged(self, tool: RegisteredTool, action: AuthorizedAction) -> bool:
        """Re-resolve every registered path argument (C2.7)."""
        arguments = action.arguments
        return all(
            reverify(arguments[name], self._prefixes) for name in tool.spec.path_args
        )

    def _after_return(self, result: Any) -> ProxyOutcome:
        """Apply the output filter to a normal return (D-19)."""
        self.state = "completed"
        if inspect.isawaitable(result):
            # A sync entry point handed back an unawaited coroutine: the tool
            # body did not run here. Never release or await it.
            if inspect.iscoroutine(result):
                result.close()
            return self._finish(
                "failed",
                ProxyOutcome(
                    error_code=TOOL_FAILED,
                    execution=Execution.FAILED,
                    diagnostics=Diagnostics("builtins.TypeError", "?", "?", 0, "tool"),
                ),
            )
        try:
            filtered = self._filter(result)
            if inspect.isawaitable(filtered):
                if inspect.iscoroutine(filtered):
                    filtered.close()
                raise TypeError("output filter returned an awaitable")
        except OutputBlocked as blocked:
            # A mediation decision, not a failure (C-14): withheld, and the
            # execution state stays truthful.
            return self._finish(
                "completed",
                ProxyOutcome(
                    error_code=OUTPUT_BLOCKED,
                    execution=Execution.SUCCEEDED,
                    detail={"mediation": "blocked", "cause": blocked.cause},
                ),
            )
        except Exception as exc:
            return self._finish(
                "completed",
                ProxyOutcome(
                    error_code=OUTPUT_FILTER_FAILED,
                    execution=Execution.SUCCEEDED,
                    diagnostics=_diagnostics(exc, "output_filter"),
                ),
            )
        detail = None
        # Only a ``Mediated`` the filter made is unwrapped: a tool cannot
        # supply its own audit detail by returning one (pass-through filter).
        if type(filtered) is Mediated and filtered is not result:
            detail, filtered = dict(filtered.detail), filtered.value
        return self._finish(
            "completed",
            ProxyOutcome(
                error_code=None,
                execution=Execution.SUCCEEDED,
                output_released=True,
                output=filtered,
                detail=detail,
            ),
        )

    def _timed_out(self, execution: Execution) -> ProxyOutcome:
        """The call overran its time limit: never released (M-6)."""
        return self._finish(
            "completed" if execution is Execution.SUCCEEDED else "failed",
            ProxyOutcome(
                error_code=TOOL_TIMEOUT,
                execution=execution,
                detail={"limit_seconds": self.timeout},
            ),
        )

    def _now(self) -> float:
        # Read only when a time limit applies (the clock is injected).
        if self.timeout is None or self._clock is None:
            return 0.0
        return self._clock()

    def _definition_changed(self) -> bool:
        check = self.integrity_check
        if check is None:
            return False
        try:
            return not check()
        except Exception:  # noqa: BLE001 - an unverifiable definition changed
            return True

    def _authority_lost(self) -> bool:
        check = self.precheck
        if check is None:
            return False
        try:
            return not check()
        except Exception:  # noqa: BLE001 - an unverifiable authority is lost
            return True

    def _late(self, started: float) -> bool:
        return self.timeout is not None and self._now() - started > self.timeout

    def _tool_failed(self, exc: Exception) -> ProxyOutcome:
        return self._finish(
            "failed",
            ProxyOutcome(
                error_code=TOOL_FAILED,
                execution=Execution.FAILED,
                diagnostics=_diagnostics(exc, "tool"),
            ),
        )

    def execute(self) -> ProxyOutcome:
        """Run a sync tool. Raises ``RuntimeError`` if not executable."""
        tool, action = self._start("sync")
        try:
            if not self._paths_unchanged(tool, action):
                return self._finish("not_started", _refused(RESTRICTED_PATH))
            if self._definition_changed():
                return self._finish("not_started", _refused(TOOL_DEFINITION_CHANGED))
            if self._authority_lost():
                return self._finish("not_started", _refused(INVALID_DELEGATION))
            fn = tool.sync_fn
            arguments = action.arguments  # a fresh copy (C1.4 rule 3)
            self.state = "entered"
            started = self._now()
            try:
                result = fn(**arguments)
            except Exception as exc:
                if self._late(started):
                    return self._timed_out(Execution.FAILED)
                return self._tool_failed(exc)
            if self._late(started):
                # A sync tool cannot be stopped; its late result is withheld.
                if inspect.iscoroutine(result):
                    result.close()
                return self._timed_out(Execution.SUCCEEDED)
            return self._after_return(result)
        except BaseException:
            self._interrupted()
            raise
        finally:
            self._retire()

    async def execute_async(self) -> ProxyOutcome:
        """Run an async tool, awaited on the caller's event loop.

        If the coroutine is finalized (closed outside its Task's step), the
        guard entry is queued for retirement instead of retired under the
        guard's lock (K4), because the finalizer's thread may hold that lock.
        """
        owner = _task_owner()
        tool, action = self._start("async")
        finalizing = False
        try:
            # Filesystem re-resolution runs off the event loop (D-20, C3.5
            # rule 6; I-30), immediately before the tool is entered.
            if not await asyncio.to_thread(self._paths_unchanged, tool, action):
                return self._finish("not_started", _refused(RESTRICTED_PATH))
            if self._definition_changed():
                return self._finish("not_started", _refused(TOOL_DEFINITION_CHANGED))
            if self._authority_lost():
                return self._finish("not_started", _refused(INVALID_DELEGATION))
            fn = tool.async_fn
            arguments = action.arguments  # a fresh copy (C1.4 rule 3)
            self.state = "entered"
            deadline = asyncio.timeout(self.timeout)
            try:
                async with deadline:
                    result = await fn(**arguments)
            except Exception as exc:
                if deadline.expired():
                    # Cancelled at the deadline: it may have had effects.
                    return self._timed_out(Execution.FAILED)
                return self._tool_failed(exc)
            if deadline.expired():
                return self._timed_out(Execution.SUCCEEDED)  # it ignored the cancel
            return self._after_return(result)
        except BaseException:
            self._interrupted()
            finalizing = _outside_own_step(owner)
            raise
        finally:
            if finalizing:
                self._retire_deferred()
            else:
                self._retire()


# ------------------------------------------------------------------ proxy


def _bound(
    request: SecurityRequest, decision: SecurityDecision, context: SecurityContext
) -> bool:
    """Whether ``decision`` is an ALLOW bound to exactly this request (C1.4)."""
    action = decision.action
    if decision.decision is not Decision.ALLOW:
        return False
    if not decision.request_id == action.request_id == request.request_id:
        return False
    if not action.agent_id == request.agent_id == context.agent_id:
        return False
    if action.tool != request.tool or not context.authorized:
        return False
    try:
        recomputed = action_digest(
            request_id=action.request_id,
            agent_id=action.agent_id,
            tool=action.tool,
            arguments=action.arguments,
        )
        requested = action_digest(
            request_id=request.request_id,
            agent_id=request.agent_id,
            tool=request.tool,
            arguments=request.arguments,
        )
    except InvalidRequestError:
        return False
    return recomputed == action.digest == requested


class ExecutionProxy:
    """The sole invoker of registered tools."""

    def __init__(
        self,
        registry: ToolRegistry,
        *,
        output_filter: Callable[[Any], Any],
        guard: ToolCallGuard | None = None,
        default_timeout: float | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        """Create a proxy.

        Args:
            registry: the authoritative tool registry.
            output_filter: applied to every return value; required, so a
                missing filter is never silently permissive. Until C-14,
                pass ``pass_through_filter`` explicitly.
            guard: the ``tool_call_id`` guard; a default-configured one if
                omitted.
            default_timeout: the per-call time limit (seconds) for tools that
                declare none (M-6); ``None`` for no limit.
            clock: the monotonic clock sync time limits are measured with.

        Raises:
            ConfigurationError: an argument has the wrong type.
        """
        if type(registry) is not ToolRegistry:
            raise ConfigurationError("registry must be a ToolRegistry")
        if not callable(output_filter):
            raise ConfigurationError("output_filter must be callable")
        if guard is None:
            guard = ToolCallGuard()
        elif type(guard) is not ToolCallGuard:
            raise ConfigurationError("guard must be a ToolCallGuard")
        self._registry = registry
        self._filter = output_filter
        self._guard = guard
        self._default_timeout = default_timeout
        self._clock = clock
        self._claimed: set[str] = set()
        self._lock = threading.Lock()

    @property
    def guard(self) -> ToolCallGuard:
        """The ``tool_call_id`` guard in use."""
        return self._guard

    def claim(
        self,
        request: SecurityRequest,
        decision: SecurityDecision,
        context: SecurityContext,
        *,
        mode: str = "sync",
    ) -> ProxyRun:
        """Check binding, resolve the tool and claim the decision and guard.

        Returns a ``ProxyRun``. If ``run.state == "refused"``, ``run.outcome``
        holds the refusal (nothing was invoked) and the run cannot execute.

        Raises:
            TypeError: an input has the wrong type (I-15).
            ValueError: ``mode`` is not ``"sync"`` or ``"async"``.
            RuntimeError: the guard clock is invalid (I-16).
        """
        for value, cls in (
            (request, SecurityRequest),
            (decision, SecurityDecision),
            (context, SecurityContext),
        ):
            if type(value) is not cls:
                raise TypeError("proxy input has the wrong type")
        if mode not in _MODES:
            raise ValueError("mode must be 'sync' or 'async'")

        tool = self._registry.lookup(request.tool)
        if tool is None:
            return ProxyRun(outcome=_refused(INTERNAL_ERROR))
        if (tool.sync_fn if mode == "sync" else tool.async_fn) is None:
            return ProxyRun(outcome=_refused(INTERNAL_ERROR))

        if not _bound(request, decision, context):
            return ProxyRun(outcome=_refused(ACTION_MISMATCH))
        action = decision.action
        grant = (
            None
            if context.envelope is None
            else context.envelope.grant_for(tool.spec.name)
        )
        if grant is None:
            return ProxyRun(outcome=_refused(ACTION_MISMATCH))
        arguments = action.arguments
        if any(name not in arguments for name in tool.spec.path_args):
            return ProxyRun(outcome=_refused(ACTION_MISMATCH))

        with self._lock:
            if action.digest in self._claimed:
                return ProxyRun(outcome=_refused(DECISION_ALREADY_USED))
            self._claimed.add(action.digest)

        key = None
        if request.tool_call_id is not None:
            key = (request.agent_id, request.session_id, request.tool_call_id)
            refusal = self._guard.claim(key)
            if refusal is not None:
                return ProxyRun(outcome=_refused(refusal))

        return ProxyRun(
            tool=tool,
            action=action,
            prefixes=grant.allowed_path_prefixes,
            mode=mode,
            output_filter=self._filter,
            guard=self._guard,
            guard_key=key,
            timeout=(
                tool.spec.timeout_seconds
                if tool.spec.timeout_seconds is not None
                else self._default_timeout
            ),
            clock=self._clock,
        )
