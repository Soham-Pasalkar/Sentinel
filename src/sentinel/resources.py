"""Resource governance: budgets, rate limits and concurrency (M-6; C1.5 row 5).

Every call the policy allows reserves its resources **atomically** before the
tool can run; a call that does not fit is denied by the policy (row 5:
``RATE_LIMIT_EXCEEDED`` or ``BUDGET_EXCEEDED``) and never reaches the tool.

Dimensions (unit, scope, reset):

=========================  ========  =======  ==========================================
Limit                      Unit      Scope    Reset
=========================  ========  =======  ==========================================
``session_calls``          calls     session  session end or idle expiry
``session_external_calls`` calls     session  as above; ``external`` *and undeclared*
                                              effects count, so aliases cannot escape it
``group_calls``            calls     session  as above; per declared limit group
``agent_calls``            calls     agent    fixed window (``agent_window_seconds``)
``session_concurrent``     calls     session  released when the run ends (see below)
``agent_concurrent``       calls     agent    released when the run ends
``session_rate``/``agent_rate``  calls/s  token bucket: ``rate`` per second, ``burst``
=========================  ========  =======  ==========================================

Accounting is conservative. A reservation is charged when it is made. It is
refunded only if the tool certainly did not start (a refusal or failure
before entry); once the tool may have started, nothing is refunded, whatever
the outcome. In-flight capacity is released only when the run actually ends:
for a sync tool when it returns (a late return included), for an async tool
when its coroutine has finished unwinding after cancellation. Time uses a
monotonic clock, so wall-clock changes neither grant nor take away capacity.

Bounded state: at most ``max_sessions`` tracked sessions (``per_agent`` per
agent). A session idle for ``ttl_seconds`` with nothing in flight is
forgotten (its budget starts again); live sessions are never evicted, so a
full table refuses new sessions instead (fail closed). Rate-limit and
budget refusals carry fixed metadata only. This module is internal.
"""

from __future__ import annotations

import collections
import math
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from sentinel.exceptions import ConfigurationError

__all__ = [
    "Limits",
    "Refusal",
    "Reservation",
    "ResourceGovernor",
]

RATE_LIMIT_EXCEEDED = "RATE_LIMIT_EXCEEDED"
BUDGET_EXCEEDED = "BUDGET_EXCEEDED"


@dataclass(frozen=True, slots=True)
class Limits:
    """Validated limits (``None`` only for the opt-in rate limits)."""

    session_calls: int = 10_000
    #: ``None``: the same as ``session_calls``.
    session_external_calls: int | None = None
    agent_calls: int = 100_000
    agent_window_seconds: float = 3_600.0
    session_concurrent: int = 32
    agent_concurrent: int = 128
    session_rate: float | None = None
    session_burst: int | None = None
    agent_rate: float | None = None
    agent_burst: int | None = None
    max_sessions: int = 100_000
    per_agent: int = 10_000
    ttl_seconds: float = 86_400.0

    def __post_init__(self) -> None:
        """Refuse invalid, negative, inconsistent or unbounded settings."""
        if self.session_external_calls is None:
            object.__setattr__(self, "session_external_calls", self.session_calls)
        ints = (
            self.session_calls,
            self.session_external_calls,
            self.agent_calls,
            self.session_concurrent,
            self.agent_concurrent,
            self.max_sessions,
            self.per_agent,
        )
        if any(type(v) is not int or v <= 0 for v in ints):
            raise ConfigurationError("resource limits must be positive integers")
        for v in (self.agent_window_seconds, self.ttl_seconds):
            if type(v) not in (int, float) or not math.isfinite(v) or v <= 0:
                raise ConfigurationError("resource windows must be positive and finite")
        for rate, burst in (
            (self.session_rate, self.session_burst),
            (self.agent_rate, self.agent_burst),
        ):
            if (rate is None) != (burst is None):
                raise ConfigurationError("a rate limit needs both rate and burst")
            if rate is not None and (
                type(rate) not in (int, float)
                or not math.isfinite(rate)
                or rate <= 0
                or type(burst) is not int
                or burst <= 0
            ):
                raise ConfigurationError("rate and burst must be positive and finite")
        if self.session_external_calls > self.session_calls:
            raise ConfigurationError("external calls cannot exceed all calls")


@dataclass(frozen=True, slots=True)
class Refusal:
    """Why a reservation failed: a policy reason and fixed metadata."""

    reason: str
    dimension: str
    scope: str
    limit: int | float

    def detail(self) -> dict[str, Any]:
        """The audit form (fixed names and configured numbers only)."""
        return {"dimension": self.dimension, "scope": self.scope, "limit": self.limit}


@dataclass(slots=True)
class _Bucket:
    tokens: float
    updated: float

    def take(self, rate: float, burst: int, now: float) -> bool:
        elapsed = max(0.0, now - self.updated)
        self.tokens = min(float(burst), self.tokens + elapsed * rate)
        self.updated = now
        if self.tokens < 1.0:
            return False
        self.tokens -= 1.0
        return True

    def give_back(self, burst: int) -> None:
        self.tokens = min(float(burst), self.tokens + 1.0)


@dataclass(slots=True)
class _Session:
    calls: int = 0
    external: int = 0
    groups: dict[str, int] = field(default_factory=dict)
    in_flight: int = 0
    bucket: _Bucket | None = None
    last_used: float = 0.0


@dataclass(slots=True)
class _Agent:
    window_start: float
    window_calls: int = 0
    in_flight: int = 0
    sessions: int = 0
    bucket: _Bucket | None = None


class Reservation:
    """One charged reservation; ``release`` runs once, whatever calls it."""

    __slots__ = ("_governor", "_key", "_group", "_external", "_window", "_done")

    def __init__(
        self,
        governor: ResourceGovernor,
        key: tuple[str, str],
        group: str | None,
        external: bool,
        window: float,
    ) -> None:
        """Create a reservation (only the governor does this)."""
        self._governor = governor
        self._key = key
        self._group = group
        self._external = external
        self._window = window
        self._done = threading.Lock()

    def release(self, *, may_have_run: bool) -> None:
        """Free the in-flight slot; refund the charge only if it never ran.

        Never blocks: if the governor is busy (for example a finalizer on a
        thread that holds its lock), the release is queued and applied at the
        governor's next operation.
        """
        if not self._done.acquire(blocking=False):
            return  # already released
        self._governor._release(self, may_have_run)


class ResourceGovernor:
    """Atomic reservations against ``Limits``; thread-safe, bounded."""

    def __init__(
        self, limits: Limits, *, clock: Callable[[], float] = time.monotonic
    ) -> None:
        """Create an empty governor."""
        if type(limits) is not Limits:
            raise ConfigurationError("limits must be a Limits")
        self._limits = limits
        self._clock = clock
        self._lock = threading.Lock()
        self._sessions: collections.OrderedDict[tuple[str, str], _Session] = (
            collections.OrderedDict()
        )
        self._agents: dict[str, _Agent] = {}
        self._pending: collections.deque[tuple[Reservation, bool]] = collections.deque()

    @property
    def limits(self) -> Limits:
        """The configured limits."""
        return self._limits

    def __len__(self) -> int:
        """The number of tracked sessions."""
        with self._lock:
            return len(self._sessions)

    # ------------------------------------------------------------ internals

    def _drain(self) -> None:
        while self._pending:
            reservation, may_have_run = self._pending.popleft()
            self._apply_release(reservation, may_have_run)

    def _purge(self, now: float) -> None:
        """Forget idle sessions (oldest use first) with nothing in flight."""
        ttl = self._limits.ttl_seconds
        stale = []
        for key, session in self._sessions.items():
            if now - session.last_used < ttl:
                break
            if session.in_flight == 0:
                stale.append(key)
        for key in stale:
            self._forget(key)

    def _forget(self, key: tuple[str, str]) -> None:
        self._sessions.pop(key, None)
        agent = self._agents.get(key[0])
        if agent is not None:
            agent.sessions = max(0, agent.sessions - 1)

    def _agent(self, agent_id: str, now: float) -> _Agent:
        agent = self._agents.get(agent_id)
        if agent is None:
            agent = self._agents[agent_id] = _Agent(window_start=now)
        if now - agent.window_start >= self._limits.agent_window_seconds:
            agent.window_start, agent.window_calls = now, 0
        return agent

    # ------------------------------------------------------------ API

    def reserve(
        self,
        key: tuple[str, str],
        *,
        external: bool,
        group: str | None = None,
        group_limit: int | None = None,
    ) -> Reservation | Refusal:
        """Charge one call to the session and agent, or say why not.

        Checks concurrency, rate and budgets in that order and changes
        nothing unless every check passes (all under one lock).
        """
        limits = self._limits
        now = self._clock()
        with self._lock:
            self._drain()
            self._purge(now)
            agent = self._agent(key[0], now)
            session = self._sessions.get(key)
            if session is None:
                if len(self._sessions) >= limits.max_sessions:
                    return Refusal(
                        BUDGET_EXCEEDED, "sessions", "global", limits.max_sessions
                    )
                if agent.sessions >= limits.per_agent:
                    return Refusal(
                        BUDGET_EXCEEDED, "sessions", "agent", limits.per_agent
                    )
                session = _Session(last_used=now)
            if session.in_flight >= limits.session_concurrent:
                return Refusal(
                    RATE_LIMIT_EXCEEDED,
                    "concurrent",
                    "session",
                    limits.session_concurrent,
                )
            if agent.in_flight >= limits.agent_concurrent:
                return Refusal(
                    RATE_LIMIT_EXCEEDED, "concurrent", "agent", limits.agent_concurrent
                )
            if session.calls >= limits.session_calls:
                return Refusal(
                    BUDGET_EXCEEDED, "calls", "session", limits.session_calls
                )
            if external and session.external >= limits.session_external_calls:
                return Refusal(
                    BUDGET_EXCEEDED,
                    "external_calls",
                    "session",
                    limits.session_external_calls,
                )
            if group is not None and group_limit is not None:
                if session.groups.get(group, 0) >= group_limit:
                    return Refusal(
                        BUDGET_EXCEEDED, "group_calls", "session", group_limit
                    )
            if agent.window_calls >= limits.agent_calls:
                return Refusal(BUDGET_EXCEEDED, "calls", "agent", limits.agent_calls)
            # Rate limits last: a token is taken only if everything else fits.
            if limits.session_rate is not None:
                if session.bucket is None:
                    session.bucket = _Bucket(float(limits.session_burst), now)
                if not session.bucket.take(
                    limits.session_rate, limits.session_burst, now
                ):
                    if key not in self._sessions:
                        session.bucket = None
                    return Refusal(
                        RATE_LIMIT_EXCEEDED, "rate", "session", limits.session_rate
                    )
            if limits.agent_rate is not None:
                if agent.bucket is None:
                    agent.bucket = _Bucket(float(limits.agent_burst), now)
                if not agent.bucket.take(limits.agent_rate, limits.agent_burst, now):
                    if session.bucket is not None:
                        session.bucket.give_back(limits.session_burst or 0)
                    return Refusal(
                        RATE_LIMIT_EXCEEDED, "rate", "agent", limits.agent_rate
                    )
            # Every check passed: charge atomically.
            if key not in self._sessions:
                self._sessions[key] = session
                agent.sessions += 1
            self._sessions.move_to_end(key)
            session.last_used = now
            session.calls += 1
            session.in_flight += 1
            if external:
                session.external += 1
            if group is not None:
                session.groups[group] = session.groups.get(group, 0) + 1
            agent.window_calls += 1
            agent.in_flight += 1
            return Reservation(self, key, group, external, agent.window_start)

    def _release(self, reservation: Reservation, may_have_run: bool) -> None:
        if not self._lock.acquire(blocking=False):
            self._pending.append((reservation, may_have_run))
            return
        try:
            self._apply_release(reservation, may_have_run)
            self._drain()
        finally:
            self._lock.release()

    def _apply_release(self, reservation: Reservation, may_have_run: bool) -> None:
        key = reservation._key
        session = self._sessions.get(key)
        agent = self._agents.get(key[0])
        if session is not None:
            session.in_flight = max(0, session.in_flight - 1)
            session.last_used = self._clock()
            # Keep last-use order, so the idle purge sees every stale session.
            self._sessions.move_to_end(key)
            if not may_have_run:
                session.calls = max(0, session.calls - 1)
                if reservation._external:
                    session.external = max(0, session.external - 1)
                group = reservation._group
                if group is not None and session.groups.get(group):
                    session.groups[group] -= 1
                if session.bucket is not None:
                    session.bucket.give_back(self._limits.session_burst or 0)
        if agent is not None:
            agent.in_flight = max(0, agent.in_flight - 1)
            if not may_have_run:
                if agent.window_start == reservation._window:
                    agent.window_calls = max(0, agent.window_calls - 1)
                if agent.bucket is not None:
                    agent.bucket.give_back(self._limits.agent_burst or 0)

    def end_session(self, key: tuple[str, str]) -> bool:
        """Forget a session's budget (trusted code); never while calls run.

        A session with calls in flight keeps its state until they end, so
        ending it cannot free in-flight capacity early.
        """
        with self._lock:
            self._drain()
            session = self._sessions.get(key)
            if session is None or session.in_flight:
                return False
            self._forget(key)
            return True

    def usage(self, key: tuple[str, str]) -> dict[str, int]:
        """A session's and its agent's counters (for applications and tests)."""
        with self._lock:
            self._drain()
            session = self._sessions.get(key) or _Session()
            agent = self._agents.get(key[0])
            return {
                "session_calls": session.calls,
                "session_external_calls": session.external,
                "session_in_flight": session.in_flight,
                "agent_window_calls": 0 if agent is None else agent.window_calls,
                "agent_in_flight": 0 if agent is None else agent.in_flight,
            }
