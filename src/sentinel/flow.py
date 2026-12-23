"""Session security context and information-flow inputs (M-4; AR-2, AR-3 proposed).

What Sentinel can observe at its boundary: which tool outputs it released to
an agent in a session, and which tool calls that agent asks for next. It
cannot see how the model combined or transformed what it read. So
propagation is **conservative and session-scoped**: once a session has been
shown untrusted or sensitive output, every later call whose effect can send
data out of the trust boundary needs approval, whatever its arguments
contain (encoding, splitting, paraphrase and nesting cannot launder it).

* **Labels** (fixed vocabulary): ``untrusted`` (released output from a tool
  declared ``output_trust="untrusted"``, or output from which the mediator
  removed hidden text or control tokens), ``sensitive`` (released output
  from a tool declared ``sensitive_output=True``, or output in which the
  mediator redacted credentials or personal data) and ``unknown`` (released
  output from a tool with no provenance declaration). Labels are added only
  when output is actually released, and only accumulate within a session.
* **Effects** (fixed vocabulary, declared at registration by trusted code,
  statically or per call from the authorised arguments): ``external`` (data
  can leave the trust boundary: email, HTTP, upload, publishing, payments),
  ``internal`` (a destination inside the boundary) and ``none``. A tool with
  no declaration has an ``unknown`` effect, treated as ``external`` whenever
  a label applies. A per-call classifier that fails or returns anything else
  also yields ``external``.
* **Scope.** Labels are keyed by the authenticated ``agent_id`` and the
  application-supplied ``session_id``; another agent's sessions are never
  read or changed. Only trusted application code clears a session
  (``SentinelClient.end_session``) or lets it expire after ``ttl_seconds``
  without activity. A session's labels never gate calls with ``internal`` or
  ``none`` effects.
* **Bounds.** At most ``capacity`` labelled sessions, at most
  ``per_agent`` per agent. A label that cannot be recorded withholds the
  output that would have caused it (fail closed). Unlabelled sessions use no
  state.

This module is internal.
"""

from __future__ import annotations

import threading
import time
from collections import OrderedDict
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any

__all__ = [
    "EFFECTS",
    "FLOW_MODES",
    "LABELS",
    "FlowInput",
    "SessionStore",
    "resolve_effect",
]

LABELS = frozenset({"untrusted", "sensitive", "unknown"})
EFFECTS = ("external", "internal", "none")
FLOW_MODES = ("off", "enforce", "strict")
DEFAULT_MAX_SESSIONS = 100_000
DEFAULT_MAX_SESSIONS_PER_AGENT = 10_000
DEFAULT_SESSION_TTL_SECONDS = 86_400.0

#: The labels assumed when a session's stored state is not valid.
_ALL = frozenset({"untrusted", "sensitive"})


@dataclass(frozen=True, slots=True)
class FlowInput:
    """What the policy needs about a call's information flow (pure data).

    ``effect`` is ``external``, ``internal``, ``none`` or ``unknown``;
    ``labels`` the session's labels; ``valid`` False when the stored state
    was not valid (the labels are then the most restrictive set); ``mode``
    ``enforce`` or ``strict`` (``strict`` also gates ``unknown`` provenance).
    """

    effect: str
    labels: frozenset[str]
    valid: bool
    mode: str

    def detail(self) -> dict[str, Any]:
        """The audit form: fixed names only."""
        return {
            "effect": self.effect,
            "labels": sorted(self.labels),
            "context": "valid" if self.valid else "invalid",
        }


def resolve_effect(declared: Any, arguments: Callable[[], Mapping[str, Any]]) -> str:
    """The effect of one call from its trusted declaration.

    ``declared`` is ``None`` (undeclared: ``unknown``), one of ``EFFECTS``,
    or a callable given a fresh copy of the authorised arguments. A callable
    that raises or returns anything else yields ``external`` (fail safe).
    """
    if declared is None:
        return "unknown"
    if type(declared) is str:
        return declared if declared in EFFECTS else "external"
    try:
        value = declared(arguments())
    except Exception:  # noqa: BLE001 - a failing classifier fails safe
        return "external"
    return value if type(value) is str and value in EFFECTS else "external"


@dataclass(slots=True)
class _Entry:
    labels: frozenset[str]
    expires: float


class SessionStore:
    """Labels per ``(agent_id, session_id)``: bounded, expiring, thread-safe.

    Labels only grow while an entry lives. ``add`` returns False (and stores
    nothing) when the bounds leave no room, so the caller can withhold the
    output instead of losing the label.
    """

    def __init__(
        self,
        *,
        capacity: int = DEFAULT_MAX_SESSIONS,
        per_agent: int = DEFAULT_MAX_SESSIONS_PER_AGENT,
        ttl_seconds: float = DEFAULT_SESSION_TTL_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        """Create an empty store."""
        self._capacity = capacity
        self._per_agent = min(per_agent, capacity)
        self._ttl = ttl_seconds
        self._clock = clock
        self._lock = threading.Lock()
        self._entries: OrderedDict[tuple[str, str], _Entry] = OrderedDict()
        self._agents: dict[str, int] = {}

    def __len__(self) -> int:
        """The number of labelled sessions held (expired ones included)."""
        with self._lock:
            return len(self._entries)

    def _drop(self, key: tuple[str, str]) -> None:
        del self._entries[key]
        count = self._agents.get(key[0], 0) - 1
        if count > 0:
            self._agents[key[0]] = count
        else:
            self._agents.pop(key[0], None)

    def _purge(self, now: float) -> None:
        # Entries are kept in last-use order, so expired ones are at the front.
        # An invalid entry is never purged (it fails closed until ``end``) and
        # never stops the purge of valid ones behind it.
        expired = []
        for key, entry in self._entries.items():
            if type(entry) is not _Entry:
                continue
            if entry.expires > now:
                break
            expired.append(key)
        for key in expired:
            self._drop(key)

    def labels(self, key: tuple[str, str]) -> tuple[frozenset[str], bool]:
        """The session's labels and whether its state is valid.

        A missing or expired session has no labels. A stored entry that is
        not a valid label set is reported invalid with the most restrictive
        labels.
        """
        now = self._clock()
        with self._lock:
            entry = self._entries.get(key)
            if entry is None:
                return frozenset(), True
            if type(entry) is not _Entry or not _valid_labels(entry.labels):
                return _ALL, False
            if entry.expires <= now:
                self._drop(key)
                return frozenset(), True
            entry.expires = now + self._ttl
            self._entries.move_to_end(key)
            return entry.labels, True

    def add(self, key: tuple[str, str], labels: frozenset[str]) -> bool:
        """Add ``labels`` to the session; False if they cannot be recorded."""
        if not labels:
            return True
        if not _valid_labels(labels):
            raise ValueError("unknown session label")
        now = self._clock()
        with self._lock:
            entry = self._entries.get(key)
            if entry is not None and (
                type(entry) is not _Entry or not _valid_labels(entry.labels)
            ):
                return False  # invalid state is never overwritten
            if entry is not None and entry.expires <= now:
                self._drop(key)
                entry = None
            if entry is None:
                self._purge(now)
                agent = key[0]
                if (
                    len(self._entries) >= self._capacity
                    or self._agents.get(agent, 0) >= self._per_agent
                ):
                    return False
                self._entries[key] = _Entry(frozenset(labels), now + self._ttl)
                self._agents[agent] = self._agents.get(agent, 0) + 1
                return True
            entry.labels = entry.labels | labels
            entry.expires = now + self._ttl
            self._entries.move_to_end(key)
            return True

    def end(self, key: tuple[str, str]) -> bool:
        """Forget the session's labels (trusted code only); True if it had any."""
        with self._lock:
            if key not in self._entries:
                return False
            self._drop(key)
            return True


def _valid_labels(labels: object) -> bool:
    return type(labels) is frozenset and labels <= LABELS
