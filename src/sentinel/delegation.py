"""Delegation: attenuated capabilities for sub-agents (M-7; AR-4 proposed).

A trusted orchestrator lets a registered **parent** agent hand a **child**
agent part of its authority for one session. The result is a
``DelegationToken`` that the orchestrator (never the model) passes with the
child's requests. Sentinel keeps the authoritative record; the token only
names it.

* **Attenuation, enforced at creation.** A child capability holds a subset of
  its parent's authority in every dimension: tools (and their path limits,
  inherited from the root agent's grants), effects, call and external-call
  budgets, expiry and remaining delegation depth. A request for anything the
  parent does not hold, or that cannot be compared, is refused.
* **Lineage.** Each capability records its parent; an agent may appear only
  once in a chain (no cycles); depth and fan-out are bounded.
* **Unforgeable within the trust model.** A token carries a random id and an
  HMAC-SHA256 (per-process key) over the id, holder, session and the
  record's claims digest. A forged, modified, transferred or replayed token
  in another session or for another holder fails verification. Code running
  in the same process can read the key: this is not isolation between
  mutually malicious components (AT6 is out of scope).
* **Shared context.** A delegated call runs in its **root** session: it sees
  and adds to the root session's labels and spends the root session's and
  root agent's budgets, plus every capability's own budget in the chain.
* **Revocation.** ``revoke`` ends a capability and its whole subtree;
  ``revoke_issued_by`` every capability an agent issued (optionally refusing
  new ones). Checked when a delegated request is evaluated and again in the
  proxy immediately before the tool is entered. A call already entered is
  not stopped, and nothing undoes an external effect.

This module is internal; ``DelegationToken`` is re-exported by ``sentinel``.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import threading
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Any

from sentinel.action import canonical_json
from sentinel.exceptions import SentinelError

__all__ = ["DelegationError", "DelegationStore", "DelegationToken"]

EFFECTS = frozenset({"none", "internal", "external"})
DEFAULT_MAX_DEPTH = 3
DEFAULT_MAX_DELEGATIONS = 10_000
DEFAULT_MAX_PER_SESSION = 256
DEFAULT_MAX_TTL_SECONDS = 3_600.0


@dataclass(frozen=True, slots=True)
class DelegationToken:
    """An opaque reference to one capability; hold it in trusted code only."""

    capability_id: str
    holder: str
    session_id: str
    mac: str = field(repr=False)


class DelegationError(SentinelError):
    """A delegation Sentinel refuses (fixed ``cause``; nothing was created)."""

    def __init__(self, cause: str) -> None:
        """Keep the fixed cause."""
        super().__init__(cause)
        self.cause = cause


@dataclass(slots=True)
class _Capability:
    capability_id: str
    parent_id: str | None
    root: str  # the root agent: owner of the session context and budgets
    issuer: str
    holder: str
    session_id: str
    chain: tuple[str, ...]  # agents from the root to the holder
    tools: frozenset[str]
    effects: frozenset[str]
    max_calls: int
    max_external: int
    expires: float
    depth: int  # 1 for a root delegation
    max_depth: int
    calls: int = 0
    external: int = 0
    #: M-8: the definition digest each delegated tool had at delegation.
    tool_digests: dict[str, str] = field(default_factory=dict)
    children: set[str] = field(default_factory=set)
    state: str = "active"  # active -> revoked | expired (terminal)
    #: The token MAC, computed once at creation over the immutable claims.
    mac: str = field(default="", repr=False)

    def claims(self) -> str:
        return hashlib.sha256(
            canonical_json(
                {
                    "parent": self.parent_id,
                    "root": self.root,
                    "issuer": self.issuer,
                    "chain": list(self.chain),
                    "tools": sorted(self.tools),
                    "effects": sorted(self.effects),
                    "max_calls": self.max_calls,
                    "max_external": self.max_external,
                    "expires": repr(self.expires),
                    "depth": self.depth,
                    "max_depth": self.max_depth,
                    "tool_digests": [
                        [t, d] for t, d in sorted(self.tool_digests.items())
                    ],
                }
            ).encode()
        ).hexdigest()


@dataclass(frozen=True, slots=True)
class Verified:
    """A verified chain, root first (snapshot for one request)."""

    chain: tuple[_Capability, ...]

    @property
    def leaf(self) -> _Capability:
        return self.chain[-1]

    @property
    def ids(self) -> tuple[str, ...]:
        return tuple(c.capability_id for c in self.chain)


class DelegationStore:
    """Capabilities, lineage and revocation; bounded and thread-safe."""

    def __init__(
        self,
        *,
        max_depth: int = DEFAULT_MAX_DEPTH,
        capacity: int = DEFAULT_MAX_DELEGATIONS,
        per_session: int = DEFAULT_MAX_PER_SESSION,
        max_ttl_seconds: float = DEFAULT_MAX_TTL_SECONDS,
        tenant: str = "default",
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        """Create an empty store with a fresh per-process key."""
        self._key = secrets.token_bytes(32)
        #: M-11: the tenant every capability here belongs to (in each MAC).
        self._tenant = tenant
        self._max_depth = max_depth
        self._capacity = capacity
        self._per_session = per_session
        self._max_ttl = max_ttl_seconds
        self._clock = clock
        self._lock = threading.Lock()
        self._caps: dict[str, _Capability] = {}
        self._by_session: dict[tuple[str, str], set[str]] = {}
        self._blocked: set[str] = set()  # agents that may not issue any more

    # ------------------------------------------------------------ helpers

    def _mac(self, cap: _Capability) -> str:
        message = canonical_json(
            {
                "tenant": self._tenant,
                "id": cap.capability_id,
                "holder": cap.holder,
                "session": cap.session_id,
                "claims": cap.claims(),
            }
        ).encode()
        return hmac.new(self._key, message, hashlib.sha256).hexdigest()

    def _token(self, cap: _Capability) -> DelegationToken:
        return DelegationToken(cap.capability_id, cap.holder, cap.session_id, cap.mac)

    def _end(self, cap: _Capability, state: str) -> list[_Capability]:
        """End ``cap`` and its live subtree (lock held); the ended ones."""
        ended: list[_Capability] = []
        stack = [cap]
        while stack:
            current = stack.pop()
            if current.state != "active":
                continue
            current.state = state if current is cap else "revoked"
            ended.append(current)
            stack.extend(self._caps[c] for c in current.children if c in self._caps)
        for done in ended:
            self._caps.pop(done.capability_id, None)
            if done.parent_id is not None:
                parent = self._caps.get(done.parent_id)
                if parent is not None:
                    parent.children.discard(done.capability_id)
            key = (done.root, done.session_id)
            ids = self._by_session.get(key)
            if ids is not None:
                ids.discard(done.capability_id)
                if not ids:
                    del self._by_session[key]
        return ended

    def _purge_expired(self, now: float) -> list[_Capability]:
        expired = [
            c for c in self._caps.values() if c.expires <= now and c.state == "active"
        ]
        ended: list[_Capability] = []
        for cap in expired:
            if cap.state == "active":
                ended.extend(self._end(cap, "expired"))
        return ended

    # ------------------------------------------------------------ create

    def create(
        self,
        *,
        issuer: str,
        holder: str,
        session_id: str,
        tools: Iterable[str],
        effects: Iterable[str] | None,
        max_calls: int | None,
        max_external: int | None,
        ttl_seconds: float | None,
        max_depth: int | None,
        parent: DelegationToken | None,
        root_tools: frozenset[str] | None,
        root_limits: tuple[int, int],
        is_agent: Callable[[str], bool],
        tool_digests: dict[str, str] | None = None,
    ) -> tuple[DelegationToken | None, str | None, list[_Capability]]:
        """Create an attenuated capability.

        Returns ``(token, None, ended)`` or ``(None, cause, ended)``; ``ended``
        lists capabilities expired on the way (for the audit).
        """
        now = self._clock()
        with self._lock:
            ended = self._purge_expired(now)
            cause = self._check_create(
                tool_digests or {},
                issuer,
                holder,
                session_id,
                tools,
                effects,
                max_calls,
                max_external,
                ttl_seconds,
                max_depth,
                parent,
                root_tools,
                root_limits,
                is_agent,
                now,
            )
            if isinstance(cause, str):
                return None, cause, ended
            cap = cause
            cap.mac = self._mac(cap)
            self._caps[cap.capability_id] = cap
            self._by_session.setdefault((cap.root, cap.session_id), set()).add(
                cap.capability_id
            )
            if cap.parent_id is not None:
                self._caps[cap.parent_id].children.add(cap.capability_id)
            return self._token(cap), None, ended

    def _check_create(
        self,
        tool_digests: dict[str, str],
        issuer: str,
        holder: str,
        session_id: str,
        tools: Iterable[str],
        effects: Iterable[str] | None,
        max_calls: int | None,
        max_external: int | None,
        ttl_seconds: float | None,
        max_depth: int | None,
        parent: DelegationToken | None,
        root_tools: frozenset[str] | None,
        root_limits: tuple[int, int],
        is_agent: Callable[[str], bool],
        now: float,
    ) -> _Capability | str:
        """The new capability, or the fixed cause of refusal (lock held)."""
        if issuer in self._blocked:
            return "issuer_blocked"
        if not is_agent(holder):
            return "unknown_holder"
        try:
            wanted_tools = frozenset(tools)
            wanted_effects = None if effects is None else frozenset(effects)
        except TypeError:
            return "malformed"
        if not wanted_tools or any(type(t) is not str for t in wanted_tools):
            return "malformed"
        if wanted_effects is not None and not wanted_effects <= EFFECTS:
            return "unknown_effect"
        for value in (max_calls, max_external, max_depth):
            if value is not None and (type(value) is not int or value < 0):
                return "malformed"
        if ttl_seconds is not None and (
            type(ttl_seconds) not in (int, float) or not 0 < ttl_seconds < float("inf")
        ):
            return "malformed"
        if parent is None:
            if root_tools is None:
                return "issuer_not_authorised"
            parent_cap = None
            root, chain, depth = issuer, (issuer,), 1
            p_tools, p_effects = root_tools, EFFECTS
            p_calls, p_external = root_limits
            p_expires, p_max_depth = now + self._max_ttl, self._max_depth
        else:
            parent_cap = self._verify_locked(parent, issuer, session_id, now)
            if isinstance(parent_cap, str):
                return parent_cap
            parent_cap = parent_cap.leaf
            root, chain, depth = parent_cap.root, parent_cap.chain, parent_cap.depth + 1
            p_tools, p_effects = parent_cap.tools, parent_cap.effects
            p_calls, p_external = parent_cap.max_calls, parent_cap.max_external
            p_expires, p_max_depth = parent_cap.expires, parent_cap.max_depth
        if holder == issuer or holder in chain:
            return "cycle"
        if depth > p_max_depth:
            return "depth_exceeded"
        want_depth = p_max_depth if max_depth is None else max_depth
        want_effects = p_effects if wanted_effects is None else wanted_effects
        want_calls = p_calls if max_calls is None else max_calls
        want_external = (
            min(p_external, want_calls) if max_external is None else max_external
        )
        expires = p_expires if ttl_seconds is None else now + ttl_seconds
        # Attenuation: every dimension a subset or no larger (never assumed).
        if not wanted_tools <= p_tools:
            return "tools_exceed_parent"
        digests = {t: tool_digests.get(t) for t in wanted_tools}
        if parent_cap is not None and any(
            parent_cap.tool_digests.get(t) != d for t, d in digests.items()
        ):
            return "definition_changed"
        if not want_effects <= p_effects:
            return "effects_exceed_parent"
        if want_calls > p_calls or want_external > p_external:
            return "budget_exceeds_parent"
        if want_external > want_calls:
            return "malformed"
        if expires > p_expires:
            return "expiry_exceeds_parent"
        if want_depth > p_max_depth or want_depth < depth:
            return "depth_exceeded" if want_depth > p_max_depth else "malformed"
        if len(self._caps) >= self._capacity:
            return "capacity"
        if len(self._by_session.get((root, session_id), ())) >= self._per_session:
            return "capacity"
        return _Capability(
            capability_id="dlg_" + secrets.token_urlsafe(18),
            parent_id=None if parent_cap is None else parent_cap.capability_id,
            root=root,
            issuer=issuer,
            holder=holder,
            session_id=session_id,
            chain=(*chain, holder),
            tools=wanted_tools,
            effects=want_effects,
            max_calls=want_calls,
            max_external=want_external,
            expires=expires,
            depth=depth,
            max_depth=want_depth,
            tool_digests={t: d for t, d in digests.items() if d is not None},
        )

    # ------------------------------------------------------------ verify

    def _verify_locked(
        self, token: object, holder: str, session_id: str, now: float
    ) -> Verified | str:
        if type(token) is not DelegationToken:
            return "malformed"
        cap = self._caps.get(token.capability_id)
        if cap is None:
            return "unknown"  # forged, revoked, expired or ended
        if type(token.mac) is not str or not hmac.compare_digest(token.mac, cap.mac):
            return "forged"
        if token.holder != cap.holder or token.session_id != cap.session_id:
            return "forged"
        if holder != cap.holder:
            return "wrong_holder"
        if session_id != cap.session_id:
            return "wrong_session"
        chain = [cap]
        while chain[-1].parent_id is not None:
            parent = self._caps.get(chain[-1].parent_id)
            if parent is None or parent.state != "active":
                return "ancestor_revoked"
            chain.append(parent)
        for link in chain:
            if link.state != "active":
                return "revoked"
            if link.expires <= now:
                return "expired"
        return Verified(tuple(reversed(chain)))

    def verify(self, token: object, holder: str, session_id: str) -> Verified | str:
        """The verified chain for a request by ``holder`` in ``session_id``.

        Checks the chain's own expiry; expired capabilities elsewhere are
        purged when capabilities are created (bounded by the capacity).
        """
        now = self._clock()
        with self._lock:
            return self._verify_locked(token, holder, session_id, now)

    def still_valid(self, ids: tuple[str, ...]) -> bool:
        """The pre-entry check: every capability of the chain is still live."""
        now = self._clock()
        with self._lock:
            for capability_id in ids:
                cap = self._caps.get(capability_id)
                if cap is None or cap.state != "active" or cap.expires <= now:
                    return False
            return True

    # ------------------------------------------------------------ budgets

    def charge(self, ids: tuple[str, ...], *, external: bool) -> str | None:
        """Charge one call to every capability in the chain, or say which limit."""
        with self._lock:
            caps = [self._caps.get(i) for i in ids]
            if any(c is None or c.state != "active" for c in caps):
                return "revoked"
            for cap in caps:
                if cap.calls >= cap.max_calls:
                    return "delegated_calls"
                if external and cap.external >= cap.max_external:
                    return "delegated_external_calls"
            for cap in caps:
                cap.calls += 1
                if external:
                    cap.external += 1
            return None

    def refund(self, ids: tuple[str, ...], *, external: bool) -> None:
        """Undo a charge for a call that certainly never started."""
        with self._lock:
            for capability_id in ids:
                cap = self._caps.get(capability_id)
                if cap is not None:
                    cap.calls = max(0, cap.calls - 1)
                    if external:
                        cap.external = max(0, cap.external - 1)

    # ------------------------------------------------------------ revoke

    def revoke(self, capability_id: str) -> list[_Capability]:
        """Revoke a capability and its subtree; the ones ended."""
        with self._lock:
            cap = self._caps.get(capability_id)
            return [] if cap is None else self._end(cap, "revoked")

    def revoke_issued_by(self, agent_id: str, *, block: bool) -> list[_Capability]:
        """Revoke every capability ``agent_id`` issued (and their subtrees)."""
        with self._lock:
            if block:
                self._blocked.add(agent_id)
            ended: list[_Capability] = []
            for cap in [c for c in self._caps.values() if c.issuer == agent_id]:
                ended.extend(self._end(cap, "revoked"))
            return ended

    def end_session(self, root: str, session_id: str) -> list[_Capability]:
        """Revoke every capability rooted in this session."""
        with self._lock:
            ended: list[_Capability] = []
            for capability_id in list(self._by_session.get((root, session_id), ())):
                cap = self._caps.get(capability_id)
                if cap is not None:
                    ended.extend(self._end(cap, "revoked"))
            return ended

    def status(self, token: object) -> dict[str, Any] | None:
        """Safe status of a live capability (no key material)."""
        if type(token) is not DelegationToken:
            return None
        now = self._clock()
        with self._lock:
            cap = self._caps.get(token.capability_id)
            if (
                cap is None
                or type(token.mac) is not str
                or not hmac.compare_digest(token.mac, cap.mac)
            ):
                return None
            return {
                "capability_id": cap.capability_id,
                "root": cap.root,
                "holder": cap.holder,
                "chain": list(cap.chain),
                "session_id": cap.session_id,
                "tools": sorted(cap.tools),
                "effects": sorted(cap.effects),
                "calls": cap.calls,
                "max_calls": cap.max_calls,
                "external_calls": cap.external,
                "max_external_calls": cap.max_external,
                "depth": cap.depth,
                "max_depth": cap.max_depth,
                "expires_in_seconds": max(0.0, cap.expires - now),
            }

    def __len__(self) -> int:
        """The number of live capabilities."""
        with self._lock:
            return len(self._caps)
