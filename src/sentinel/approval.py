"""Human approval of exactly one action (M-5; AR-3 proposed).

When the policy answers REQUIRE_APPROVAL (a destructive tool, or an
information-flow gate), the pipeline opens a **ticket** for that exact
action. A trusted approver decides it with a **signed** response; the action
then runs once, through the normal pipeline, after everything is checked
again.

* **Binding.** A ticket is bound to a SHA-256 digest (``binding_digest``)
  over the canonical JSON of: the authenticated agent, the session, the tool
  name and its definition fingerprint, the exact canonical arguments, the
  call's resolved effect, the policy version and settings, the session's
  labels and their validity, the information-flow mode and the reason
  approval was required. Redemption recomputes it from the current state;
  any difference invalidates the ticket. A changed action (other arguments,
  another tool) never matches; it gets its own ticket.
* **Lifecycle.** ``pending`` → ``approved`` | ``rejected`` | ``expired`` |
  ``revoked`` | ``invalidated``; ``approved`` → ``consumed`` | ``expired`` |
  ``revoked`` | ``invalidated``. Every other transition is refused. Only an
  ``approved`` ticket can be consumed, once, atomically.
* **Origin.** A decision is an ``ApprovalResponse`` signed with HMAC-SHA256
  by a registered approver's secret, over the ticket id, the binding, the
  decision, the approver id and the issue time. The model never sees a
  ticket and has no API; a tool's output is data and cannot decide anything;
  an approver whose id is an agent's id is refused. In one process, whoever
  holds an approver's secret *is* that approver: a callback proves no human
  identity. An external service that authenticates people and signs with the
  secret does.
* **Bounds.** Pending and approved tickets expire (``ttl_seconds``) and are
  capped in total and per session; identical requests share one ticket.

This module is internal; ``ApprovalRequest``, ``ApprovalResponse``,
``Approver`` and ``sign_approval`` are re-exported by ``sentinel``.
"""

from __future__ import annotations

import copy
import hashlib
import hmac
import secrets
import threading
import time
from collections import OrderedDict
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from typing import Any

from pydantic import SecretStr

from sentinel.action import canonical_json
from sentinel.exceptions import SentinelError

__all__ = [
    "APPROVAL_STATES",
    "ApprovalError",
    "ApprovalRequest",
    "ApprovalResponse",
    "ApprovalStore",
    "Approver",
    "binding_digest",
    "sign_approval",
]

APPROVAL_STATES = (
    "pending",
    "approved",
    "rejected",
    "expired",
    "revoked",
    "invalidated",
    "consumed",
)
_TRANSITIONS = {
    "pending": frozenset({"approved", "rejected", "expired", "revoked", "invalidated"}),
    "approved": frozenset({"consumed", "expired", "revoked", "invalidated"}),
}
DEFAULT_APPROVAL_TTL_SECONDS = 600.0
DEFAULT_MAX_PENDING_APPROVALS = 1_000
DEFAULT_MAX_PENDING_PER_SESSION = 20
DEFAULT_MAX_PENDING_PER_AGENT = 100
#: Terminal states kept for status queries (bounded, oldest dropped first).
_MAX_TERMINAL = 10_000
_MIN_SECRET_CHARS = 32
_CLOCK_SKEW_SECONDS = 120

REASON_TEXT = {
    "DESTRUCTIVE_TOOL": "the tool is declared destructive",
    "SENSITIVE_CONTEXT": "this session has seen sensitive data and the call can send"
    " data outside your organisation",
    "UNTRUSTED_CONTEXT": "this session has seen untrusted content and the call can"
    " send data outside your organisation",
    "SESSION_CONTEXT_INVALID": "this session's security state is not valid and the"
    " call can send data outside your organisation",
    "POLICY_RULE": "a deployment policy rule requires approval for this call",
}


def binding_digest(document: dict[str, Any]) -> str:
    """SHA-256 of the canonical JSON of the binding document."""
    return hashlib.sha256(canonical_json(document).encode("utf-8")).hexdigest()


@dataclass(frozen=True, slots=True)
class ApprovalInput:
    """For the policy: a verified, consumed approval for ``reason`` (pure data)."""

    reason: str


# ------------------------------------------------------------ public types


@dataclass(frozen=True, slots=True)
class ApprovalRequest:
    """What an approver is asked to decide: one exact action.

    ``arguments`` is the exact call with credentials and other detected
    sensitive values replaced by markers (``None`` if they could not be shown
    safely). ``binding`` is the digest the decision is signed over.
    """

    ticket_id: str
    binding: str
    agent_id: str
    session_id: str
    tool: str
    effect: str
    destructive: bool
    reason: str
    labels: tuple[str, ...]
    arguments: dict[str, Any] | None
    created_at: datetime
    expires_at: datetime
    #: M-7: the agents of the delegation chain (root first), if delegated.
    delegation_chain: tuple[str, ...] = ()

    @property
    def summary(self) -> str:
        """A one-paragraph, action-specific description for a human."""
        context = ", ".join(self.labels) if self.labels else "none"
        shown = (
            "with the arguments shown"
            if self.arguments is not None
            else "with arguments that could not be shown safely (they contain"
            " instruction-like text); do not approve without inspecting the"
            " action by other means"
        )
        delegated = (
            " acting under authority delegated by "
            + " -> ".join(repr(a) for a in self.delegation_chain[:-1])
            if self.delegation_chain
            else ""
        )
        return (
            f"Agent {self.agent_id!r}{delegated} (session {self.session_id!r})"
            " asks to run "
            f"{self.tool!r} once, {shown}, "
            f"{'a destructive tool, ' if self.destructive else ''}"
            f"with effect {self.effect!r}. Approval is needed because "
            f"{REASON_TEXT.get(self.reason, self.reason)}. Session context: "
            f"{context}. This approves this one call only and expires at "
            f"{self.expires_at.isoformat(timespec='seconds')}."
        )


@dataclass(frozen=True, slots=True)
class ApprovalResponse:
    """A signed decision on one ticket (``decision``: approve or reject)."""

    ticket_id: str
    binding: str
    decision: str
    approver_id: str
    issued_at: int
    signature: str = field(repr=False)


def _message(
    ticket_id: str, binding: str, decision: str, approver_id: str, issued_at: int
) -> bytes:
    return canonical_json(
        {
            "v": 1,
            "ticket": ticket_id,
            "binding": binding,
            "decision": decision,
            "approver": approver_id,
            "issued_at": issued_at,
        }
    ).encode("utf-8")


def sign_approval(
    request: ApprovalRequest,
    decision: str,
    *,
    approver_id: str,
    secret: SecretStr,
    issued_at: int | None = None,
) -> ApprovalResponse:
    """Sign a decision on ``request`` with an approver's secret.

    Use it in the trusted approval service, never in agent or tool code.
    """
    if decision not in ("approve", "reject"):
        raise ValueError("decision must be 'approve' or 'reject'")
    issued = int(time.time()) if issued_at is None else issued_at
    mac = hmac.new(
        secret.get_secret_value().encode("utf-8"),
        _message(request.ticket_id, request.binding, decision, approver_id, issued),
        hashlib.sha256,
    ).hexdigest()
    return ApprovalResponse(
        request.ticket_id, request.binding, decision, approver_id, issued, mac
    )


class Approver:
    """An in-process approver: holds the secret and signs decisions.

    Hand it only to the component that asks humans; whoever holds it can
    approve. It cannot authenticate the human behind the decision.
    """

    def __init__(self, approver_id: str, secret: SecretStr) -> None:
        """Keep the identity and secret."""
        self.approver_id = approver_id
        self._secret = secret

    def approve(self, request: ApprovalRequest) -> ApprovalResponse:
        """Approve exactly this request."""
        return sign_approval(
            request, "approve", approver_id=self.approver_id, secret=self._secret
        )

    def reject(self, request: ApprovalRequest) -> ApprovalResponse:
        """Reject this request."""
        return sign_approval(
            request, "reject", approver_id=self.approver_id, secret=self._secret
        )


# ------------------------------------------------------------ internal state


@dataclass(slots=True)
class _Ticket:
    request: ApprovalRequest = field(repr=False)
    # The exact canonical arguments (memory only; never printed or audited).
    arguments: dict[str, Any] = field(repr=False)
    tool_call_id: str | None = field(repr=False)
    auth_token: SecretStr | None = field(repr=False)
    origin_request_id: str
    #: M-7: the delegation token the call was made under (memory only).
    delegation: Any = field(default=None, repr=False)
    state: str = "pending"
    approver_id: str | None = None
    expires: float = 0.0

    @property
    def key(self) -> tuple[str, str]:
        return (self.request.agent_id, self.request.session_id)


@dataclass(frozen=True, slots=True)
class _ApproverEntry:
    secret: bytes
    reasons: frozenset[str] | None
    tools: frozenset[str] | None


class ApprovalError(SentinelError):
    """A response or redemption that Sentinel refuses (fixed ``cause``)."""

    def __init__(self, cause: str) -> None:
        """Keep the fixed cause."""
        super().__init__(cause)
        self.cause = cause


class ApprovalStore:
    """Tickets and approvers: bounded, expiring, thread-safe.

    Every method that can expire tickets returns the ones it expired, so the
    pipeline (the only audit writer) can record them.
    """

    def __init__(
        self,
        *,
        ttl_seconds: float = DEFAULT_APPROVAL_TTL_SECONDS,
        capacity: int = DEFAULT_MAX_PENDING_APPROVALS,
        per_session: int = DEFAULT_MAX_PENDING_PER_SESSION,
        per_agent: int = DEFAULT_MAX_PENDING_PER_AGENT,
        clock: Callable[[], float] = time.time,
    ) -> None:
        """Create an empty store."""
        self._ttl = ttl_seconds
        self._capacity = capacity
        self._per_session = per_session
        self._per_agent = per_agent
        self._by_agent: dict[str, int] = {}
        self._clock = clock
        self._lock = threading.Lock()
        self._live: OrderedDict[str, _Ticket] = OrderedDict()  # by creation
        self._by_binding: dict[str, str] = {}
        self._by_session: dict[tuple[str, str], set[str]] = {}
        self._terminal: OrderedDict[str, str] = OrderedDict()
        self._approvers: dict[str, _ApproverEntry] = {}

    # ---------------------------------------------------------- approvers

    @property
    def enabled(self) -> bool:
        """Whether any approver is registered (tickets are opened only then)."""
        return bool(self._approvers)

    def register_approver(
        self,
        approver_id: str,
        secret: SecretStr,
        *,
        reasons: Iterable[str] | None = None,
        tools: Iterable[str] | None = None,
    ) -> None:
        """Register an approver; raises ``ValueError`` on invalid input."""
        if type(approver_id) is not str or not approver_id or len(approver_id) > 128:
            raise ValueError("approver_id must be a non-empty string of at most 128")
        if (
            type(secret) is not SecretStr
            or len(secret.get_secret_value()) < _MIN_SECRET_CHARS
        ):
            raise ValueError("secret must be a SecretStr of at least 32 characters")
        with self._lock:
            if approver_id in self._approvers:
                raise ValueError("approver is already registered")
            self._approvers[approver_id] = _ApproverEntry(
                secret.get_secret_value().encode("utf-8"),
                None if reasons is None else frozenset(reasons),
                None if tools is None else frozenset(tools),
            )

    def verify(self, response: object, is_agent: Callable[[str], bool]) -> _Ticket:
        """The live ticket a genuine, authorised response decides.

        Raises ``ApprovalError`` with a fixed cause otherwise. Nothing changes.
        """
        if type(response) is not ApprovalResponse:
            raise ApprovalError("malformed")
        fields = (response.ticket_id, response.binding, response.approver_id)
        if (
            any(type(v) is not str for v in fields)
            or type(response.signature) is not str
        ):
            raise ApprovalError("malformed")
        if (
            response.decision not in ("approve", "reject")
            or type(response.issued_at) is not int
        ):
            raise ApprovalError("malformed")
        with self._lock:
            entry = self._approvers.get(response.approver_id)
            ticket = self._live.get(response.ticket_id)
        if entry is None:
            raise ApprovalError("unknown_approver")
        expected = hmac.new(
            entry.secret,
            _message(
                response.ticket_id,
                response.binding,
                response.decision,
                response.approver_id,
                response.issued_at,
            ),
            hashlib.sha256,
        ).hexdigest()
        if not hmac.compare_digest(expected, response.signature):
            raise ApprovalError("bad_signature")
        if ticket is None:
            raise ApprovalError("unknown_ticket")
        if not hmac.compare_digest(ticket.request.binding, response.binding):
            raise ApprovalError("binding_mismatch")
        if response.approver_id == ticket.request.agent_id or is_agent(
            response.approver_id
        ):
            raise ApprovalError("self_approval")
        if entry.reasons is not None and ticket.request.reason not in entry.reasons:
            raise ApprovalError("not_authorised")
        if entry.tools is not None and ticket.request.tool not in entry.tools:
            raise ApprovalError("not_authorised")
        created = ticket.request.created_at.timestamp()
        if not (
            created - _CLOCK_SKEW_SECONDS
            <= response.issued_at
            <= self._clock() + _CLOCK_SKEW_SECONDS
        ):
            raise ApprovalError("stale_response")
        return ticket

    # ---------------------------------------------------------- tickets

    def _move(self, ticket: _Ticket, state: str) -> None:
        """Apply one transition (lock held); refuses every invalid one."""
        if state not in _TRANSITIONS.get(ticket.state, ()):
            raise ApprovalError("invalid_transition")
        ticket.state = state
        if state in _TRANSITIONS:
            return
        tid = ticket.request.ticket_id
        self._live.pop(tid, None)
        if self._by_binding.get(ticket.request.binding) == tid:
            del self._by_binding[ticket.request.binding]
        ids = self._by_session.get(ticket.key)
        if ids is not None and tid in ids:
            ids.discard(tid)
            if not ids:
                del self._by_session[ticket.key]
            count = self._by_agent.get(ticket.key[0], 0) - 1
            if count > 0:
                self._by_agent[ticket.key[0]] = count
            else:
                self._by_agent.pop(ticket.key[0], None)
        self._terminal[tid] = state
        while len(self._terminal) > _MAX_TERMINAL:
            self._terminal.popitem(last=False)

    def _expire(self, now: float) -> list[_Ticket]:
        """Expire every live ticket past its time (lock held).

        Tickets are kept in creation order with one TTL, so the expired ones
        are at the front: the cost is the number expired.
        """
        expired = []
        for ticket in self._live.values():
            if ticket.expires > now:
                break
            expired.append(ticket)
        for ticket in expired:
            self._move(ticket, "expired")
        return expired

    def open(
        self,
        *,
        binding: str,
        make: Callable[[str, datetime, datetime], ApprovalRequest],
        arguments: dict[str, Any],
        tool_call_id: str | None,
        auth_token: SecretStr | None,
        origin_request_id: str,
        key: tuple[str, str],
        delegation: Any = None,
    ) -> tuple[_Ticket | None, bool, list[_Ticket]]:
        """The live ticket for ``binding``, or a new one.

        Returns ``(ticket, created, expired)``; ``ticket`` is ``None`` when the
        bounds leave no room (nothing is created).
        """
        now = self._clock()
        with self._lock:
            expired = self._expire(now)
            existing = self._by_binding.get(binding)
            if existing is not None:
                return self._live[existing], False, expired
            if (
                len(self._live) >= self._capacity
                or len(self._by_session.get(key, ())) >= self._per_session
                or self._by_agent.get(key[0], 0) >= self._per_agent
            ):
                return None, False, expired
            tid = "apr_" + secrets.token_urlsafe(18)
            created = datetime.fromtimestamp(now, UTC)
            expires = datetime.fromtimestamp(now + self._ttl, UTC)
            ticket = _Ticket(
                request=make(tid, created, expires),
                arguments=arguments,
                tool_call_id=tool_call_id,
                auth_token=auth_token,
                origin_request_id=origin_request_id,
                delegation=delegation,
                expires=now + self._ttl,
            )
            self._live[tid] = ticket
            self._by_binding[binding] = tid
            self._by_session.setdefault(key, set()).add(tid)
            self._by_agent[key[0]] = self._by_agent.get(key[0], 0) + 1
            return ticket, True, expired

    def get(self, ticket_id: str) -> tuple[_Ticket | None, list[_Ticket]]:
        """A live ticket (after expiring old ones) and the expired ones."""
        now = self._clock()
        with self._lock:
            expired = self._expire(now)
            return self._live.get(ticket_id), expired

    def state(self, ticket_id: str) -> str | None:
        """The ticket's state, live or recently terminal; ``None`` if unknown."""
        with self._lock:
            ticket = self._live.get(ticket_id)
            if ticket is not None:
                return ticket.state
            return self._terminal.get(ticket_id)

    def decide(self, ticket: _Ticket, decision: str, approver_id: str) -> str:
        """Record a verified decision; refuses a ticket that is not pending."""
        now = self._clock()
        with self._lock:
            if ticket.expires <= now and ticket.state in _TRANSITIONS:
                self._move(ticket, "expired")
                raise ApprovalError("expired")
            if ticket.state != "pending":
                raise ApprovalError("not_pending")
            self._move(ticket, "approved" if decision == "approve" else "rejected")
            ticket.approver_id = approver_id
            return ticket.state

    def consume(self, ticket: _Ticket, binding: str) -> bool:
        """Atomically consume an approved, unexpired ticket for ``binding``."""
        now = self._clock()
        with self._lock:
            if ticket.state != "approved" or ticket.expires <= now:
                return False
            if not hmac.compare_digest(ticket.request.binding, binding):
                return False
            self._move(ticket, "consumed")
            return True

    def end(self, ticket: _Ticket, state: str) -> bool:
        """Revoke, invalidate or expire a live ticket; False if already final."""
        with self._lock:
            if ticket.state not in _TRANSITIONS:
                return False
            self._move(ticket, state)
            return True

    def for_session(self, key: tuple[str, str]) -> list[_Ticket]:
        """The session's live tickets."""
        with self._lock:
            return [
                self._live[t] for t in self._by_session.get(key, ()) if t in self._live
            ]

    def live(self) -> tuple[list[_Ticket], list[_Ticket]]:
        """Every live ticket, oldest first, and the ones just expired."""
        now = self._clock()
        with self._lock:
            expired = self._expire(now)
            return list(self._live.values()), expired

    def __len__(self) -> int:
        """The number of live tickets."""
        with self._lock:
            return len(self._live)


def public_view(ticket: _Ticket) -> ApprovalRequest:
    """The ticket's request, as shown to approvers (a copy they may keep)."""
    return replace(ticket.request, arguments=copy.deepcopy(ticket.request.arguments))
