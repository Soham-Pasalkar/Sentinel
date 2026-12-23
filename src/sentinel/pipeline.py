"""Pipeline: the sole orchestrator and the only audit writer (C-11; D-16).

``Pipeline.evaluate(raw)`` runs one request through gateway (C-06), identity
(C-07), detector (C-13, advisory), policy (C-08) and proxy (C-10), commits
every C4.3 event through ``AuditLogger`` (C-09) before the next stage, and
returns a ``PipelineResult`` (C1.6). ``await Pipeline.evaluate_async(raw)``
is the internal async counterpart (D-30): blocking stages run in a worker
thread, and an async-native tool is awaited on the caller's loop (D-20).

Event order (C4.3)::

    REQUEST_RECEIVED
      ├─ invalid ─► REQUEST_COMPLETED(None, INVALID_REQUEST)
      └─ IDENTITY_RESOLVED → FINDING×n → DECISION
            ├─ deny / require_approval ─► REQUEST_COMPLETED
            ├─ allow, claim refused ─► REQUEST_COMPLETED(None, <code>)
            └─ allow → EXECUTION_STARTED → [ERROR] → [OUTPUT_FILTERED |
               ERROR, OUTPUT_WITHHELD] → REQUEST_COMPLETED

An unexpected exception before execution writes ERROR (D-29 fields) and
REQUEST_COMPLETED(None, INTERNAL_ERROR). After a failed audit write no
further event is written (I-25), and the tool is never invoked if that write
came before EXECUTION_STARTED (SEC-005). ``audit_complete`` requires every
required event to be committed to a durable store (C4.5). Output is released
only when the tool succeeded, the filter released it and the audit is
complete. A claimed request is never invoked twice (C1.7).

A ``BaseException`` after the tool was entered gets one synchronous,
bounded, best-effort REQUEST_COMPLETED(``unknown``, or ``succeeded`` if the
tool had returned: C1.6-I) and is re-raised unchanged (C1.6).

Async entry lifecycle (I-28, owner 2026-11-18). Blocking work runs as
executor jobs, never as asyncio Tasks, so caller cancellation and loop
teardown never cancel it: one job prepares the request (and, for a sync-only
tool, executes and audits it); a second writes an async-native tool's
completion. Jobs return their outcome or the original exception as a value
(``_JobResult``), so no exception is ever left unretrieved on a detached
future. ``_Handoff`` settles, under one lock, who closes a claimed run when
the caller leaves. A coroutine closed outside its own Task's step
(finalization) writes nothing and takes no blocking lock (K3). A completion
that cannot be submitted, or is dropped while the caller waits, returns
``INTERNAL_ERROR`` with the truthful execution (K1); a request whose job
never ran is not accepted (K1b).

This module is internal: it is not exported, and the async entry is not a
stable API (D-30).
"""

from __future__ import annotations

import asyncio
import contextlib
import contextvars
import functools
import logging
import threading
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from sentinel import chain as _chain
from sentinel.approval import (
    ApprovalError,
    ApprovalInput,
    ApprovalRequest,
    ApprovalStore,
    _Ticket,
    binding_digest,
    public_view,
)
from sentinel.audit import (
    DECISION,
    ERROR,
    EXECUTION_STARTED,
    FINDING,
    IDENTITY_RESOLVED,
    OUTPUT_FILTERED,
    OUTPUT_WITHHELD,
    REQUEST_COMPLETED,
    REQUEST_RECEIVED,
    AuditLogger,
    diagnostics_detail,
)
from sentinel.audit_shape import (
    INVALID,
    UNREGISTERED,
    SchemaKeys,
    identity_problem,
    path_canonicalised,
    path_metadata,
    summarize_arguments,
    valid_tool_name,
)
from sentinel.bounds import BOUND_NAMES, RequestBoundsError
from sentinel.config import SentinelConfig
from sentinel.delegation import (
    DelegationError,
    DelegationStore,
    DelegationToken,
    Verified,
)
from sentinel.detector import HeuristicDetector, NullDetector
from sentinel.exceptions import (
    AuditUnavailableError,
    ConfigurationError,
    InvalidRequestError,
)
from sentinel.flow import FLOW_MODES, FlowInput, SessionStore, resolve_effect
from sentinel.gateway import ValidatedRequest, validate_request
from sentinel.identity import IdentityStore
from sentinel.models import (
    AUDIT_UNAVAILABLE,
    BUDGET_EXCEEDED,
    INTERNAL_ERROR,
    INVALID_REQUEST,
    OUTPUT_BLOCKED,
    OUTPUT_FILTER_FAILED,
    TOOL_DEFINITION_CHANGED,
    TOOL_FAILED,
    TOOL_TIMEOUT,
    UNPROTECTED_TOOL,
    CapabilityEnvelope,
    Decision,
    Execution,
    PipelineResult,
    SecurityContext,
    SecurityRequest,
    ToolSpec,
)
from sentinel.output import OutputMediator
from sentinel.policy import (
    DelegationInput,
    PolicyEngine,
    ResourceInput,
    RuleInput,
    SecurityPolicy,
)
from sentinel.proxy import (
    ExecutionProxy,
    ProxyOutcome,
    ProxyRun,
    ToolCallGuard,
    _diagnostics,
    _outside_own_step,
    _Owner,
    _task_owner,
)
from sentinel.registry import ToolRegistry
from sentinel.resources import Limits, Refusal, ResourceGovernor
from sentinel.store import AuditStore
from sentinel.tenancy import SINGLE_TENANT, TenantContext

__all__ = ["Pipeline", "build_pipeline"]

_LOG = logging.getLogger(__name__)

_STATE_EXECUTION = {
    "entered": Execution.UNKNOWN,
    "interrupted": Execution.UNKNOWN,
    "completed": Execution.SUCCEEDED,
    "failed": Execution.FAILED,
}


def _execution_of(run: ProxyRun) -> Execution:
    """The truthful execution of a run that ended in an exception (C1.6)."""
    return _STATE_EXECUTION.get(run.state, Execution.NOT_STARTED)


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _new_request_id() -> str:
    return str(uuid.uuid4())


@dataclass
class _Flow:
    """Mutable per-request state, used only by the pipeline."""

    request_id: str
    received_at: datetime
    columns: dict[str, str | None] = field(default_factory=dict)
    audit_ok: bool = True
    received: bool = False
    validated: ValidatedRequest | None = None
    decision: Decision | None = None
    policy_reason: str | None = None
    digest: str | None = None
    run: ProxyRun | None = None
    started: bool = False
    #: The request's ``arguments`` object, kept in memory only, to compare
    #: path arguments with their canonical form (G-3). Never persisted.
    raw_arguments: Any = None
    #: M-4: the session key and the tool's spec, for labels on release.
    session_key: tuple[str, str] | None = None
    spec: ToolSpec | None = None
    #: M-5: the ticket an explicit redemption names, if any.
    redeem: str | None = None
    #: M-6: the call's resource reservation; ``attached`` once the proxy run
    #: owns its release. ``resource_detail``: why a reservation failed.
    reservation: Any = None
    attached: bool = False
    resource_detail: dict[str, Any] | None = None
    #: M-7: the delegation token presented, its verified chain, the outcome
    #: of verification, and the policy's effect-permission input.
    delegation: Any = None
    #: M-8: the registration evaluated (its definition is pinned) and whether
    #: an adapter saw its model-facing presentation drift.
    tool: Any = None
    presentation_drift: bool = False
    verified: Verified | None = None
    delegation_state: str | None = None
    delegation_input: DelegationInput | None = None
    #: M-9: the call's facts for policy rules (enforced or shadow), if any.
    rule_input: RuleInput | None = None


@dataclass(frozen=True)
class _Prepared:
    """A request whose EXECUTION_STARTED is committed and whose run is claimed."""

    flow: _Flow
    run: ProxyRun
    mode: str


@dataclass(frozen=True)
class _JobResult:
    """What an executor job hands back. Jobs never raise (I-28)."""

    value: Any = None
    error: BaseException | None = None
    prepared: _Prepared | None = None


# Handoff states (I-28): who owns a request's claimed run.
_RUNNING = "running"  # the preparation job runs; the worker owns any claim
_ORPHANED = "orphaned"  # the caller left first; the worker closes any claim
_READY = "ready"  # an async-native run was handed to the caller
_TAKEN = "taken"  # the caller executes it
_CALLER_CLOSING = "caller_closing"  # the caller left after the handover
_WORKER_EXECUTING = "worker_executing"  # a sync-only run, executed by the job
_WORKER_CLOSING = "worker_closing"  # the job closes a claim nobody executes
_DONE = "done"
_STRANDED = "stranded"  # the caller was finalized while READY: no owner

#: ``detail.interruption`` when the worker closes a run because the caller's
#: event loop had already closed (no exception reached the caller).
_LOOP_CLOSED = "EventLoopClosed"


class _Handoff:
    """Ownership of one request's claimed run (I-28; owner 2026-11-18).

    Transitions read and write ``state`` under one lock; the actor acts after
    releasing it. The worker makes one transition out of RUNNING or
    ORPHANED (``no_claim``, ``publish`` or ``keep``), then at most one
    ``worker_done``. The caller makes at most one of ``take``, ``leave`` or
    ``finalize``, then ``finish``. Exactly one actor therefore closes or
    executes each claimed run.
    """

    def __init__(self, loop: asyncio.AbstractEventLoop) -> None:
        self._lock = threading.Lock()
        self._loop = loop
        self.state = _RUNNING
        self.prepared: _Prepared | None = None
        self.caller_left = False
        self.interruption = "CancelledError"

    def _illegal(self, operation: str) -> RuntimeError:
        return RuntimeError(f"handoff: {operation} in state {self.state}")

    # ------------------------------------------------------ worker side

    def no_claim(self) -> None:
        """Preparation ended without a claim to hand over."""
        with self._lock:
            if self.state not in (_RUNNING, _ORPHANED):
                raise self._illegal("no_claim")
            self.state = _DONE

    def publish(self, prepared: _Prepared) -> bool:
        """Hand an async-native run to the caller; ``False``: close it."""
        with self._lock:
            if self.state == _RUNNING and not self._loop.is_closed():
                self.state = _READY
                self.prepared = prepared
                return True
            if self.state == _RUNNING:  # H1: the caller's loop has closed
                self.interruption = _LOOP_CLOSED
            elif self.state != _ORPHANED:
                raise self._illegal("publish")
            self.state = _WORKER_CLOSING
            return False

    def keep(self) -> bool:
        """Execute a sync-only run in the worker; ``False``: close it."""
        with self._lock:
            if self.state == _RUNNING:
                self.state = _WORKER_EXECUTING
                return True
            if self.state != _ORPHANED:
                raise self._illegal("keep")
            self.state = _WORKER_CLOSING
            return False

    def worker_done(self) -> None:
        with self._lock:
            if self.state not in (_WORKER_EXECUTING, _WORKER_CLOSING):
                raise self._illegal("worker_done")
            self.state = _DONE

    def caller_gone(self) -> bool:
        """Whether nobody will receive the job's result."""
        return self.caller_left or self._loop.is_closed()

    # ------------------------------------------------------ caller side

    def take(self) -> _Prepared:
        with self._lock:
            if self.state != _READY or self.prepared is None:
                raise self._illegal("take")
            self.state = _TAKEN
            return self.prepared

    def leave(self, exc: BaseException) -> _Prepared | None:
        """The caller stops waiting; returns a run the caller must close."""
        with self._lock:
            self.caller_left = True
            if self.state == _RUNNING:
                self.interruption = type(exc).__name__
                self.state = _ORPHANED
            elif self.state == _READY:
                self.state = _CALLER_CLOSING
                return self.prepared
            return None

    def finalize(self) -> _Prepared | None:
        """``leave`` for a finalizer: never blocks, and nothing else (K3).

        Returns a run left claimed that the caller should abandon without
        blocking (``ProxyRun.abandon_deferred``).
        """
        if not self._lock.acquire(blocking=False):
            return None
        try:
            self.caller_left = True
            if self.state == _RUNNING:
                self.interruption = "GeneratorExit"
                self.state = _ORPHANED
            elif self.state == _READY:
                self.state = _STRANDED
                return self.prepared
            return None
        finally:
            self._lock.release()

    def finish(self) -> None:
        """TAKEN or CALLER_CLOSING → DONE.

        Only the caller is ever in those states, so no lock is taken (this
        may run in a finalizer).
        """
        if self.state in (_TAKEN, _CALLER_CLOSING):
            self.state = _DONE


def _dropped(job: asyncio.Future[Any], exc: BaseException, owner: _Owner) -> bool:
    """Whether ``exc`` comes from a job cancelled before it started.

    Only ``ThreadPoolExecutor.shutdown(cancel_futures=True)`` does that; a
    cancelled concurrent future never runs. The caller itself was not
    cancelled (its Task has no pending cancellation request).
    """
    task = owner[1]
    return (
        isinstance(exc, asyncio.CancelledError)
        and job.cancelled()
        and task is not None
        and task.cancelling() == 0
    )


class _Chained:
    """A resource reservation plus the delegation chain's charge (M-7).

    ``release`` runs once; a call that certainly never started is refunded
    in both places, and nothing is refunded once it may have started.
    """

    def __init__(
        self,
        reservation: Any,
        store: DelegationStore,
        ids: tuple[str, ...],
        external: bool,
    ) -> None:
        self._reservation = reservation
        self._store = store
        self._ids = ids
        self._external = external
        self._once = threading.Lock()

    def release(self, *, may_have_run: bool) -> None:
        if not self._once.acquire(blocking=False):
            return
        self._reservation.release(may_have_run=may_have_run)
        if not may_have_run:
            self._store.refund(self._ids, external=self._external)


@dataclass(frozen=True)
class _CapRef:
    """What a delegation audit event needs (no key material)."""

    capability_id: str
    holder: str
    session_id: str


class Pipeline:
    """Runs requests through every Sentinel stage, in the C4.3 order."""

    def __init__(
        self,
        *,
        registry: ToolRegistry,
        identity: IdentityStore,
        policy: PolicyEngine,
        audit: AuditLogger,
        proxy: ExecutionProxy,
        detector: Any = None,
        clock: Callable[[], datetime] = _utc_now,
        new_request_id: Callable[[], str] = _new_request_id,
        sessions: SessionStore | None = None,
        flow_mode: str = "off",
        approvals: ApprovalStore | None = None,
        resources: ResourceGovernor | None = None,
        delegations: DelegationStore | None = None,
        tenant: TenantContext = SINGLE_TENANT,
    ) -> None:
        """Create a pipeline from long-lived components (one per process).

        ``flow_mode`` ``"off"`` keeps the v1 policy rows; ``"enforce"`` or
        ``"strict"`` adds the M-4 information-flow row, with labels kept in
        ``sessions`` (a default ``SessionStore`` if omitted).

        Raises:
            ConfigurationError: a component has the wrong type.
        """
        for value, cls in (
            (registry, ToolRegistry),
            (identity, IdentityStore),
            (policy, PolicyEngine),
            (audit, AuditLogger),
            (proxy, ExecutionProxy),
        ):
            if type(value) is not cls:
                raise ConfigurationError("pipeline component has the wrong type")
        if type(tenant) is not TenantContext:
            raise ConfigurationError("tenant must be a TenantContext")
        #: M-11: every store of this pipeline belongs to this one tenant.
        self._tenant = tenant
        if detector is None:
            detector = NullDetector()
        if not callable(getattr(detector, "analyze", None)):
            raise ConfigurationError("detector must have an analyze method")
        self._registry = registry
        self._identity = identity
        self._policy = policy
        #: M-9: a candidate policy evaluated alongside, never enforced.
        self._shadow: PolicyEngine | None = None
        self._audit = audit
        self._proxy = proxy
        self._detector = detector
        self._clock = clock
        self._new_request_id = new_request_id
        if flow_mode not in FLOW_MODES:
            raise ConfigurationError("unknown information-flow mode")
        if sessions is not None and type(sessions) is not SessionStore:
            raise ConfigurationError("sessions must be a SessionStore")
        self._flow_mode = flow_mode
        # Not ``or``: an empty store is falsy (``__len__``).
        if flow_mode == "off":
            self._sessions = None
        else:
            self._sessions = sessions if sessions is not None else SessionStore()
        if approvals is not None and type(approvals) is not ApprovalStore:
            raise ConfigurationError("approvals must be an ApprovalStore")
        # Not ``or``: an empty store is falsy (``__len__``).
        self._approvals = approvals if approvals is not None else ApprovalStore()
        self._approval_handler: Callable[[ApprovalRequest], Any] | None = None
        if resources is not None and type(resources) is not ResourceGovernor:
            raise ConfigurationError("resources must be a ResourceGovernor")
        self._resources = (
            resources if resources is not None else ResourceGovernor(Limits())
        )
        if delegations is not None and type(delegations) is not DelegationStore:
            raise ConfigurationError("delegations must be a DelegationStore")
        self._delegations = (
            delegations if delegations is not None else DelegationStore()
        )

    @property
    def registry(self) -> ToolRegistry:
        """The tool registry (tools are registered before agents, I-1)."""
        return self._registry

    @property
    def identity(self) -> IdentityStore:
        """The identity store (agents are registered at setup, I-7)."""
        return self._identity

    @property
    def audit(self) -> AuditLogger:
        """The audit logger."""
        return self._audit

    def close(self) -> None:
        """Close the audit store. Later requests report ``AUDIT_UNAVAILABLE``."""
        self._audit.store.close()

    def end_session(self, agent_id: str, session_id: str) -> bool:
        """Forget a session's information-flow labels (trusted code, M-4)."""
        if type(agent_id) is not str or type(session_id) is not str:
            raise TypeError("agent_id and session_id must be strings")
        for ticket in self._approvals.for_session((agent_id, session_id)):
            if self._approvals.end(ticket, "revoked"):
                self._ticket_event(ticket, "APPROVAL_INVALIDATED", "session_ended")
        self._resources.end_session((agent_id, session_id))
        for cap in self._delegations.end_session(agent_id, session_id):
            self._delegation_event(cap, "DELEGATION_REVOKED", "session_ended")
        if self._sessions is None:
            return False
        return self._sessions.end((agent_id, session_id))

    @property
    def resources(self) -> ResourceGovernor:
        """The resource governor (budgets, rates, concurrency)."""
        return self._resources

    def _effect_of(self, validated: ValidatedRequest) -> str:
        """The call's resolved effect as M-4 resolves it (undeclared: ``unknown``)."""
        tool = self._registry.lookup(validated.spec.name)
        if tool is None:
            return "unknown"
        declared: Any = tool.spec.effect
        if declared == "per_call":
            declared = tool.effect_fn if tool.effect_fn is not None else "external"
        return resolve_effect(declared, lambda: validated.action.arguments)

    def _reserve(
        self, flow: _Flow, validated: ValidatedRequest, flow_input: FlowInput | None
    ) -> Refusal | None:
        """Atomically reserve this call's resources (M-6); a refusal if not."""
        effect = (
            flow_input.effect if flow_input is not None else self._effect_of(validated)
        )
        spec = validated.spec
        external = effect in ("external", "unknown")
        reserved = self._resources.reserve(
            self._context_key(flow, validated.request),
            external=external,
            group=spec.limit_group if spec.call_limit is not None else None,
            group_limit=spec.call_limit,
        )
        if isinstance(reserved, Refusal):
            flow.resource_detail = reserved.detail()
            return reserved
        if flow.verified is not None:
            # Every capability of the chain spends its own budget too (M-7).
            ids = flow.verified.ids
            problem = self._delegations.charge(ids, external=external)
            if problem in ("delegated_calls", "delegated_external_calls"):
                reserved.release(may_have_run=False)
                leaf = flow.verified.leaf
                limit = (
                    leaf.max_calls
                    if problem == "delegated_calls"
                    else leaf.max_external
                )
                refusal = Refusal(BUDGET_EXCEEDED, problem, "delegation", limit)
                flow.resource_detail = refusal.detail()
                return refusal
            if problem is None:
                reserved = _Chained(reserved, self._delegations, ids, external)
            # "revoked": nothing charged; the pre-entry check refuses the run.
        flow.reservation = reserved
        return None

    def _definition_drift(self, raw: Any, flow: _Flow) -> str | None:
        """The changed component of the named tool's definition, if any (M-8).

        Runs before the gateway validates anything, so a changed schema is
        never used to validate. Unregistered names are left to the gateway.
        """
        if flow.presentation_drift:
            return "presentation"
        name = raw.get("tool") if isinstance(raw, Mapping) else None
        if type(name) is not str or not valid_tool_name(name):
            return None
        tool = self._registry.lookup(name)
        if tool is None or tool.definition is None:
            return None
        if not tool.definition.belongs_to(tool):
            return "registry"
        changed = tool.definition.verify()
        if changed is None and not tool.definition.remote_trusted():
            changed = "remote"
        flow.tool = tool
        return changed

    def _context_key(self, flow: _Flow, request: Any) -> tuple[str, str]:
        """Whose session context and budgets apply: the root's when delegated."""
        if flow.verified is not None:
            return (flow.verified.leaf.root, request.session_id)
        return (request.agent_id, request.session_id)

    def _delegated_context(
        self, flow: _Flow, request: Any, context: SecurityContext
    ) -> SecurityContext:
        """The child's context under its capability (M-7), or unauthorized.

        The envelope is the root agent's grants for exactly the capability's
        tools (paths inherited); the child's own registered grants play no part.
        """
        refused = SecurityContext(agent_id=request.agent_id, authorized=False)
        verified = self._delegations.verify(
            flow.delegation, request.agent_id, request.session_id
        )
        if isinstance(verified, str):
            flow.delegation_state = verified
            return refused
        if not context.authorized:
            flow.delegation_state = "holder_unauthenticated"
            return refused
        root = self._identity._agents.get(verified.leaf.root)
        if root is None or root.disabled or root.envelope is None:
            flow.delegation_state = "root_unavailable"
            return refused
        grants = tuple(g for g in root.envelope.grants if g.tool in verified.leaf.tools)
        flow.verified = verified
        flow.delegation_state = "valid"
        return SecurityContext(
            agent_id=request.agent_id,
            user_id=context.user_id,
            authorized=True,
            envelope=CapabilityEnvelope(agent_id=request.agent_id, grants=grants),
        )

    def _delegation_input(
        self, flow: _Flow, validated: ValidatedRequest, flow_input: FlowInput | None
    ) -> DelegationInput | None:
        if flow.verified is None:
            return None
        effect = (
            flow_input.effect if flow_input is not None else self._effect_of(validated)
        )
        allowed = flow.verified.leaf.effects
        # An undeclared effect counts as external (conservative).
        permitted = ("external" if effect == "unknown" else effect) in allowed
        return DelegationInput(effect_permitted=permitted)

    # ------------------------------------------------------- delegation (M-7)

    @property
    def delegations(self) -> DelegationStore:
        """The delegation store (capabilities and revocation)."""
        return self._delegations

    def _delegation_event(
        self, cap: Any, event: str, reason: str, detail: dict[str, Any] | None = None
    ) -> bool:
        try:
            self._audit.record(
                event,
                request_id=cap.capability_id,
                agent_id=self._agent_column(cap.holder),
                session_id=cap.session_id,
                reason=reason,
                detail=detail,
            )
        except AuditUnavailableError:
            return False
        return True

    def _authenticated(self, agent_id: str, auth_token: Any) -> SecurityContext:
        """Authenticate an agent outside a tool call (for delegation)."""
        request = SecurityRequest(
            request_id="delegation",
            received_at=self._clock(),
            agent_id=agent_id,
            session_id="delegation",
            tool="delegation",
            arguments={},
            auth_token=auth_token,
        )
        return self._identity.authenticate(request)

    def delegate(
        self,
        issuer: str,
        *,
        child: str,
        session_id: str,
        tools: Any,
        effects: Any = None,
        max_calls: int | None = None,
        max_external_calls: int | None = None,
        ttl_seconds: float | None = None,
        max_depth: int | None = None,
        parent: DelegationToken | None = None,
        issuer_auth_token: Any = None,
    ) -> DelegationToken:
        """Create an attenuated capability (trusted orchestration code)."""
        for value in (issuer, child, session_id):
            if type(value) is not str or identity_problem(value) is not None:
                raise DelegationError("malformed")
        context = self._authenticated(issuer, issuer_auth_token)
        root_tools = None
        if parent is None and context.authorized and context.envelope is not None:
            root_tools = frozenset(g.tool for g in context.envelope.grants)
        limits = self._resources.limits
        token, cause, ended = (None, "issuer_unauthenticated", [])
        if context.authorized:
            token, cause, ended = self._delegations.create(
                issuer=issuer,
                holder=child,
                session_id=session_id,
                tools=tools,
                effects=effects,
                max_calls=max_calls,
                max_external=max_external_calls,
                ttl_seconds=ttl_seconds,
                max_depth=max_depth,
                parent=parent,
                root_tools=root_tools,
                root_limits=(limits.session_calls, limits.session_external_calls),
                is_agent=self._identity._is_registered,
                tool_digests=self._tool_digests(tools),
            )
        for cap in ended:
            self._delegation_event(cap, "DELEGATION_REVOKED", "expired")
        if token is None:
            self._record_rejection(issuer, child, session_id, cause or "malformed")
            raise DelegationError(cause or "malformed")
        status = self._delegations.status(token)
        if status is None or not self._delegation_event(
            _CapRef(token.capability_id, child, session_id),
            "DELEGATION_CREATED",
            "CREATED",
            {
                "issuer": self._agent_column(issuer),
                "root": self._agent_column(status["root"]),
                "depth": status["depth"],
                "max_depth": status["max_depth"],
                "tools": len(status["tools"]),
                "effects": status["effects"],
                "max_calls": status["max_calls"],
                "max_external_calls": status["max_external_calls"],
                "parent": None if parent is None else parent.capability_id,
            },
        ):
            # An unrecorded delegation must not exist (fail closed).
            self._delegations.revoke(token.capability_id)
            raise DelegationError("audit_unavailable")
        return token

    def _tool_digests(self, tools: Any) -> dict[str, str]:
        """The current definition digest of each registered tool named (M-8)."""
        digests: dict[str, str] = {}
        try:
            names = list(tools)
        except TypeError:
            return digests
        for name in names:
            tool = self._registry.lookup(name) if type(name) is str else None
            if tool is not None and tool.definition is not None:
                digests[name] = tool.definition.digest
        return digests

    def _record_rejection(
        self, issuer: str, child: str, session_id: str, cause: str
    ) -> None:
        ref = _CapRef("dlg_rejected_" + uuid.uuid4().hex, child, session_id)
        self._delegation_event(
            ref,
            "DELEGATION_REJECTED",
            "REJECTED",
            {"cause": cause, "issuer": self._agent_column(issuer)},
        )

    def revoke_delegation(self, token: Any) -> int:
        """Revoke a capability and every capability delegated from it."""
        if (
            type(token) is not DelegationToken
            or self._delegations.status(token) is None
        ):
            return 0
        ended = self._delegations.revoke(token.capability_id)
        for cap in ended:
            self._delegation_event(cap, "DELEGATION_REVOKED", "revoked")
        return len(ended)

    def revoke_delegations_issued_by(self, agent_id: str, *, block_new: bool) -> int:
        """Revoke every capability ``agent_id`` issued (and their subtrees)."""
        if type(agent_id) is not str:
            raise TypeError("agent_id must be a string")
        # Only registered agents can issue, so only they are ever blocked
        # (keeps the block list bounded).
        block = block_new and self._identity._is_registered(agent_id)
        ended = self._delegations.revoke_issued_by(agent_id, block=block)
        for cap in ended:
            self._delegation_event(cap, "DELEGATION_REVOKED", "issuer_revoked")
        return len(ended)

    def _release_unattached(self, flow: _Flow) -> None:
        """Refund a reservation whose call certainly never started."""
        if flow.reservation is not None and not flow.attached:
            flow.reservation.release(may_have_run=False)
            flow.reservation = None

    # ------------------------------------------------------- approvals (M-5)

    @property
    def approvals(self) -> ApprovalStore:
        """The approval store (tickets and approvers)."""
        return self._approvals

    @property
    def tenant(self) -> TenantContext:
        """The tenant this pipeline's state belongs to (M-11)."""
        return self._tenant

    def refuse_unprotected(
        self,
        *,
        tool: object,
        agent_id: str | None = None,
        session_id: str | None = None,
    ) -> PipelineResult:
        """Audit a framework guard's refusal before evaluation (contract A).

        A guard refused a call to a tool that is not a Sentinel tool: nothing
        is evaluated (no identity, detector or policy) and nothing runs. The
        events are the C4.4 refusal sequence: REQUEST_RECEIVED, then
        REQUEST_COMPLETED with ``decision`` NULL, ``UNPROTECTED_TOOL`` and
        ``not_started``. Columns follow G-3: the tool is a registered name or
        ``[unregistered]``, the agent and session only as trusted code bound
        them. An audit failure still refuses (``AUDIT_UNAVAILABLE``).
        """
        flow = _Flow(request_id=self._new_request_id(), received_at=self._clock())
        flow.columns = self._raw_columns(
            {"agent_id": agent_id, "session_id": session_id, "tool": tool}
        )
        if not self._write(
            flow, REQUEST_RECEIVED, detail={"refused_before_evaluation": "guard"}
        ):
            return self._audit_failed(flow)
        flow.received = True
        return self._terminal_refusal(flow, UNPROTECTED_TOOL)

    def set_shadow_policy(self, policy: SecurityPolicy | None) -> None:
        """Evaluate ``policy`` alongside the enforced one (M-9 shadow mode).

        Its decision is recorded in each DECISION event's ``shadow`` detail
        and never changes what happens. ``None`` stops shadow evaluation.
        """
        if policy is not None and type(policy) is not SecurityPolicy:
            raise ConfigurationError("shadow policy must be a SecurityPolicy or None")
        self._shadow = None if policy is None else PolicyEngine(policy)

    def _shadow_detail(
        self,
        shadow: PolicyEngine,
        request: Any,
        context: Any,
        findings: Any,
        validated: ValidatedRequest,
        flow: _Flow,
        flow_input: FlowInput | None,
        enforced: Any,
    ) -> dict[str, Any]:
        """The shadow policy's decision for the same inputs (never enforced)."""
        detail: dict[str, Any] = {"version": shadow.policy.version}
        try:
            candidate, rule_id = shadow.evaluate_explained(
                request,
                context,
                findings,
                validated.spec,
                action=validated.action,
                flow=flow_input,
                delegation=flow.delegation_input,
                rules=flow.rule_input,
            )
        except Exception:  # noqa: BLE001 - a broken candidate never affects a call
            detail["error"] = True
            return detail
        detail["decision"] = candidate.decision.value
        detail["reason"] = candidate.reason
        if rule_id is not None:
            detail["policy_rule"] = rule_id
        detail["agrees"] = (
            candidate.decision is enforced.decision
            and candidate.reason == enforced.reason
        )
        return detail

    def _rule_input(
        self,
        flow: _Flow,
        validated: ValidatedRequest,
        flow_input: FlowInput | None,
        shadow: PolicyEngine | None,
    ) -> RuleInput | None:
        """The call's facts for policy rules (M-9), when any policy has rules."""
        if not self._policy.policy.rules and (
            shadow is None or not shadow.policy.rules
        ):
            return None
        effect = (
            flow_input.effect if flow_input is not None else self._effect_of(validated)
        )
        principals = [validated.request.agent_id]
        if flow.verified is not None:
            # Every agent in the chain: a rule on the root or an intermediate
            # issuer also covers what it delegated (no laundering).
            principals += [a for a in flow.verified.leaf.chain if a not in principals]
        return RuleInput(effect=effect, principals=tuple(principals))

    def set_approval_handler(
        self, handler: Callable[[ApprovalRequest], Any] | None
    ) -> None:
        """Call ``handler`` with each new ticket's request (trusted code)."""
        if handler is not None and not callable(handler):
            raise ConfigurationError("approval handler must be callable or None")
        self._approval_handler = handler

    def _ticket_event(
        self,
        ticket: _Ticket,
        event: str,
        reason: str,
        detail: dict[str, Any] | None = None,
    ) -> bool:
        """Record one lifecycle event under the ticket id; False if not committed."""
        request = ticket.request
        try:
            self._audit.record(
                event,
                request_id=request.ticket_id,
                agent_id=self._agent_column(request.agent_id),
                session_id=request.session_id,
                tool=request.tool,
                reason=reason,
                detail=detail,
            )
        except AuditUnavailableError:
            return False
        return True

    def _expired(self, tickets: list[_Ticket]) -> None:
        for ticket in tickets:
            self._ticket_event(ticket, "APPROVAL_INVALIDATED", "expired")

    def pending_approvals(
        self, agent_id: str | None = None, session_id: str | None = None
    ) -> tuple[ApprovalRequest, ...]:
        """Pending requests, oldest first, optionally for one agent or session."""
        tickets, expired = self._approvals.live()
        self._expired(expired)
        return tuple(
            public_view(t)
            for t in tickets
            if t.state == "pending"
            and (agent_id is None or t.request.agent_id == agent_id)
            and (session_id is None or t.request.session_id == session_id)
        )

    def approval_state(self, ticket_id: str) -> str | None:
        """A ticket's lifecycle state, or ``None`` if unknown."""
        _, expired = self._approvals.get(ticket_id)
        self._expired(expired)
        return self._approvals.state(ticket_id)

    def submit_approval(self, response: Any) -> str:
        """Apply a signed decision; return the new state or raise ``ApprovalError``."""
        _, expired = self._approvals.live()
        self._expired(expired)
        try:
            ticket = self._approvals.verify(response, self._identity._is_registered)
        except ApprovalError as refused:
            ticket_id = getattr(response, "ticket_id", None)
            live = self._approvals.get(ticket_id)[0] if type(ticket_id) is str else None
            if live is not None:
                self._ticket_event(
                    live,
                    "APPROVAL_REFUSED",
                    "APPROVAL_REFUSED",
                    {"cause": refused.cause},
                )
            raise
        try:
            state = self._approvals.decide(
                ticket, response.decision, response.approver_id
            )
        except ApprovalError as refused:
            if refused.cause == "expired":
                self._ticket_event(ticket, "APPROVAL_INVALIDATED", "expired")
            raise
        if not self._ticket_event(
            ticket,
            "APPROVAL_DECIDED",
            state.upper(),
            {"decision": response.decision, "approver": response.approver_id},
        ):
            # An unrecorded approval must not be usable (fail closed).
            self._approvals.end(ticket, "invalidated")
            raise ApprovalError("audit_unavailable")
        return state

    def revoke_approval(self, ticket_id: str) -> bool:
        """Revoke a pending or approved ticket (trusted code)."""
        ticket, expired = self._approvals.get(ticket_id)
        self._expired(expired)
        if ticket is None or not self._approvals.end(ticket, "revoked"):
            return False
        self._ticket_event(ticket, "APPROVAL_INVALIDATED", "revoked")
        return True

    def _redeemable(self, ticket_id: str) -> dict[str, Any]:
        if type(ticket_id) is not str:
            raise TypeError("ticket_id must be a string")
        ticket, expired = self._approvals.get(ticket_id)
        self._expired(expired)
        if ticket is None or ticket.state != "approved":
            raise ApprovalError(self._approvals.state(ticket_id) or "unknown_ticket")
        raw: dict[str, Any] = {
            "agent_id": ticket.request.agent_id,
            "session_id": ticket.request.session_id,
            "tool": ticket.request.tool,
            "arguments": ticket.arguments,
        }
        if ticket.auth_token is not None:
            raw["auth_token"] = ticket.auth_token.get_secret_value()
        if ticket.tool_call_id is not None:
            raw["tool_call_id"] = ticket.tool_call_id
        return raw

    def redeem(self, ticket_id: str) -> PipelineResult:
        """Run the exact action of an approved ticket, after full revalidation."""
        ticket, _ = (
            self._approvals.get(ticket_id) if type(ticket_id) is str else (None, [])
        )
        raw = self._redeemable(ticket_id)
        delegation = None if ticket is None else ticket.delegation
        return self.evaluate(raw, _redeem=ticket_id, _delegation=delegation)

    async def redeem_async(self, ticket_id: str) -> PipelineResult:
        """Async counterpart of ``redeem`` (internal, for adapters)."""
        ticket, _ = (
            self._approvals.get(ticket_id) if type(ticket_id) is str else (None, [])
        )
        raw = self._redeemable(ticket_id)
        delegation = None if ticket is None else ticket.delegation
        return await self.evaluate_async(raw, _redeem=ticket_id, _delegation=delegation)

    def _binding(
        self,
        validated: ValidatedRequest,
        flow_input: FlowInput | None,
        reason: str,
        delegation_ids: tuple[str, ...] | None = None,
        definition_digest: str | None = None,
    ) -> str:
        """The approval binding of this exact call in its current context."""
        request = validated.request
        settings = self._policy.policy
        return binding_digest(
            {
                "v": 1,
                # M-11: an approval never matches another tenant's action.
                "tenant": self._tenant.tenant_id,
                "agent": request.agent_id,
                "session": request.session_id,
                "tool": validated.spec.name,
                # M-8: the authoritative definition digest (Decision B item 9).
                "definition": definition_digest,
                "arguments": validated.action.arguments,
                "effect": None if flow_input is None else flow_input.effect,
                "labels": None if flow_input is None else sorted(flow_input.labels),
                "context_valid": None if flow_input is None else flow_input.valid,
                "flow_mode": self._flow_mode,
                "policy": {
                    "version": settings.version,
                    "deny_at_severity": int(settings.deny_at_severity),
                    "require_approval_for_destructive": (
                        settings.require_approval_for_destructive
                    ),
                    # M-9: with rules, the whole policy document is bound.
                    **({"digest": settings.digest} if settings.rules else {}),
                },
                "reason": reason,
                "delegation": None if delegation_ids is None else list(delegation_ids),
            }
        )

    def _approval_request(
        self,
        validated: ValidatedRequest,
        flow_input: FlowInput | None,
        reason: str,
        binding: str,
        chain: tuple[str, ...] = (),
    ) -> Callable[[str, datetime, datetime], ApprovalRequest]:
        request = validated.request
        try:
            shown = OutputMediator()(validated.action.arguments).value
        except Exception:  # noqa: BLE001 - shown only if it is safe to show
            shown = None

        def make(
            ticket_id: str, created: datetime, expires: datetime
        ) -> ApprovalRequest:
            return ApprovalRequest(
                ticket_id=ticket_id,
                binding=binding,
                agent_id=request.agent_id,
                session_id=request.session_id,
                tool=validated.spec.name,
                effect="unknown" if flow_input is None else flow_input.effect,
                destructive=validated.spec.destructive,
                reason=reason,
                labels=() if flow_input is None else tuple(sorted(flow_input.labels)),
                arguments=shown,
                created_at=created,
                expires_at=expires,
                delegation_chain=chain,
            )

        return make

    def _approve(
        self,
        flow: _Flow,
        validated: ValidatedRequest,
        context: Any,
        findings: tuple[Any, ...],
        flow_input: FlowInput | None,
        decision: Any,
    ) -> tuple[Any, dict[str, Any]]:
        """Open, decide or redeem the ticket for a REQUIRE_APPROVAL (M-5).

        Returns the final decision (ALLOW ``APPROVED`` only after a verified
        ticket for exactly this binding was consumed) and the audit detail.
        """
        reason = decision.reason
        binding = self._binding(
            validated,
            flow_input,
            reason,
            None if flow.verified is None else flow.verified.ids,
            None if flow.tool is None else flow.tool.definition.digest,
        )
        if flow.redeem is not None:
            ticket, expired = self._approvals.get(flow.redeem)
            self._expired(expired)
            if ticket is None:
                state = self._approvals.state(flow.redeem) or "unknown"
                return decision, {"ticket": flow.redeem, "state": state}
            if ticket.request.binding != binding:
                # Something security-relevant changed since the request.
                if self._approvals.end(ticket, "invalidated"):
                    self._ticket_event(ticket, "APPROVAL_INVALIDATED", "stale")
                return decision, {"ticket": flow.redeem, "state": "invalidated"}
        else:
            request = validated.request
            ticket, created, expired = self._approvals.open(
                binding=binding,
                make=self._approval_request(
                    validated,
                    flow_input,
                    reason,
                    binding,
                    () if flow.verified is None else flow.verified.leaf.chain,
                ),
                arguments=validated.action.arguments,
                tool_call_id=request.tool_call_id,
                auth_token=request.auth_token,
                origin_request_id=flow.request_id,
                key=(request.agent_id, request.session_id),
                delegation=flow.delegation,
            )
            self._expired(expired)
            if ticket is None:
                return decision, {"state": "capacity"}
            if created:
                if not self._ticket_event(
                    ticket,
                    "APPROVAL_REQUESTED",
                    reason,
                    {
                        "request_id": flow.request_id,
                        "effect": ticket.request.effect,
                        "labels": list(ticket.request.labels),
                    },
                ):
                    self._approvals.end(ticket, "invalidated")
                    tid = ticket.request.ticket_id
                    return decision, {"ticket": tid, "state": "invalidated"}
                self._ask(ticket)
        tid = ticket.request.ticket_id
        if ticket.state != "approved":
            return decision, {"ticket": tid, "state": ticket.state}
        # Resources first (M-6): a refusal keeps the approval for a later try.
        refusal = self._reserve(flow, validated, flow_input)
        if refusal is not None:
            denied = self._policy.evaluate(
                validated.request,
                context,
                findings,
                validated.spec,
                action=validated.action,
                flow=flow_input,
                delegation=flow.delegation_input,
                approval=ApprovalInput(reason=reason),
                resources=ResourceInput(reason=refusal.reason),
                rules=flow.rule_input,
            )
            return denied, {"ticket": tid, "state": "approved"}
        if not self._approvals.consume(ticket, binding):
            self._release_unattached(flow)
            state = self._approvals.state(tid) or "unknown"
            return decision, {"ticket": tid, "state": state}
        if not self._ticket_event(
            ticket, "APPROVAL_CONSUMED", reason, {"request_id": flow.request_id}
        ):
            # Consumed but unrecorded: it is spent and nothing runs.
            self._release_unattached(flow)
            return decision, {"ticket": tid, "state": "consumed_unaudited"}
        approved = self._policy.evaluate(
            validated.request,
            context,
            findings,
            validated.spec,
            action=validated.action,
            flow=flow_input,
            delegation=flow.delegation_input,
            approval=ApprovalInput(reason=reason),
            rules=flow.rule_input,
        )
        return approved, {"ticket": tid, "state": "consumed"}

    def _ask(self, ticket: _Ticket) -> None:
        """Give a new ticket to the approval handler; failures fail closed."""
        handler = self._approval_handler
        if handler is None:
            return
        try:
            response = handler(public_view(ticket))
        except Exception:  # noqa: BLE001 - the ticket stays pending
            self._ticket_event(
                ticket,
                "APPROVAL_REFUSED",
                "APPROVAL_REFUSED",
                {"cause": "handler_failed"},
            )
            return
        if response is None:
            return  # decided later, out of band
        try:
            self.submit_approval(response)
        except ApprovalError:
            return  # recorded by submit_approval where a ticket exists

    def _flow_input(self, flow: _Flow, validated: ValidatedRequest) -> FlowInput:
        """The session's labels and this call's effect (M-4)."""
        assert self._sessions is not None  # noqa: S101 - caller checks
        request = validated.request
        flow.session_key = self._context_key(flow, request)
        labels, valid = self._sessions.labels(flow.session_key)
        tool = self._registry.lookup(validated.spec.name)
        declared = (
            None
            if tool is None
            else (
                tool.effect_fn if tool.spec.effect == "per_call" else tool.spec.effect
            )
        )
        if tool is not None and tool.spec.effect == "per_call" and declared is None:
            declared = "external"
        effect = resolve_effect(declared, lambda: validated.action.arguments)
        return FlowInput(
            effect=effect, labels=labels, valid=valid, mode=self._flow_mode
        )

    def _release_labels(self, flow: _Flow, outcome: ProxyOutcome) -> frozenset[str]:
        """Labels that releasing this output adds to the session (M-4)."""
        spec = flow.spec
        labels: set[str] = set()
        if spec is None or spec.output_trust is None:
            # Unknown provenance changes decisions only in strict mode, so it
            # is stored only there (no state for undeclared tools otherwise).
            if self._flow_mode == "strict":
                labels.add("unknown")
        elif spec.output_trust == "untrusted":
            labels.add("untrusted")
        if spec is not None and spec.sensitive_output:
            labels.add("sensitive")
        detail = outcome.detail or {}
        if detail.get("sensitive_data"):
            labels.add("sensitive")  # the source held credentials or PII
        if detail.get("control_tokens") or detail.get("invisible_text"):
            labels.add("untrusted")  # the source carried manipulation markers
        return frozenset(labels)

    # --------------------------------------------------------- entries

    def evaluate(
        self,
        raw: Mapping[str, Any],
        *,
        _redeem: str | None = None,
        _delegation: DelegationToken | None = None,
        _presentation_drift: bool = False,
    ) -> PipelineResult:
        """Evaluate and, if allowed, execute one request (sync tools)."""
        prepared = self._prepare(
            raw,
            asynchronous=False,
            redeem=_redeem,
            delegation=_delegation,
            presentation_drift=_presentation_drift,
        )
        if isinstance(prepared, PipelineResult):
            return prepared
        try:
            outcome = prepared.run.execute()
        except Exception as exc:
            return self._after_proxy_exception(prepared, exc)
        except BaseException as exc:
            self._after_interruption(prepared, exc)
            raise
        return self._complete(prepared, outcome)

    async def evaluate_async(
        self,
        raw: Mapping[str, Any],
        *,
        _redeem: str | None = None,
        _delegation: DelegationToken | None = None,
        _presentation_drift: bool = False,
    ) -> PipelineResult:
        """Internal async counterpart of ``evaluate`` (D-30; not a stable API).

        See the module docstring and I-28 for the lifecycle. No SQLite or
        filesystem work runs on the loop except the C1.6 interruption record
        of an async-native tool (D-20).
        """
        owner = _task_owner()
        loop = owner[0]
        handoff = _Handoff(loop)
        try:
            job = self._submit(
                loop,
                self._prepare_job,
                raw,
                handoff,
                _redeem,
                _delegation,
                _presentation_drift,
            )
        except Exception as exc:
            # K1b. If the executor queued the job before failing, the worker
            # finds the request ORPHANED and never executes the tool.
            handoff.leave(exc)
            return self._not_accepted()
        try:
            result = await asyncio.shield(job)
        except BaseException as exc:
            if _outside_own_step(owner):
                # Finalization (K3): no blocking lock, no audit write.
                stranded = handoff.finalize()
                if stranded is not None:
                    stranded.run.abandon_deferred()
                raise
            handed_over = handoff.leave(exc)
            if handed_over is not None:
                self._close_handed_over(loop, handed_over, exc)
                handoff.finish()
            if _dropped(job, exc, owner):
                return self._not_accepted()  # K1b: the job never ran
            raise
        if result.error is not None:
            raise result.error
        if result.prepared is None:
            return result.value
        prepared = handoff.take()
        try:
            return await self._execute_taken(owner, prepared, handoff)
        finally:
            handoff.finish()

    async def _execute_taken(
        self, owner: _Owner, prepared: _Prepared, handoff: _Handoff
    ) -> PipelineResult:
        """Run a handed-over async-native tool on the loop, then complete it."""
        loop = owner[0]
        flow = prepared.flow
        try:
            outcome = await prepared.run.execute_async()
        except Exception as exc:
            # Not from the tool (the proxy contains tool and filter
            # exceptions), but possibly after it was entered: the run's state
            # decides what is recorded (C1.6, C4.4; M-0, D-3).
            return await self._in_worker(
                owner,
                handoff,
                (self._proxy_error_job, prepared, exc),
                lambda: self._unaudited(flow, _execution_of(prepared.run)),
            )
        except BaseException as exc:
            if not _outside_own_step(owner):
                self._interrupted_on_loop(loop, prepared, exc)
            raise
        return await self._in_worker(
            owner,
            handoff,
            (self._complete_job, prepared, outcome, handoff),
            lambda: self._unaudited(flow, outcome.execution),
        )

    async def _in_worker(
        self,
        owner: _Owner,
        handoff: _Handoff,
        call: tuple[Any, ...],
        unavailable: Callable[[], PipelineResult],
    ) -> PipelineResult:
        """Run one closing job; ``unavailable()`` if it cannot run (K1)."""
        try:
            job = self._submit(owner[0], *call)
        except Exception:
            return unavailable()
        try:
            result = await asyncio.shield(job)
        except BaseException as exc:
            if not _outside_own_step(owner) and _dropped(job, exc, owner):
                return unavailable()
            handoff.caller_left = True  # the job finishes on its own
            raise
        if result.error is not None:
            raise result.error
        return result.value

    # ------------------------------------------------- executor jobs

    def _submit(
        self, loop: asyncio.AbstractEventLoop, fn: Callable[..., _JobResult], *args: Any
    ) -> asyncio.Future[_JobResult]:
        """Submit ``fn(*args)`` as a default-executor job (contextvars copied).

        Raises whatever submission raises (closed loop, shut-down executor,
        a thread that cannot start). The job itself never raises.
        """
        context = contextvars.copy_context()
        return loop.run_in_executor(
            None, functools.partial(context.run, self._never_raises, fn, *args)
        )

    @staticmethod
    def _never_raises(fn: Callable[..., _JobResult], *args: Any) -> _JobResult:
        try:
            return fn(*args)
        except BaseException as exc:
            return _JobResult(error=exc)

    def _prepare_job(
        self,
        raw: Mapping[str, Any],
        handoff: _Handoff,
        redeem: str | None = None,
        delegation: DelegationToken | None = None,
        presentation_drift: bool = False,
    ) -> _JobResult:
        """REQUEST_RECEIVED … EXECUTION_STARTED; a sync-only tool also runs."""
        try:
            prepared = self._prepare(
                raw,
                asynchronous=True,
                redeem=redeem,
                delegation=delegation,
                presentation_drift=presentation_drift,
            )
        except BaseException as exc:
            handoff.no_claim()  # ``_prepare`` closed any claim itself
            self._warn_if_detached(handoff, exc)
            return _JobResult(error=exc)
        if not isinstance(prepared, _Prepared):
            handoff.no_claim()
            return _JobResult(value=prepared)
        if prepared.mode == "async":
            if handoff.publish(prepared):
                return _JobResult(prepared=prepared)
        elif handoff.keep():
            try:
                return self._execute_and_complete(prepared, handoff)
            finally:
                handoff.worker_done()
        # The caller has gone (or its loop closed): never execute (I-28).
        run = prepared.run
        if run.state == "claimed":
            run.abandon()
        self._best_effort_completion(
            prepared.flow, Execution.NOT_STARTED, handoff.interruption
        )
        handoff.worker_done()
        return _JobResult()

    def _execute_and_complete(
        self, prepared: _Prepared, handoff: _Handoff
    ) -> _JobResult:
        try:
            outcome = prepared.run.execute()
        except Exception as exc:
            return _JobResult(value=self._after_proxy_exception(prepared, exc))
        except BaseException as exc:
            self._after_interruption(prepared, exc)
            self._warn_if_detached(handoff, exc)
            return _JobResult(error=exc)
        return self._complete_job(prepared, outcome, handoff)

    def _complete_job(
        self, prepared: _Prepared, outcome: ProxyOutcome, handoff: _Handoff
    ) -> _JobResult:
        """Post-execution events. Never records ``unknown``: the tool ended."""
        try:
            return _JobResult(value=self._complete(prepared, outcome))
        except BaseException as exc:  # ``_complete`` maps every ``Exception``
            self._warn_if_detached(handoff, exc)
            return _JobResult(error=exc)

    def _proxy_error_job(self, prepared: _Prepared, exc: Exception) -> _JobResult:
        return _JobResult(value=self._after_proxy_exception(prepared, exc))

    def _record_job(self, flow: _Flow, interruption: str) -> _JobResult:
        """REQUEST_COMPLETED(``not_started``) before entry (I-29, K2)."""
        self._best_effort_completion(flow, Execution.NOT_STARTED, interruption)
        return _JobResult()

    @staticmethod
    def _warn_if_detached(handoff: _Handoff, exc: BaseException) -> None:
        """One masked warning when a ``BaseException`` has nobody to reach.

        Runs in the worker thread, never on the loop. Only the exception's
        qualified type name is logged (D-29).
        """
        if isinstance(exc, Exception) or not handoff.caller_gone():
            return
        kind = type(exc)
        _LOG.warning(
            "tool call ended with %s.%s after its caller had gone",
            kind.__module__,
            kind.__qualname__,
        )

    # --------------------------------------------- caller-side closing

    def _close_handed_over(
        self, loop: asyncio.AbstractEventLoop, prepared: _Prepared, exc: BaseException
    ) -> None:
        """The caller left after the handover (T10): abandon, then record."""
        if prepared.run.state == "claimed":
            prepared.run.abandon()  # in memory; the guard entry is terminal
        self._submit_record(loop, prepared.flow, type(exc).__name__)

    def _interrupted_on_loop(
        self, loop: asyncio.AbstractEventLoop, prepared: _Prepared, exc: BaseException
    ) -> None:
        """Record a ``BaseException`` from ``execute_async`` (C1.6, I-29)."""
        execution = _STATE_EXECUTION.get(prepared.run.state, Execution.NOT_STARTED)
        if execution is Execution.NOT_STARTED:
            # Before entry: submitted to a worker, never written on the loop.
            self._submit_record(loop, prepared.flow, type(exc).__name__)
        else:
            # After entry: the one synchronous record C1.6 prescribes (D-20).
            self._best_effort_completion(prepared.flow, execution, type(exc).__name__)

    def _submit_record(
        self, loop: asyncio.AbstractEventLoop, flow: _Flow, interruption: str
    ) -> None:
        """Submit the ``not_started`` record; nothing on the loop if it fails.

        If it cannot be submitted, it is lost and the request reads as
        unknown (C4.4). Nothing is logged on the loop (D-LOG).
        """
        with contextlib.suppress(Exception):
            self._submit(loop, self._record_job, flow, interruption)

    @staticmethod
    def _not_accepted() -> PipelineResult:
        """K1b: no job ran, so nothing was accepted or written.

        The request id comes from ``uuid4`` directly: no injected callback
        runs on the loop.
        """
        return PipelineResult(
            request_id=str(uuid.uuid4()),
            decision=None,
            reason=INTERNAL_ERROR,
            execution=Execution.NOT_STARTED,
            output_released=False,
            audit_complete=False,
            error_code=INTERNAL_ERROR,
        )

    # --------------------------------------------------- audit helpers

    def _write(self, flow: _Flow, event_type: str, **fields: Any) -> bool:
        """Commit one event; ``False`` (and audit incomplete) if it failed."""
        if not flow.audit_ok:
            return False
        try:
            self._audit.record(
                event_type, request_id=flow.request_id, **flow.columns, **fields
            )
        except AuditUnavailableError:
            flow.audit_ok = False
            return False
        return True

    def _result(
        self,
        flow: _Flow,
        *,
        decision: Decision | None,
        reason: str,
        execution: Execution,
        error_code: str | None = None,
        output: Any = None,
        released: bool = False,
    ) -> PipelineResult:
        self._release_unattached(flow)
        complete = flow.audit_ok and self._audit.store.durable
        released = released and complete
        return PipelineResult(
            request_id=flow.request_id,
            decision=decision,
            reason=reason,
            execution=execution,
            output_released=released,
            output=output if released else None,
            audit_complete=complete,
            error_code=error_code,
        )

    def _audit_failed(
        self, flow: _Flow, execution: Execution = Execution.NOT_STARTED
    ) -> PipelineResult:
        """Result for a failed audit write (C1.7; I-24)."""
        decision = flow.decision
        if decision in (Decision.DENY, Decision.REQUIRE_APPROVAL):
            reason = flow.policy_reason or AUDIT_UNAVAILABLE
        else:
            reason = AUDIT_UNAVAILABLE
        flow.audit_ok = False
        return self._result(
            flow,
            decision=decision,
            reason=reason,
            execution=execution,
            error_code=AUDIT_UNAVAILABLE,
        )

    def _allow_fields(self, flow: _Flow) -> dict[str, Any]:
        return {"decision": Decision.ALLOW, "action_digest": flow.digest}

    # ------------------------------------------------ pre-execution

    def _prepare(
        self,
        raw: Mapping[str, Any],
        *,
        asynchronous: bool,
        redeem: str | None = None,
        delegation: DelegationToken | None = None,
        presentation_drift: bool = False,
    ) -> _Prepared | PipelineResult:
        """REQUEST_RECEIVED … EXECUTION_STARTED; sync, blocking."""
        flow = _Flow(request_id=self._new_request_id(), received_at=self._clock())
        flow.redeem = redeem
        flow.delegation = delegation
        flow.presentation_drift = presentation_drift is True
        stage = "request"
        try:
            flow.columns = self._raw_columns(raw)
            detail = self._raw_detail(raw, flow)
            if not self._write(flow, REQUEST_RECEIVED, detail=detail):
                return self._audit_failed(flow)
            flow.received = True

            stage = "definition"
            changed = self._definition_drift(raw, flow)
            if changed is not None:
                return self._terminal_refusal(
                    flow, TOOL_DEFINITION_CHANGED, detail={"definition": changed}
                )

            stage = "gateway"
            try:
                validated = validate_request(
                    raw,
                    registry=self._registry,
                    request_id=flow.request_id,
                    received_at=flow.received_at,
                )
            except InvalidRequestError as exc:
                return self._terminal_refusal(
                    flow, INVALID_REQUEST, detail=_bound_detail(exc)
                )
            flow.validated = validated
            # The registration validated must be the one checked above (M-8).
            current = self._registry.lookup(validated.spec.name)
            if (
                current is None
                or current.spec is not validated.spec
                or (flow.tool is not None and current is not flow.tool)
            ):
                return self._terminal_refusal(
                    flow, TOOL_DEFINITION_CHANGED, detail={"definition": "registry"}
                )
            flow.tool = current
            request = validated.request
            flow.columns = {
                "agent_id": self._agent_column(request.agent_id),
                "session_id": request.session_id,  # valid: the gateway checked it
                "tool": request.tool,  # a registered name
            }

            stage = "identity"
            context = self._identity.authenticate(request)
            identity_detail: dict[str, Any] = {"authorized": context.authorized}
            if flow.delegation is not None:
                context = self._delegated_context(flow, request, context)
                identity_detail = {"authorized": context.authorized, "delegated": True}
            if not self._write(flow, IDENTITY_RESOLVED, detail=identity_detail):
                return self._audit_failed(flow)
            if flow.verified is not None:
                pinned = flow.verified.leaf.tool_digests.get(request.tool)
                if pinned is not None and pinned != flow.tool.definition.digest:
                    # Delegated for another definition of this tool (M-8).
                    return self._terminal_refusal(
                        flow,
                        TOOL_DEFINITION_CHANGED,
                        detail={"definition": "delegated_definition"},
                    )

            stage = "detector"
            findings = tuple(self._detector.analyze(request, context))
            for finding in findings:
                if not self._write(
                    flow,
                    FINDING,
                    detail={
                        "code": finding.code,
                        "severity": finding.severity.name,
                        "evidence": finding.evidence,
                    },
                ):
                    return self._audit_failed(flow)

            stage = "policy"
            flow.spec = validated.spec
            flow_input = (
                None if self._sessions is None else self._flow_input(flow, validated)
            )
            flow.delegation_input = self._delegation_input(flow, validated, flow_input)
            shadow = self._shadow  # read once: a concurrent swap is harmless
            flow.rule_input = self._rule_input(flow, validated, flow_input, shadow)
            decision = self._policy.evaluate(
                request,
                context,
                findings,
                validated.spec,
                action=validated.action,
                flow=flow_input,
                delegation=flow.delegation_input,
                rules=flow.rule_input,
            )
            rule_id = self._policy.rule_for(decision, validated.spec, flow.rule_input)
            shadow_detail = (
                None
                if shadow is None
                else self._shadow_detail(
                    shadow,
                    request,
                    context,
                    findings,
                    validated,
                    flow,
                    flow_input,
                    decision,
                )
            )
            approval_detail = None
            if decision.decision is Decision.REQUIRE_APPROVAL and (
                self._approvals.enabled or flow.redeem is not None
            ):
                stage = "approval"
                decision, approval_detail = self._approve(
                    flow, validated, context, findings, flow_input, decision
                )
                stage = "policy"
            if decision.decision is Decision.ALLOW and flow.reservation is None:
                stage = "resources"
                refusal = self._reserve(flow, validated, flow_input)
                if refusal is not None:
                    decision = self._policy.evaluate(
                        request,
                        context,
                        findings,
                        validated.spec,
                        action=validated.action,
                        flow=flow_input,
                        delegation=flow.delegation_input,
                        resources=ResourceInput(reason=refusal.reason),
                        rules=flow.rule_input,
                    )
                stage = "policy"
            flow.decision = decision.decision
            flow.policy_reason = decision.reason
            flow.digest = decision.action.digest
            decision_detail: dict[str, Any] = {
                "finding_codes": list(decision.finding_codes)
            }
            changed = path_canonicalised(
                flow.raw_arguments,
                request.arguments,
                self._schema_keys(request.tool),
            )
            if changed:
                decision_detail["paths_canonicalised"] = changed
            if flow_input is not None:
                decision_detail["flow"] = flow_input.detail()
            if approval_detail is not None:
                decision_detail["approval"] = approval_detail
            if rule_id is not None:
                # M-9: the deployment rule that decided (an operator's id).
                decision_detail["policy_rule"] = rule_id
            if shadow_detail is not None:
                decision_detail["shadow"] = shadow_detail
            if flow.resource_detail is not None:
                decision_detail["resources"] = flow.resource_detail
            lint = self._registry.findings(validated.spec.name)
            if lint:
                # Advisory definition findings (M-8): codes only, no authority.
                decision_detail["definition_findings"] = list(lint)
            if flow.delegation is not None:
                leaf = None if flow.verified is None else flow.verified.leaf
                decision_detail["delegation"] = {
                    "state": flow.delegation_state,
                    "capability": None if leaf is None else leaf.capability_id,
                    "root": None if leaf is None else self._agent_column(leaf.root),
                    "depth": None if leaf is None else leaf.depth,
                }
            if not self._write(
                flow,
                DECISION,
                decision=decision.decision,
                reason=decision.reason,
                policy_version=decision.policy_version,
                action_digest=flow.digest,
                detail=decision_detail,
            ):
                return self._audit_failed(flow)
            if decision.decision is not Decision.ALLOW:
                if not self._write(
                    flow,
                    REQUEST_COMPLETED,
                    decision=decision.decision,
                    reason=decision.reason,
                    execution=Execution.NOT_STARTED,
                ):
                    return self._audit_failed(flow)
                return self._result(
                    flow,
                    decision=decision.decision,
                    reason=decision.reason,
                    execution=Execution.NOT_STARTED,
                )

            stage = "proxy"
            tool = self._registry.lookup(validated.spec.name)
            mode = (
                "async"
                if asynchronous and tool is not None and tool.async_fn is not None
                else "sync"
            )
            run = self._proxy.claim(request, decision, context, mode=mode)
            flow.run = run
            if run.state != "refused" and flow.reservation is not None:
                # From here the run releases it, exactly when the run ends.
                reservation = flow.reservation
                run.on_end = lambda may_have_run: reservation.release(
                    may_have_run=may_have_run
                )
                flow.attached = True
            if run.state != "refused":
                definition = flow.tool.definition
                executed = run._tool
                registry = self._registry
                run.integrity_check = lambda: (
                    # M-11: still this tenant's registration at entry.
                    registry.lookup(executed.spec.name) is executed
                    and definition.belongs_to(executed)
                    and definition.verify() is None
                    and definition.verify_remote()
                )
                if run._tool is not flow.tool:
                    # The proxy would run another registration than the one
                    # evaluated: never (M-8, exact execution identity).
                    run.abandon()
                    flow.decision = None
                    return self._terminal_refusal(flow, TOOL_DEFINITION_CHANGED)
            if run.state != "refused" and flow.verified is not None:
                # Checked again immediately before the tool is entered (M-7).
                ids = flow.verified.ids
                run.precheck = lambda: self._delegations.still_valid(ids)
            if run.state == "refused":
                flow.decision = None
                code = None if run.outcome is None else run.outcome.error_code
                return self._terminal_refusal(flow, code)

            if not self._write(flow, EXECUTION_STARTED, action_digest=flow.digest):
                run.abandon()
                return self._audit_failed(flow)
            flow.started = True
            return _Prepared(flow=flow, run=run, mode=mode)
        except Exception as exc:
            return self._internal_error(flow, exc, stage)
        except BaseException as exc:
            self._release_unattached(flow)
            if flow.run is not None and flow.run.state == "claimed":
                flow.run.abandon()
                if flow.started:
                    self._best_effort_completion(
                        flow, Execution.NOT_STARTED, type(exc).__name__
                    )
            raise

    def _terminal_refusal(
        self,
        flow: _Flow,
        code: str | None,
        *,
        detail: dict[str, str] | None = None,
    ) -> PipelineResult:
        """An operational refusal: ``decision=None`` with its code (C1.6).

        ``detail`` is set only for a G-2 refusal: ``{"request_bound": name}``
        with a name from the fixed set (D-32 rev. 23); otherwise ``None``.
        """
        code = code or INTERNAL_ERROR
        if not self._write(
            flow,
            REQUEST_COMPLETED,
            decision=None,
            reason=code,
            execution=Execution.NOT_STARTED,
            detail=detail,
        ):
            return self._audit_failed(flow)
        return self._result(
            flow,
            decision=None,
            reason=code,
            execution=Execution.NOT_STARTED,
            error_code=code,
        )

    def _internal_error(
        self, flow: _Flow, exc: Exception, stage: str
    ) -> PipelineResult:
        """Unexpected error before execution: ``decision=None`` (Q-03c, D-29)."""
        if flow.run is not None and flow.run.state == "claimed":
            flow.run.abandon()
        flow.decision = None
        if not flow.received:
            # Nothing was committed yet; the request is still not executed.
            flow.audit_ok = False
        try:
            detail = diagnostics_detail(_diagnostics(exc, stage))
            if self._write(flow, ERROR, reason=INTERNAL_ERROR, detail=detail):
                self._write(
                    flow,
                    REQUEST_COMPLETED,
                    decision=None,
                    reason=INTERNAL_ERROR,
                    execution=Execution.NOT_STARTED,
                )
        except Exception:  # an event could not even be built
            flow.audit_ok = False
        return self._result(
            flow,
            decision=None,
            reason=INTERNAL_ERROR,
            execution=Execution.NOT_STARTED,
            error_code=INTERNAL_ERROR,
        )

    # ----------------------------------------------- post-execution

    def _complete(self, prepared: _Prepared, outcome: ProxyOutcome) -> PipelineResult:
        """Post-execution events and the result; sync, blocking."""
        flow = prepared.flow
        try:
            return self._complete_events(flow, outcome)
        except Exception:
            # After execution: keep the truth, withhold output (AT-43).
            return self._unaudited(flow, outcome.execution)

    def _unaudited(self, flow: _Flow, execution: Execution) -> PipelineResult:
        """The closing audit could not be done (C1.6 rev. 5; K1).

        Keeps the truthful ``execution``, withholds the output, and never
        claims audit completion. ``decision`` is ``allow`` once the tool ran,
        otherwise ``None``.
        """
        flow.audit_ok = False
        decision = None if execution is Execution.NOT_STARTED else Decision.ALLOW
        return self._result(
            flow,
            decision=decision,
            reason=INTERNAL_ERROR,
            execution=execution,
            error_code=INTERNAL_ERROR,
        )

    def _complete_events(self, flow: _Flow, outcome: ProxyOutcome) -> PipelineResult:
        execution = outcome.execution
        if execution is Execution.NOT_STARTED:
            # Proxy refusal after EXECUTION_STARTED (C4.3 "not_started*").
            flow.decision = None
            return self._terminal_refusal(flow, outcome.error_code)

        if outcome.error_code == TOOL_TIMEOUT:
            # Over its time limit (M-6): nothing is released; a sync tool ran
            # to completion late, an async one was cancelled (may have acted).
            if not (
                self._write(flow, ERROR, reason=TOOL_TIMEOUT, detail=outcome.detail)
                and (
                    execution is not Execution.SUCCEEDED
                    or self._write(flow, OUTPUT_WITHHELD)
                )
                and self._write(
                    flow,
                    REQUEST_COMPLETED,
                    **self._allow_fields(flow),
                    reason=TOOL_TIMEOUT,
                    execution=execution,
                )
            ):
                return self._audit_failed(flow, execution)
            return self._result(
                flow,
                decision=Decision.ALLOW,
                reason=TOOL_TIMEOUT,
                execution=execution,
                error_code=TOOL_TIMEOUT,
            )

        if execution is Execution.FAILED:
            if not (
                self._write(
                    flow,
                    ERROR,
                    reason=TOOL_FAILED,
                    detail=self._diagnostics_of(outcome),
                )
                and self._write(
                    flow,
                    REQUEST_COMPLETED,
                    **self._allow_fields(flow),
                    reason=TOOL_FAILED,
                    execution=Execution.FAILED,
                )
            ):
                return self._audit_failed(flow, Execution.FAILED)
            return self._result(
                flow,
                decision=Decision.ALLOW,
                reason=TOOL_FAILED,
                execution=Execution.FAILED,
                error_code=TOOL_FAILED,
            )

        if outcome.error_code == OUTPUT_FILTER_FAILED:
            if not (
                self._write(
                    flow,
                    ERROR,
                    reason=OUTPUT_FILTER_FAILED,
                    detail=self._diagnostics_of(outcome),
                )
                and self._write(flow, OUTPUT_WITHHELD)
                and self._write(
                    flow,
                    REQUEST_COMPLETED,
                    **self._allow_fields(flow),
                    reason=OUTPUT_FILTER_FAILED,
                    execution=Execution.SUCCEEDED,
                )
            ):
                return self._audit_failed(flow, Execution.SUCCEEDED)
            return self._result(
                flow,
                decision=Decision.ALLOW,
                reason=OUTPUT_FILTER_FAILED,
                execution=Execution.SUCCEEDED,
                error_code=OUTPUT_FILTER_FAILED,
            )

        labels_added: frozenset[str] = frozenset()
        if (
            outcome.error_code is None
            and outcome.output_released
            and self._sessions is not None
            and flow.session_key is not None
        ):
            # Labels are recorded before the output can reach the agent; if
            # they cannot be, the output is withheld (M-4, fail closed).
            labels_added = self._release_labels(flow, outcome)
            if not self._sessions.add(flow.session_key, labels_added):
                outcome = ProxyOutcome(
                    error_code=OUTPUT_BLOCKED,
                    execution=Execution.SUCCEEDED,
                    detail={"mediation": "blocked", "cause": "session_capacity"},
                )

        if outcome.error_code == OUTPUT_BLOCKED:
            # The output mediator withheld the output (C-14): a mediation
            # decision, audited with its fixed cause; the tool did run.
            if not (
                self._write(flow, OUTPUT_WITHHELD, detail=outcome.detail)
                and self._write(
                    flow,
                    REQUEST_COMPLETED,
                    **self._allow_fields(flow),
                    reason=OUTPUT_BLOCKED,
                    execution=Execution.SUCCEEDED,
                )
            ):
                return self._audit_failed(flow, Execution.SUCCEEDED)
            return self._result(
                flow,
                decision=Decision.ALLOW,
                reason=OUTPUT_BLOCKED,
                execution=Execution.SUCCEEDED,
                error_code=OUTPUT_BLOCKED,
            )

        reason = flow.policy_reason or ""
        filtered_detail = outcome.detail
        if self._sessions is not None and flow.spec is not None:
            extra: dict[str, Any] = {}
            if labels_added:
                extra["labels"] = sorted(labels_added)
            if flow.spec.output_trust is None:
                extra["provenance"] = "unknown"
            if extra:
                filtered_detail = {**(outcome.detail or {}), **extra}
        if not (
            self._write(flow, OUTPUT_FILTERED, detail=filtered_detail)
            and self._write(
                flow,
                REQUEST_COMPLETED,
                **self._allow_fields(flow),
                reason=reason,
                execution=Execution.SUCCEEDED,
            )
        ):
            return self._audit_failed(flow, Execution.SUCCEEDED)
        return self._result(
            flow,
            decision=Decision.ALLOW,
            reason=reason,
            execution=Execution.SUCCEEDED,
            output=outcome.output,
            released=outcome.output_released,
        )

    @staticmethod
    def _diagnostics_of(outcome: ProxyOutcome) -> dict[str, Any] | None:
        return (
            None
            if outcome.diagnostics is None
            else diagnostics_detail(outcome.diagnostics)
        )

    # ------------------------------------------------- interruption

    def _best_effort_completion(
        self, flow: _Flow, execution: Execution, interruption: str
    ) -> None:
        """One REQUEST_COMPLETED attempt; never raises an ``Exception`` (C1.6).

        Bounded in attempts (one) and work (one row), not in elapsed time: it
        can wait behind other writers, SQLite's busy timeout and ``fsync``
        (D-BOUND, owner 2026-11-18). ``interruption`` is the exception type
        name recorded in ``detail.interruption``.
        """
        try:
            self._write(
                flow,
                REQUEST_COMPLETED,
                **self._allow_fields(flow),
                reason=flow.policy_reason or "",
                execution=execution,
                detail={"interruption": interruption},
            )
        except Exception:  # suppressed: the original exception wins
            _LOG.warning("best-effort audit after an interruption failed")

    def _after_proxy_exception(
        self, prepared: _Prepared, exc: Exception
    ) -> PipelineResult:
        """Result and audit for an ``Exception`` out of a proxy run (M-0).

        The proxy contains tool and filter exceptions, so this comes from the
        proxy's own steps. The run's state, not the exception, decides what is
        recorded, so an executed tool is never reported as not executed:

        * not entered (``claimed``, ``not_started``): ``decision=None``,
          ``INTERNAL_ERROR``, ``not_started`` (C1.8 rev. 5, Q-03c);
        * entered: ``decision=allow``, ``INTERNAL_ERROR``, the truthful
          execution (``unknown`` if the tool's outcome is not known,
          ``succeeded`` if it returned), output withheld (C1.6, C4.4).
          Events: ERROR (D-29, stage ``proxy``), OUTPUT_WITHHELD when the
          tool returned, REQUEST_COMPLETED. If they cannot be written, the
          result still keeps the truth and is not audit-complete.

        Never raises an ``Exception``: entry points return a result (C1.8).
        """
        flow = prepared.flow
        execution = _execution_of(prepared.run)
        if execution is Execution.NOT_STARTED:
            return self._internal_error(flow, exc, "proxy")
        try:
            detail = diagnostics_detail(_diagnostics(exc, "proxy"))
            written = self._write(flow, ERROR, reason=INTERNAL_ERROR, detail=detail)
            if written and execution is Execution.SUCCEEDED:
                written = self._write(flow, OUTPUT_WITHHELD)
            if written:
                self._write(
                    flow,
                    REQUEST_COMPLETED,
                    **self._allow_fields(flow),
                    reason=INTERNAL_ERROR,
                    execution=execution,
                )
        except Exception:  # an event could not even be built
            return self._unaudited(flow, execution)
        return self._result(
            flow,
            decision=Decision.ALLOW,
            reason=INTERNAL_ERROR,
            execution=execution,
            error_code=INTERNAL_ERROR,
        )

    def _after_interruption(self, prepared: _Prepared, exc: BaseException) -> None:
        """Record what is known after a ``BaseException`` during execution."""
        run = prepared.run
        if run.state == "claimed":
            run.abandon()
        execution = _STATE_EXECUTION.get(run.state, Execution.NOT_STARTED)
        self._best_effort_completion(prepared.flow, execution, type(exc).__name__)

    # ---------------------------------------------------- raw input

    # ------------------------------------------- audit confidentiality (G-3)

    def _schema_keys(self, tool: object) -> SchemaKeys | None:
        """The cached schema keys of a registered tool, or ``None``."""
        if not valid_tool_name(tool):
            return None
        registered = self._registry.lookup(tool)
        return None if registered is None else registered.schema_keys

    def _agent_column(self, agent_id: object) -> str | None:
        """``agent_id`` as stored: registered value or a placeholder (G-3)."""
        if type(agent_id) is not str or not agent_id:
            return None
        if identity_problem(agent_id) is not None:
            return INVALID
        if not self._identity._is_registered(agent_id):
            return UNREGISTERED
        return agent_id

    def _raw_columns(self, raw: object) -> dict[str, str | None]:
        """Identity and tool columns before validation; never a raw value.

        ``agent_id``: the registered value, ``[invalid]`` or ``[unregistered]``;
        ``session_id``: a valid value or ``[invalid]``; ``tool``: a registered
        name or ``[unregistered]``. ``None`` when missing or not a ``str``.
        The request mapping is application-built (C1.2); only its ``get`` is
        called here, as before.
        """
        if not isinstance(raw, Mapping):
            return {"agent_id": None, "session_id": None, "tool": None}
        session = raw.get("session_id")
        if type(session) is not str or not session:
            session_column = None
        elif identity_problem(session) is not None:
            session_column = INVALID
        else:
            session_column = session
        tool = raw.get("tool")
        if type(tool) is not str:
            tool_column = None
        elif self._schema_keys(tool) is None:
            tool_column = UNREGISTERED
        else:
            tool_column = tool
        return {
            "agent_id": self._agent_column(raw.get("agent_id")),
            "session_id": session_column,
            "tool": tool_column,
        }

    def _raw_detail(self, raw: object, flow: _Flow) -> dict[str, Any]:
        """REQUEST_RECEIVED detail: structure only, never content (G-3).

        Bounded metadata about ``arguments`` (``audit_shape``), path metadata,
        and whether a ``tool_call_id`` was present. No argument key or value,
        path string or ``tool_call_id`` is recorded.
        """
        if not isinstance(raw, Mapping):
            return {"shape": "not a mapping"}
        arguments = raw.get("arguments")
        flow.raw_arguments = arguments
        keys = self._schema_keys(raw.get("tool"))
        return {
            "arguments": summarize_arguments(arguments, keys),
            "paths": path_metadata(arguments, keys),
            "tool_call_id_present": "tool_call_id" in raw,
        }


def _bound_detail(exc: InvalidRequestError) -> dict[str, str] | None:
    """REQUEST_COMPLETED detail of a G-2 refusal, or ``None`` (D-32, C4.3).

    Exactly ``{"request_bound": <name>}`` with a name from the ten approved
    identifiers, re-checked here; the name is never derived from input, and
    the exception's message is never written.
    """
    if type(exc) is not RequestBoundsError:
        return None
    bound = exc.bound
    if type(bound) is not str or bound not in BOUND_NAMES:
        return None
    return {"request_bound": bound}


def _registered_schema_keys(
    registry: ToolRegistry,
) -> Callable[[str], SchemaKeys | None]:
    """The cached ``SchemaKeys`` of a registered tool (evidence labels, F-1)."""

    def resolve(tool: str) -> SchemaKeys | None:
        registered = registry.lookup(tool)
        return None if registered is None else registered.schema_keys

    return resolve


def build_pipeline(
    config: SentinelConfig,
    *,
    registry: ToolRegistry,
    policy: SecurityPolicy,
    output_filter: Callable[[Any], Any],
    detector: Any = None,
    clock: Callable[[], datetime] = _utc_now,
    tenant: TenantContext = SINGLE_TENANT,
) -> Pipeline:
    """Build a pipeline with one long-lived store, identity, guard and proxy.

    ``detector`` defaults to the C-13 ``HeuristicDetector`` (OD-8).

    Raises:
        ConfigurationError: invalid configuration or audit store.
    """
    if type(config) is not SentinelConfig:
        raise ConfigurationError("config must be a SentinelConfig")
    if detector is None:
        detector = HeuristicDetector(schema_keys=_registered_schema_keys(registry))
    checkpointer = None
    if config.audit_checkpoint_path is not None and config.audit_checkpoint_key:
        try:
            checkpointer = _chain.Checkpointer(
                _chain.CheckpointFile(config.audit_checkpoint_path),
                key_id=config.audit_checkpoint_key_id,
                key=config.audit_checkpoint_key.get_secret_value().encode("utf-8"),
                every=config.audit_checkpoint_every,
            )
        except ValueError:
            raise ConfigurationError("invalid audit checkpoint settings") from None
    # M-10: the optional hash chain lives in the store (same transaction).
    store = AuditStore(
        config.audit_db_path, chain=config.audit_chain, checkpointer=checkpointer
    )
    try:
        return Pipeline(
            registry=registry,
            identity=IdentityStore(
                registry, require_credentials=config.require_credentials
            ),
            policy=PolicyEngine(policy),
            audit=AuditLogger(store, clock=clock),
            proxy=ExecutionProxy(
                registry,
                default_timeout=config.default_tool_timeout_seconds,
                output_filter=output_filter,
                guard=ToolCallGuard(
                    ttl_seconds=config.guard_ttl_seconds,
                    capacity=config.guard_capacity,
                ),
            ),
            detector=detector,
            clock=clock,
            flow_mode=config.information_flow,
            approvals=ApprovalStore(
                ttl_seconds=config.approval_ttl_seconds,
                capacity=config.max_pending_approvals,
                per_session=config.max_pending_approvals_per_session,
                per_agent=config.max_pending_approvals_per_agent,
            ),
            delegations=DelegationStore(
                max_depth=config.max_delegation_depth,
                capacity=config.max_delegations,
                per_session=config.max_delegations_per_session,
                max_ttl_seconds=config.max_delegation_ttl_seconds,
                tenant=tenant.tenant_id,
            ),
            resources=ResourceGovernor(
                Limits(
                    session_calls=config.max_calls_per_session,
                    session_external_calls=config.max_external_calls_per_session,
                    agent_calls=config.max_calls_per_agent_window,
                    agent_window_seconds=config.agent_window_seconds,
                    session_concurrent=config.max_concurrent_per_session,
                    agent_concurrent=config.max_concurrent_per_agent,
                    session_rate=config.session_rate_per_second,
                    session_burst=config.session_burst,
                    agent_rate=config.agent_rate_per_second,
                    agent_burst=config.agent_burst,
                    max_sessions=config.max_sessions,
                    per_agent=config.max_sessions_per_agent,
                    ttl_seconds=config.session_ttl_seconds,
                )
            ),
            sessions=(
                None
                if config.information_flow == "off"
                else SessionStore(
                    capacity=config.max_sessions,
                    per_agent=config.max_sessions_per_agent,
                    ttl_seconds=config.session_ttl_seconds,
                )
            ),
            tenant=tenant,
        )
    except BaseException:
        store.close()
        raise
