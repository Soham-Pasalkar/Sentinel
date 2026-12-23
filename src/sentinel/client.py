"""The public Sentinel client (C-12; FR-013, FR-016, D-17, D-24i).

``SentinelClient`` is the supported entry point. It owns one long-lived
pipeline (C-11) for its lifetime and only delegates:

* ``register_tool`` → the tool registry (C-05);
* ``register_agent`` → the identity store (C-07);
* ``evaluate_request`` → the pipeline, which validates, authenticates,
  decides, executes through the proxy and audits every step;
* ``audit_events`` → a bounded, read-only query of the audit store.

The client makes no security decision itself. Tools are invoked only by the
proxy, and audit events are written only by the pipeline. There is no public
async method (D-30) and no way to reach the pipeline, proxy or store through
the client.

Every tool output passes the C-14 ``OutputMediator`` before it is released
(``SentinelConfig.output_mode`` and the ``max_output_*`` bounds).
"""

from __future__ import annotations

import threading
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta
from types import TracebackType
from typing import Any

from pydantic import BaseModel, SecretStr

from sentinel.approval import ApprovalRequest, ApprovalResponse
from sentinel.audit import EVENT_TYPES
from sentinel.config import SentinelConfig
from sentinel.delegation import DelegationToken
from sentinel.exceptions import (
    AuditIntegrityError,
    ConfigurationError,
    InvalidRequestError,
)
from sentinel.models import Decision, Execution, PipelineResult, ToolGrant
from sentinel.output import OutputMediator
from sentinel.pipeline import Pipeline, build_pipeline
from sentinel.policy import PolicyRule, SecurityPolicy
from sentinel.registry import _MISSING, ToolRegistry
from sentinel.store import SCHEMA_VERSION, AuditRow
from sentinel.tenancy import (
    SINGLE_TENANT,
    TenantContext,
    TenantContextError,
    tenant_audit_path,
)

__all__ = ["MAX_AUDIT_EVENTS", "AuditEvent", "SentinelClient"]

#: Hard cap on events returned by one ``audit_events`` call (D-17). A v1 API
#: safeguard, not a retention policy.
MAX_AUDIT_EVENTS = 1_000


@dataclass(frozen=True, slots=True)
class AuditEvent:
    """One committed audit event, as returned by ``audit_events``.

    Immutable. ``detail`` is the stored JSON text, already masked and bounded
    when the event was written; it is not parsed into Python objects.
    """

    seq: int
    event_id: str
    request_id: str
    event_type: str
    occurred_at: datetime
    agent_id: str | None
    session_id: str | None
    tool: str | None
    decision: Decision | None
    reason: str | None
    policy_version: str | None
    action_digest: str | None
    execution: Execution | None
    detail: str | None
    schema_version: int


_REQUIRED_TEXT = ("event_id", "request_id", "event_type", "occurred_at")
_OPTIONAL_TEXT = (
    "agent_id",
    "session_id",
    "tool",
    "decision",
    "reason",
    "policy_version",
    "action_digest",
    "execution",
    "detail",
)


def _event(row: AuditRow) -> AuditEvent:
    """Build the public record from a stored row, validating it strictly.

    The store is append-only through Sentinel's API only, so a row read back
    may have been altered outside it (C4.6). Any value Sentinel would never
    have written (wrong column type, unknown event type, decision or
    execution, unsupported schema version, invalid ``seq``, or a timestamp
    that is malformed or not timezone-aware UTC) raises
    ``AuditIntegrityError`` with fixed text: no stored value and no
    underlying exception is exposed (SEC-008).
    """
    integrity = AuditIntegrityError("audit row has an invalid value")
    if type(row.seq) is not int or row.seq < 1:
        raise integrity
    if type(row.schema_version) is not int or row.schema_version != SCHEMA_VERSION:
        raise integrity
    for name in _REQUIRED_TEXT:
        if type(getattr(row, name)) is not str:
            raise integrity
    for name in _OPTIONAL_TEXT:
        value = getattr(row, name)
        if value is not None and type(value) is not str:
            raise integrity
    if row.event_type not in EVENT_TYPES:
        raise integrity
    try:
        decision = None if row.decision is None else Decision(row.decision)
        execution = None if row.execution is None else Execution(row.execution)
        occurred_at = datetime.fromisoformat(row.occurred_at)
    except ValueError:
        raise integrity from None
    if occurred_at.utcoffset() != timedelta(0):  # naive (None) or not UTC
        raise integrity
    return AuditEvent(
        seq=row.seq,
        event_id=row.event_id,
        request_id=row.request_id,
        event_type=row.event_type,
        occurred_at=occurred_at,
        agent_id=row.agent_id,
        session_id=row.session_id,
        tool=row.tool,
        decision=decision,
        reason=row.reason,
        policy_version=row.policy_version,
        action_digest=row.action_digest,
        execution=execution,
        detail=row.detail,
        schema_version=row.schema_version,
    )


class SentinelClient:
    """Evaluates and executes agent tool calls under a ``SecurityPolicy``.

    Construction opens the audit store: by default the durable file
    ``sentinel_audit.db`` in the working directory (D-11). Call ``close()``
    (or use ``with``) to release it. Register tools first, then agents.
    """

    def __init__(
        self, policy: SecurityPolicy, config: SentinelConfig | None = None
    ) -> None:
        """Create a client.

        Args:
            policy: the policy every request is evaluated against.
            config: settings (audit path, credential requirement, guard
                limits, output mediation); ``SentinelConfig()`` if omitted.

        Raises:
            ConfigurationError: invalid policy, configuration or audit store.
        """
        if config is None:
            config = SentinelConfig()
        if type(config) is not SentinelConfig:
            raise ConfigurationError("config must be a SentinelConfig")
        self._pipeline = _tenant_pipeline(config, policy, SINGLE_TENANT)
        # M-11: the baseline for tenant views; their pipelines (by tenant id).
        self._config = config
        self._baseline = policy
        self._tenants: dict[str, TenantClient] = {}
        self._tenants_lock = threading.Lock()

    # ----------------------------------------------------- tenants (M-11)

    @property
    def tenant(self) -> TenantContext:
        """The tenant this client acts for (``"default"`` for a plain client)."""
        return self._pipeline.tenant

    def for_tenant(
        self,
        context: TenantContext,
        *,
        rules: Iterable[Mapping[str, Any] | PolicyRule] | None = None,
    ) -> SentinelClient:
        """An immutable client view bound to one tenant (trusted code only).

        Each tenant has its own agents, tools, sessions, budgets, guards,
        approvals, approvers, delegations, shadow policy and audit store (a
        separate file beside ``audit_db_path``; contract C). Its policy is
        this client's policy (the baseline) plus ``rules``: tighten-only
        rules that can neither remove nor override a baseline rule (their ids
        must differ). The first call for a tenant fixes its rules; a later
        call must pass the same rules or none. The default tenant is this
        client itself and takes no extra rules.

        Raises:
            TenantContextError: ``context`` is not a ``TenantContext``.
            ConfigurationError: different rules for an existing tenant, a
                rule id that repeats a baseline id, invalid rules, too many
                tenants, or an audit store that cannot be opened.
        """
        if type(context) is not TenantContext:
            raise TenantContextError("a TenantContext is required")
        extra = () if rules is None else tuple(rules)
        if context == SINGLE_TENANT:
            if extra:
                raise ConfigurationError("the default tenant uses the baseline policy")
            return self
        try:
            tenant_rules = SecurityPolicy(version="tenant", rules=extra).rules
        except ConfigurationError:
            raise ConfigurationError("invalid tenant rules") from None
        with self._tenants_lock:
            view = self._tenants.get(context.tenant_id)
            if view is not None:
                if rules is not None and tenant_rules != view._tenant_rules:
                    raise ConfigurationError("a tenant's rules are fixed when created")
                return view
            if len(self._tenants) >= MAX_TENANTS:
                raise ConfigurationError("too many tenants")
            baseline = self._baseline
            if {r.id for r in baseline.rules} & {r.id for r in tenant_rules}:
                raise ConfigurationError(
                    "tenant rule ids must differ from the baseline"
                )
            policy = SecurityPolicy(
                version=f"{baseline.version}+{context.tenant_id}",
                deny_at_severity=baseline.deny_at_severity,
                require_approval_for_destructive=(
                    baseline.require_approval_for_destructive
                ),
                rules=(*baseline.rules, *tenant_rules),
            )
            config = self._config.model_copy(
                update={
                    "audit_db_path": tenant_audit_path(
                        self._config.audit_db_path, context
                    ),
                    "audit_checkpoint_path": (
                        None
                        if self._config.audit_checkpoint_path is None
                        else tenant_audit_path(
                            self._config.audit_checkpoint_path, context
                        )
                    ),
                }
            )
            view = TenantClient._create(
                _tenant_pipeline(config, policy, context), context, tenant_rules
            )
            self._tenants[context.tenant_id] = view
            return view

    def register_tool(
        self,
        name: str,
        *,
        arg_schema: type[BaseModel] = _MISSING,
        destructive: bool = _MISSING,
        path_args: tuple[str, ...] = (),
        sync_fn: Callable[..., Any] | None = None,
        async_fn: Callable[..., Any] | None = None,
        effect: str | Callable[[dict[str, Any]], str] | None = None,
        output_trust: str | None = None,
        sensitive_output: bool = False,
        timeout_seconds: float | None = None,
        call_limit: int | None = None,
        limit_group: str | None = None,
        description: str | None = None,
    ) -> None:
        """Register a tool once (C-05). It is never called here.

        Args:
            name: the tool's unique name and identity.
            arg_schema: Pydantic model of the arguments; must forbid extras.
                Required: omitting it raises ``RegistrationError`` (C-05).
            destructive: whether the tool is destructive. Required, no
                default: omitting it raises ``RegistrationError`` (D-06).
            path_args: names of top-level ``str`` fields holding paths.
            sync_fn: the sync entry point.
            async_fn: the async entry point (used by framework adapters).
            effect: the tool's data effect for information-flow control:
                ``"external"`` (data can leave: email, HTTP, upload, chat,
                payment), ``"internal"``, ``"none"``, or a callable that
                returns one of these from a copy of the call's arguments.
                Undeclared tools count as external in a labelled session.
            output_trust: ``"trusted"`` or ``"untrusted"`` (for example web
                pages, inbound email, third-party APIs); ``None`` is unknown.
            sensitive_output: the output may contain confidential data.
            timeout_seconds: time limit per call (M-6); default
                ``SentinelConfig.default_tool_timeout_seconds``. A sync tool
                cannot be stopped: a late result is withheld instead.
            call_limit: at most this many calls per session (M-6), shared by
                all tools of ``limit_group``.
            limit_group: the group sharing ``call_limit`` (default: the name).
            description: the model-facing description, pinned in the tool's
                definition snapshot (M-8); inspected (advisory only).

        Raises:
            RegistrationError: invalid or duplicate registration.
            ConfigurationError: a path tool on Windows (D-21).
        """
        self._pipeline.registry.register(
            name,
            arg_schema=arg_schema,
            destructive=destructive,
            path_args=path_args,
            sync_fn=sync_fn,
            async_fn=async_fn,
            effect=effect,
            output_trust=output_trust,
            sensitive_output=sensitive_output,
            timeout_seconds=timeout_seconds,
            call_limit=call_limit,
            limit_group=limit_group,
            description=description,
        )

    def tool_definition(self, name: str) -> dict[str, Any] | None:
        """Safe summary of a tool's pinned definition (M-8), or ``None``.

        Digests, the schema dialect, the integrity limitations and the
        advisory findings (codes only; they never allow or deny anything).
        The definition's text is never returned or recorded.
        """
        tool = self._pipeline.registry.lookup(name)
        if tool is None or tool.definition is None:
            return None
        summary = tool.definition.summary()
        summary["findings"] = list(self._pipeline.registry.findings(name))
        summary["lookalikes"] = list(self._pipeline.registry.lookalikes(name))
        summary["intact"] = (
            tool.definition.belongs_to(tool) and tool.definition.verify() is None
        )
        return summary

    def register_agent(
        self,
        agent_id: str,
        *,
        credential: SecretStr | None = None,
        user_id: str | None = None,
        disabled: bool = False,
        grants: Iterable[ToolGrant] = (),
    ) -> None:
        """Register an agent once, with its grants (C-07, D-24b).

        Args:
            agent_id: the agent's unique identifier.
            credential: the agent's token; stored only as a digest.
            user_id: the user the agent acts for, if any.
            disabled: a disabled agent is never authorized.
            grants: whole-tool grants for already registered tools.

        Raises:
            RegistrationError: invalid or duplicate registration.
            ConfigurationError: invalid path prefixes or a rate-limited grant.
        """
        self._pipeline.identity.register_agent(
            agent_id,
            credential=credential,
            user_id=user_id,
            disabled=disabled,
            grants=grants,
        )

    def end_session(self, agent_id: str, session_id: str) -> bool:
        """Forget a session's information-flow labels (M-4).

        Call it from trusted application code when a conversation ends, so the
        session's ``session_id`` can never again carry its labels. Returns
        whether the session had labels.

        Raises:
            TypeError: ``agent_id`` or ``session_id`` is not a ``str``.
        """
        return self._pipeline.end_session(agent_id, session_id)

    # ------------------------------------------------------- approvals (M-5)

    def register_approver(
        self,
        approver_id: str,
        *,
        secret: SecretStr,
        reasons: Iterable[str] | None = None,
        tools: Iterable[str] | None = None,
    ) -> None:
        """Register a trusted approver; approval tickets open from then on.

        Args:
            approver_id: the approver's identity; never an agent's id.
            secret: at least 32 characters; responses are HMAC-signed with
                it. Keep it in the approval service, never in agent or tool
                code: whoever holds it can approve.
            reasons: the approval reasons this approver may decide (for
                example ``{"DESTRUCTIVE_TOOL"}``); ``None`` for all.
            tools: the tools this approver may decide; ``None`` for all.

        Raises:
            ConfigurationError: an invalid or duplicate approver, or an id that
                is a registered agent's.
        """
        if self._pipeline.identity._is_registered(approver_id):
            raise ConfigurationError("an approver cannot be a registered agent")
        try:
            self._pipeline.approvals.register_approver(
                approver_id, secret, reasons=reasons, tools=tools
            )
        except ValueError:
            raise ConfigurationError("invalid approver") from None

    def set_shadow_policy(self, policy: SecurityPolicy | None) -> None:
        """Evaluate a candidate policy alongside the enforced one (M-9).

        Shadow mode: every policy decision is also made with ``policy`` and
        recorded in the DECISION audit event's ``shadow`` detail (its
        decision, reason, rule id and whether it agrees). It never changes
        what happens, and a candidate that fails to evaluate is recorded as
        ``{"error": true}``. ``None`` stops shadow evaluation.

        Raises:
            ConfigurationError: ``policy`` is not a ``SecurityPolicy``.
        """
        self._pipeline.set_shadow_policy(policy)

    def set_approval_handler(
        self, handler: Callable[[ApprovalRequest], ApprovalResponse | None] | None
    ) -> None:
        """Ask ``handler`` about each new approval ticket, during the call.

        The handler returns a signed ``ApprovalResponse`` (decided now: an
        approved action then runs in the same call) or ``None`` (decided
        later with ``submit_approval``). A handler that raises leaves the
        ticket pending; nothing runs.
        """
        self._pipeline.set_approval_handler(handler)

    def pending_approvals(
        self, agent_id: str | None = None, session_id: str | None = None
    ) -> tuple[ApprovalRequest, ...]:
        """Approval requests waiting for a decision, oldest first."""
        return self._pipeline.pending_approvals(agent_id, session_id)

    def submit_approval(self, response: ApprovalResponse) -> str:
        """Apply an approver's signed decision; return the ticket's new state.

        Raises:
            ApprovalError: forged, unknown, mismatched, unauthorised, stale or
                already decided (``cause`` says which); nothing changes.
        """
        return self._pipeline.submit_approval(response)

    def redeem_approval(self, ticket_id: str) -> PipelineResult:
        """Run an approved ticket's exact action once, after rechecking it.

        Identity, grants, paths, findings, the session's labels, the policy
        and the tool's definition are evaluated again; any change since the
        request invalidates the ticket instead. The ticket is consumed before
        the tool runs, so an interrupted run never leaves it reusable.

        Raises:
            ApprovalError: the ticket is unknown or not approved.
        """
        return self._pipeline.redeem(ticket_id)

    def revoke_approval(self, ticket_id: str) -> bool:
        """Revoke a pending or approved ticket; True if it was live."""
        return self._pipeline.revoke_approval(ticket_id)

    def approval_state(self, ticket_id: str) -> str | None:
        """A ticket's state (``pending``, ``approved``, ... ``consumed``)."""
        return self._pipeline.approval_state(ticket_id)

    # ------------------------------------------------------ delegation (M-7)

    def delegate(
        self,
        issuer_agent_id: str,
        *,
        child_agent_id: str,
        session_id: str,
        tools: Iterable[str],
        effects: Iterable[str] | None = None,
        max_calls: int | None = None,
        max_external_calls: int | None = None,
        ttl_seconds: float | None = None,
        max_depth: int | None = None,
        parent: DelegationToken | None = None,
        issuer_auth_token: str | SecretStr | None = None,
    ) -> DelegationToken:
        """Let a child agent act for the issuer, with less authority, in one session.

        Trusted orchestration code only: keep the token away from the model
        and pass it with the child's requests (``evaluate_request(...,
        delegation=token)`` or ``wrap_tools(..., delegation=token)``).

        Args:
            issuer_agent_id: the registered agent delegating; it must
                authenticate (``issuer_auth_token``) and, for a nested
                delegation, hold ``parent``.
            child_agent_id: a registered agent that will act under the token.
            session_id: the issuer's session; the child shares its labels and
                budgets.
            tools: the tools delegated; a subset of the issuer's.
            effects: the effects allowed (``"none"``, ``"internal"``,
                ``"external"``); default: the issuer's.
            max_calls: this capability's call budget; default and maximum:
                the issuer's.
            max_external_calls: its budget of calls with an external effect;
                default and maximum: the issuer's.
            ttl_seconds: lifetime; never beyond the issuer's.
            max_depth: the longest chain allowed below the root; never more
                than the issuer's.
            parent: the issuer's own token, for a nested delegation.
            issuer_auth_token: the issuer's credential.

        Raises:
            DelegationError: the request is not an attenuation of the
                issuer's authority, or a bound is reached (``cause`` says why).
        """
        if isinstance(issuer_auth_token, str):
            issuer_auth_token = SecretStr(issuer_auth_token)
        return self._pipeline.delegate(
            issuer_agent_id,
            child=child_agent_id,
            session_id=session_id,
            tools=tools,
            effects=effects,
            max_calls=max_calls,
            max_external_calls=max_external_calls,
            ttl_seconds=ttl_seconds,
            max_depth=max_depth,
            parent=parent,
            issuer_auth_token=issuer_auth_token,
        )

    def revoke_delegation(self, token: DelegationToken) -> int:
        """Revoke a capability and everything delegated from it; the count."""
        return self._pipeline.revoke_delegation(token)

    def revoke_delegations_issued_by(
        self, agent_id: str, *, block_new: bool = False
    ) -> int:
        """Revoke every capability ``agent_id`` issued; optionally refuse new ones.

        The agent's own registration and grants are unchanged (I-7).
        """
        return self._pipeline.revoke_delegations_issued_by(
            agent_id, block_new=block_new
        )

    def delegation_status(self, token: DelegationToken) -> dict[str, Any] | None:
        """Safe status of a live capability, or ``None`` (no key material)."""
        return self._pipeline.delegations.status(token)

    def evaluate_request(
        self, raw: Mapping[str, Any], *, delegation: DelegationToken | None = None
    ) -> PipelineResult:
        """Evaluate one tool call and, if allowed, execute it.

        ``raw`` is built by trusted application code: ``agent_id`` and
        ``session_id`` come from the application, and only ``tool`` and
        ``arguments`` from the model. Returns for every request outcome,
        including denial, approval required, refusals, tool and filter
        failures and audit failures.

        Raises:
            TypeError: ``raw`` is not a mapping (API misuse; I-32).
        """
        if not isinstance(raw, Mapping):
            raise TypeError("raw must be a mapping")
        if delegation is not None and type(delegation) is not DelegationToken:
            raise TypeError("delegation must be a DelegationToken or None")
        return self._pipeline.evaluate(raw, _delegation=delegation)

    def audit_events(
        self, request_id: str | None = None, limit: int = 100
    ) -> tuple[AuditEvent, ...]:
        """Return committed audit events in ``seq`` order (D-17).

        Read-only. At most ``limit`` events (the first ones), 1 to 1,000.

        Raises:
            TypeError: ``request_id`` is not a ``str`` or ``limit`` not an int.
            InvalidRequestError: empty ``request_id`` or ``limit`` out of range.
            AuditUnavailableError: the store is closed or cannot be read.
            AuditIntegrityError: a stored row holds a value Sentinel never
                writes (the file was changed outside Sentinel's API). It is a
                ``SentinelError``; no stored value appears in the message.
        """
        if request_id is not None and type(request_id) is not str:
            raise TypeError("request_id must be a str or None")
        if request_id == "":
            raise InvalidRequestError("request_id must not be empty")
        if type(limit) is not int:
            raise TypeError("limit must be an int")
        if not 1 <= limit <= MAX_AUDIT_EVENTS:
            raise InvalidRequestError("limit must be between 1 and 1000")
        rows = self._pipeline.audit.store.read(request_id, limit=limit)
        return tuple(_event(row) for row in rows)

    def close(self) -> None:
        """Close the audit store, and every tenant view's. Idempotent.

        Afterwards ``evaluate_request`` returns ``AUDIT_UNAVAILABLE`` results
        (nothing runs) and ``audit_events`` raises ``AuditUnavailableError``.
        """
        with self._tenants_lock:
            views = list(self._tenants.values())
        for view in views:
            view._pipeline.close()
        self._pipeline.close()

    def __enter__(self) -> SentinelClient:
        """Use the client as a context manager."""
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        """Close the client."""
        self.close()


#: M-11: how many tenant views one client may hold (trusted code creates them).
MAX_TENANTS = 10_000


def _tenant_pipeline(
    config: SentinelConfig, policy: SecurityPolicy, tenant: TenantContext
) -> Pipeline:
    return build_pipeline(
        config,
        registry=ToolRegistry(),
        policy=policy,
        output_filter=OutputMediator(
            config.output_mode,
            max_chars=config.max_output_chars,
            max_depth=config.max_output_depth,
            max_nodes=config.max_output_nodes,
        ),
        tenant=tenant,
    )


class TenantClient(SentinelClient):
    """One tenant's view of a ``SentinelClient`` (from ``for_tenant``).

    It has the client's methods, over that tenant's state only. The binding is
    fixed: attributes cannot be reassigned, ``for_tenant`` with another
    tenant raises, and nothing a request, tool argument or model output
    contains can select a tenant. The parent client owns the view's audit
    store: closing the parent closes it, and ``close()`` on the view is a
    no-op.
    """

    _pipeline: Pipeline
    _tenant_rules: tuple[PolicyRule, ...]

    def __init__(self, *args: Any, **kwargs: Any) -> None:  # noqa: D107
        raise TypeError("use SentinelClient.for_tenant to get a tenant view")

    @classmethod
    def _create(
        cls, pipeline: Pipeline, context: TenantContext, rules: tuple[PolicyRule, ...]
    ) -> TenantClient:
        view = object.__new__(cls)
        object.__setattr__(view, "_pipeline", pipeline)
        object.__setattr__(view, "_tenant_rules", rules)
        object.__setattr__(view, "_frozen", True)
        return view

    def __setattr__(self, name: str, value: Any) -> None:
        """Refuse every assignment: the tenant binding is immutable."""
        raise AttributeError("a tenant view is immutable")

    def __delattr__(self, name: str) -> None:
        """Refuse every deletion."""
        raise AttributeError("a tenant view is immutable")

    def for_tenant(
        self,
        context: TenantContext,
        *,
        rules: Iterable[Mapping[str, Any] | PolicyRule] | None = None,
    ) -> SentinelClient:
        """This view for its own tenant; any other tenant is refused."""
        if type(context) is not TenantContext:
            raise TenantContextError("a TenantContext is required")
        if context != self._pipeline.tenant:
            raise TenantContextError("a tenant view cannot be rebound")
        if (
            rules is not None
            and tuple(SecurityPolicy(version="tenant", rules=tuple(rules)).rules)
            != self._tenant_rules
        ):
            raise ConfigurationError("a tenant's rules are fixed when created")
        return self

    def close(self) -> None:
        """No-op: the parent client owns and closes this view's store."""
