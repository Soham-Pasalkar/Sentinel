"""Policy engine: the deterministic, default-deny decision (C-08).

Implements decision record C1.5 with D-24a (default deny through explicit
grants), D-24b (whole-tool grants), D-24c (order and tie-break), D-06
(destructive tools need approval) and D-15 (``tool_spec`` passed explicitly;
no Tool-Abuse detector). First matching row wins:

1. ``context.authorized`` is false → DENY ``UNAUTHORIZED_AGENT``
2. no grant for the tool in the envelope → DENY ``UNAUTHORIZED_TOOL``
3. a path argument outside the grant's prefixes → DENY ``RESTRICTED_PATH``
   (every ``path_args`` value is checked with ``paths.is_contained``; an empty
   prefix list contains nothing, ``("/",)`` contains every absolute path)
4. a finding with severity ≥ ``deny_at_severity`` → DENY with the code of the
   highest-severity such finding; ties → the smallest code
5. resources (M-6; only when the pipeline passes a ``ResourceInput``, which
   it does when the atomic reservation for an otherwise allowed call failed)
   → DENY ``RATE_LIMIT_EXCEEDED`` (rate or concurrency) or
   ``BUDGET_EXCEEDED`` (a call budget)
3b. delegation (M-7, only for a delegated request): a call whose effect is
   not among the capability's effects (an undeclared effect counts as
   ``external``) → DENY ``CAPABILITY_EXCEEDED``. Tools and paths are already
   attenuated by rows 2-3 (the envelope is the capability's).
5b. information flow (M-4, only when the pipeline passes a ``FlowInput``):
   a call whose effect is ``external`` or ``unknown``, in a session whose
   state is invalid → REQUIRE_APPROVAL ``SESSION_CONTEXT_INVALID``; labelled
   ``sensitive`` → REQUIRE_APPROVAL ``SENSITIVE_CONTEXT``; labelled
   ``untrusted`` (or, in ``strict`` mode, ``unknown``) → REQUIRE_APPROVAL
   ``UNTRUSTED_CONTEXT``. Without a ``FlowInput`` the v1 rows are unchanged.
4b. deployment rules (M-9, only when the policy has ``rules``): the first
   matching ``deny`` rule → DENY ``POLICY_RULE``
6. destructive tool and ``require_approval_for_destructive`` → REQUIRE_APPROVAL
   ``DESTRUCTIVE_TOOL``
6b. deployment rules: the first matching ``require_approval`` rule →
   REQUIRE_APPROVAL ``POLICY_RULE``. After rows 5b and 6, so a rule only
   adds approval to a call v1 would allow: it never replaces an existing
   approval reason, and so never changes which approvers may decide it.
7. otherwise → ALLOW ``ALLOWED``

Rules (M-9) only **tighten**: they can turn a decision rows 1-4 and 5b would
leave as ALLOW or REQUIRE_APPROVAL into DENY, or an ALLOW into
REQUIRE_APPROVAL. They never allow anything, and grants stay identity
configuration (I-7). A policy without rules gives exactly the v1 rows. A rule
matches a call when every one of its conditions holds: the tool, any of the
call's principals (the requesting agent and, for a delegated call, every agent
in its chain, so a restricted agent cannot launder a call through a child),
the call's resolved effect (``unknown`` also matches ``external`` rules), and
the tool's ``destructive`` flag. A policy with rules refuses to evaluate
without a ``RuleInput`` (``ValueError``: ``INTERNAL_ERROR``, never a silent
skip).

Approval (M-5): when rows 5b or 6 answer REQUIRE_APPROVAL with reason R and
the pipeline passes an ``ApprovalInput`` for R (a verified ticket for exactly
this action, already consumed), the decision is ALLOW ``APPROVED``. An
approval never changes a DENY or an ALLOW, and an approval for another reason
is not sufficient.

A grant is necessary, never sufficient: it only lets evaluation reach rows
3-7. The decision embeds the exact ``AuthorizedAction`` it was evaluated for.
``finding_codes`` lists every finding's code by descending severity, then
ascending code, so the input order never matters. ``risk_score`` is left
``None`` (informational, no approved formula; interpretation I-11).

Evaluation is pure: no I/O, clock, randomness, registry or logging. Inputs
that do not belong to one request raise ``TypeError`` or ``ValueError``
instead of producing a decision (I-10); the pipeline reports that as
``INTERNAL_ERROR``, never as DENY. This module is internal.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Annotated, Any, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    StringConstraints,
    ValidationError,
    field_validator,
    model_validator,
)

from sentinel.action import (
    ActionEncodingError,
    AuthorizedAction,
    action_digest,
    canonical_json,
)
from sentinel.approval import ApprovalInput
from sentinel.exceptions import ConfigurationError, InvalidRequestError
from sentinel.flow import FlowInput
from sentinel.models import (
    ALLOWED,
    APPROVED,
    BUDGET_EXCEEDED,
    CAPABILITY_EXCEEDED,
    DESTRUCTIVE_TOOL,
    POLICY_RULE,
    RATE_LIMIT_EXCEEDED,
    RESTRICTED_PATH,
    SENSITIVE_CONTEXT,
    SESSION_CONTEXT_INVALID,
    UNAUTHORIZED_AGENT,
    UNAUTHORIZED_TOOL,
    UNTRUSTED_CONTEXT,
    Decision,
    NonEmptyStr,
    SecurityContext,
    SecurityDecision,
    SecurityFinding,
    SecurityRequest,
    Severity,
    ToolSpec,
)
from sentinel.paths import is_contained

__all__ = [
    "DelegationInput",
    "PolicyEngine",
    "PolicyIssue",
    "PolicyRule",
    "ResourceInput",
    "RuleInput",
    "SecurityPolicy",
]

#: The policy document format (M-9); ``SecurityPolicy.from_json`` requires it.
POLICY_FORMAT = "sentinel.policy/1"
MAX_POLICY_BYTES = 1_000_000
MAX_RULES = 1_000
MAX_RULE_NAMES = 1_000
EFFECTS = ("none", "internal", "external", "unknown")

RuleId = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")]
RuleTool = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9_-]{1,64}$")]
RuleAgent = Annotated[str, StringConstraints(min_length=1, max_length=256)]
RuleEffect = Literal["none", "internal", "external", "unknown"]


@dataclass(frozen=True, slots=True)
class DelegationInput:
    """For the policy: whether the delegated call's effect is permitted."""

    effect_permitted: bool


@dataclass(frozen=True, slots=True)
class ResourceInput:
    """For the policy: the reason a resource reservation failed (pure data)."""

    reason: str


@dataclass(frozen=True, slots=True)
class RuleInput:
    """For the policy's rules (M-9): facts about the call, resolved by the pipeline.

    ``effect`` is the call's resolved effect (``none``, ``internal``,
    ``external`` or ``unknown``); ``principals`` are the requesting agent and,
    for a delegated call, every agent in its chain.
    """

    effect: str
    principals: tuple[str, ...]


def _as_tuple(value: Any) -> Any:
    return tuple(value) if isinstance(value, list) else value


class PolicyRule(BaseModel):
    """One deployment rule (M-9): it can only deny or require approval."""

    model_config = ConfigDict(
        frozen=True, strict=True, extra="forbid", hide_input_in_errors=True
    )

    id: RuleId
    effect: Literal["deny", "require_approval"]
    tools: Literal["*"] | tuple[RuleTool, ...]
    agents: Literal["*"] | tuple[RuleAgent, ...] = "*"
    effects: Literal["*"] | tuple[RuleEffect, ...] = "*"
    destructive: bool | None = None

    @field_validator("tools", "agents", "effects", mode="before")
    @classmethod
    def _lists(cls, value: Any) -> Any:
        return _as_tuple(value)

    @model_validator(mode="after")
    def _bounded(self) -> PolicyRule:
        for names in (self.tools, self.agents, self.effects):
            if names != "*" and (
                not names
                or len(names) > MAX_RULE_NAMES
                or len(set(names)) != len(names)
            ):
                raise ValueError("a rule's names must be distinct, 1 to 1000")
        return self

    def _sets(self) -> tuple[Any, Any, Any]:
        """Match sets (``None`` = any); ``external`` also matches ``unknown``."""
        effects: Any = None
        if self.effects != "*":
            effects = set(self.effects)
            if "external" in effects:
                effects.add("unknown")
            effects = frozenset(effects)
        return (
            None if self.tools == "*" else frozenset(self.tools),
            None if self.agents == "*" else frozenset(self.agents),
            effects,
        )

    def covers(self, other: PolicyRule) -> bool:
        """Whether every call ``other`` matches is matched by this rule."""
        mine, theirs = self._sets(), other._sets()
        for a, b in zip(mine, theirs, strict=True):
            if a is not None and (b is None or not b <= a):
                return False
        return self.destructive is None or self.destructive == other.destructive


@dataclass(frozen=True, slots=True)
class PolicyIssue:
    """One advisory linter finding (``SecurityPolicy.lint``)."""

    code: str
    rule: str
    related: str | None = None


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    keys = [k for k, _ in pairs]
    if len(set(keys)) != len(keys):
        raise ValueError("duplicate key")
    return dict(pairs)


def _no_constants(_: str) -> Any:
    raise ValueError("non-finite number")


class SecurityPolicy(BaseModel):
    """Policy settings, constructed in code (FR-009) or loaded (M-9).

    Credentials are identity configuration, not policy (I-6). Invalid values
    raise ``ConfigurationError``; there is no permissive fallback. ``rules``
    (M-9) only tighten decisions; see the module docstring.
    """

    model_config = ConfigDict(
        frozen=True, strict=True, extra="forbid", hide_input_in_errors=True
    )

    version: NonEmptyStr
    deny_at_severity: Severity = Severity.HIGH
    require_approval_for_destructive: bool = True
    rules: tuple[PolicyRule, ...] = ()

    def __init__(self, /, **data: Any) -> None:
        """Validate the settings; raise ``ConfigurationError`` if invalid."""
        try:
            super().__init__(**data)
        except (ValidationError, ValueError, TypeError):
            raise ConfigurationError("invalid security policy") from None

    @field_validator("rules", mode="before")
    @classmethod
    def _rule_list(cls, value: Any) -> Any:
        value = _as_tuple(value)
        if isinstance(value, tuple):
            return tuple(
                PolicyRule(**r) if isinstance(r, Mapping) else r for r in value
            )
        return value

    @model_validator(mode="after")
    def _distinct_rules(self) -> SecurityPolicy:
        if len(self.rules) > MAX_RULES:
            raise ValueError("too many rules")
        if len({r.id for r in self.rules}) != len(self.rules):
            raise ValueError("rule ids must be distinct")
        return self

    # ------------------------------------------------------------- loading

    @classmethod
    def from_dict(cls, document: Mapping[str, Any]) -> SecurityPolicy:
        """A policy from a ``sentinel.policy/1`` document (a parsed mapping).

        Raises:
            ConfigurationError: anything other than exactly that format.
        """
        # Unknown keys are refused by the model itself (``extra="forbid"``).
        if not isinstance(document, Mapping) or document.get("format") != POLICY_FORMAT:
            raise ConfigurationError("invalid security policy")
        fields = {k: v for k, v in document.items() if k != "format"}
        if "deny_at_severity" in fields:
            name = fields["deny_at_severity"]
            if type(name) is not str or name not in Severity.__members__:
                raise ConfigurationError("invalid security policy")
            fields["deny_at_severity"] = Severity[name]
        rules = fields.get("rules", [])
        if not isinstance(rules, list) or not all(isinstance(r, dict) for r in rules):
            raise ConfigurationError("invalid security policy")
        try:
            fields["rules"] = tuple(PolicyRule(**r) for r in rules)
        except (ValidationError, TypeError):
            raise ConfigurationError("invalid security policy") from None
        return cls(**fields)

    @classmethod
    def from_json(cls, text: str | bytes) -> SecurityPolicy:
        """A policy from JSON text: bounded, strict, duplicate keys refused.

        Raises:
            ConfigurationError: oversized, malformed or invalid; the message
                never repeats the content.
        """
        if isinstance(text, str):
            data = text.encode("utf-8", "surrogatepass")
        elif isinstance(text, bytes):
            data = text
        else:
            raise ConfigurationError("invalid security policy")
        if len(data) > MAX_POLICY_BYTES:
            raise ConfigurationError("invalid security policy")
        try:
            document = json.loads(
                data.decode("utf-8"),
                object_pairs_hook=_no_duplicates,
                parse_constant=_no_constants,
            )
        except (ValueError, RecursionError, UnicodeDecodeError):
            raise ConfigurationError("invalid security policy") from None
        return cls.from_dict(document)

    # ---------------------------------------------------- identity and lint

    @property
    def digest(self) -> str:
        """``pol1:`` + SHA-256 of the canonical policy document."""
        document = {
            "format": POLICY_FORMAT,
            "version": self.version,
            "deny_at_severity": self.deny_at_severity.name,
            "require_approval_for_destructive": self.require_approval_for_destructive,
            "rules": [r.model_dump(mode="json") for r in self.rules],
        }
        try:
            text = canonical_json(document)
        except ActionEncodingError:  # pragma: no cover - validated plain data
            raise ConfigurationError("invalid security policy") from None
        return "pol1:" + hashlib.sha256(text.encode("utf-8")).hexdigest()

    def lint(
        self,
        *,
        tools: Iterable[str] | None = None,
        agents: Iterable[str] | None = None,
    ) -> tuple[PolicyIssue, ...]:
        """Advisory conflict findings; they never change a decision.

        Codes: ``shadowed_by_deny`` (an approval rule a deny rule always
        overrides), ``redundant`` (covered by an earlier rule with the same
        effect, so it never decides), ``denies_everything``,
        ``already_required`` (an approval rule only for destructive tools
        while destructive tools need approval anyway), and, when the
        registered names are given, ``unknown_tool`` and ``unknown_agent``.
        """
        issues: list[PolicyIssue] = []
        known_tools = None if tools is None else set(tools)
        known_agents = None if agents is None else set(agents)
        for i, rule in enumerate(self.rules):
            if rule.effect == "require_approval":
                for deny in self.rules:
                    if deny.effect == "deny" and deny.covers(rule):
                        issues.append(PolicyIssue("shadowed_by_deny", rule.id, deny.id))
                        break
                if rule.destructive is True and self.require_approval_for_destructive:
                    issues.append(PolicyIssue("already_required", rule.id))
            for earlier in self.rules[:i]:
                if earlier.effect == rule.effect and earlier.covers(rule):
                    issues.append(PolicyIssue("redundant", rule.id, earlier.id))
                    break
            if (
                rule.effect == "deny"
                and rule.tools == rule.agents == rule.effects == "*"
                and rule.destructive is None
            ):
                issues.append(PolicyIssue("denies_everything", rule.id))
            if known_tools is not None and rule.tools != "*":
                issues += [
                    PolicyIssue("unknown_tool", rule.id, t)
                    for t in rule.tools
                    if t not in known_tools
                ]
            if known_agents is not None and rule.agents != "*":
                issues += [
                    PolicyIssue("unknown_agent", rule.id, a)
                    for a in rule.agents
                    if a not in known_agents
                ]
        return tuple(issues)


@dataclass(frozen=True, slots=True)
class _Compiled:
    id: str
    tools: frozenset[str] | None
    agents: frozenset[str] | None
    effects: frozenset[str] | None
    destructive: bool | None

    def matches(self, tool_spec: ToolSpec, rules: RuleInput) -> bool:
        return (
            (self.tools is None or tool_spec.name in self.tools)
            and (self.agents is None or any(p in self.agents for p in rules.principals))
            and (self.effects is None or rules.effect in self.effects)
            and (self.destructive is None or self.destructive == tool_spec.destructive)
        )


def _compile(rule: PolicyRule) -> _Compiled:
    tools, agents, effects = rule._sets()
    return _Compiled(rule.id, tools, agents, effects, rule.destructive)


def _sorted_findings(findings: object) -> tuple[SecurityFinding, ...]:
    """Return the findings by descending severity, then ascending code."""
    if isinstance(findings, str | bytes) or not isinstance(findings, Iterable):
        raise TypeError("findings must be a collection of SecurityFinding")
    items = tuple(findings)
    if any(type(item) is not SecurityFinding for item in items):
        raise TypeError("findings must be a collection of SecurityFinding")
    return tuple(sorted(items, key=lambda f: (-f.severity, f.code)))


def _check_inputs(
    request: SecurityRequest,
    context: SecurityContext,
    tool_spec: ToolSpec,
    action: AuthorizedAction,
) -> None:
    """Refuse inputs that do not describe one and the same request (I-10)."""
    for value, cls in (
        (request, SecurityRequest),
        (context, SecurityContext),
        (tool_spec, ToolSpec),
        (action, AuthorizedAction),
    ):
        if type(value) is not cls:
            raise TypeError("policy input has the wrong type")
    if not tool_spec.name == request.tool == action.tool:
        raise ValueError("tool_spec does not describe the requested tool")
    if request.request_id != action.request_id:
        raise ValueError("request and action have different request ids")
    if not request.agent_id == action.agent_id == context.agent_id:
        raise ValueError("request, action and context name different agents")
    try:
        digest = action_digest(
            request_id=request.request_id,
            agent_id=request.agent_id,
            tool=request.tool,
            arguments=request.arguments,
        )
    except InvalidRequestError:
        raise ValueError("request arguments cannot form an action") from None
    if digest != action.digest:
        raise ValueError("request arguments differ from the action's")
    arguments = action.arguments
    if any(name not in arguments for name in tool_spec.path_args):
        raise ValueError("action is missing a path argument")


class PolicyEngine:
    """Evaluates one request against a ``SecurityPolicy``."""

    def __init__(self, policy: SecurityPolicy) -> None:
        """Create an engine for ``policy``.

        Raises:
            ConfigurationError: ``policy`` is not a ``SecurityPolicy``.
        """
        if type(policy) is not SecurityPolicy:
            raise ConfigurationError("policy must be a SecurityPolicy")
        self._policy = policy
        self._deny_rules = tuple(
            _compile(r) for r in policy.rules if r.effect == "deny"
        )
        self._approval_rules = tuple(
            _compile(r) for r in policy.rules if r.effect == "require_approval"
        )

    @property
    def policy(self) -> SecurityPolicy:
        """The policy this engine applies."""
        return self._policy

    def evaluate(
        self,
        request: SecurityRequest,
        context: SecurityContext,
        findings: Iterable[SecurityFinding],
        tool_spec: ToolSpec,
        *,
        action: AuthorizedAction,
        flow: FlowInput | None = None,
        approval: ApprovalInput | None = None,
        resources: ResourceInput | None = None,
        delegation: DelegationInput | None = None,
        rules: RuleInput | None = None,
    ) -> SecurityDecision:
        """Decide one request (C1.5) and bind the decision to ``action``.

        Args:
            request: the validated request (C-06).
            context: the identity facts for the request's agent (C-07).
            findings: the detector's findings; may be empty.
            tool_spec: the registry's spec for the requested tool (D-15).
            action: the gateway's action candidate for this request (I-9).
            flow: the session's information-flow input (M-4), if enabled.
            approval: a consumed approval for this exact action (M-5).
            resources: a failed resource reservation (M-6).
            delegation: the delegated call's effect permission (M-7).
            rules: the call's facts for the policy's rules (M-9); required
                when the policy has rules.

        Raises:
            TypeError: an input has the wrong type.
            ValueError: the inputs do not belong to one request.
        """
        return self.evaluate_explained(
            request,
            context,
            findings,
            tool_spec,
            action=action,
            flow=flow,
            approval=approval,
            resources=resources,
            delegation=delegation,
            rules=rules,
        )[0]

    def rule_for(
        self,
        decision: SecurityDecision,
        tool_spec: ToolSpec,
        rules: RuleInput | None,
    ) -> str | None:
        """The id of the rule behind a ``POLICY_RULE`` decision, else ``None``.

        Pure: the first matching rule of the decision's kind (row 4b for
        DENY, row 6b for REQUIRE_APPROVAL), exactly as ``evaluate`` chose it.
        """
        if decision.reason != POLICY_RULE or rules is None:
            return None
        pool = (
            self._deny_rules
            if decision.decision is Decision.DENY
            else self._approval_rules
        )
        for rule in pool:
            if rule.matches(tool_spec, rules):
                return rule.id
        return None

    def evaluate_explained(
        self,
        request: SecurityRequest,
        context: SecurityContext,
        findings: Iterable[SecurityFinding],
        tool_spec: ToolSpec,
        *,
        action: AuthorizedAction,
        flow: FlowInput | None = None,
        approval: ApprovalInput | None = None,
        resources: ResourceInput | None = None,
        delegation: DelegationInput | None = None,
        rules: RuleInput | None = None,
    ) -> tuple[SecurityDecision, str | None]:
        """``evaluate``, plus the id of the rule that decided (or ``None``)."""
        _check_inputs(request, context, tool_spec, action)
        if rules is not None and (
            type(rules) is not RuleInput
            or rules.effect not in EFFECTS
            or type(rules.principals) is not tuple
            or context.agent_id not in rules.principals
        ):
            raise TypeError("rules must be a RuleInput for this request or None")
        if rules is None and self._policy.rules:
            raise ValueError("this policy's rules need a RuleInput")
        if flow is not None and type(flow) is not FlowInput:
            raise TypeError("flow must be a FlowInput or None")
        ordered = _sorted_findings(findings)
        if delegation is not None and type(delegation) is not DelegationInput:
            raise TypeError("delegation must be a DelegationInput or None")
        if approval is not None and type(approval) is not ApprovalInput:
            raise TypeError("approval must be an ApprovalInput or None")
        if resources is not None and (
            type(resources) is not ResourceInput
            or resources.reason not in (RATE_LIMIT_EXCEEDED, BUDGET_EXCEEDED)
        ):
            raise TypeError("resources must be a ResourceInput or None")
        decision, reason, rule_id = self._decide(
            context, tool_spec, action, ordered, flow, delegation, rules
        )
        if (
            decision is Decision.REQUIRE_APPROVAL
            and approval is not None
            and approval.reason == reason
        ):
            decision, reason = Decision.ALLOW, APPROVED
        if resources is not None and decision is Decision.ALLOW:
            # Row 5 after the other rows: only a call that would otherwise run
            # can be refused for resources (the reservation is made then).
            decision, reason, rule_id = Decision.DENY, resources.reason, None
        return (
            SecurityDecision(
                request_id=action.request_id,
                decision=decision,
                reason=reason,
                policy_version=self._policy.version,
                finding_codes=tuple(f.code for f in ordered),
                action=action,
            ),
            rule_id,
        )

    def _decide(
        self,
        context: SecurityContext,
        tool_spec: ToolSpec,
        action: AuthorizedAction,
        ordered: tuple[SecurityFinding, ...],
        flow: FlowInput | None = None,
        delegation: DelegationInput | None = None,
        rules: RuleInput | None = None,
    ) -> tuple[Decision, str, str | None]:
        """Apply rows 1-7 in order; the first matching row wins."""
        if not context.authorized:
            return Decision.DENY, UNAUTHORIZED_AGENT, None
        envelope = context.envelope
        grant = None if envelope is None else envelope.grant_for(tool_spec.name)
        if grant is None:
            return Decision.DENY, UNAUTHORIZED_TOOL, None
        if tool_spec.path_args:
            arguments = action.arguments
            for name in tool_spec.path_args:
                if not is_contained(arguments[name], grant.allowed_path_prefixes):
                    return Decision.DENY, RESTRICTED_PATH, None
        if delegation is not None and not delegation.effect_permitted:
            return Decision.DENY, CAPABILITY_EXCEEDED, None
        # Sorted by severity, then code: the first finding decides row 4.
        if ordered and ordered[0].severity >= self._policy.deny_at_severity:
            return Decision.DENY, ordered[0].code, None
        if rules is not None:
            for rule in self._deny_rules:  # row 4b (M-9)
                if rule.matches(tool_spec, rules):
                    return Decision.DENY, POLICY_RULE, rule.id
        if flow is not None and flow.effect in ("external", "unknown"):
            if not flow.valid:
                return Decision.REQUIRE_APPROVAL, SESSION_CONTEXT_INVALID, None
            if "sensitive" in flow.labels:
                return Decision.REQUIRE_APPROVAL, SENSITIVE_CONTEXT, None
            if "untrusted" in flow.labels or (
                flow.mode == "strict" and "unknown" in flow.labels
            ):
                return Decision.REQUIRE_APPROVAL, UNTRUSTED_CONTEXT, None
        if tool_spec.destructive and self._policy.require_approval_for_destructive:
            return Decision.REQUIRE_APPROVAL, DESTRUCTIVE_TOOL, None
        if rules is not None:
            for rule in self._approval_rules:  # row 6b (M-9)
                if rule.matches(tool_spec, rules):
                    return Decision.REQUIRE_APPROVAL, POLICY_RULE, rule.id
        return Decision.ALLOW, ALLOWED, None
