"""M-9: declarative policy rules, the loader, the digest and the linter."""

from __future__ import annotations

import itertools
import json
from datetime import UTC, datetime

import pytest
from pydantic import BaseModel, ConfigDict

from sentinel.action import AuthorizedAction
from sentinel.approval import ApprovalInput
from sentinel.exceptions import ConfigurationError
from sentinel.flow import FlowInput
from sentinel.models import (
    APPROVED,
    DESTRUCTIVE_TOOL,
    POLICY_RULE,
    SENSITIVE_CONTEXT,
    UNAUTHORIZED_AGENT,
    UNAUTHORIZED_TOOL,
    CapabilityEnvelope,
    Decision,
    SecurityContext,
    SecurityFinding,
    SecurityRequest,
    Severity,
    ToolGrant,
    ToolSpec,
)
from sentinel.policy import (
    MAX_POLICY_BYTES,
    MAX_RULES,
    POLICY_FORMAT,
    PolicyEngine,
    PolicyIssue,
    PolicyRule,
    RuleInput,
    SecurityPolicy,
)

DENY, ALLOW, APPROVE = Decision.DENY, Decision.ALLOW, Decision.REQUIRE_APPROVAL
NOW = datetime(2026, 11, 19, tzinfo=UTC)


class Q(BaseModel):
    model_config = ConfigDict(extra="forbid")
    q: str


SPECS = {
    "search": ToolSpec(name="search", arg_schema=Q, destructive=False),
    "pay": ToolSpec(name="pay", arg_schema=Q, destructive=True),
    "post": ToolSpec(name="post", arg_schema=Q, destructive=False),
}


def call(
    tool="search",
    *,
    policy=None,
    agent="a",
    authorized=True,
    granted=True,
    findings=(),
    effect="none",
    principals=None,
    flow=None,
    approval=None,
    rules="auto",
):
    action = AuthorizedAction(
        request_id="r", agent_id=agent, tool=tool, arguments={"q": "x"}
    )
    request = SecurityRequest(
        request_id="r",
        received_at=NOW,
        agent_id=agent,
        session_id="s",
        tool=tool,
        arguments=action.arguments,
    )
    grants = tuple(ToolGrant(tool=t) for t in SPECS) if granted else ()
    context = SecurityContext(
        agent_id=agent,
        authorized=authorized,
        envelope=CapabilityEnvelope(agent_id=agent, grants=grants)
        if authorized
        else None,
    )
    if rules == "auto":
        rules = RuleInput(effect=effect, principals=principals or (agent,))
    engine = PolicyEngine(policy or SecurityPolicy(version="v"))
    decision, rule_id = engine.evaluate_explained(
        request,
        context,
        findings,
        SPECS[tool],
        action=action,
        flow=flow,
        approval=approval,
        rules=rules,
    )
    return decision.decision, decision.reason, rule_id


def rules(*items, **settings):
    return SecurityPolicy(
        version="v", rules=tuple(PolicyRule(**i) for i in items), **settings
    )


NO_PAY = {"id": "no-pay", "effect": "deny", "tools": ("pay",)}
ASK_POST = {"id": "ask-post", "effect": "require_approval", "tools": ("post",)}


# ------------------------------------------------- v1 rows are preserved


@pytest.mark.parametrize(
    ("tool", "authorized", "granted", "high", "effect"),
    list(
        itertools.product(
            SPECS, (True, False), (True, False), (True, False), ("none", "external")
        )
    ),
)
def test_no_rules_and_non_matching_rules_give_the_v1_decision(
    tool, authorized, granted, high, effect
):
    findings = (SecurityFinding(code="X", severity=Severity.HIGH, evidence="m"),)
    kw = dict(
        tool=tool,
        authorized=authorized,
        granted=granted,
        findings=findings if high else (),
        effect=effect,
    )
    v1 = call(**kw, rules=None)
    unmatched = rules({"id": "other", "effect": "deny", "tools": ("elsewhere",)})
    assert call(**kw, policy=unmatched) == v1
    assert call(**kw) == v1  # an empty rule set with a RuleInput
    assert v1[2] is None


# ---------------------------------------------------------- rows 4b, 5c


def test_a_deny_rule_denies_and_names_itself():
    assert call("pay", policy=rules(NO_PAY)) == (DENY, POLICY_RULE, "no-pay")


def test_an_approval_rule_requires_approval_and_an_approval_satisfies_it():
    policy = rules(ASK_POST)
    assert call("post", policy=policy) == (APPROVE, POLICY_RULE, "ask-post")
    approved = call("post", policy=policy, approval=ApprovalInput(reason=POLICY_RULE))
    assert approved[:2] == (ALLOW, APPROVED)
    other = call("post", policy=policy, approval=ApprovalInput(reason=DESTRUCTIVE_TOOL))
    assert other[:2] == (APPROVE, POLICY_RULE)


def test_rules_never_widen_rows_1_to_4():
    everything = rules({"id": "all", "effect": "require_approval", "tools": "*"})
    assert call(policy=everything, authorized=False)[:2] == (DENY, UNAUTHORIZED_AGENT)
    assert call(policy=everything, granted=False)[:2] == (DENY, UNAUTHORIZED_TOOL)
    high = (SecurityFinding(code="PI", severity=Severity.HIGH, evidence="m"),)
    assert call(policy=everything, findings=high)[:2] == (DENY, "PI")


def test_deny_rules_come_before_the_approval_rows():
    policy = rules(NO_PAY)
    assert call("pay", policy=policy)[:2] == (DENY, POLICY_RULE)  # not DESTRUCTIVE
    flow = FlowInput(
        effect="external", labels=frozenset({"sensitive"}), valid=True, mode="enforce"
    )
    assert call("pay", policy=policy, flow=flow, effect="external")[:2] == (
        DENY,
        POLICY_RULE,
    )


def test_information_flow_comes_before_approval_rules():
    flow = FlowInput(
        effect="external", labels=frozenset({"sensitive"}), valid=True, mode="enforce"
    )
    assert call("post", policy=rules(ASK_POST), flow=flow, effect="external") == (
        APPROVE,
        SENSITIVE_CONTEXT,
        None,
    )


def test_approval_rules_never_replace_the_destructive_reason():
    # Row 6b comes after row 6: the v1 reason (and so the approvers allowed
    # to decide it) is kept; a rule only adds approval where v1 allows.
    ask = {"id": "ask-pay", "effect": "require_approval", "tools": ("pay",)}
    assert call("pay", policy=rules(ask)) == (APPROVE, DESTRUCTIVE_TOOL, None)
    assert call("pay")[:2] == (APPROVE, DESTRUCTIVE_TOOL)
    relaxed = rules(ask, require_approval_for_destructive=False)
    assert call("pay", policy=relaxed) == (APPROVE, POLICY_RULE, "ask-pay")


def test_the_first_matching_rule_of_each_kind_decides():
    policy = rules(
        {"id": "first", "effect": "deny", "tools": "*"},
        {"id": "second", "effect": "deny", "tools": ("search",)},
    )
    assert call(policy=policy)[2] == "first"


# ----------------------------------------------------------- matching


@pytest.mark.parametrize(
    ("rule", "kw", "matches"),
    [
        ({"agents": ("a",)}, {}, True),
        ({"agents": ("b",)}, {}, False),
        ({"agents": ("root",)}, {"principals": ("a", "root")}, True),  # delegated
        ({"effects": ("external",)}, {"effect": "external"}, True),
        ({"effects": ("external",)}, {"effect": "unknown"}, True),  # conservative
        ({"effects": ("external",)}, {"effect": "internal"}, False),
        ({"effects": ("unknown",)}, {"effect": "external"}, False),
        ({"destructive": True}, {}, False),
        ({"destructive": False}, {}, True),
    ],
)
def test_every_condition_must_hold(rule, kw, matches):
    policy = rules({"id": "r", "effect": "deny", "tools": ("search",), **rule})
    assert (call(policy=policy, **kw)[0] is DENY) is matches


def test_a_policy_with_rules_refuses_to_decide_without_facts():
    with pytest.raises(ValueError, match="RuleInput"):
        call("pay", policy=rules(NO_PAY), rules=None)


@pytest.mark.parametrize(
    "bad",
    [
        "facts",
        RuleInput(effect="sideways", principals=("a",)),
        RuleInput(effect="none", principals=["a"]),  # type: ignore[arg-type]
        RuleInput(effect="none", principals=("someone-else",)),
    ],
)
def test_malformed_facts_are_refused(bad):
    with pytest.raises(TypeError):
        call(policy=rules(NO_PAY), rules=bad)


# ----------------------------------------------------- validation, loading


DOC = {
    "format": POLICY_FORMAT,
    "version": "2026-11-19.1",
    "deny_at_severity": "CRITICAL",
    "require_approval_for_destructive": True,
    "rules": [
        {"id": "no-pay", "effect": "deny", "tools": ["pay"], "agents": ["intern"]},
        {
            "id": "ask-ext",
            "effect": "require_approval",
            "tools": "*",
            "effects": ["external"],
        },
    ],
}


def test_a_document_loads_exactly():
    policy = SecurityPolicy.from_json(json.dumps(DOC))
    assert policy.deny_at_severity is Severity.CRITICAL
    assert [r.id for r in policy.rules] == ["no-pay", "ask-ext"]
    assert policy.rules[0].tools == ("pay",)
    assert SecurityPolicy.from_dict(DOC) == policy
    assert SecurityPolicy.from_json(json.dumps(DOC).encode()) == policy
    minimal = SecurityPolicy.from_dict({"format": POLICY_FORMAT, "version": "m"})
    assert minimal == SecurityPolicy(version="m")


def test_the_digest_identifies_the_whole_document():
    base = SecurityPolicy.from_dict(DOC)
    assert (
        base.digest.startswith("pol1:")
        and base.digest
        == (SecurityPolicy.from_dict(json.loads(json.dumps(DOC)))).digest
    )
    for change in (
        {"version": "other"},
        {"deny_at_severity": "HIGH"},
        {"require_approval_for_destructive": False},
        {"rules": DOC["rules"][:1]},
        {"rules": [DOC["rules"][1], DOC["rules"][0]]},  # order decides
    ):
        assert SecurityPolicy.from_dict({**DOC, **change}).digest != base.digest


CANARY = "cnry-policy-secret"


@pytest.mark.parametrize(
    "text",
    [
        "x" * (MAX_POLICY_BYTES + 1),
        '{"format": "sentinel.policy/1", "version": "a", "version": "b"}',
        '{"format": "sentinel.policy/1", "version": "v", "x": NaN}',
        "[" * 100_000,
        '{"format": "sentinel.policy/1", "version": ' + "9" * 5000 + "}",
        b"\xff\xfe",
        "not json " + CANARY,
        json.dumps({**DOC, "format": "sentinel.policy/2"}),
        json.dumps({**DOC, "grants": [CANARY]}),
        json.dumps({**DOC, "deny_at_severity": "SEVERE"}),
        json.dumps({**DOC, "deny_at_severity": 3}),
        json.dumps({**DOC, "rules": {"id": "r"}}),
        json.dumps({**DOC, "rules": [CANARY]}),
        json.dumps({**DOC, "rules": [{**DOC["rules"][0], "effect": "allow"}]}),
        json.dumps({**DOC, "rules": [{**DOC["rules"][0], "tools": []}]}),
        json.dumps({**DOC, "rules": [{**DOC["rules"][0], "tools": ["p", "p"]}]}),
        json.dumps({**DOC, "rules": [{**DOC["rules"][0], "tools": ["bad name"]}]}),
        json.dumps({**DOC, "rules": [{**DOC["rules"][0], "id": "-" + CANARY}]}),
        json.dumps({**DOC, "rules": [{**DOC["rules"][0], "effects": ["sideways"]}]}),
        json.dumps({**DOC, "rules": [{**DOC["rules"][0], "destructive": "yes"}]}),
        json.dumps({**DOC, "rules": [{**DOC["rules"][0], CANARY: 1}]}),
        json.dumps({**DOC, "rules": [DOC["rules"][0], DOC["rules"][0]]}),
        json.dumps(
            {
                **DOC,
                "rules": [
                    {"id": f"r{i}", "effect": "deny", "tools": "*"}
                    for i in range(MAX_RULES + 1)
                ],
            }
        ),
        json.dumps([DOC]),
        json.dumps({**DOC, "version": ""}),
    ],
)
def test_hostile_documents_fail_closed_without_echoing(text):
    with pytest.raises(ConfigurationError) as info:
        SecurityPolicy.from_json(text)
    assert CANARY not in str(info.value) and CANARY not in repr(info.value)
    assert info.value.__suppress_context__ or info.value.__context__ is None


@pytest.mark.parametrize("bad", [None, 3, ["{}"], {"format": POLICY_FORMAT}])
def test_the_loaders_refuse_other_types(bad):
    with pytest.raises(ConfigurationError):
        if isinstance(bad, dict):
            SecurityPolicy.from_dict(bad)  # no version
        elif isinstance(bad, list):
            SecurityPolicy.from_dict(bad)  # type: ignore[arg-type]
        else:
            SecurityPolicy.from_json(bad)  # type: ignore[arg-type]


def test_rules_are_immutable_and_lists_are_accepted_in_code():
    policy = SecurityPolicy(
        version="v", rules=[{"id": "r", "effect": "deny", "tools": ["pay"]}]
    )
    assert policy.rules[0].tools == ("pay",)
    with pytest.raises(Exception):  # noqa: B017 - frozen model
        policy.rules[0].tools = "*"  # type: ignore[misc]


# -------------------------------------------------------------- linter


def test_lint_reports_conflicts_and_unknown_names():
    policy = SecurityPolicy(
        version="v",
        rules=[
            {"id": "deny-pay", "effect": "deny", "tools": ["pay"]},
            {"id": "ask-pay", "effect": "require_approval", "tools": ["pay"]},
            {"id": "deny-pay-a", "effect": "deny", "tools": ["pay"], "agents": ["a"]},
            {
                "id": "ask-destructive",
                "effect": "require_approval",
                "tools": "*",
                "destructive": True,
            },
            {"id": "ghost", "effect": "deny", "tools": ["nope"], "agents": ["zed"]},
            {"id": "everything", "effect": "deny", "tools": "*"},
        ],
    )
    issues = set(policy.lint(tools={"pay", "post"}, agents={"a"}))
    assert issues == {
        PolicyIssue("shadowed_by_deny", "ask-pay", "deny-pay"),
        PolicyIssue("redundant", "deny-pay-a", "deny-pay"),
        PolicyIssue("already_required", "ask-destructive"),
        PolicyIssue("shadowed_by_deny", "ask-destructive", "everything"),
        PolicyIssue("unknown_tool", "ghost", "nope"),
        PolicyIssue("unknown_agent", "ghost", "zed"),
        PolicyIssue("denies_everything", "everything"),
    }


def test_lint_respects_effects_and_destructive_in_coverage():
    external = PolicyRule(id="x", effect="deny", tools="*", effects=("external",))
    unknown = PolicyRule(id="u", effect="deny", tools="*", effects=("unknown",))
    assert external.covers(unknown) and not unknown.covers(external)
    only_d = PolicyRule(id="d", effect="deny", tools="*", destructive=True)
    any_d = PolicyRule(id="n", effect="deny", tools="*")
    assert any_d.covers(only_d) and not only_d.covers(any_d)
    assert SecurityPolicy(version="v").lint() == ()


def test_an_oversized_but_valid_document_is_refused():
    text = json.dumps(DOC)
    padded = text[:-1] + " " * (MAX_POLICY_BYTES - len(text) + 1) + "}"
    assert json.loads(padded) == DOC  # valid JSON, only too large
    with pytest.raises(ConfigurationError):
        SecurityPolicy.from_json(padded)
    SecurityPolicy.from_json(text[:-1] + " " * 100 + "}")  # within the bound


@pytest.mark.parametrize("constant", ["NaN", "Infinity", "-Infinity"])
def test_non_finite_numbers_are_refused_while_parsing(constant, monkeypatch):
    def never(*args, **kwargs):
        raise AssertionError("a non-finite number reached interpretation")

    monkeypatch.setattr(SecurityPolicy, "from_dict", classmethod(never))
    with pytest.raises(ConfigurationError):
        SecurityPolicy.from_json(
            '{"format": "sentinel.policy/1", "version": ' + constant + "}"
        )


def test_rule_for_names_the_rule_evaluate_chose():
    policy = rules(
        {"id": "d1", "effect": "deny", "tools": ("pay",)},
        {"id": "d2", "effect": "deny", "tools": "*"},
        {"id": "a1", "effect": "require_approval", "tools": ("post",)},
    )
    engine = PolicyEngine(policy)
    for tool, expected in (("pay", "d1"), ("search", "d2")):
        assert call(tool, policy=policy)[2] == expected
    facts = RuleInput(effect="none", principals=("a",))
    action = AuthorizedAction(
        request_id="r", agent_id="a", tool="post", arguments={"q": "x"}
    )
    request = SecurityRequest(
        request_id="r",
        received_at=NOW,
        agent_id="a",
        session_id="s",
        tool="post",
        arguments={"q": "x"},
    )
    context = SecurityContext(
        agent_id="a",
        authorized=True,
        envelope=CapabilityEnvelope(
            agent_id="a", grants=tuple(ToolGrant(tool=t) for t in SPECS)
        ),
    )
    decision = engine.evaluate(
        request, context, (), SPECS["post"], action=action, rules=facts
    )
    assert engine.rule_for(decision, SPECS["post"], facts) == "d2"  # deny first
    plain = PolicyEngine(SecurityPolicy(version="v")).evaluate(
        request, context, (), SPECS["post"], action=action
    )
    assert engine.rule_for(plain, SPECS["post"], facts) is None
    assert engine.rule_for(decision, SPECS["post"], None) is None
    ask = rules({"id": "a1", "effect": "require_approval", "tools": ("post",)})
    asked = PolicyEngine(ask).evaluate(
        request, context, (), SPECS["post"], action=action, rules=facts
    )
    assert PolicyEngine(ask).rule_for(asked, SPECS["post"], facts) == "a1"
    # A POLICY_RULE decision no rule matches (impossible from evaluate): None.
    other = RuleInput(effect="none", principals=("a", "z"))
    assert (
        PolicyEngine(rules({"id": "z", "effect": "deny", "tools": ("pay",)})).rule_for(
            decision, SPECS["post"], other
        )
        is None
    )
