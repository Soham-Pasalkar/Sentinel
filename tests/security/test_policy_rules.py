"""M-9: deployment rules and shadow mode through the full pipeline.

Each test counts what reached the tool and reads the audit, not only the
result Sentinel returned.
"""

from __future__ import annotations

import json
import threading

import pytest
from pydantic import BaseModel, ConfigDict, SecretStr

from sentinel import ApprovalError, Approver, SentinelClient, SentinelConfig
from sentinel.exceptions import ConfigurationError
from sentinel.models import POLICY_RULE, Decision, Execution, ToolGrant
from sentinel.policy import SecurityPolicy

TOKEN = "tok"  # noqa: S105 - test credential
KEY = SecretStr("p" * 40)


class Args(BaseModel):
    model_config = ConfigDict(extra="forbid")
    to: str


def recipient_effect(arguments):
    return "internal" if str(arguments.get("to", "")).endswith("@corp") else "external"


class Env:
    def __init__(self, tmp_path, policy, **config):
        self.hits: list[tuple[str, str]] = []
        self.client = SentinelClient(
            policy,
            SentinelConfig(audit_db_path=str(tmp_path / "audit.db"), **config),
        )
        for name, destructive, effect in (
            ("pay", True, "external"),
            ("post", False, "external"),
            ("lookup", False, "none"),
            ("mail", False, recipient_effect),
        ):
            self.client.register_tool(
                name,
                arg_schema=Args,
                destructive=destructive,
                sync_fn=self._fn(name),
                effect=effect,
                output_trust="trusted",
            )
        tools = [ToolGrant(tool=t) for t in ("pay", "post", "lookup", "mail")]
        for agent, grants in (("lead", tools), ("intern", tools), ("child", [])):
            self.client.register_agent(
                agent, credential=SecretStr(TOKEN), grants=grants
            )
        self.n = 0

    def _fn(self, name):
        def run(to):
            self.hits.append((name, to))
            return "done"

        return run

    def call(self, tool="post", agent="lead", to="x", session="s", **kw):
        self.n += 1
        return self.client.evaluate_request(
            {
                "agent_id": agent,
                "session_id": session,
                "tool": tool,
                "arguments": {"to": to},
                "auth_token": TOKEN,
                "tool_call_id": f"c{self.n}",
            },
            **kw,
        )

    def decision_detail(self, r):
        [row] = [
            e
            for e in self.client._pipeline.audit.store.read()
            if e.request_id == r.request_id and e.event_type == "DECISION"
        ]
        return json.loads(row.detail)


def policy(*rules, **kw):
    return SecurityPolicy(version="m9", rules=list(rules), **kw)


@pytest.fixture
def make(tmp_path):
    envs = []

    def build(p, **config):
        directory = tmp_path / str(len(envs))
        directory.mkdir()
        env = Env(directory, p, **config)
        envs.append(env)
        return env

    yield build
    for env in envs:
        env.client.close()


def test_a_deny_rule_stops_the_call_and_is_audited(make):
    env = make(
        policy(
            {
                "id": "intern-no-post",
                "effect": "deny",
                "tools": ["post"],
                "agents": ["intern"],
            }
        )
    )
    r = env.call(agent="intern")
    assert (r.decision, r.reason, r.execution) == (
        Decision.DENY,
        POLICY_RULE,
        Execution.NOT_STARTED,
    )
    assert env.decision_detail(r)["policy_rule"] == "intern-no-post"
    assert env.call(agent="lead").decision is Decision.ALLOW
    assert env.hits == [("post", "x")]
    usage = env.client._pipeline.resources.usage(("intern", "s"))
    assert usage is None or usage["session_calls"] == 0  # a denial costs nothing


def test_a_restricted_agent_cannot_launder_through_a_child(make, tmp_path):
    env = make(
        policy(
            {
                "id": "intern-no-pay",
                "effect": "deny",
                "tools": ["post"],
                "agents": ["intern"],
            }
        )
    )
    token = env.client.delegate(
        "intern",
        child_agent_id="child",
        session_id="s",
        tools={"post"},
        issuer_auth_token=TOKEN,
    )
    r = env.call(agent="child", delegation=token)
    assert (r.decision, r.reason) == (Decision.DENY, POLICY_RULE)
    lead_token = env.client.delegate(
        "lead",
        child_agent_id="child",
        session_id="s2",
        tools={"post"},
        issuer_auth_token=TOKEN,
    )
    assert env.call(agent="child", session="s2", delegation=lead_token).decision is (
        Decision.ALLOW
    )
    assert env.hits == [("post", "x")]


@pytest.mark.parametrize("flow_mode", ["off", "enforce"])
def test_effects_are_resolved_per_call_with_or_without_information_flow(
    make, flow_mode
):
    env = make(
        policy(
            {"id": "no-egress", "effect": "deny", "tools": "*", "effects": ["external"]}
        ),
        information_flow=flow_mode,
    )
    assert env.call("mail", to="ann@corp").decision is Decision.ALLOW
    assert env.call("mail", to="eve@evil").reason == POLICY_RULE
    assert env.call("lookup").decision is Decision.ALLOW
    assert env.hits == [("mail", "ann@corp"), ("lookup", "x")]


def test_an_approval_rule_opens_a_ticket_that_runs_once(make):
    env = make(
        policy({"id": "ask-post", "effect": "require_approval", "tools": ["post"]})
    )
    env.client.register_approver("ops", secret=KEY)
    r = env.call()
    assert (r.decision, r.reason) == (Decision.REQUIRE_APPROVAL, POLICY_RULE)
    [request] = env.client.pending_approvals()
    assert request.reason == POLICY_RULE
    env.client.submit_approval(Approver("ops", KEY).approve(request))
    done = env.client.redeem_approval(request.ticket_id)
    assert done.decision is Decision.ALLOW and env.hits == [("post", "x")]


def test_the_approval_binding_covers_the_rules(make):
    def binding(p):
        env = make(p)
        env.client.register_approver("ops", secret=KEY)
        env.call("pay")
        [request] = env.client.pending_approvals()
        return request.binding

    unrelated = {"id": "other", "effect": "deny", "tools": ["lookup"]}
    plain = binding(policy())
    assert binding(policy()) == plain  # deterministic
    with_rule = binding(policy(unrelated))
    assert with_rule != plain
    assert binding(policy({**unrelated, "agents": ["intern"]})) != with_rule


# ----------------------------------------------------------- shadow mode


def test_shadow_mode_records_but_never_enforces(make):
    env = make(policy())
    env.client.set_shadow_policy(
        SecurityPolicy(
            version="candidate",
            rules=[{"id": "no-post", "effect": "deny", "tools": ["post"]}],
        )
    )
    r = env.call()
    assert r.decision is Decision.ALLOW and env.hits == [("post", "x")]
    assert env.decision_detail(r)["shadow"] == {
        "version": "candidate",
        "decision": "deny",
        "reason": POLICY_RULE,
        "policy_rule": "no-post",
        "agrees": False,
    }
    same = env.call("lookup")
    assert env.decision_detail(same)["shadow"]["agrees"] is True
    env.client.set_shadow_policy(None)
    assert "shadow" not in env.decision_detail(env.call("lookup"))


def test_a_shadow_that_tightens_cannot_loosen_the_enforced_policy(make):
    env = make(policy({"id": "no-post", "effect": "deny", "tools": ["post"]}))
    env.client.set_shadow_policy(SecurityPolicy(version="looser"))
    r = env.call()
    assert r.reason == POLICY_RULE and env.hits == []
    assert env.decision_detail(r)["shadow"]["decision"] == "allow"


def test_a_failing_shadow_is_recorded_and_harmless(make, monkeypatch):
    env = make(policy())
    env.client.set_shadow_policy(SecurityPolicy(version="broken"))
    shadow = env.client._pipeline._shadow

    def boom(*a, **k):
        raise RuntimeError("candidate bug")

    monkeypatch.setattr(shadow, "evaluate_explained", boom)
    r = env.call()
    assert r.decision is Decision.ALLOW and env.hits == [("post", "x")]
    assert env.decision_detail(r)["shadow"] == {"version": "broken", "error": True}


def test_shadow_policy_must_be_a_policy(make):
    env = make(policy())
    with pytest.raises(ConfigurationError):
        env.client.set_shadow_policy({"version": "x"})  # type: ignore[arg-type]


def test_swapping_the_shadow_under_load_never_changes_enforcement(make):
    env = make(policy(), max_concurrent_per_session=64, max_concurrent_per_agent=64)
    deny_all = SecurityPolicy(
        version="deny", rules=[{"id": "all", "effect": "deny", "tools": "*"}]
    )
    stop = threading.Event()

    def swap():
        while not stop.is_set():
            env.client.set_shadow_policy(deny_all)
            env.client.set_shadow_policy(None)

    results = []
    lock = threading.Lock()

    def caller(i):
        for j in range(20):
            r = env.call("lookup", to=f"{i}-{j}", session=f"s{i}")
            with lock:
                results.append(r)

    swapper = threading.Thread(target=swap)
    swapper.start()
    threads = [threading.Thread(target=caller, args=(i,)) for i in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    stop.set()
    swapper.join()
    assert len(results) == 160 and all(r.decision is Decision.ALLOW for r in results)
    assert len(env.hits) == 160


def test_policies_load_from_documents(make, tmp_path):
    doc = {
        "format": "sentinel.policy/1",
        "version": "file-1",
        "rules": [{"id": "no-pay", "effect": "deny", "tools": ["pay"]}],
    }
    env = make(SecurityPolicy.from_json(json.dumps(doc)))
    assert env.call("pay").reason == POLICY_RULE and env.hits == []


def test_rules_reach_the_resource_reevaluation(make):
    # A budget refusal re-evaluates the policy; with rules it must still be
    # BUDGET_EXCEEDED, never an internal error.
    env = make(
        policy({"id": "other", "effect": "deny", "tools": ["pay"]}),
        max_calls_per_session=1,
    )
    assert env.call("lookup").decision is Decision.ALLOW
    r = env.call("lookup")
    assert (r.decision, r.reason) == (Decision.DENY, "BUDGET_EXCEEDED")


def test_rules_reach_an_approved_call_refused_for_resources(make):
    env = make(
        policy({"id": "ask-post", "effect": "require_approval", "tools": ["post"]}),
        max_calls_per_session=1,
    )
    env.client.register_approver("ops", secret=KEY)
    env.call("post")
    [request] = env.client.pending_approvals()
    env.client.submit_approval(Approver("ops", KEY).approve(request))
    env.call("lookup")  # spends the budget
    r = env.client.redeem_approval(request.ticket_id)
    assert (r.decision, r.reason) == (Decision.DENY, "BUDGET_EXCEEDED")
    assert env.hits == [("lookup", "x")]


def test_an_approval_rule_cannot_change_who_may_approve_a_destructive_call(make):
    # Regression (M-9 verification): with the rule evaluated before row 6, a
    # destructive call's reason became POLICY_RULE, so an approver scoped to
    # POLICY_RULE only could authorise it, which v1 refuses.
    env = make(
        policy({"id": "ask-pay", "effect": "require_approval", "tools": ["pay"]})
    )
    env.client.register_approver("finance", secret=KEY, reasons={"POLICY_RULE"})
    r = env.call("pay")
    assert r.reason == "DESTRUCTIVE_TOOL"
    [request] = env.client.pending_approvals()
    with pytest.raises(ApprovalError):
        env.client.submit_approval(Approver("finance", KEY).approve(request))
    assert env.hits == []
