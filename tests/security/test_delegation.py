"""M-7 delegation through the pipeline (required cases 1-25, 27).

Every test counts what the world saw (tool hits per sink) and checks the
audit. The children are registered with broad grants of their own, to show
that those grants never apply to delegated calls.
"""

from __future__ import annotations

import asyncio
import json
import threading
from collections import Counter
from dataclasses import replace
from typing import Any

import pytest
from pydantic import BaseModel, ConfigDict, SecretStr

from sentinel import Approver, DelegationError, DelegationToken, SentinelConfig
from sentinel.delegation import DelegationStore
from sentinel.exceptions import AuditUnavailableError
from sentinel.models import (
    BUDGET_EXCEEDED,
    CAPABILITY_EXCEEDED,
    DESTRUCTIVE_TOOL,
    INVALID_DELEGATION,
    SENSITIVE_CONTEXT,
    TOOL_FAILED,
    UNAUTHORIZED_AGENT,
    UNAUTHORIZED_TOOL,
    Decision,
    Execution,
    ToolGrant,
)
from sentinel.output import OutputMediator
from sentinel.pipeline import build_pipeline
from sentinel.policy import SecurityPolicy
from sentinel.registry import ToolRegistry

TOKENS = {a: f"tok-{a}" for a in ("boss", "kid1", "kid2", "kid3", "other")}
KEY = SecretStr("d" * 40)
SECRET = "cnry-delegation-5a2"  # noqa: S105 - a canary, not a credential


class Args(BaseModel):
    model_config = ConfigDict(extra="forbid")
    key: str


class Clock:
    def __init__(self):
        self.now = 10_000.0

    def __call__(self):
        return self.now


class Env:
    def __init__(self, tmp_path, **config):
        self.hits: Counter[str] = Counter()
        self.lock = threading.Lock()
        self.gate: asyncio.Event | None = None
        self.entered: asyncio.Event | None = None
        self.registry = ToolRegistry()
        self.pipeline = build_pipeline(
            SentinelConfig(audit_db_path=str(tmp_path / "audit.db"), **config),
            registry=self.registry,
            policy=SecurityPolicy(version="m7"),
            output_filter=OutputMediator(),
        )

        def hit(name, result=None):
            def fn(key):
                with self.lock:
                    self.hits[name] += 1
                if key == "boom":
                    raise RuntimeError(f"failure {SECRET}")
                return result if result is not None else f"{name}:{key}"

            return fn

        async def aread(key):
            with self.lock:
                self.hits["aread"] += 1
            if self.gate is not None:
                self.entered.set()
                await self.gate.wait()
            return "a"

        tools: dict[str, dict[str, Any]] = {
            "read": dict(
                effect="none", sensitive_output=True, sync_fn=hit("read", SECRET)
            ),
            "note": dict(effect="none", sync_fn=hit("note")),
            "send": dict(effect="external", sync_fn=hit("send")),
            "send_alias": dict(effect="external", sync_fn=hit("send")),
            "legacy": dict(output_trust=None, sync_fn=hit("legacy")),
            "drop": dict(effect="none", destructive=True, sync_fn=hit("drop")),
            "admin": dict(effect="none", sync_fn=hit("admin")),
            "aread": dict(effect="none", async_fn=aread),
        }
        for name, spec in tools.items():
            self.registry.register(
                name,
                arg_schema=Args,
                destructive=spec.pop("destructive", False),
                output_trust=spec.pop("output_trust", "trusted"),
                **spec,
            )
        everything_but_admin = [t for t in tools if t != "admin"]
        self.pipeline.identity.register_agent(
            "boss",
            credential=SecretStr(TOKENS["boss"]),
            grants=[ToolGrant(tool=t) for t in everything_but_admin],
        )
        for kid in ("kid1", "kid2", "kid3", "other"):
            self.pipeline.identity.register_agent(
                kid,
                credential=SecretStr(TOKENS[kid]),
                grants=[ToolGrant(tool=t) for t in tools],  # incl. admin: ignored
            )
        self.n = 0

    def delegate(self, child="kid1", issuer="boss", parent=None, session="s1", **kw):
        kw.setdefault("tools", {"read", "note", "send", "legacy", "drop", "aread"})
        return self.pipeline.delegate(
            issuer,
            child=child,
            session_id=session,
            parent=parent,
            issuer_auth_token=SecretStr(TOKENS[issuer]),
            **kw,
        )

    def raw(self, tool, key="k", *, agent="kid1", session="s1", call_id=None):
        self.n += 1
        return {
            "agent_id": agent,
            "session_id": session,
            "tool": tool,
            "arguments": {"key": key},
            "auth_token": TOKENS[agent],
            "tool_call_id": call_id or f"c{self.n}-{threading.get_ident()}",
        }

    def run(self, tool, key="k", *, token=None, **kw):
        return self.pipeline.evaluate(self.raw(tool, key, **kw), _delegation=token)

    def events(self, request_id=None, kind=None):
        return [
            (r.event_type, r.reason, json.loads(r.detail) if r.detail else None)
            for r in self.pipeline.audit.store.read()
            if (request_id is None or r.request_id == request_id)
            and (kind is None or r.event_type == kind)
        ]

    def decision_detail(self, r):
        [(_, _, detail)] = self.events(r.request_id, "DECISION")
        return detail


@pytest.fixture
def env(tmp_path):
    e = Env(tmp_path)
    yield e
    e.pipeline.close()


def denied(r, reason):
    assert (r.decision, r.reason, r.execution) == (
        Decision.DENY,
        reason,
        Execution.NOT_STARTED,
    )


# 27 ------------------------------------------------------------------------


def test_ordinary_calls_are_unaffected(env):
    assert env.run("note", agent="boss").output == "note:k"
    assert env.run("admin", agent="kid1").output == "admin:k"  # its own grants
    assert env.hits == Counter({"note": 1, "admin": 1})


def test_a_delegated_call_runs_and_is_audited(env):
    token = env.delegate(tools={"note"})
    r = env.run("note", token=token)
    assert r.output == "note:k" and env.hits["note"] == 1
    detail = env.decision_detail(r)["delegation"]
    assert (
        detail["state"] == "valid" and detail["root"] == "boss" and detail["depth"] == 1
    )
    kinds = [e[0] for e in env.events(token.capability_id)]
    assert kinds == ["DELEGATION_CREATED"]


# 1, 2, 20, 21 --------------------------------------------------------------


def test_a_child_never_gets_tools_its_parent_lacks(env):
    with pytest.raises(DelegationError, match="tools_exceed_parent"):
        env.delegate(tools={"admin"})
    token = env.delegate(tools={"note"})
    denied(env.run("admin", token=token), UNAUTHORIZED_TOOL)  # own grant ignored
    denied(env.run("send_alias", token=token), UNAUTHORIZED_TOOL)  # alias not delegated
    assert env.hits["admin"] == env.hits["send"] == 0


def test_effects_are_attenuated_and_undeclared_counts_as_external(env):
    token = env.delegate(effects={"none", "internal"})
    denied(env.run("send", token=token), CAPABILITY_EXCEEDED)
    denied(env.run("legacy", token=token), CAPABILITY_EXCEEDED)
    assert env.run("note", token=token).decision is Decision.ALLOW
    with pytest.raises(DelegationError, match="effects_exceed_parent"):
        env.delegate(
            "kid2", issuer="kid1", parent=token, tools={"send"}, effects={"external"}
        )
    assert env.hits["send"] == env.hits["legacy"] == 0


# 3, 4, 5, 6, 23 ------------------------------------------------------------


@pytest.mark.parametrize(
    ("kw", "cause"),
    [
        ({"max_calls": 11}, "budget_exceeds_parent"),
        ({"ttl_seconds": 120}, "expiry_exceeds_parent"),
        ({"max_depth": 3}, "depth_exceeded"),
        ({"tools": {"send", "admin"}}, "tools_exceed_parent"),
    ],
)
def test_nested_delegation_only_narrows(env, kw, cause):
    parent = env.delegate(max_calls=10, ttl_seconds=60, max_depth=2)
    with pytest.raises(DelegationError, match=cause):
        env.delegate("kid2", issuer="kid1", parent=parent, **{"tools": {"note"}, **kw})


def test_cycles_depth_and_borrowed_tokens_are_refused(env):
    one = env.delegate(max_depth=2)
    two = env.delegate("kid2", issuer="kid1", parent=one)
    with pytest.raises(DelegationError, match="depth_exceeded"):
        env.delegate("kid3", issuer="kid2", parent=two)
    with pytest.raises(DelegationError, match="cycle"):
        env.delegate("boss", issuer="kid1", parent=one)
    with pytest.raises(DelegationError, match="wrong_holder"):
        env.delegate("kid3", issuer="kid2", parent=one)  # kid2 does not hold "one"
    with pytest.raises(DelegationError, match="issuer_unauthenticated"):
        env.pipeline.delegate(
            "boss",
            child="kid1",
            session_id="s1",
            tools={"note"},
            issuer_auth_token=SecretStr("wrong"),
        )


def test_a_child_budget_stops_at_its_limit(env):
    token = env.delegate(tools={"note"}, max_calls=3)
    results = [env.run("note", str(i), token=token) for i in range(5)]
    assert env.hits["note"] == 3
    denied(results[3], BUDGET_EXCEEDED)
    assert env.decision_detail(results[3])["resources"]["scope"] == "delegation"


# 7, 8, 9, 10, 11, 12, 13 ---------------------------------------------------


def _state(env, r):
    return env.decision_detail(r)["delegation"]["state"]


def test_forged_modified_transferred_or_misplaced_tokens(env):
    token = env.delegate(tools={"note"})
    cases = [
        (DelegationToken("dlg_forged", "kid1", "s1", "0" * 64), {}, "unknown"),
        (replace(token, mac="f" * 64), {}, "forged"),
        (replace(token, holder="kid2"), {"agent": "kid2"}, "forged"),
        (token, {"agent": "kid2"}, "wrong_holder"),
        (token, {"session": "s2"}, "wrong_session"),
    ]
    for presented, kw, state in cases:
        r = env.run("note", token=presented, **kw)
        denied(r, UNAUTHORIZED_AGENT)
        assert _state(env, r) == state
    assert env.hits["note"] == 0


def test_expired_and_revoked_capabilities(env):
    clock = Clock()
    env.pipeline._delegations = DelegationStore(clock=clock)
    one = env.delegate(tools={"note"}, ttl_seconds=10)
    two = env.delegate("kid2", issuer="kid1", parent=one, tools={"note"})
    clock.now += 11
    assert _state(env, env.run("note", token=one)) == "expired"
    fresh = env.delegate(tools={"note"})
    kid = env.delegate("kid2", issuer="kid1", parent=fresh, tools={"note"})
    assert env.pipeline.revoke_delegation(fresh) == 2  # with its child
    denied(env.run("note", token=kid, agent="kid2"), UNAUTHORIZED_AGENT)
    denied(env.run("note", token=two, agent="kid2"), UNAUTHORIZED_AGENT)
    assert env.hits["note"] == 0
    assert ("DELEGATION_REVOKED", "revoked", None) in env.events(kid.capability_id)


def test_revoking_everything_an_agent_issued(env):
    tokens = [env.delegate(k, tools={"note"}) for k in ("kid1", "kid2")]
    assert env.pipeline.revoke_delegations_issued_by("boss", block_new=True) == 2
    for t in tokens:
        denied(env.run("note", token=t, agent=t.holder), UNAUTHORIZED_AGENT)
    with pytest.raises(DelegationError, match="issuer_blocked"):
        env.delegate("kid3", tools={"note"})
    assert env.run("note", agent="boss").decision is Decision.ALLOW  # own grants kept


# 14 ------------------------------------------------------------------------


def test_revocation_between_decision_and_entry_refuses_the_run(env):
    token = env.delegate(tools={"note"})
    real_claim = env.pipeline._proxy.claim

    def claim_then_revoke(*args, **kwargs):
        run = real_claim(*args, **kwargs)
        env.pipeline.revoke_delegation(token)  # lands after the decision
        return run

    env.pipeline._proxy.claim = claim_then_revoke
    r = env.run("note", token=token)
    assert (r.decision, r.error_code, r.execution) == (
        None,
        INVALID_DELEGATION,
        Execution.NOT_STARTED,
    )
    assert env.hits["note"] == 0


def test_revocation_under_concurrency_stops_all_later_calls(env):
    token = env.delegate(tools={"note"})
    revoked = threading.Event()
    after = []
    lock = threading.Lock()

    def worker(i):
        if i == 0:
            env.pipeline.revoke_delegation(token)
            revoked.set()
            return
        revoked.wait(5)
        r = env.run("note", str(i), token=token)
        with lock:
            after.append(r)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(20)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert all(r.decision is Decision.DENY for r in after) and env.hits["note"] == 0


# 15 ------------------------------------------------------------------------


def test_a_stale_approval_cannot_bypass_revocation(env):
    env.pipeline.approvals.register_approver("ops", KEY)
    token = env.delegate(tools={"drop"})
    r = env.run("drop", "db", token=token)
    assert r.reason == DESTRUCTIVE_TOOL
    [request] = env.pipeline.pending_approvals()
    assert request.delegation_chain == ("boss", "kid1")
    assert "delegated by 'boss'" in request.summary
    env.pipeline.submit_approval(Approver("ops", KEY).approve(request))
    env.pipeline.revoke_delegation(token)
    denied(env.pipeline.redeem(request.ticket_id), UNAUTHORIZED_AGENT)
    assert env.hits["drop"] == 0


def test_approvals_are_not_shared_between_parent_and_children(env):
    env.pipeline.approvals.register_approver("ops", KEY)
    env.run("drop", "db", agent="boss")
    [request] = env.pipeline.pending_approvals()
    env.pipeline.submit_approval(Approver("ops", KEY).approve(request))
    token = env.delegate(tools={"drop"})
    assert env.run("drop", "db", token=token).reason == DESTRUCTIVE_TOOL
    assert env.hits["drop"] == 0
    assert env.run("drop", "db", agent="boss").reason == "APPROVED"
    assert env.hits["drop"] == 1


def test_an_approved_delegated_call_redeems_under_its_chain(env):
    env.pipeline.approvals.register_approver("ops", KEY)
    token = env.delegate(tools={"drop"})
    env.run("drop", "db", token=token)
    [request] = env.pipeline.pending_approvals()
    env.pipeline.submit_approval(Approver("ops", KEY).approve(request))
    assert env.pipeline.redeem(request.ticket_id).reason == "APPROVED"
    assert env.hits["drop"] == 1


# 16, 17 --------------------------------------------------------------------


def test_labels_flow_both_ways_and_cannot_be_cleared_by_a_child(env):
    token = env.delegate(tools={"read", "send"})
    assert env.run("read", token=token).output == SECRET  # the child reads
    r = env.run("send", "x", agent="boss")  # the parent is now gated
    assert r.reason == SENSITIVE_CONTEXT
    env.pipeline.end_session("kid1", "s1")  # the child's own session: unrelated
    assert env.run("send", "y", token=token).reason == SENSITIVE_CONTEXT
    assert env.hits["send"] == 0


def test_a_parent_label_reaches_its_children(env):
    env.run("read", agent="boss")
    token = env.delegate(tools={"send"})
    assert env.run("send", token=token).reason == SENSITIVE_CONTEXT
    assert env.hits["send"] == 0


# 18, 19 --------------------------------------------------------------------


def test_parent_and_children_share_the_session_budget(tmp_path):
    e = Env(tmp_path, max_calls_per_session=5)
    try:
        t1 = e.delegate(tools={"note"})
        t2 = e.delegate("kid2", tools={"note"})
        for _ in range(3):
            e.run("note", agent="boss")
        e.run("note", token=t1)
        e.run("note", token=t2, agent="kid2")
        denied(e.run("note", token=t1), BUDGET_EXCEEDED)
        denied(e.run("note", agent="boss"), BUDGET_EXCEEDED)
        assert e.hits["note"] == 5
    finally:
        e.pipeline.close()


def test_concurrent_children_cannot_exceed_a_shared_ancestor_budget(env):
    parent = env.delegate(tools={"note"}, max_calls=12, max_depth=2)
    kids = [
        env.delegate(k, issuer="kid1", parent=parent, tools={"note"})
        for k in ("kid2", "kid3", "other")
    ]
    barrier = threading.Barrier(30)

    def go(i):
        token = kids[i % 3]
        barrier.wait()
        env.run("note", str(i), token=token, agent=token.holder)

    threads = [threading.Thread(target=go, args=(i,)) for i in range(30)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert env.hits["note"] == 12
    assert env.pipeline.delegations.status(parent)["calls"] == 12


# 22 ------------------------------------------------------------------------


def test_ending_the_root_session_ends_its_delegations_and_tickets(env):
    env.pipeline.approvals.register_approver("ops", KEY)
    token = env.delegate(tools={"note", "drop"})
    env.run("drop", "db", agent="boss")
    env.pipeline.end_session("boss", "s1")
    denied(env.run("note", token=token), UNAUTHORIZED_AGENT)
    assert env.pipeline.pending_approvals() == ()
    assert ("DELEGATION_REVOKED", "session_ended", None) in env.events(
        token.capability_id
    )


# 24 ------------------------------------------------------------------------


def _fail(env, monkeypatch, event):
    store = env.pipeline.audit.store
    real = store.insert

    def insert(row):
        if row.event_type == event:
            raise AuditUnavailableError("injected")
        return real(row)

    monkeypatch.setattr(store, "insert", insert)


def test_an_unrecorded_delegation_does_not_exist(env, monkeypatch):
    _fail(env, monkeypatch, "DELEGATION_CREATED")
    with pytest.raises(DelegationError, match="audit_unavailable"):
        env.delegate(tools={"note"})
    assert len(env.pipeline.delegations) == 0


def test_an_audit_failure_runs_nothing_and_refunds_the_chain(env, monkeypatch):
    token = env.delegate(tools={"note"}, max_calls=1)
    _fail(env, monkeypatch, "EXECUTION_STARTED")
    r = env.run("note", token=token)
    assert r.execution is Execution.NOT_STARTED and env.hits["note"] == 0
    monkeypatch.undo()
    assert env.pipeline.delegations.status(token)["calls"] == 0
    assert env.run("note", token=token).decision is Decision.ALLOW


# 25 ------------------------------------------------------------------------


def test_tool_failures_and_cancellation_keep_the_truth(env):
    token = env.delegate(tools={"note", "aread"}, max_calls=5)
    r = env.run("note", "boom", token=token)
    assert (r.error_code, r.execution) == (TOOL_FAILED, Execution.FAILED)

    async def main():
        env.gate, env.entered = asyncio.Event(), asyncio.Event()
        task = asyncio.ensure_future(
            env.pipeline.evaluate_async(env.raw("aread"), _delegation=token)
        )
        await asyncio.wait_for(env.entered.wait(), 5)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(main())
    status = env.pipeline.delegations.status(token)
    assert status["calls"] == 2  # both may have acted: nothing refunded
    usage = env.pipeline.resources.usage(("boss", "s1"))
    assert usage["session_in_flight"] == 0


def test_the_audit_never_holds_tokens_or_arguments(env):
    token = env.delegate(tools={"note"})
    env.run("note", SECRET, token=token)
    text = repr(env.pipeline.audit.store.read())
    assert token.mac not in text and SECRET not in text


def test_review_blocking_is_bounded_to_registered_agents(env):
    for i in range(100):
        env.pipeline.revoke_delegations_issued_by(f"ghost-{i}", block_new=True)
    assert env.pipeline.delegations._blocked == set()
    env.pipeline.revoke_delegations_issued_by("boss", block_new=True)
    assert env.pipeline.delegations._blocked == {"boss"}


def test_an_approval_is_bound_to_the_lineage_it_was_given_under(env):
    env.pipeline.approvals.register_approver("ops", KEY)
    first = env.delegate(tools={"drop"})
    second = env.delegate(tools={"drop"})  # same child, same session, new lineage
    env.run("drop", "db", token=first)
    [request] = env.pipeline.pending_approvals()
    env.pipeline.submit_approval(Approver("ops", KEY).approve(request))
    assert env.run("drop", "db", token=second).reason == DESTRUCTIVE_TOOL
    assert env.hits["drop"] == 0
    assert env.run("drop", "db", token=first).reason == "APPROVED"
    assert env.hits["drop"] == 1


def test_a_child_must_still_authenticate_itself(env):
    token = env.delegate(tools={"note"})
    raw = env.raw("note")
    raw["auth_token"] = "not-kid1s-token"  # noqa: S105 - deliberately wrong
    r = env.pipeline.evaluate(raw, _delegation=token)
    denied(r, UNAUTHORIZED_AGENT)
    assert env.decision_detail(r)["delegation"]["state"] == "holder_unauthenticated"
    assert env.hits["note"] == 0
