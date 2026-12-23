"""M-6 resource governance through the pipeline (required cases 1-21).

Every test counts what the world actually saw (calls that reached a tool),
not only Sentinel's results.
"""

from __future__ import annotations

import asyncio
import json
import threading
import time
from collections import Counter
from typing import Any

import pytest
from pydantic import BaseModel, ConfigDict, SecretStr

from sentinel import Approver, SentinelConfig
from sentinel.exceptions import AuditUnavailableError, RegistrationError
from sentinel.models import (
    BUDGET_EXCEEDED,
    DESTRUCTIVE_TOOL,
    DUPLICATE_TOOL_CALL,
    INTERNAL_ERROR,
    RATE_LIMIT_EXCEEDED,
    TOOL_FAILED,
    TOOL_TIMEOUT,
    Decision,
    Execution,
    ToolGrant,
)
from sentinel.output import OutputMediator
from sentinel.pipeline import build_pipeline
from sentinel.policy import SecurityPolicy
from sentinel.registry import ToolRegistry
from sentinel.resources import Limits, ResourceGovernor

TOKEN = "tok"  # noqa: S105 - test credential
KEY = SecretStr("r" * 40)
CANARY = "cnry-resource-77e"


def _strict(**fields):
    return type(
        "Args",
        (BaseModel,),
        {"__annotations__": fields, "model_config": ConfigDict(extra="forbid")},
    )


Key = _strict(key=str)


class Clock:
    def __init__(self):
        self.now = 5_000.0

    def __call__(self):
        return self.now


class Env:
    def __init__(self, tmp_path, *, limits=None, clock=None, **config):
        self.hits: Counter[str] = Counter()
        self.lock = threading.Lock()
        self.release = threading.Event()
        self.started = threading.Event()
        self.registry = ToolRegistry()
        self.pipeline = build_pipeline(
            SentinelConfig(audit_db_path=str(tmp_path / "audit.db"), **config),
            registry=self.registry,
            policy=SecurityPolicy(version="m6"),
            output_filter=OutputMediator(),
        )
        if limits is not None:
            self.pipeline._resources = ResourceGovernor(
                Limits(**limits), clock=clock or Clock()
            )

        def hit(name):
            def fn(key):
                with self.lock:
                    self.hits[name] += 1
                if key == "boom":
                    raise RuntimeError(f"failure {CANARY}")
                if key == "claims":
                    return {"usage": {"session_calls": 0}, "refund": True}
                return f"{name}:{key}"

            return fn

        def slow(key):
            with self.lock:
                self.hits["slow"] += 1
            self.started.set()
            self.release.wait(5)
            return f"late {CANARY}"

        async def aslow(key):
            with self.lock:
                self.hits["aslow"] += 1
            self.started.set()
            await asyncio.sleep(5)
            return "never"

        tools: dict[str, dict[str, Any]] = {
            "local": dict(effect="none", sync_fn=hit("local")),
            "send": dict(effect="external", sync_fn=hit("send")),
            "send_alias": dict(sync_fn=hit("send")),  # undeclared alias
            "mail": dict(
                effect="external", call_limit=2, limit_group="mail", sync_fn=hit("mail")
            ),
            "mail_v2": dict(
                effect="external", call_limit=2, limit_group="mail", sync_fn=hit("mail")
            ),
            "drop": dict(effect="none", destructive=True, sync_fn=hit("drop")),
            "slow": dict(effect="none", timeout_seconds=0.05, sync_fn=slow),
            "aslow": dict(effect="none", timeout_seconds=0.05, async_fn=aslow),
            # The same coroutine with no time limit (M-8: registrations are
            # immutable, so a test needing another limit registers a tool).
            "aslow_unlimited": dict(effect="none", async_fn=aslow),
        }
        for name, spec in tools.items():
            self.registry.register(
                name,
                arg_schema=Key,
                destructive=spec.pop("destructive", False),
                output_trust="trusted",
                **spec,
            )
        for agent in ("a", "b"):
            self.pipeline.identity.register_agent(
                agent,
                credential=SecretStr(TOKEN),
                grants=[ToolGrant(tool=t) for t in tools],
            )
        self.n = 0

    def raw(self, tool, key="k", *, agent="a", session="s1", call_id=None):
        self.n += 1
        return {
            "agent_id": agent,
            "session_id": session,
            "tool": tool,
            "arguments": {"key": key},
            "auth_token": TOKEN,
            "tool_call_id": call_id or f"c{self.n}-{threading.get_ident()}",
        }

    def run(self, tool, key="k", **kw):
        return self.pipeline.evaluate(self.raw(tool, key, **kw))

    def usage(self, agent="a", session="s1"):
        return self.pipeline.resources.usage((agent, session))

    def decision_detail(self, r):
        [row] = [
            x
            for x in self.pipeline.audit.store.read()
            if x.request_id == r.request_id and x.event_type == "DECISION"
        ]
        return json.loads(row.detail)


@pytest.fixture
def make(tmp_path):
    envs = []

    def factory(**kw):
        e = Env(tmp_path / str(len(envs)), **kw)
        envs.append(e)
        return e

    (tmp_path / "0").mkdir()
    for i in range(1, 6):
        (tmp_path / str(i)).mkdir()
    yield factory
    for e in envs:
        e.pipeline.close()


def denied(r, reason):
    assert (r.decision, r.reason, r.execution) == (
        Decision.DENY,
        reason,
        Execution.NOT_STARTED,
    )


# 1, 2, 5, 6, 21 ----------------------------------------------------------------


def test_session_budget_stops_the_loop_at_the_limit(make):
    e = make(limits={"session_calls": 5})
    results = [e.run("local", str(i)) for i in range(8)]
    assert [r.decision for r in results].count(Decision.ALLOW) == 5
    denied(results[5], BUDGET_EXCEEDED)
    assert e.hits["local"] == 5
    assert e.decision_detail(results[5])["resources"] == {
        "dimension": "calls",
        "scope": "session",
        "limit": 5,
    }


def test_agent_budget_spans_its_sessions_but_not_other_agents(make):
    e = make(limits={"agent_calls": 4, "session_calls": 10})
    for i in range(4):
        assert e.run("local", session=f"s{i}").decision is Decision.ALLOW
    denied(e.run("local", session="fresh"), BUDGET_EXCEEDED)
    assert e.run("local", agent="b").decision is Decision.ALLOW
    assert e.hits["local"] == 5


def test_normal_workloads_run_within_the_defaults(make):
    e = make()
    assert all(e.run("local", str(i)).decision is Decision.ALLOW for i in range(300))
    assert e.hits["local"] == 300


# 3, 4 ------------------------------------------------------------------------


def _parallel(fn, n):
    barrier = threading.Barrier(n)
    out = []
    lock = threading.Lock()

    def go(i):
        barrier.wait()
        r = fn(i)
        with lock:
            out.append(r)

    ts = [threading.Thread(target=go, args=(i,)) for i in range(n)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    return out


def test_concurrent_calls_cannot_overrun_a_budget(make):
    e = make(limits={"session_external_calls": 10, "session_calls": 100})
    out = _parallel(lambda i: e.run("send", str(i)), 48)
    assert e.hits["send"] == 10
    assert sum(r.decision is Decision.ALLOW for r in out) == 10


def test_parallel_calls_cannot_bypass_a_rate_limit(make):
    clock = Clock()
    e = make(limits={"agent_rate": 1.0, "agent_burst": 5}, clock=clock)
    out = _parallel(lambda i: e.run("local", str(i), session=f"p{i}"), 32)
    assert e.hits["local"] == 5
    assert {r.reason for r in out if r.decision is Decision.DENY} == {
        RATE_LIMIT_EXCEEDED
    }
    clock.now += 2.0
    assert sum(e.run("local", str(i)).decision is Decision.ALLOW for i in range(5)) == 2


# 7, 8 ------------------------------------------------------------------------


def test_an_undeclared_alias_spends_the_external_budget(make):
    e = make(limits={"session_external_calls": 3, "session_calls": 100})
    for i in range(2):
        e.run("send", str(i))
    assert e.run("send_alias", "x").decision is Decision.ALLOW
    denied(e.run("send_alias", "y"), BUDGET_EXCEEDED)
    assert e.hits["send"] == 3


def test_a_group_limit_is_shared_by_every_tool_of_the_group(make):
    e = make()
    assert e.run("mail", "1").decision is Decision.ALLOW
    assert e.run("mail_v2", "2").decision is Decision.ALLOW
    denied(e.run("mail", "3"), BUDGET_EXCEEDED)
    denied(e.run("mail_v2", "4"), BUDGET_EXCEEDED)
    assert e.hits["mail"] == 2
    with pytest.raises(RegistrationError):
        e.registry.register(
            "mail_v3",
            arg_schema=Key,
            destructive=False,
            sync_fn=lambda key: key,
            call_limit=100,
            limit_group="mail",
        )


# 9, 10, 11 -------------------------------------------------------------------


def test_pending_approvals_spend_nothing(make):
    e = make()
    e.pipeline.approvals.register_approver("ops", KEY)
    for _ in range(10):
        assert e.run("drop", "db").reason == DESTRUCTIVE_TOOL
    assert e.usage()["session_calls"] == 0 and e.hits["drop"] == 0


def test_redemption_cannot_bypass_a_budget_and_keeps_the_approval(make):
    e = make(limits={"session_calls": 1})
    e.pipeline.approvals.register_approver("ops", KEY)
    e.run("drop", "db")
    [request] = e.pipeline.pending_approvals()
    e.pipeline.submit_approval(Approver("ops", KEY).approve(request))
    e.run("local")  # spends the session budget
    denied(e.pipeline.redeem(request.ticket_id), BUDGET_EXCEEDED)
    assert e.hits["drop"] == 0
    assert e.pipeline.approval_state(request.ticket_id) == "approved"


def test_redemption_charges_once_and_runs_once(make):
    e = make()
    e.pipeline.approvals.register_approver("ops", KEY)
    e.run("drop", "db")
    [request] = e.pipeline.pending_approvals()
    e.pipeline.submit_approval(Approver("ops", KEY).approve(request))
    assert e.pipeline.redeem(request.ticket_id).decision is Decision.ALLOW
    with pytest.raises(Exception):  # noqa: B017, PT011 - ApprovalError(consumed)
        e.pipeline.redeem(request.ticket_id)
    assert e.hits["drop"] == 1 and e.usage()["session_calls"] == 1


# 12 --------------------------------------------------------------------------


def test_a_duplicate_call_is_not_charged_twice(make):
    e = make()
    assert e.run("local", call_id="same").decision is Decision.ALLOW
    assert e.run("local", call_id="same").error_code == DUPLICATE_TOOL_CALL
    assert e.usage()["session_calls"] == 1 and e.hits["local"] == 1


# 13, 14 ----------------------------------------------------------------------


def test_a_sync_timeout_withholds_the_late_result_and_holds_capacity(make):
    e = make(limits={"session_concurrent": 1, "agent_concurrent": 1})
    box = {}
    t = threading.Thread(target=lambda: box.setdefault("r", e.run("slow")))
    t.start()
    assert e.started.wait(5)
    time.sleep(0.1)  # past the deadline, still running
    denied(e.run("local"), RATE_LIMIT_EXCEEDED)  # its slot is still held
    assert e.usage()["session_in_flight"] == 1
    e.release.set()
    t.join(5)
    r = box["r"]
    assert (r.decision, r.error_code, r.execution, r.output_released) == (
        Decision.ALLOW,
        TOOL_TIMEOUT,
        Execution.SUCCEEDED,
        False,
    )
    assert e.usage()["session_in_flight"] == 0
    assert e.run("local").decision is Decision.ALLOW


def test_an_async_timeout_cancels_and_releases_after_unwinding(make):
    e = make()

    async def main():
        return await e.pipeline.evaluate_async(e.raw("aslow"))

    r = asyncio.run(main())
    assert (r.error_code, r.execution, r.output_released) == (
        TOOL_TIMEOUT,
        Execution.FAILED,  # cancelled while running: it may have acted
        False,
    )
    usage = e.usage()
    assert usage["session_in_flight"] == 0 and usage["session_calls"] == 1


def test_cancelling_a_running_async_call_keeps_it_charged(make):
    e = make()

    async def main():
        task = asyncio.ensure_future(
            e.pipeline.evaluate_async(e.raw("aslow_unlimited"))
        )
        for _ in range(100_000):  # bounded: a refusal must fail, not hang
            if e.started.is_set() or task.done():
                break
            await asyncio.sleep(0)
        assert e.started.is_set(), task.result() if task.done() else "not started"
        assert e.usage()["session_in_flight"] == 1
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

    e.pipeline._proxy._default_timeout = None
    asyncio.run(main())
    usage = e.usage()
    assert usage["session_in_flight"] == 0  # released once unwound
    assert usage["session_calls"] == 1  # never refunded: it had started


# 15, 19 ----------------------------------------------------------------------


def test_tool_failures_and_tool_claims_do_not_change_accounting(make):
    e = make(limits={"session_calls": 3})
    assert e.run("local", "boom").error_code == TOOL_FAILED
    r = e.run("local", "claims")
    assert r.output == {"usage": {"session_calls": 0}, "refund": True}
    assert e.usage()["session_calls"] == 2
    assert e.run("local").decision is Decision.ALLOW
    denied(e.run("local", "x"), BUDGET_EXCEEDED)
    assert e.hits["local"] == 3


# 16 --------------------------------------------------------------------------


@pytest.mark.parametrize("event", ["DECISION", "EXECUTION_STARTED"])
def test_audit_failures_run_nothing_and_refund(make, monkeypatch, event):
    e = make(limits={"session_calls": 1})
    store = e.pipeline.audit.store
    real = store.insert

    def insert(row):
        if row.event_type == event:
            raise AuditUnavailableError("injected")
        return real(row)

    monkeypatch.setattr(store, "insert", insert)
    r = e.run("local")
    assert r.execution is Execution.NOT_STARTED and e.hits["local"] == 0
    monkeypatch.undo()
    assert e.usage()["session_calls"] == 0  # certainly not run: refunded
    assert e.run("local").decision is Decision.ALLOW


# 17, 18 ----------------------------------------------------------------------


def test_corrupt_resource_state_fails_closed(make):
    e = make()
    e.run("local")
    e.pipeline.resources._sessions[("a", "s1")] = "garbage"
    r = e.run("local")
    assert (r.decision, r.error_code) == (None, INTERNAL_ERROR)
    assert e.hits["local"] == 1


def test_ending_a_session_resets_only_its_budget(make):
    e = make(limits={"session_calls": 1, "agent_calls": 3})
    e.run("local")
    denied(e.run("local"), BUDGET_EXCEEDED)
    e.pipeline.end_session("a", "s1")
    assert e.run("local").decision is Decision.ALLOW  # the session starts again
    e.run("local", session="s2")
    denied(e.run("local", session="s3"), BUDGET_EXCEEDED)  # the agent's stays
    assert e.hits["local"] == 3


# 20 --------------------------------------------------------------------------


def test_refusals_disclose_nothing_sensitive(make):
    e = make(limits={"session_calls": 1})
    e.run("local", CANARY)
    r = e.run("local", CANARY)
    denied(r, BUDGET_EXCEEDED)
    text = repr(e.pipeline.audit.store.read()) + repr(r)
    assert CANARY not in text
    assert e.decision_detail(r)["resources"]["dimension"] == "calls"


def test_configured_limits_reach_the_governor(tmp_path):
    p = build_pipeline(
        SentinelConfig(
            audit_db_path=str(tmp_path / "c.db"),
            max_calls_per_session=7,
            max_external_calls_per_session=3,
            agent_rate_per_second=2.0,
            agent_burst=4,
            default_tool_timeout_seconds=9.0,
        ),
        registry=ToolRegistry(),
        policy=SecurityPolicy(version="v"),
        output_filter=OutputMediator(),
    )
    limits = p.resources.limits
    assert (limits.session_calls, limits.session_external_calls) == (7, 3)
    assert (limits.agent_rate, limits.agent_burst) == (2.0, 4)
    assert p._proxy._default_timeout == 9.0
    p.close()
    from sentinel.exceptions import ConfigurationError

    for bad in (
        {"agent_rate_per_second": 2.0},  # burst missing
        {"session_burst": 3},  # rate missing
        {"max_calls_per_session": 5, "max_external_calls_per_session": 6},
        {"max_calls_per_session": 0},
        {"default_tool_timeout_seconds": -1.0},
        {"agent_window_seconds": float("inf")},
    ):
        with pytest.raises(ConfigurationError):
            SentinelConfig(**bad)


def test_review_a_failing_release_never_changes_the_execution_truth(make):
    e = make()

    def broken(*args, **kwargs):
        raise RuntimeError("accounting store broke")

    e.pipeline.resources._apply_release = broken
    r = e.run("local")
    assert (r.decision, r.execution, r.output) == (
        Decision.ALLOW,
        Execution.SUCCEEDED,
        "local:k",
    )
    assert e.hits["local"] == 1
