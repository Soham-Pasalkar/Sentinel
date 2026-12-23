"""Exceptions around tool entry, on every entry path (M-0: D-1, D-2, D-3).

C1.8: ``evaluate`` and the async entry return a ``PipelineResult`` for every
``Exception``; only a ``BaseException`` propagates. C1.6 and C4.4: the
recorded execution is the truth: never ``not_started`` once the tool was
entered. Output is released only on a clean run (C1.6).

Entry paths: a sync tool through the sync entry; a sync-only tool through the
async entry (run by the worker job); an async-native tool through the async
entry. Failure points: before entry (the C2.7 re-check); immediately after
entry (the proxy's own handling of a tool exception); after the tool
returned, before output processing completed; during awaitable detection
(a returned object whose ``__class__`` lookup raises).
"""

import asyncio
import sqlite3

import pytest
from pydantic import BaseModel, ConfigDict

from sentinel import proxy as proxy_module
from sentinel.audit import reconstruct
from sentinel.models import Decision, Execution, ToolGrant

CANARY = "CANARY-lifecycle-91c2"


class Args(BaseModel):
    model_config = ConfigDict(extra="forbid")

    mode: str = "ok"


class HostileResult:
    """``isinstance`` (inside ``inspect.isawaitable``) reads ``__class__``."""

    @property
    def __class__(self):  # noqa: D401
        raise RuntimeError("hostile __class__")


def _produce(mode):
    if mode == "hostile":
        return HostileResult()
    if mode == "raise":
        raise ValueError(CANARY)
    return {"secret": CANARY}


@pytest.fixture
def lenv(env):
    env.ran = {"sync": 0, "async": 0}

    def t_sync(mode="ok"):
        env.ran["sync"] += 1
        return _produce(mode)

    async def t_async(mode="ok"):
        env.ran["async"] += 1
        await asyncio.sleep(0)
        return _produce(mode)

    env.registry.register("t_sync", arg_schema=Args, destructive=False, sync_fn=t_sync)
    env.registry.register(
        "t_async", arg_schema=Args, destructive=False, async_fn=t_async
    )
    env.identity.register_agent(
        "life_agent", grants=(ToolGrant(tool="t_sync"), ToolGrant(tool="t_async"))
    )
    return env


PATHS = [
    ("sync", "t_sync", "sync"),
    ("async", "t_sync", "sync"),
    ("async", "t_async", "async"),
]
IDS = ["sync-entry", "async-entry-sync-tool", "async-native"]


def run(env, entry, tool, mode="ok", **extra):
    raw = env.raw(tool, {"mode": mode}, agent_id="life_agent", **extra)
    if entry == "sync":
        return env.pipeline.evaluate(raw)
    return asyncio.run(env.pipeline.evaluate_async(raw))


def audit_of(env, request_id):
    rows = env.rows(request_id)
    return [r.event_type for r in rows], reconstruct(rows)[request_id], rows


def no_canary_in_audit(env):
    with sqlite3.connect(env.db) as conn:
        return CANARY not in repr(conn.execute("SELECT * FROM audit_events").fetchall())


# ----------------------------------------------------- failure injections


def _before_entry(monkeypatch):
    def broken(self, tool, action):
        raise RuntimeError("re-check failed")

    monkeypatch.setattr(proxy_module.ProxyRun, "_paths_unchanged", broken)
    return "ok"


def _at_entry(monkeypatch):
    # The tool raises; the proxy's own handling of it then fails.
    def broken(self, exc):
        raise RuntimeError("tool-failure handling failed")

    monkeypatch.setattr(proxy_module.ProxyRun, "_tool_failed", broken)
    return "raise"


def _after_return(monkeypatch):
    real = proxy_module.ProxyRun._finish

    def broken(self, state, outcome):
        if state == "completed":
            raise RuntimeError("result processing failed")
        return real(self, state, outcome)

    monkeypatch.setattr(proxy_module.ProxyRun, "_finish", broken)
    return "ok"


def _awaitable_detection(monkeypatch):
    return "hostile"


# ------------------------------------------------------- before entry (D-1)


@pytest.mark.parametrize(("entry", "tool", "key"), PATHS, ids=IDS)
def test_exception_before_entry_is_not_started_internal_error(
    lenv, monkeypatch, entry, tool, key
):
    mode = _before_entry(monkeypatch)
    result = run(lenv, entry, tool, mode, tool_call_id="c-1")
    assert result.decision is None
    assert (result.reason, result.error_code) == ("INTERNAL_ERROR", "INTERNAL_ERROR")
    assert result.execution is Execution.NOT_STARTED
    assert lenv.ran[key] == 0
    events, state, rows = audit_of(lenv, result.request_id)
    assert events[-3:] == ["EXECUTION_STARTED", "ERROR", "REQUEST_COMPLETED"]
    assert (state.execution, state.basis) == (Execution.NOT_STARTED, "recorded")
    assert rows[-1].decision is None


# ----------------------------------------- after entry (D-2 sync, D-3 async)

POST_ENTRY = [
    ("at_entry", _at_entry, Execution.UNKNOWN),
    ("after_return", _after_return, Execution.SUCCEEDED),
    ("awaitable_detection", _awaitable_detection, Execution.SUCCEEDED),
]


@pytest.mark.parametrize(
    ("point", "inject", "expected"), POST_ENTRY, ids=[p[0] for p in POST_ENTRY]
)
@pytest.mark.parametrize(("entry", "tool", "key"), PATHS, ids=IDS)
def test_exception_after_entry_returns_the_truthful_execution(
    lenv, monkeypatch, entry, tool, key, point, inject, expected
):
    mode = inject(monkeypatch)
    result = run(lenv, entry, tool, mode)  # must return, never raise (C1.8)
    assert lenv.ran[key] == 1  # the tool was entered
    assert result.decision is Decision.ALLOW  # it ran under an actual ALLOW
    assert (result.reason, result.error_code) == ("INTERNAL_ERROR", "INTERNAL_ERROR")
    assert result.execution is expected  # never not_started (C1.6)
    assert result.output_released is False and result.output is None
    assert result.audit_complete is True
    events, state, rows = audit_of(lenv, result.request_id)
    if expected is Execution.SUCCEEDED:
        assert events[-4:] == [
            "EXECUTION_STARTED",
            "ERROR",
            "OUTPUT_WITHHELD",
            "REQUEST_COMPLETED",
        ]
        assert state.output == "withheld"
    else:
        assert events[-3:] == ["EXECUTION_STARTED", "ERROR", "REQUEST_COMPLETED"]
    assert (state.decision, state.execution, state.basis) == (
        Decision.ALLOW,
        expected,
        "recorded",
    )
    completed = rows[-1]
    assert (completed.decision, completed.reason) == ("allow", "INTERNAL_ERROR")
    assert completed.action_digest is not None
    error = [r for r in rows if r.event_type == "ERROR"][0]
    assert '"stage":"proxy"' in error.detail
    assert no_canary_in_audit(lenv)


@pytest.mark.parametrize(("entry", "tool", "key"), PATHS, ids=IDS)
def test_a_retry_after_a_post_entry_error_never_runs_the_tool_again(
    lenv, monkeypatch, entry, tool, key
):
    mode = _awaitable_detection(monkeypatch)
    first = run(lenv, entry, tool, mode, tool_call_id="call-7")
    assert first.execution is Execution.SUCCEEDED and lenv.ran[key] == 1
    again = run(lenv, entry, tool, mode, tool_call_id="call-7")
    assert again.decision is None
    assert again.reason == "DUPLICATE_TOOL_CALL"
    assert lenv.ran[key] == 1


@pytest.mark.parametrize(("entry", "tool", "key"), PATHS, ids=IDS)
def test_post_entry_error_with_a_failed_audit_keeps_the_truth(
    lenv, monkeypatch, entry, tool, key
):
    mode = _awaitable_detection(monkeypatch)
    lenv.failing = {"ERROR"}
    result = run(lenv, entry, tool, mode)
    assert lenv.ran[key] == 1
    assert result.decision is Decision.ALLOW
    assert result.execution is Execution.SUCCEEDED
    assert result.audit_complete is False
    assert result.output is None and result.output_released is False
    events, state, _ = audit_of(lenv, result.request_id)
    assert events[-1] == "EXECUTION_STARTED"  # nothing written after the failure
    assert state.execution is Execution.UNKNOWN  # C4.4: no completion => unknown


# ------------------------------------------- contained failures unchanged


@pytest.mark.parametrize(("entry", "tool", "key"), PATHS, ids=IDS)
def test_tool_exception_is_still_tool_failed(lenv, entry, tool, key):
    result = run(lenv, entry, tool, "raise")
    assert (result.decision, result.reason) == (Decision.ALLOW, "TOOL_FAILED")
    assert result.execution is Execution.FAILED
    assert lenv.ran[key] == 1


@pytest.mark.parametrize(("entry", "tool", "key"), PATHS, ids=IDS)
def test_clean_run_still_releases_output(lenv, entry, tool, key):
    result = run(lenv, entry, tool, "ok")
    assert (result.decision, result.execution) == (Decision.ALLOW, Execution.SUCCEEDED)
    assert result.output_released is True and result.output == {"secret": CANARY}


# ------------------------------------------- BaseException still propagates


def test_interrupt_inside_a_sync_tool_still_propagates_as_unknown(lenv):
    def interrupted(mode="ok"):
        lenv.ran["sync"] += 1
        raise KeyboardInterrupt

    lenv.registry.register(
        "t_interrupt", arg_schema=Args, destructive=False, sync_fn=interrupted
    )
    lenv.identity.register_agent("intr_agent", grants=(ToolGrant(tool="t_interrupt"),))
    with pytest.raises(KeyboardInterrupt):
        lenv.pipeline.evaluate(lenv.raw("t_interrupt", {}, agent_id="intr_agent"))
    rows = lenv.store.read()
    request_id = rows[-1].request_id
    state = reconstruct(lenv.rows(request_id))[request_id]
    assert state.execution is Execution.UNKNOWN
    assert '"interruption":"KeyboardInterrupt"' in rows[-1].detail


@pytest.mark.parametrize("error", [KeyboardInterrupt, SystemExit])
def test_interrupt_before_entry_still_propagates_as_not_started(
    lenv, monkeypatch, error
):
    def interrupted(self, tool, action):
        raise error

    monkeypatch.setattr(proxy_module.ProxyRun, "_paths_unchanged", interrupted)
    with pytest.raises(error):
        lenv.pipeline.evaluate(lenv.raw("t_sync", {}, agent_id="life_agent"))
    rows = lenv.store.read()
    request_id = rows[-1].request_id
    state = reconstruct(lenv.rows(request_id))[request_id]
    assert state.execution is Execution.NOT_STARTED
    assert lenv.ran["sync"] == 0


def test_async_native_post_entry_error_keeps_the_truth_if_unrecordable(
    lenv, monkeypatch
):
    # K1 with D-3: the closing job cannot even be submitted (executor shut
    # down). The tool ran, so the result must still say so, without claiming
    # an audit that was never written.
    real_submit = lenv.pipeline._submit

    def submit(loop, fn, *args):
        if fn == lenv.pipeline._proxy_error_job:
            raise RuntimeError("cannot schedule new futures after shutdown")
        return real_submit(loop, fn, *args)

    monkeypatch.setattr(lenv.pipeline, "_submit", submit)
    result = run(lenv, "async", "t_async", _awaitable_detection(monkeypatch))
    assert lenv.ran["async"] == 1
    assert (result.decision, result.error_code) == (Decision.ALLOW, "INTERNAL_ERROR")
    assert result.execution is Execution.SUCCEEDED
    assert result.audit_complete is False
    assert result.output is None and result.output_released is False
    events, state, _ = audit_of(lenv, result.request_id)
    assert events[-1] == "EXECUTION_STARTED"
    assert state.execution is Execution.UNKNOWN  # C4.4 from the audit alone
