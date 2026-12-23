"""G-2 refusals through the pipeline (D-32 rev. 23; addendum rev. 2 §4-§5).

AC-16 to AC-21: a G-2 refusal is ``decision=None``, ``INVALID_REQUEST``, no
execution, exactly REQUEST_RECEIVED -> REQUEST_COMPLETED with the detail
``{"request_bound": <name>}``; every other refusal keeps a NULL detail; no
request content reaches the audit; audit-failure, internal-error and
interruption paths are unchanged; claims, the guard and the D-07 digests are
untouched.
"""

import asyncio
import json
import logging
import sqlite3
import sys
from datetime import UTC, datetime
from typing import Any

import pytest
from pydantic import BaseModel, ConfigDict

from sentinel import gateway as gateway_module
from sentinel import pipeline as pipeline_module
from sentinel.bounds import BOUND_NAMES, RequestBoundsError
from sentinel.gateway import validate_request
from sentinel.models import Decision, Execution, ToolGrant, ToolSpec
from sentinel.registry import RegisteredTool

CANARY = "CANARY-g2-audit-5c19"
APPROVED = {
    "depth",
    "nodes",
    "chars",
    "encoded_chars",
    "int_bits",
    "large_int_digits",
    "cycle",
    "unsupported_type",
    "nonstring_key",
    "path_length",
}


class DataArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    data: Any = None


@pytest.fixture
def benv(env):
    """The §8 environment plus an ``Any`` tool and an agent granted it."""
    env.data_calls = 0

    def data_tool(data=None):
        env.data_calls += 1
        return "ok"

    env.registry.register(
        "data_tool", arg_schema=DataArgs, destructive=False, sync_fn=data_tool
    )
    grants = (
        ToolGrant(tool="data_tool"),
        ToolGrant(tool="read_file", allowed_path_prefixes=(str(env.ws),)),
    )
    env.identity.register_agent("bounds_agent", grants=grants)
    return env


def call(env, tool, arguments, **extra):
    return env.pipeline.evaluate(
        env.raw(tool, arguments, agent_id="bounds_agent", **extra)
    )


def detail_of(env, request_id, event_type):
    rows = [r for r in env.rows(request_id) if r.event_type == event_type]
    assert len(rows) == 1
    return None if rows[0].detail is None else json.loads(rows[0].detail)


def _loop():
    value = []
    value.append(value)
    return value


def _nested(levels):
    value = 0
    for _ in range(levels):
        value = [value]
    return value


CASES = {
    "depth": ("data_tool", {"data": _nested(64)}),
    "nodes": ("data_tool", {"data": [0] * 100_000}),
    "chars": ("data_tool", {"data": "x" * 4_000_000}),
    "encoded_chars": ("data_tool", {"data": "\x01" * 1_000_000 + "x"}),
    "int_bits": ("data_tool", {"data": 2**14_285}),
    "large_int_digits": ("data_tool", {"data": [2**64] * 5_001}),
    "cycle": ("data_tool", {"data": _loop()}),
    "unsupported_type": ("data_tool", {"data": (1, 2)}),
    "nonstring_key": ("data_tool", {"data": {1: "x"}}),
    "path_length": ("read_file", {"path": "/" + "a" * 4096}),
}


def test_cases_cover_every_approved_identifier():
    assert set(CASES) == APPROVED == BOUND_NAMES


@pytest.mark.parametrize("name", sorted(CASES))
def test_sec035_each_bound_is_an_operational_refusal(benv, name):
    tool, arguments = CASES[name]
    result = call(benv, tool, arguments)
    assert result.decision is None
    assert (result.reason, result.error_code) == ("INVALID_REQUEST", "INVALID_REQUEST")
    assert result.execution is Execution.NOT_STARTED
    assert result.output_released is False and result.output is None
    assert result.audit_complete is True
    assert benv.events(result.request_id) == ["REQUEST_RECEIVED", "REQUEST_COMPLETED"]
    assert detail_of(benv, result.request_id, "REQUEST_COMPLETED") == {
        "request_bound": name
    }
    completed = [
        r for r in benv.rows(result.request_id) if r.event_type == "REQUEST_COMPLETED"
    ][0]
    assert (completed.decision, completed.reason, completed.execution) == (
        None,
        "INVALID_REQUEST",
        "not_started",
    )
    assert benv.total_calls() == 0 and benv.data_calls == 0


def test_canonical_path_over_4096_is_a_path_length_refusal(benv):
    import os

    base = os.path.realpath(benv.ws)
    os.symlink("q/" * 500, os.path.join(base, "l"))
    path = base + "/l" + "/z" * ((4000 - len(base)) // 2)
    result = call(benv, "read_file", {"path": path})
    assert (result.decision, result.reason) == (None, "INVALID_REQUEST")
    assert detail_of(benv, result.request_id, "REQUEST_COMPLETED") == {
        "request_bound": "path_length"
    }


@pytest.mark.parametrize(
    ("tool", "arguments", "extra"),
    [
        ("no_such_tool", {}, {}),
        ("bad name", {}, {}),
        ("data_tool", {"data": 1, "unexpected": 2}, {}),  # schema refusal
        ("data_tool", {"data": float("nan")}, {}),  # ActionEncodingError
        ("data_tool", {"data": "\ud800"}, {}),  # surrogate, at encoding
        ("data_tool", {"data": 1, "agent_id": "x"}, {}),  # reserved key
        ("read_file", {"path": "relative/path"}, {}),  # C2.3
        ("data_tool", [1], {}),  # arguments not a dict
        ("data_tool", {"data": 1}, {"session_id": "s\x00"}),  # session rule
    ],
)
def test_other_invalid_requests_keep_a_null_detail(benv, tool, arguments, extra):
    result = call(benv, tool, arguments, **extra)
    assert (result.decision, result.reason) == (None, "INVALID_REQUEST")
    assert benv.events(result.request_id) == ["REQUEST_RECEIVED", "REQUEST_COMPLETED"]
    assert detail_of(benv, result.request_id, "REQUEST_COMPLETED") is None


def test_downstream_int_digit_limit_still_fails_closed_without_a_bound(benv):
    old = sys.get_int_max_str_digits()
    sys.set_int_max_str_digits(640)
    try:
        result = call(benv, "data_tool", {"data": 10**1000})  # within G-2 bounds
    finally:
        sys.set_int_max_str_digits(old)
    assert (result.decision, result.reason) == (None, "INVALID_REQUEST")
    assert detail_of(benv, result.request_id, "REQUEST_COMPLETED") is None


def test_no_request_content_reaches_the_audit(benv, caplog):
    loop = []
    loop.append(loop)
    requests = [
        ("data_tool", {"data": {CANARY: loop}}),
        ("data_tool", {CANARY: [0] * 100_000}),
        ("data_tool", {"data": CANARY * 400_000}),
        ("data_tool", {"data": {CANARY: (CANARY,)}}),
        ("data_tool", {"data": {(CANARY,): 1}}),
        ("read_file", {"path": "/" + CANARY * 300}),
    ]
    benv.failing = set()
    for tool, arguments in requests:
        call(benv, tool, arguments)
    benv.failing = {"REQUEST_COMPLETED"}  # exercise the fallback log too
    with caplog.at_level(logging.WARNING):
        for tool, arguments in requests:
            call(benv, tool, arguments)
    with sqlite3.connect(benv.db) as conn:
        text = json.dumps(conn.execute("SELECT * FROM audit_events").fetchall())
    assert CANARY not in text
    assert CANARY not in caplog.text
    assert "request_bound" in caplog.text  # the fallback carried the bound only


def test_request_completed_write_failure_after_a_refusal(benv):
    benv.failing = {"REQUEST_COMPLETED"}
    result = call(benv, "data_tool", {"data": (1,)})
    assert result.decision is None
    assert (result.reason, result.error_code) == (
        "AUDIT_UNAVAILABLE",
        "AUDIT_UNAVAILABLE",
    )
    assert result.audit_complete is False
    assert result.execution is Execution.NOT_STARTED


def test_request_received_failure_means_the_preflight_never_runs(benv, monkeypatch):
    benv.failing = {"REQUEST_RECEIVED"}
    monkeypatch.setattr(gateway_module, "check_arguments", lambda *a: pytest.fail())
    result = call(benv, "data_tool", {"data": (1,)})
    assert (result.decision, result.error_code) == (None, "AUDIT_UNAVAILABLE")


def test_an_exception_inside_the_preflight_is_an_internal_error(benv, monkeypatch):
    def boom(*args):
        raise MemoryError

    monkeypatch.setattr(gateway_module, "check_arguments", boom)
    result = call(benv, "data_tool", {"data": 1})
    assert (result.decision, result.reason) == (None, "INTERNAL_ERROR")
    assert benv.events(result.request_id) == [
        "REQUEST_RECEIVED",
        "ERROR",
        "REQUEST_COMPLETED",
    ]
    error = detail_of(benv, result.request_id, "ERROR")
    assert (
        error["stage"] == "gateway"
        and error["exception_type"] == "builtins.MemoryError"
    )


def test_inconsistent_registry_metadata_is_an_internal_error(benv, monkeypatch):
    spec = ToolSpec.model_construct(
        name="data_tool", arg_schema=DataArgs, destructive=False, path_args=["data"]
    )
    corrupted = RegisteredTool(spec=spec, sync_fn=lambda **k: "x", async_fn=None)
    monkeypatch.setattr(benv.registry, "lookup", lambda name: corrupted)
    result = call(benv, "data_tool", {"data": "x" * 5000})
    assert (result.decision, result.reason) == (None, "INTERNAL_ERROR")
    assert benv.data_calls == 0


def test_a_base_exception_in_the_preflight_propagates(benv, monkeypatch):
    def interrupt(*args):
        raise KeyboardInterrupt

    monkeypatch.setattr(gateway_module, "check_arguments", interrupt)
    with pytest.raises(KeyboardInterrupt):
        call(benv, "data_tool", {"data": 1})
    with sqlite3.connect(benv.db) as conn:
        kinds = [r[0] for r in conn.execute("SELECT event_type FROM audit_events")]
    assert kinds == ["REQUEST_RECEIVED"]
    assert benv.data_calls == 0


def test_a_tampered_bound_is_never_written(benv, monkeypatch):
    def tampered(*args):
        error = RequestBoundsError("nodes")
        error.bound = CANARY
        raise error

    monkeypatch.setattr(gateway_module, "check_arguments", tampered)
    result = call(benv, "data_tool", {"data": 1})
    assert (result.decision, result.reason) == (None, "INVALID_REQUEST")
    assert detail_of(benv, result.request_id, "REQUEST_COMPLETED") is None


def test_bound_detail_requires_the_exact_error_type():
    class Sub(RequestBoundsError):
        pass

    from sentinel.exceptions import InvalidRequestError

    assert pipeline_module._bound_detail(RequestBoundsError("depth")) == {
        "request_bound": "depth"
    }
    assert pipeline_module._bound_detail(Sub("depth")) is None
    assert pipeline_module._bound_detail(InvalidRequestError("x")) is None


def test_async_entry_gives_the_same_refusal(benv):
    async def run():
        return await benv.pipeline.evaluate_async(
            benv.raw("data_tool", {"data": (1,)}, agent_id="bounds_agent")
        )

    result = asyncio.run(run())
    assert (result.decision, result.reason) == (None, "INVALID_REQUEST")
    assert detail_of(benv, result.request_id, "REQUEST_COMPLETED") == {
        "request_bound": "unsupported_type"
    }


def test_refusals_claim_nothing_and_touch_no_guard_entry(benv):
    for index, (tool, arguments) in enumerate(CASES.values()):
        call(benv, tool, arguments, tool_call_id=f"call-{index}")
    assert benv.proxy._claimed == set()
    assert len(benv.guard) == 0


def test_accepted_requests_still_execute_once(benv):
    result = call(benv, "data_tool", {"data": {"q": [1, "two", None]}})
    assert (result.decision, result.reason) == (Decision.ALLOW, "ALLOWED")
    assert result.execution is Execution.SUCCEEDED and benv.data_calls == 1


# ------------------------------------------------- AC-21 digests unchanged

NOW = datetime(2026, 11, 19, 12, 0, tzinfo=UTC)


class SearchArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")

    query: str
    count: int
    exact: bool
    ratio: float = 0.5
    extra: dict[str, Any] | None = None


#: Digests computed with the pre-G-2 code (HEAD 228c0c2) for these inputs.
GOLDEN = {
    "simple": (
        ("req-1", "agent-1", {"query": "q", "count": 1, "exact": False}),
        "e059e75429f02cad3a967a393bf806f99e8ec51d2f78e9f5992ae582099318b6",
    ),
    "nested_unicode": (
        (
            "req-2",
            "agent-é",
            {
                "query": '\x01"\\ é😀 ',
                "count": -(2**70),
                "exact": True,
                "ratio": 0.1,
                "extra": {"z": [1, None, {"y": "x"}], "a": []},
            },
        ),
        "db22e0be5888428f5386b9a7195b28de61022d40451bfa584df98118421817a9",
    ),
    "bigint": (
        ("req-3", "agent-1", {"query": "", "count": 2**64, "exact": False}),
        "b59373c6734aac424ac775467198315f3a17eb360594d0106a6c4e9b770596e7",
    ),
}


@pytest.mark.parametrize("case", sorted(GOLDEN))
def test_d07_digests_of_accepted_requests_are_unchanged(case):
    from sentinel.registry import ToolRegistry

    registry = ToolRegistry()
    registry.register("search", arg_schema=SearchArgs, destructive=False, sync_fn=print)
    (request_id, agent_id, arguments), digest = GOLDEN[case]
    validated = validate_request(
        {
            "agent_id": agent_id,
            "session_id": "s",
            "tool": "search",
            "arguments": arguments,
        },
        registry=registry,
        request_id=request_id,
        received_at=NOW,
    )
    assert validated.action.digest == digest


# ------------------------- re-verification after a symlink swap (audit P1)


def _swap_after_claim(env, monkeypatch, swap):
    original = env.proxy.claim

    def claim_then_swap(*args, **kwargs):
        run = original(*args, **kwargs)
        swap()
        return run

    monkeypatch.setattr(env.proxy, "claim", claim_then_swap)


def _plant_chain(env):
    """A real directory, then a 1,200-link chain swapped in for it later."""
    import os
    import shutil

    real = os.path.join(env.ws, "real")
    os.makedirs(os.path.join(real, "sub"))
    farm = os.path.join(env.ws, "farm")
    os.makedirs(os.path.join(farm, "end", "sub"))
    for i in range(1_200):
        target = f"l{i + 1}" if i + 1 < 1_200 else "end"
        os.symlink(target, os.path.join(farm, f"l{i}"))

    def swap():
        shutil.rmtree(real)
        os.symlink(os.path.join(farm, "l0"), real)

    return os.path.join(real, "sub", "f"), swap


def _assert_restricted_not_raised(env, result, tool_calls):
    assert result.decision is None
    assert (result.reason, result.error_code) == ("RESTRICTED_PATH", "RESTRICTED_PATH")
    assert result.execution is Execution.NOT_STARTED
    assert tool_calls() == 0
    assert env.events(result.request_id) == [
        "REQUEST_RECEIVED",
        "IDENTITY_RESOLVED",
        "DECISION",
        "EXECUTION_STARTED",
        "REQUEST_COMPLETED",
    ]


def test_sync_reverification_of_a_swapped_symlink_chain_is_refused(benv, monkeypatch):
    # Before the fix, RecursionError escaped evaluate_request (C1.8 breach).
    path, swap = _plant_chain(benv)
    _swap_after_claim(benv, monkeypatch, swap)
    result = benv.pipeline.evaluate(benv.raw("read_file", {"path": path}))
    _assert_restricted_not_raised(benv, result, lambda: benv.calls["read"])


def test_async_reverification_of_a_swapped_symlink_chain_is_refused(benv, monkeypatch):
    path, swap = _plant_chain(benv)
    _swap_after_claim(benv, monkeypatch, swap)
    result = asyncio.run(
        benv.pipeline.evaluate_async(benv.raw("aread_file", {"path": path}))
    )
    _assert_restricted_not_raised(benv, result, lambda: benv.calls["aread"])


@pytest.mark.parametrize("entry", ["sync", "async"])
def test_recursion_during_reverification_is_refused_on_every_version(
    benv, monkeypatch, entry
):
    # Version-independent: Python 3.13's realpath does not recurse, so the
    # failure is injected for the proxy's re-resolution only.
    import os

    from sentinel import paths as paths_module

    path = os.path.join(benv.ws, "data.txt")
    real_realpath = os.path.realpath
    calls = {"n": 0}

    def realpath(value, *args, **kwargs):
        calls["n"] += 1
        if calls["n"] == 2:  # 1: gateway canonicalisation; 2: proxy reverify
            raise RecursionError("maximum recursion depth exceeded")
        return real_realpath(value, *args, **kwargs)

    monkeypatch.setattr(paths_module.os.path, "realpath", realpath)
    if entry == "sync":
        result = benv.pipeline.evaluate(benv.raw("read_file", {"path": path}))
        tool_calls = lambda: benv.calls["read"]  # noqa: E731
    else:
        result = asyncio.run(
            benv.pipeline.evaluate_async(benv.raw("aread_file", {"path": path}))
        )
        tool_calls = lambda: benv.calls["aread"]  # noqa: E731
    _assert_restricted_not_raised(benv, result, tool_calls)


@pytest.mark.parametrize(
    ("entry", "tool", "calls_key"),
    [
        ("sync", "read_file", "read"),
        ("async", "read_file", "read"),  # sync-only tool, run by the worker job
        ("async", "aread_file", "aread"),  # async-native tool
    ],
)
@pytest.mark.parametrize("error", [MemoryError, RuntimeError, OSError])
def test_unexpected_error_in_reverification_is_an_internal_error(
    benv, monkeypatch, entry, tool, calls_key, error
):
    # C1.8 rev. 5: an unexpected Exception in the proxy checks is
    # decision=None, INTERNAL_ERROR, never raised out of the entry point.
    import os

    from sentinel import proxy as proxy_module

    def broken(*args, **kwargs):
        raise error("injected")

    monkeypatch.setattr(proxy_module, "reverify", broken)
    raw = benv.raw(tool, {"path": os.path.join(benv.ws, "data.txt")})
    if entry == "sync":
        result = benv.pipeline.evaluate(raw)
    else:
        result = asyncio.run(benv.pipeline.evaluate_async(raw))
    assert result.decision is None
    assert (result.reason, result.error_code) == ("INTERNAL_ERROR", "INTERNAL_ERROR")
    assert result.execution is Execution.NOT_STARTED
    assert benv.calls[calls_key] == 0
    assert benv.events(result.request_id)[-2:] == ["ERROR", "REQUEST_COMPLETED"]
    assert detail_of(benv, result.request_id, "ERROR")["stage"] == "proxy"


def test_arguments_resized_during_the_preflight_are_an_internal_error(
    benv, monkeypatch
):
    from sentinel import bounds as bounds_module

    data = {f"k{i}": 0 for i in range(10)}
    real = bounds_module._children

    def resizing(container):
        iterator = real(container)
        if container is data:
            first = next(iterator)
            data["added"] = 1
            return iter([first, *iterator])
        return iterator

    monkeypatch.setattr(bounds_module, "_children", resizing)
    result = call(benv, "data_tool", {"data": data})
    assert (result.decision, result.reason) == (None, "INTERNAL_ERROR")
    assert benv.data_calls == 0
