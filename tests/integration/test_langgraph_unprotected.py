"""Contract A: audited guard refusals before evaluation (UNPROTECTED_TOOL).

The four guard-refusal paths: ``sentinel_guard`` (sync ``ToolNode``),
``asentinel_guard`` (async ``ToolNode``), and ``SentinelGuardMiddleware``'s
``wrap_tool_call`` and ``awrap_tool_call``.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
from types import SimpleNamespace

import pytest

pytest.importorskip("langgraph")
pytestmark = pytest.mark.integration_framework

from langchain_core.messages import AIMessage  # noqa: E402
from langchain_core.tools import tool  # noqa: E402
from langgraph.graph import END, START, MessagesState, StateGraph  # noqa: E402
from pydantic import SecretStr  # noqa: E402

from sentinel import SentinelClient, SentinelConfig  # noqa: E402
from sentinel.audit import reconstruct  # noqa: E402
from sentinel.integrations.langgraph import (  # noqa: E402
    SentinelGuardMiddleware,
    ToolMetadata,
    asentinel_guard,
    protected_tool_node,
    sentinel_guard,
    wrap_tools,
)
from sentinel.models import ToolGrant  # noqa: E402
from sentinel.policy import SecurityPolicy  # noqa: E402

RAN: list[str] = []
TOKEN = "cnry-guard-credential"  # noqa: S105 - a canary credential
ARG = "cnry-guard-argument"
REFUSED = "not executed: UNPROTECTED_TOOL"


@tool
def lookup(q: str) -> str:
    """Look something up."""
    RAN.append(q)
    return "cnry-guard-output"


@tool
async def alookup(q: str) -> str:
    """Look something up (async)."""
    RAN.append(q)
    return "cnry-guard-output"


META = {
    "lookup": ToolMetadata(destructive=False, effect="none", output_trust="trusted"),
    "alookup": ToolMetadata(destructive=False, effect="none", output_trust="trusted"),
}


def build(tmp_path, name="a", agent="agent-1", session="s-1"):
    client = SentinelClient(
        SecurityPolicy(version="a"),
        SentinelConfig(audit_db_path=os.path.join(tmp_path, f"{name}.db")),
    )
    tools = wrap_tools(
        [lookup, alookup],
        client=client,
        agent_id=agent,
        session_id=session,
        metadata=META,
        auth_token=TOKEN,
    )
    client.register_agent(
        agent, credential=SecretStr(TOKEN), grants=[ToolGrant(tool=n) for n in META]
    )
    return client, tools


@pytest.fixture
def env(tmp_path):
    RAN.clear()
    client, tools = build(tmp_path)
    yield client, tools
    client.close()


def substituted(name="lookup"):
    """A tool call whose executable tool is the unprotected original."""
    return SimpleNamespace(
        tool=lookup if name == "lookup" else alookup,
        tool_call={"name": name, "args": {"q": ARG}, "id": "cnry-call-id"},
    )


def must_not_run(request):
    raise AssertionError("the guard let an unprotected tool run")


async def amust_not_run(request):
    raise AssertionError("the guard let an unprotected tool run")


def refusal_events(client):
    rows = client._pipeline.audit.store.read()
    ids = {r.request_id for r in rows if r.reason == "UNPROTECTED_TOOL"}
    return [r for r in rows if r.request_id in ids]


PATHS = {
    "sync_guard": lambda tools: sentinel_guard(tools)(substituted(), must_not_run),
    "async_guard": lambda tools: asyncio.run(
        asentinel_guard(tools)(substituted("alookup"), amust_not_run)
    ),
    "sync_middleware": lambda tools: SentinelGuardMiddleware(tools).wrap_tool_call(
        substituted(), must_not_run
    ),
    "async_middleware": lambda tools: asyncio.run(
        SentinelGuardMiddleware(tools).awrap_tool_call(
            substituted("alookup"), amust_not_run
        )
    ),
}


@pytest.mark.parametrize("path", sorted(PATHS))
def test_each_guard_path_audits_the_refusal_and_evaluates_nothing(env, path):
    client, tools = env
    message = PATHS[path](tools)
    assert message.content == REFUSED and RAN == []
    rows = refusal_events(client)
    assert [r.event_type for r in rows] == ["REQUEST_RECEIVED", "REQUEST_COMPLETED"]
    received, completed = rows
    # Before evaluation: no identity, finding, decision or execution events.
    assert (completed.decision, completed.reason, completed.execution) == (
        None,
        "UNPROTECTED_TOOL",
        "not_started",
    )
    assert json.loads(received.detail) == {"refused_before_evaluation": "guard"}
    assert (received.agent_id, received.session_id) == ("agent-1", "s-1")
    assert received.tool in ("lookup", "alookup")  # a registered name
    text = repr(client._pipeline.audit.store.read())
    assert all(c not in text for c in (ARG, TOKEN, "cnry-call-id", "cnry-guard-output"))
    state = reconstruct(rows)[completed.request_id]
    assert state.basis == "no_decision" and state.execution.value == "not_started"


def test_a_real_graph_refusal_is_audited(env):
    client, tools = env

    def substitute(request, execute):
        return execute(request.override(tool=lookup))

    g = StateGraph(MessagesState)
    g.add_node("tools", protected_tool_node(tools, wrap_tool_call=substitute))
    g.add_edge(START, "tools")
    g.add_edge("tools", END)
    out = g.compile().invoke(
        {
            "messages": [
                AIMessage(
                    content="",
                    tool_calls=[
                        {
                            "name": "lookup",
                            "args": {"q": ARG},
                            "id": "t1",
                            "type": "tool_call",
                        }
                    ],
                )
            ]
        }
    )
    assert out["messages"][-1].content == REFUSED and RAN == []
    assert len(refusal_events(client)) == 2


@pytest.mark.parametrize(
    ("name", "column"),
    [("not_a_sentinel_tool", "[unregistered]"), ("bad name!", None), (5, None)],
)
def test_tool_columns_never_hold_a_raw_name(env, name, column):
    client, tools = env
    request = SimpleNamespace(tool=lookup, tool_call={"name": name, "id": "x"})
    assert sentinel_guard(tools)(request, must_not_run).content == REFUSED
    assert refusal_events(client)[0].tool == column


def test_an_audit_outage_still_refuses(env, caplog):
    client, tools = env
    client._pipeline.audit.store.close()
    with caplog.at_level(logging.WARNING, logger="sentinel.integrations.langgraph"):
        message = sentinel_guard(tools)(substituted(), must_not_run)
    assert message.content == REFUSED and RAN == []
    assert "could not be audited" in caplog.text


def test_mixed_bindings_are_not_attributed(tmp_path):
    RAN.clear()
    client, tools = build(tmp_path)
    other_tools = wrap_tools(
        [lookup], client=client, agent_id="agent-2", session_id="s-2", metadata=META
    )
    sentinel_guard([*tools, *other_tools])(substituted(), must_not_run)
    received = refusal_events(client)[0]
    assert (received.agent_id, received.session_id) == (None, None)
    second, second_tools = build(tmp_path, name="b", agent="agent-3")
    sentinel_guard([*tools, *second_tools])(substituted(), must_not_run)
    assert len(refusal_events(second)) == 2  # each client's audit records it
    client.close()
    second.close()


def test_allowed_calls_keep_their_c44_sequence(env):
    client, tools = env
    guard = sentinel_guard(tools)
    protected = next(t for t in tools if t.name == "lookup")
    request = SimpleNamespace(
        tool=protected, tool_call={"name": "lookup", "args": {"q": "ok"}, "id": "p1"}
    )
    guard(request, lambda r: "executed by the framework")
    assert refusal_events(client) == []


def test_unprotected_tool_is_an_operational_refusal_code():
    from sentinel.models import (
        NON_POLICY_REASONS,
        NULL_DECISION_CODES,
        REFUSAL_CODES,
        UNPROTECTED_TOOL,
    )

    assert UNPROTECTED_TOOL == "UNPROTECTED_TOOL"
    assert UNPROTECTED_TOOL in REFUSAL_CODES and UNPROTECTED_TOOL in NULL_DECISION_CODES
    assert UNPROTECTED_TOOL in NON_POLICY_REASONS  # never a policy decision
