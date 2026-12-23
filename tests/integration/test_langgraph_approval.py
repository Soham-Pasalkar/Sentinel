"""M-5 approvals through the LangGraph adapter (sync, async, create_agent)."""

from __future__ import annotations

import asyncio
import os

import pytest

pytest.importorskip("langgraph")
pytestmark = pytest.mark.integration_framework

from langchain.agents import create_agent  # noqa: E402
from langchain_core.language_models.fake_chat_models import (  # noqa: E402
    GenericFakeChatModel,
)
from langchain_core.messages import AIMessage, ToolMessage  # noqa: E402
from langchain_core.tools import tool  # noqa: E402
from langgraph.graph import END, START, MessagesState, StateGraph  # noqa: E402
from pydantic import SecretStr  # noqa: E402

from sentinel import Approver, SentinelClient, SentinelConfig  # noqa: E402
from sentinel.integrations.langgraph import (  # noqa: E402
    ToolMetadata,
    protected_tool_node,
    with_sentinel_guard,
    wrap_tools,
)
from sentinel.models import ToolGrant  # noqa: E402
from sentinel.policy import SecurityPolicy  # noqa: E402

TOKEN = "tok"  # noqa: S105 - test credential
KEY = SecretStr("a" * 40)
DELETED: list[str] = []


@tool
def drop_table(name: str) -> str:
    """Drop a table."""
    DELETED.append(name)
    return f"dropped {name}"


@tool
async def adrop_table(name: str) -> str:
    """Drop a table (async)."""
    DELETED.append(name)
    return f"dropped {name}"


META = {
    "drop_table": ToolMetadata(destructive=True, effect="none", output_trust="trusted"),
    "adrop_table": ToolMetadata(
        destructive=True, effect="none", output_trust="trusted"
    ),
}


@pytest.fixture
def env(tmp_path):
    DELETED.clear()
    client = SentinelClient(
        SecurityPolicy(version="m5"),
        SentinelConfig(audit_db_path=os.path.join(tmp_path, "audit.db")),
    )
    tools = wrap_tools(
        [drop_table, adrop_table],
        client=client,
        agent_id="agent",
        session_id="conv-1",
        metadata=META,
        auth_token=TOKEN,
    )
    client.register_agent(
        "agent",
        credential=SecretStr(TOKEN),
        grants=[ToolGrant(tool=n) for n in META],
    )
    client.register_approver("dba", secret=KEY)
    yield client, tools
    client.close()


def graph(tools):
    g = StateGraph(MessagesState)
    g.add_node("tools", protected_tool_node(tools))
    g.add_edge(START, "tools")
    g.add_edge("tools", END)
    return g.compile()


def call(name, table, call_id):
    return {
        "messages": [
            AIMessage(
                content="",
                tool_calls=[
                    {
                        "name": name,
                        "args": {"name": table},
                        "id": call_id,
                        "type": "tool_call",
                    }
                ],
            )
        ]
    }


def content(out):
    [m] = [m for m in out["messages"] if isinstance(m, ToolMessage)]
    return m.content


def test_deferred_approval_then_the_identical_call_runs_once(env):
    client, tools = env
    app = graph(tools)
    assert (
        content(app.invoke(call("drop_table", "t1", "c1")))
        == "blocked: DESTRUCTIVE_TOOL"
    )
    assert DELETED == []
    [request] = client.pending_approvals(agent_id="agent", session_id="conv-1")
    assert request.arguments == {"name": "t1"}
    client.submit_approval(Approver("dba", KEY).approve(request))
    assert content(app.invoke(call("drop_table", "t1", "c2"))) == "dropped t1"
    assert (
        content(app.invoke(call("drop_table", "t1", "c3")))
        == "blocked: DESTRUCTIVE_TOOL"
    )
    assert DELETED == ["t1"]


def test_a_different_call_after_approval_stays_blocked(env):
    client, tools = env
    app = graph(tools)
    app.invoke(call("drop_table", "t1", "c1"))
    [request] = client.pending_approvals()
    client.submit_approval(Approver("dba", KEY).approve(request))
    out = app.invoke(call("drop_table", "users", "c2"))
    assert content(out) == "blocked: DESTRUCTIVE_TOOL" and DELETED == []


def test_inline_approval_on_the_async_path(env):
    client, tools = env
    client.set_approval_handler(Approver("dba", KEY).approve)

    async def main():
        return await graph(tools).ainvoke(call("adrop_table", "t2", "a1"))

    assert content(asyncio.run(main())) == "dropped t2" and DELETED == ["t2"]


def test_a_rejection_reaches_the_model_as_blocked(env):
    client, tools = env
    client.set_approval_handler(Approver("dba", KEY).reject)
    out = graph(tools).invoke(call("drop_table", "t3", "r1"))
    assert content(out) == "blocked: DESTRUCTIVE_TOOL" and DELETED == []


class FakeToolChat(GenericFakeChatModel):
    def bind_tools(self, tools, **kwargs):
        return self


def test_create_agent_retry_after_approval(env):
    client, tools = env
    step = {"name": "drop_table", "args": {"name": "t4"}, "type": "tool_call"}
    script = [
        AIMessage(content="", tool_calls=[{**step, "id": "g1"}]),
        AIMessage("waiting for approval"),
    ]
    agent = create_agent(
        FakeToolChat(messages=iter(script)),
        tools=tools,
        middleware=with_sentinel_guard(tools),
    )
    out = agent.invoke({"messages": [("user", "drop t4")]})
    assert content(out) == "blocked: DESTRUCTIVE_TOOL" and DELETED == []
    [request] = client.pending_approvals()
    client.submit_approval(Approver("dba", KEY).approve(request))
    retry = [
        AIMessage(content="", tool_calls=[{**step, "id": "g2"}]),
        AIMessage("done"),
    ]
    agent = create_agent(
        FakeToolChat(messages=iter(retry)),
        tools=tools,
        middleware=with_sentinel_guard(tools),
    )
    out = agent.invoke({"messages": [("user", "approved, go")]})
    assert content(out) == "dropped t4" and DELETED == ["t4"]
