"""M-6 resource limits through the LangGraph adapter (sync, async, parallel, agent)."""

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

from sentinel import SentinelClient, SentinelConfig  # noqa: E402
from sentinel.exceptions import ConfigurationError  # noqa: E402
from sentinel.integrations.langgraph import (  # noqa: E402
    ToolMetadata,
    protected_tool_node,
    with_sentinel_guard,
    wrap_tools,
)
from sentinel.models import ToolGrant  # noqa: E402
from sentinel.policy import SecurityPolicy  # noqa: E402

TOKEN = "tok"  # noqa: S105 - test credential
POSTED: list[str] = []


@tool
def post(text: str) -> str:
    """Post a message."""
    POSTED.append(text)
    return "posted"


@tool
async def apost(text: str) -> str:
    """Post a message (async)."""
    POSTED.append(text)
    return "posted"


@tool
async def wait(text: str) -> str:
    """Wait too long."""
    await asyncio.sleep(5)
    return "late"


META = {
    "post": ToolMetadata(destructive=False, effect="external", output_trust="trusted"),
    "apost": ToolMetadata(destructive=False, effect="external", output_trust="trusted"),
    "wait": ToolMetadata(
        destructive=False, effect="none", output_trust="trusted", timeout_seconds=0.05
    ),
}


@pytest.fixture
def tools(tmp_path):
    POSTED.clear()
    client = SentinelClient(
        SecurityPolicy(version="m6"),
        SentinelConfig(
            audit_db_path=os.path.join(tmp_path, "audit.db"),
            max_calls_per_session=20,
            max_external_calls_per_session=3,
        ),
    )
    wrapped = wrap_tools(
        [post, apost, wait],
        client=client,
        agent_id="agent",
        session_id="conv",
        metadata=META,
        auth_token=TOKEN,
    )
    client.register_agent(
        "agent", credential=SecretStr(TOKEN), grants=[ToolGrant(tool=n) for n in META]
    )
    yield wrapped
    client.close()


def graph(tools):
    g = StateGraph(MessagesState)
    g.add_node("tools", protected_tool_node(tools))
    g.add_edge(START, "tools")
    g.add_edge("tools", END)
    return g.compile()


def calls(*items):
    return {
        "messages": [
            AIMessage(
                content="",
                tool_calls=[
                    {"name": n, "args": {"text": t}, "id": i, "type": "tool_call"}
                    for n, t, i in items
                ],
            )
        ]
    }


def contents(out):
    return [m.content for m in out["messages"] if isinstance(m, ToolMessage)]


def test_a_sync_loop_stops_at_the_budget(tools):
    app = graph(tools)
    seen = [contents(app.invoke(calls(("post", str(i), f"c{i}"))))[0] for i in range(6)]
    assert seen == ["posted"] * 3 + ["blocked: BUDGET_EXCEEDED"] * 3
    assert len(POSTED) == 3


def test_parallel_calls_cannot_overrun_the_budget(tools):
    out = graph(tools).invoke(calls(*[("post", str(i), f"p{i}") for i in range(8)]))
    assert contents(out).count("posted") == 3 and len(POSTED) == 3


def test_async_path_budget_and_timeout(tools):
    async def main():
        app = graph(tools)
        seen = [
            contents(await app.ainvoke(calls(("apost", str(i), f"a{i}"))))[0]
            for i in range(4)
        ]
        late = contents(await app.ainvoke(calls(("wait", "x", "w1"))))[0]
        return seen, late

    seen, late = asyncio.run(main())
    assert seen == ["posted"] * 3 + ["blocked: BUDGET_EXCEEDED"]
    assert late == "output withheld (execution may have occurred)"


class FakeToolChat(GenericFakeChatModel):
    def bind_tools(self, tools, **kwargs):
        return self


def test_create_agent_loop_is_bounded(tools):
    script = [
        AIMessage(
            content="",
            tool_calls=[
                {
                    "name": "post",
                    "args": {"text": str(i)},
                    "id": f"g{i}",
                    "type": "tool_call",
                }
            ],
        )
        for i in range(6)
    ]
    agent = create_agent(
        FakeToolChat(messages=iter([*script, AIMessage("done")])),
        tools=tools,
        middleware=with_sentinel_guard(tools),
    )
    out = agent.invoke({"messages": [("user", "spam")]})
    assert contents(out).count("blocked: BUDGET_EXCEEDED") == 3 and len(POSTED) == 3


@pytest.mark.parametrize(
    "meta",
    [
        ToolMetadata(destructive=False, timeout_seconds=0),
        ToolMetadata(destructive=False, timeout_seconds=float("inf")),
        ToolMetadata(destructive=False, call_limit=2.5),  # type: ignore[arg-type]
        ToolMetadata(destructive=False, call_limit=0),
        ToolMetadata(destructive=False, call_limit=1, limit_group=""),
    ],
)
def test_invalid_resource_declarations_are_refused_at_wrap_time(tmp_path, meta):
    client = SentinelClient(
        SecurityPolicy(version="m6"),
        SentinelConfig(audit_db_path=os.path.join(tmp_path, "x.db")),
    )
    try:
        with pytest.raises(ConfigurationError):
            wrap_tools(
                [post],
                client=client,
                agent_id="a",
                session_id="s",
                metadata={"post": meta},
            )
    finally:
        client.close()
