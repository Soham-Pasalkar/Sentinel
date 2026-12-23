"""M-9 deployment rules through the LangGraph adapter."""

from __future__ import annotations

import asyncio
import os

import pytest

pytest.importorskip("langgraph")
pytestmark = pytest.mark.integration_framework

from langchain_core.messages import AIMessage  # noqa: E402
from langchain_core.tools import tool  # noqa: E402
from langgraph.graph import END, START, MessagesState, StateGraph  # noqa: E402
from pydantic import SecretStr  # noqa: E402

from sentinel import SentinelClient, SentinelConfig  # noqa: E402
from sentinel.integrations.langgraph import (  # noqa: E402
    ToolMetadata,
    protected_tool_node,
    wrap_tools,
)
from sentinel.models import ToolGrant  # noqa: E402
from sentinel.policy import SecurityPolicy  # noqa: E402

SENT: list[str] = []
TOKEN = "tok"  # noqa: S105 - test credential


@tool
def email(q: str) -> str:
    """Send an email."""
    SENT.append(q)
    return "sent"


@tool
async def aemail(q: str) -> str:
    """Send an email (async)."""
    SENT.append(q)
    return "sent"


@tool
def lookup(q: str) -> str:
    """Look something up."""
    return "found"


META = {
    "email": ToolMetadata(destructive=False, effect="external", output_trust="trusted"),
    "aemail": ToolMetadata(
        destructive=False, effect="external", output_trust="trusted"
    ),
    "lookup": ToolMetadata(destructive=False, effect="none", output_trust="trusted"),
}


@pytest.fixture
def tools(tmp_path):
    SENT.clear()
    client = SentinelClient(
        SecurityPolicy(
            version="m9",
            rules=[
                {
                    "id": "no-egress",
                    "effect": "deny",
                    "tools": "*",
                    "effects": ["external"],
                }
            ],
        ),
        SentinelConfig(audit_db_path=os.path.join(tmp_path, "audit.db")),
    )
    wrapped = wrap_tools(
        [email, aemail, lookup],
        client=client,
        agent_id="a",
        session_id="s",
        metadata=META,
        auth_token=TOKEN,
    )
    client.register_agent(
        "a", credential=SecretStr(TOKEN), grants=[ToolGrant(tool=n) for n in META]
    )
    yield wrapped
    client.close()


def run(tools, *names, use_async=False):
    g = StateGraph(MessagesState)
    g.add_node("tools", protected_tool_node(tools))
    g.add_edge(START, "tools")
    g.add_edge("tools", END)
    graph = g.compile()
    state = {
        "messages": [
            AIMessage(
                content="",
                tool_calls=[
                    {"name": n, "args": {"q": "hi"}, "id": f"t{i}", "type": "tool_call"}
                    for i, n in enumerate(names)
                ],
            )
        ]
    }
    out = asyncio.run(graph.ainvoke(state)) if use_async else graph.invoke(state)
    return [m.content for m in out["messages"][1:]]


def test_the_model_sees_the_rule_refusal_and_nothing_is_sent(tools):
    assert run(tools, "email", "lookup") == ["blocked: POLICY_RULE", "found"]
    assert SENT == []


def test_the_async_path_applies_the_rule(tools):
    seen = run(tools, "email", "aemail", "lookup", use_async=True)
    assert seen == ["blocked: POLICY_RULE", "blocked: POLICY_RULE", "found"]
    assert SENT == []
