"""M-7 delegation through the LangGraph adapter (sync, async, parallel, agent)."""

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

SENT: list[str] = []
LEAD_TOKEN, HELPER_TOKEN = "lead-tok", "helper-tok"  # noqa: S105 - test credentials
SECRET = "cnry-lg-delegation"  # noqa: S105 - a canary, not a credential


@tool
def lookup(q: str) -> str:
    """Look something up internally."""
    return SECRET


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


META = {
    "lookup": ToolMetadata(
        destructive=False, effect="none", output_trust="trusted", sensitive_output=True
    ),
    "email": ToolMetadata(destructive=False, effect="external", output_trust="trusted"),
    "aemail": ToolMetadata(
        destructive=False, effect="external", output_trust="trusted"
    ),
}
ORIGINALS = [lookup, email, aemail]


@pytest.fixture
def env(tmp_path):
    SENT.clear()
    client = SentinelClient(
        SecurityPolicy(version="m7"),
        SentinelConfig(audit_db_path=os.path.join(tmp_path, "audit.db")),
    )
    parent_tools = wrap_tools(
        ORIGINALS,
        client=client,
        agent_id="lead",
        session_id="job",
        metadata=META,
        auth_token=LEAD_TOKEN,
    )
    client.register_agent(
        "lead",
        credential=SecretStr(LEAD_TOKEN),
        grants=[ToolGrant(tool=n) for n in META],
    )
    client.register_agent("helper", credential=SecretStr(HELPER_TOKEN))  # no grants
    token = client.delegate(
        "lead",
        child_agent_id="helper",
        session_id="job",
        tools={"lookup", "aemail", "email"},
        effects={"none", "external"},
        max_calls=4,
        issuer_auth_token=LEAD_TOKEN,
    )
    child_tools = wrap_tools(
        ORIGINALS,
        client=client,
        agent_id="helper",
        session_id="job",
        metadata=META,
        auth_token=HELPER_TOKEN,
        delegation=token,
    )
    yield client, parent_tools, child_tools, token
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
                    {"name": n, "args": {"q": q}, "id": i, "type": "tool_call"}
                    for n, q, i in items
                ],
            )
        ]
    }


def contents(out):
    return [m.content for m in out["messages"] if isinstance(m, ToolMessage)]


def test_a_child_works_within_its_delegation(env):
    client, _, child, _ = env
    assert contents(graph(child).invoke(calls(("email", "hi", "c1")))) == ["sent"]
    assert SENT == ["hi"]


def test_child_labels_gate_the_parent_and_revocation_stops_the_child(env):
    client, parent, child, token = env
    assert contents(graph(child).invoke(calls(("lookup", "x", "c1")))) == [SECRET]
    out = graph(parent).invoke(calls(("email", "leak", "p1")))
    assert contents(out) == ["blocked: SENSITIVE_CONTEXT"]
    client.revoke_delegation(token)
    out = graph(child).invoke(calls(("lookup", "y", "c2")))
    assert contents(out) == ["blocked: UNAUTHORIZED_AGENT"] and SENT == []


def test_async_and_parallel_children_share_the_delegated_budget(env):
    _, _, child, _ = env

    async def main():
        return await graph(child).ainvoke(
            calls(*[("aemail", str(i), f"a{i}") for i in range(7)])
        )

    out = asyncio.run(main())
    assert contents(out).count("sent") == 4 and len(SENT) == 4
    assert contents(out).count("blocked: BUDGET_EXCEEDED") == 3


class FakeToolChat(GenericFakeChatModel):
    def bind_tools(self, tools, **kwargs):
        return self


def test_create_agent_child_is_bounded_by_its_delegation(env):
    _, _, child, _ = env
    script = [
        AIMessage(
            content="",
            tool_calls=[
                {
                    "name": "email",
                    "args": {"q": str(i)},
                    "id": f"g{i}",
                    "type": "tool_call",
                }
            ],
        )
        for i in range(6)
    ]
    agent = create_agent(
        FakeToolChat(messages=iter([*script, AIMessage("done")])),
        tools=child,
        middleware=with_sentinel_guard(child),
    )
    out = agent.invoke({"messages": [("user", "go")]})
    assert contents(out).count("sent") == 4 and len(SENT) == 4


def test_a_token_for_another_agent_or_session_is_refused_at_wrap_time(env):
    client, _, _, token = env
    for agent, session in (("lead", "job"), ("helper", "other")):
        with pytest.raises(ConfigurationError):
            wrap_tools(
                ORIGINALS,
                client=client,
                agent_id=agent,
                session_id=session,
                metadata=META,
                delegation=token,
            )
