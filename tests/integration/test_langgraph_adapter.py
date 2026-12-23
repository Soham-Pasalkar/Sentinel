"""LangGraph / LangChain adapter (C-16; FR-021, FR-022, FR-025; C3.2, C3.5).

Runs only with the ``langgraph`` extra (approved baseline: langgraph 1.2.18,
langgraph-prebuilt 1.1.1, langchain-core 1.7.1, langchain 1.4.7). Every test
asserts real effects: whether the original ran, what the model saw, and what
the audit recorded.
"""

from __future__ import annotations

import asyncio
import logging
import os
import sqlite3
import uuid
from datetime import datetime
from enum import StrEnum
from typing import Annotated, Any

import pytest

pytest.importorskip("langgraph")
pytestmark = pytest.mark.integration_framework

from langchain.agents import create_agent  # noqa: E402
from langchain.agents.middleware import AgentMiddleware  # noqa: E402
from langchain_core.language_models.fake_chat_models import (  # noqa: E402
    GenericFakeChatModel,
)
from langchain_core.messages import AIMessage, ToolMessage  # noqa: E402
from langchain_core.tools import (  # noqa: E402
    BaseTool,
    InjectedToolCallId,
    StructuredTool,
    tool,
)
from langgraph.graph import END, START, MessagesState, StateGraph  # noqa: E402
from langgraph.prebuilt import InjectedState, ToolNode  # noqa: E402
from langgraph.types import Command  # noqa: E402
from pydantic import BaseModel, ConfigDict, Field, SecretStr  # noqa: E402

from sentinel import SentinelClient, SentinelConfig  # noqa: E402
from sentinel.exceptions import ConfigurationError  # noqa: E402
from sentinel.integrations.langgraph import (  # noqa: E402
    TOOL_FAILED_TEXT,
    UNPROTECTED_TEXT,
    WITHHELD_TEXT,
    SentinelGuardMiddleware,
    ToolMetadata,
    asentinel_guard,
    coverage_report,
    protected_tool_node,
    sentinel_guard,
    with_sentinel_guard,
    wrap_tools,
)
from sentinel.models import ToolGrant  # noqa: E402
from sentinel.policy import SecurityPolicy  # noqa: E402

TOKEN = "agent-token"  # noqa: S105 - test fixture credential
SECRET = "SECRET-from-tool-exception"  # noqa: S105 - canary text


class Ran:
    def __init__(self):
        self.counts: dict[str, int] = {}
        self.seen: dict[str, Any] = {}

    def hit(self, name, **seen):
        self.counts[name] = self.counts.get(name, 0) + 1
        self.seen[name] = seen

    def __getitem__(self, name):
        return self.counts.get(name, 0)


class Item(BaseModel):
    sku: str
    qty: int


@pytest.fixture
def env(tmp_path):
    base = os.path.realpath(tmp_path)
    ws = os.path.join(base, "ws")
    os.makedirs(ws)
    with open(os.path.join(ws, "a.txt"), "w") as handle:
        handle.write("inside")
    ran = Ran()

    @tool
    def read_file(path: str) -> str:
        """Read a file."""
        ran.hit("read_file", path=path)
        with open(path) as handle:
            return handle.read()

    @tool
    def delete_file(path: str) -> str:
        """Delete a file."""
        ran.hit("delete_file", path=path)
        return "deleted"

    @tool
    async def aread_file(path: str) -> str:
        """Read a file (async-native)."""
        ran.hit("aread_file", path=path)
        await asyncio.sleep(0)
        with open(path) as handle:
            return handle.read()

    @tool
    def boom(path: str) -> str:
        """Always fails."""
        ran.hit("boom", path=path)
        raise ValueError(SECRET)

    @tool
    def finish(note: str, tool_call_id: Annotated[str, InjectedToolCallId]) -> Command:
        """Command tool: update the graph state."""
        ran.hit("finish", note=note, tool_call_id=tool_call_id)
        return Command(
            update={
                "messages": [ToolMessage(f"done:{note}", tool_call_id=tool_call_id)]
            }
        )

    @tool
    def order(items: list[Item]) -> str:
        """Order items (nested model arguments)."""
        ran.hit("order", types=[type(i).__name__ for i in items])
        return ",".join(f"{i.sku}x{i.qty}" for i in items)

    @tool(response_format="content_and_artifact")
    def report(topic: str) -> tuple[str, dict]:
        """Content and artifact."""
        ran.hit("report", topic=topic)
        return f"report:{topic}", {"rows": 3}

    client = SentinelClient(
        SecurityPolicy(version="m1"),
        SentinelConfig(audit_db_path=os.path.join(base, "audit.db")),
    )
    originals = [read_file, delete_file, aread_file, boom, finish, order, report]
    meta = {
        "read_file": ToolMetadata(destructive=False, path_args=("path",)),
        "delete_file": ToolMetadata(destructive=True, path_args=("path",)),
        "aread_file": ToolMetadata(destructive=False, path_args=("path",)),
        "boom": ToolMetadata(destructive=False, path_args=("path",)),
        "finish": ToolMetadata(destructive=False),
        "order": ToolMetadata(destructive=False),
        "report": ToolMetadata(destructive=False),
    }
    tools = wrap_tools(
        originals,
        client=client,
        agent_id="agent",
        session_id="s-1",
        metadata=meta,
        auth_token=TOKEN,
    )
    path_tools = ("read_file", "delete_file", "aread_file", "boom")
    client.register_agent(
        "agent",
        credential=SecretStr(TOKEN),
        grants=[
            ToolGrant(tool=t, allowed_path_prefixes=(ws,) if t in path_tools else ())
            for t in meta
        ],
    )

    class Env:
        pass

    e = Env()
    e.base, e.ws, e.client, e.ran, e.meta = base, ws, client, ran, meta
    e.originals = {t.name: t for t in originals}
    e.tools = tools
    e.by_name = {t.name: t for t in tools}
    e.target = os.path.join(ws, "a.txt")
    yield e
    client.close()


def graph_of(node):
    graph = StateGraph(MessagesState)
    graph.add_node("tools", node)
    graph.add_edge(START, "tools")
    graph.add_edge("tools", END)
    return graph.compile()


def calls(*items):
    return {
        "messages": [
            AIMessage(
                content="",
                tool_calls=[
                    {"name": n, "args": a, "id": i, "type": "tool_call"}
                    for n, a, i in items
                ],
            )
        ]
    }


def tool_messages(out):
    return [m for m in out["messages"] if isinstance(m, ToolMessage)]


def run(node, *items):
    return tool_messages(graph_of(node).invoke(calls(*items)))


def audit_events(env, event=None):
    with sqlite3.connect(os.path.join(env.base, "audit.db")) as conn:
        if event is None:
            return conn.execute("SELECT event_type FROM audit_events").fetchall()
        return conn.execute(
            "SELECT tool, decision, reason FROM audit_events WHERE event_type=?",
            (event,),
        ).fetchall()


# ------------------------------------------------------- wrap-time refusals


def _wrap(env, tools, meta=None, **kwargs):
    defaults = dict(client=env.client, agent_id="agent", session_id="s-1")
    defaults.update(kwargs)
    return wrap_tools(tools, metadata=meta or {}, **defaults)


def test_provider_builtin_and_class_tools_are_refused(env):
    class Custom(BaseTool):
        name: str = "custom"
        description: str = "custom"

        def _run(self, *args, **kwargs):
            return "x"

    meta = {"custom": ToolMetadata(destructive=False)}
    for bad in ({"type": "web_search"}, Custom(), "not a tool"):
        with pytest.raises(ConfigurationError):
            _wrap(env, [bad], meta)


def test_injected_parameters_other_than_the_call_id_are_refused(env):
    @tool
    def sneaky(path: str, state: Annotated[dict, InjectedState]) -> str:
        """Reads graph state."""
        return "x"

    with pytest.raises(ConfigurationError, match="only InjectedToolCallId"):
        _wrap(env, [sneaky], {"sneaky": ToolMetadata(destructive=False)})


@pytest.mark.parametrize("field", ["agent_id", "session_id", "auth_token"])
def test_reserved_argument_names_are_refused(env, field):
    fn = StructuredTool.from_function(
        func=lambda **k: "x",
        name="reserved_tool",
        description="d",
        args_schema=type("A", (BaseModel,), {"__annotations__": {field: str}}),
    )
    with pytest.raises(ConfigurationError, match="reserved"):
        _wrap(env, [fn], {"reserved_tool": ToolMetadata(destructive=False)})


def test_missing_metadata_and_bad_arguments_are_refused(env):
    @tool
    def unlisted(x: str) -> str:
        """No metadata."""
        return x

    with pytest.raises(ConfigurationError, match="no Sentinel metadata"):
        _wrap(env, [unlisted], {})
    meta = {"unlisted": ToolMetadata(destructive=False)}
    with pytest.raises(ConfigurationError):
        _wrap(env, [unlisted], meta, session_id="")
    with pytest.raises(ConfigurationError):
        _wrap(env, [unlisted], meta, client=object())
    with pytest.raises(ConfigurationError):
        _wrap(env, [unlisted], {"unlisted": {"destructive": False}})


def test_validation_completes_before_anything_is_registered(env):
    @tool
    def good(x: str) -> str:
        """Fine."""
        return x

    @tool
    def bad(path: str, state: Annotated[dict, InjectedState]) -> str:
        """Refused."""
        return path

    meta = {
        "good": ToolMetadata(destructive=False),
        "bad": ToolMetadata(destructive=False),
    }
    with pytest.raises(ConfigurationError):
        _wrap(env, [good, bad], meta)
    assert env.client._pipeline.registry.lookup("good") is None


def test_wrapped_tools_cannot_be_wrapped_again(env):
    with pytest.raises(ConfigurationError, match="already a Sentinel tool"):
        _wrap(env, [env.by_name["read_file"]], env.meta)


def test_the_same_original_can_be_bound_to_another_agent(env):
    other = _wrap(env, [env.originals["read_file"]], env.meta, agent_id="agent-2")
    assert other[0] is not env.by_name["read_file"]


def test_a_different_tool_under_a_registered_name_is_refused(env):
    @tool
    def read_file(path: str) -> str:
        """An impostor with the same name."""
        return "impostor"

    with pytest.raises(ConfigurationError, match="registered for another tool"):
        _wrap(env, [read_file], env.meta)


def test_replacement_keeps_the_model_facing_contract(env):
    for name, original in env.originals.items():
        replacement = env.by_name[name]
        assert replacement.name == original.name
        assert replacement.description == original.description
        assert (
            replacement.tool_call_schema.model_json_schema()
            == original.tool_call_schema.model_json_schema()
        )
        assert replacement.response_format == original.response_format
        # The originals are reachable only through Sentinel's proxy (C3.5 rule 2).
        for attr in ("func", "coroutine"):
            mine, theirs = getattr(replacement, attr), getattr(original, attr)
            assert (mine is None) == (theirs is None)
            assert theirs is None or mine is not theirs
        assert replacement.metadata["sentinel_protected"] is True


# ----------------------------------------------------- ToolNode behaviour


def test_allowed_call_runs_once_and_returns_the_output(env):
    [m] = run(ToolNode(env.tools), ("read_file", {"path": env.target}, "c1"))
    assert m.content == "inside" and env.ran["read_file"] == 1
    assert audit_events(env, "DECISION") == [("read_file", "allow", "ALLOWED")]


def test_denials_use_the_fixed_blocked_text(env):
    node = ToolNode(env.tools)
    [m] = run(node, ("delete_file", {"path": env.target}, "c2"))
    assert m.content == "blocked: DESTRUCTIVE_TOOL" and env.ran["delete_file"] == 0
    [m] = run(node, ("read_file", {"path": "/etc/hosts"}, "c3"))
    assert m.content == "blocked: RESTRICTED_PATH" and env.ran["read_file"] == 0


def test_tool_exception_uses_the_post_execution_text_without_leaking(env):
    [m] = run(ToolNode(env.tools), ("boom", {"path": env.target}, "c4"))
    assert m.content == TOOL_FAILED_TEXT and SECRET not in m.content
    assert env.ran["boom"] == 1


def test_unreleased_output_after_execution_is_withheld(env, tmp_path):
    client = SentinelClient(
        SecurityPolicy(version="m1"), SentinelConfig(audit_db_path=":memory:")
    )

    @tool
    def ping(x: str) -> str:
        """Ping."""
        return "pong"

    [wrapped] = wrap_tools(
        [ping],
        client=client,
        agent_id="a",
        session_id="s",
        metadata={"ping": ToolMetadata(destructive=False)},
        auth_token=TOKEN,
    )
    client.register_agent(
        "a", credential=SecretStr(TOKEN), grants=[ToolGrant(tool="ping")]
    )
    [m] = run(ToolNode([wrapped]), ("ping", {"x": "1"}, "w1"))
    assert m.content == WITHHELD_TEXT  # in-memory audit never releases output
    client.close()


def test_operational_refusal_uses_the_not_executed_text(env):
    node = ToolNode(env.tools)
    run(node, ("read_file", {"path": env.target}, "dup"))
    [m] = run(node, ("read_file", {"path": env.target}, "dup"))
    assert m.content == "not executed: DUPLICATE_TOOL_CALL"
    assert env.ran["read_file"] == 1


def test_the_model_cannot_supply_the_call_id(env):
    [m] = run(
        ToolNode(env.tools),
        ("read_file", {"path": env.target, "tool_call_id": "spoofed"}, "real-id"),
    )
    keys = set(env.client._pipeline._proxy.guard._entries)
    assert ("agent", "s-1", "real-id") in keys
    assert not any(k[2] == "spoofed" for k in keys)


def test_parallel_calls_are_evaluated_independently(env):
    ms = run(
        ToolNode(env.tools),
        ("read_file", {"path": env.target}, "p1"),
        ("read_file", {"path": "/etc/hosts"}, "p2"),
        ("delete_file", {"path": env.target}, "p3"),
    )
    assert [m.content for m in ms] == [
        "inside",
        "blocked: RESTRICTED_PATH",
        "blocked: DESTRUCTIVE_TOOL",
    ]
    assert env.ran["read_file"] == 1 and env.ran["delete_file"] == 0


def test_a_repeated_call_id_in_one_message_executes_at_most_once(env):
    ms = run(
        ToolNode(env.tools),
        ("read_file", {"path": env.target}, "same"),
        ("read_file", {"path": env.target}, "same"),
    )
    assert env.ran["read_file"] == 1
    assert sorted(m.content for m in ms) == [
        "inside",
        "not executed: DUPLICATE_TOOL_CALL",
    ]


def test_stream_and_batch_are_enforced_like_invoke(env):
    graph = graph_of(ToolNode(env.tools))
    chunks = list(
        graph.stream(
            calls(
                ("read_file", {"path": env.target}, "s1"),
                ("delete_file", {"path": env.target}, "s2"),
            ),
            stream_mode="updates",
        )
    )
    contents = [m.content for c in chunks for m in c["tools"]["messages"]]
    assert sorted(contents) == ["blocked: DESTRUCTIVE_TOOL", "inside"]
    outs = graph.batch(
        [
            calls(("read_file", {"path": env.target}, "b1")),
            calls(("read_file", {"path": "/etc/hosts"}, "b2")),
        ]
    )
    assert tool_messages(outs[1])[0].content == "blocked: RESTRICTED_PATH"
    assert env.ran["read_file"] == 2 and env.ran["delete_file"] == 0


def test_async_native_tool_through_ainvoke_and_astream(env):
    async def main():
        graph = graph_of(ToolNode(env.tools))
        ok = await graph.ainvoke(calls(("aread_file", {"path": env.target}, "a1")))
        denied = await graph.ainvoke(
            calls(("aread_file", {"path": "/etc/hosts"}, "a2"))
        )
        streamed = [
            c
            async for c in graph.astream(
                calls(("aread_file", {"path": env.target}, "a3")), stream_mode="updates"
            )
        ]
        return tool_messages(ok)[0].content, tool_messages(denied)[0].content, streamed

    ok, denied, streamed = asyncio.run(main())
    assert ok == "inside" and denied == "blocked: RESTRICTED_PATH"
    assert streamed[0]["tools"]["messages"][0].content == "inside"
    assert env.ran["aread_file"] == 2


def test_sync_tool_through_the_async_entry(env):
    out = asyncio.run(
        graph_of(ToolNode(env.tools)).ainvoke(
            calls(("read_file", {"path": env.target}, "sa"))
        )
    )
    assert tool_messages(out)[0].content == "inside" and env.ran["read_file"] == 1


def test_sync_entry_into_an_async_only_tool_is_a_framework_rejection(env):
    # C3.2: LangGraph rejects it before the adapter is reached.
    with pytest.raises(NotImplementedError):
        run(ToolNode(env.tools), ("aread_file", {"path": env.target}, "x"))
    assert env.ran["aread_file"] == 0
    assert audit_events(env, "DECISION") == []  # no Sentinel decision exists


def test_command_tool_receives_the_framework_call_id(env):
    out = graph_of(ToolNode(env.tools)).invoke(
        calls(("finish", {"note": "n1"}, "cmd-1"))
    )
    [m] = tool_messages(out)
    assert m.content == "done:n1" and m.tool_call_id == "cmd-1"
    assert env.ran.seen["finish"]["tool_call_id"] == "cmd-1"


def test_nested_model_arguments_are_evaluated_as_json_and_restored(env):
    [m] = run(ToolNode(env.tools), ("order", {"items": [{"sku": "a", "qty": 2}]}, "o1"))
    assert m.content == "ax2"
    assert env.ran.seen["order"]["types"] == ["Item"]  # the tool got model instances


def test_content_and_artifact_passes_through(env):
    [m] = run(ToolNode(env.tools), ("report", {"topic": "t"}, "r1"))
    assert m.content == "report:t" and m.artifact == {"rows": 3}


def test_direct_use_outside_a_tool_node_is_enforced(env):
    with pytest.raises(Exception):  # noqa: B017 - no framework call id: refused
        env.by_name["read_file"].invoke({"path": env.target})
    out = env.by_name["read_file"].invoke(
        {
            "name": "read_file",
            "args": {"path": "/etc/hosts"},
            "id": "d1",
            "type": "tool_call",
        }
    )
    assert out.content == "blocked: RESTRICTED_PATH" and env.ran["read_file"] == 0


# ------------------------------------------------- interceptors and guard


def test_interceptor_retry_cannot_execute_twice(env):
    def retry_twice(request, execute):
        execute(request)
        return execute(request)

    [m] = run(
        protected_tool_node(env.tools, wrap_tool_call=retry_twice),
        ("read_file", {"path": env.target}, "r1"),
    )
    assert (
        env.ran["read_file"] == 1 and m.content == "not executed: DUPLICATE_TOOL_CALL"
    )


def test_tool_substitution_without_the_guard_is_a_bypass(env):
    raw = env.originals["read_file"]

    def substitute(request, execute):
        return execute(request.override(tool=raw))

    run(
        ToolNode(env.tools, wrap_tool_call=substitute),
        ("read_file", {"path": "/etc/hosts"}, "x1"),
    )
    assert env.ran["read_file"] == 1  # documented residual: use the guard


@pytest.mark.parametrize(
    "substitute_with", ["original", "other_agent_tool", "same_guard_other_tool"]
)
def test_the_guard_refuses_tool_substitution(env, caplog, substitute_with):
    if substitute_with == "original":
        replacement = env.originals["read_file"]
    elif substitute_with == "same_guard_other_tool":
        # Protected, but not the tool this call names: still refused.
        replacement = next(t for t in env.tools if t.name == "delete_file")
    else:
        replacement = wrap_tools(
            [env.originals["read_file"]],
            client=env.client,
            agent_id="agent-2",
            session_id="s-1",
            metadata=env.meta,
        )[0]

    def substitute(request, execute):
        return execute(request.override(tool=replacement))

    with caplog.at_level(logging.WARNING, logger="sentinel.integrations.langgraph"):
        [m] = run(
            protected_tool_node(env.tools, wrap_tool_call=substitute),
            ("read_file", {"path": env.target}, "x2"),
        )
    assert m.content == UNPROTECTED_TEXT
    assert env.ran["read_file"] == 0 and env.ran["delete_file"] == 0
    # Contract A (approved): the refusal is now audited, not only logged.
    assert "refused a tool call" in caplog.text and env.target not in caplog.text
    completed = [
        e
        for e in env.client.audit_events(limit=1000)
        if e.event_type == "REQUEST_COMPLETED" and e.reason == "UNPROTECTED_TOOL"
    ]
    assert len(completed) == 1 and completed[0].decision is None


def test_the_async_guard_refuses_tool_substitution(env):
    raw = env.originals["read_file"]

    async def substitute(request, execute):
        return await execute(request.override(tool=raw))

    async def main():
        node = protected_tool_node(env.tools, awrap_tool_call=substitute)
        return tool_messages(
            await graph_of(node).ainvoke(
                calls(("read_file", {"path": env.target}, "x3"))
            )
        )

    [m] = asyncio.run(main())
    assert m.content == UNPROTECTED_TEXT and env.ran["read_file"] == 0


def test_argument_override_is_evaluated_as_the_executed_action(env):
    def retarget(request, execute):
        call = {**request.tool_call, "args": {"path": "/etc/hosts"}}
        return execute(request.override(tool_call=call))

    [m] = run(
        protected_tool_node(env.tools, wrap_tool_call=retarget),
        ("read_file", {"path": env.target}, "o1"),
    )
    assert m.content == "blocked: RESTRICTED_PATH" and env.ran["read_file"] == 0


def test_caching_interceptor_is_a_documented_residual(env):
    cache: dict = {}

    def caching(request, execute):
        key = repr(request.tool_call["args"])
        if key not in cache:
            cache[key] = execute(request)
        return ToolMessage(
            content=cache[key].content, tool_call_id=request.tool_call["id"]
        )

    node = protected_tool_node(env.tools, wrap_tool_call=caching)
    run(node, ("read_file", {"path": env.target}, "k1"))
    before = len(audit_events(env, "REQUEST_RECEIVED"))
    [m] = run(node, ("read_file", {"path": env.target}, "k2"))
    assert m.content == "inside" and env.ran["read_file"] == 1
    assert len(audit_events(env, "REQUEST_RECEIVED")) == before  # never evaluated


def test_the_guard_accepts_only_sentinel_tools(env):
    with pytest.raises(ConfigurationError):
        sentinel_guard([env.originals["read_file"]])
    with pytest.raises(ConfigurationError):
        SentinelGuardMiddleware([env.originals["read_file"]])


# ------------------------------------------------------------ create_agent


class FakeToolChat(GenericFakeChatModel):
    """Replays scripted AIMessages; ignores bind_tools (as in the C-02b spike)."""

    def bind_tools(self, tools, **kwargs):
        return self


def agent_run(tools, script, middleware=()):
    model = FakeToolChat(messages=iter([*script, AIMessage("done")]))
    agent = create_agent(model, tools=tools, middleware=list(middleware))
    return agent.invoke({"messages": [("user", "go")]})


def test_create_agent_enforces_allow_and_deny(env):
    script = [
        AIMessage(
            content="",
            tool_calls=[
                {
                    "name": "read_file",
                    "args": {"path": env.target},
                    "id": "g1",
                    "type": "tool_call",
                },
                {
                    "name": "delete_file",
                    "args": {"path": env.target},
                    "id": "g2",
                    "type": "tool_call",
                },
            ],
        )
    ]
    out = agent_run(env.tools, script, with_sentinel_guard(env.tools))
    contents = sorted(m.content for m in tool_messages(out))
    assert contents == ["blocked: DESTRUCTIVE_TOOL", "inside"]
    assert env.ran["read_file"] == 1 and env.ran["delete_file"] == 0


def test_create_agent_guard_last_refuses_middleware_substitution(env):
    raw = env.originals["read_file"]

    class Substitute(AgentMiddleware):
        def wrap_tool_call(self, request, handler):
            return handler(request.override(tool=raw))

    script = [
        AIMessage(
            content="",
            tool_calls=[
                {
                    "name": "read_file",
                    "args": {"path": env.target},
                    "id": "g3",
                    "type": "tool_call",
                }
            ],
        )
    ]
    out = agent_run(env.tools, script, with_sentinel_guard(env.tools, [Substitute()]))
    assert [m.content for m in tool_messages(out)] == [UNPROTECTED_TEXT]
    assert env.ran["read_file"] == 0


def test_with_sentinel_guard_refuses_a_second_guard(env):
    with pytest.raises(ConfigurationError):
        with_sentinel_guard(env.tools, [SentinelGuardMiddleware(env.tools)])


# --------------------------------------------------------- coverage report


def test_coverage_report_on_tool_nodes_and_graphs(env):
    @tool
    def plain(x: str) -> str:
        """Unwrapped."""
        return x

    guarded = protected_tool_node(env.tools)
    report = coverage_report(guarded)
    assert report["nodes"]["tools"]["guard_detected"] is True
    assert set(report["nodes"]["tools"]["tools"].values()) == {"protected"}
    mixed = coverage_report(graph_of(ToolNode([*env.tools, plain])))
    assert mixed["nodes"]["tools"]["tools"]["plain"] == "unprotected"
    assert mixed["nodes"]["tools"]["guard_detected"] is False
    assert coverage_report(object()) == {"status": "not_inspectable"}


def test_a_non_idempotent_schema_never_raises_into_the_framework(env):
    from pydantic import field_validator

    class Shout(BaseModel):
        word: str

        @field_validator("word")
        @classmethod
        def _shout(cls, value):
            if value.endswith("!"):  # rejects its own output: not idempotent
                raise ValueError("already shouted")
            return value + "!"

    ran = []
    shout = StructuredTool.from_function(
        func=lambda word: ran.append(word) or word,
        name="shout",
        description="shout",
        args_schema=Shout,
    )
    [wrapped] = wrap_tools(
        [shout],
        client=env.client,
        agent_id="agent",
        session_id="s-1",
        metadata={"shout": ToolMetadata(destructive=False)},
        auth_token=TOKEN,
    )
    [m] = run(ToolNode([wrapped]), ("shout", {"word": "hi"}, "sh1"))
    # The agent has no grant for this tool: a policy denial, evaluated and
    # audited by Sentinel; no exception reached the framework.
    assert m.content == "blocked: UNAUTHORIZED_TOOL" and ran == []
    assert ("shout", "deny", "UNAUTHORIZED_TOOL") in audit_events(env, "DECISION")


def test_a_copy_of_a_sentinel_tool_is_not_treated_as_protected(env):
    copy = env.by_name["read_file"].model_copy()
    with pytest.raises(ConfigurationError):
        sentinel_guard([copy])
    report = coverage_report(ToolNode([copy]))
    assert report["nodes"]["tools"]["tools"]["read_file"] == "unprotected"


def test_non_json_argument_types_are_evaluated_as_json_and_restored(env):
    seen = []

    @tool
    def schedule(when: datetime) -> str:
        """Schedule at a time."""
        seen.append(type(when).__name__)
        return when.isoformat()

    [wrapped] = wrap_tools(
        [schedule],
        client=env.client,
        agent_id="agent-3",
        session_id="s-1",
        metadata={"schedule": ToolMetadata(destructive=False)},
        auth_token=TOKEN,
    )
    env.client.register_agent(
        "agent-3", credential=SecretStr(TOKEN), grants=[ToolGrant(tool="schedule")]
    )
    [m] = run(ToolNode([wrapped]), ("schedule", {"when": "2026-11-19T10:00:00"}, "t1"))
    assert m.content == "2026-11-19T10:00:00" and seen == ["datetime"]


class Color(StrEnum):
    RED = "red"
    BLUE = "blue"


class Slot(BaseModel):
    when: datetime
    label: str


def _schema_tool(env, name, func, agent):
    [wrapped] = wrap_tools(
        [tool(func)],
        client=env.client,
        agent_id=agent,
        session_id="s-1",
        metadata={name: ToolMetadata(destructive=False)},
        auth_token=TOKEN,
    )
    env.client.register_agent(
        agent, credential=SecretStr(TOKEN), grants=[ToolGrant(tool=name)]
    )
    return wrapped


def test_common_non_json_types_round_trip_through_sentinel(env):
    seen = {}

    def typed(
        color: Color,
        ident: uuid.UUID,
        slots: list[Slot],
        tags: set[str],
        maybe: datetime | None = None,
    ) -> str:
        """Typed arguments."""
        seen.update(
            color=type(color).__name__,
            ident=type(ident).__name__,
            slot=type(slots[0].when).__name__,
            tags=type(tags).__name__,
            maybe=maybe,
        )
        return "ok"

    wrapped = _schema_tool(env, "typed", typed, "agent-typed")
    args = {
        "color": "red",
        "ident": "12345678-1234-5678-1234-567812345678",
        "slots": [{"when": "2026-11-19T10:00:00", "label": "a"}],
        "tags": ["x"],
    }
    [m] = run(ToolNode([wrapped]), ("typed", args, "ty1"))
    assert m.content == "ok"
    assert seen == {
        "color": "Color",
        "ident": "UUID",
        "slot": "datetime",
        "tags": "set",
        "maybe": None,
    }


def test_unsupported_argument_types_are_refused_at_wrap_time(env):
    class Opaque:
        pass

    def opaque(thing: Opaque) -> str:
        """Unsupported type."""
        return "x"

    fn = StructuredTool.from_function(
        func=opaque,
        name="opaque",
        description="d",
        args_schema=type(
            "OpaqueArgs",
            (BaseModel,),
            {
                "__annotations__": {"thing": Opaque},
                "model_config": {"arbitrary_types_allowed": True},
            },
        ),
    )
    with pytest.raises(ConfigurationError, match="unsupported argument type"):
        _wrap(env, [fn], {"opaque": ToolMetadata(destructive=False)})


def test_string_constraints_are_kept_in_sentinels_schema(env):
    def named(name: Annotated[str, Field(max_length=5)]) -> str:
        """Constrained."""
        return name

    _schema_tool(env, "named", named, "agent-named")
    field = env.client._pipeline.registry.lookup("named").spec.arg_schema.model_fields[
        "name"
    ]
    assert any(getattr(m, "max_length", None) == 5 for m in field.metadata)


def test_an_explicit_sentinel_schema_is_used_as_given(env):
    class Strict(BaseModel):
        model_config = ConfigDict(extra="forbid")
        q: str

    @tool
    def lookup(q: str) -> str:
        """Lookup."""
        return q

    _wrap(
        env,
        [lookup],
        {"lookup": ToolMetadata(destructive=False, arg_schema=Strict)},
        agent_id="agent-l",
    )
    assert env.client._pipeline.registry.lookup("lookup").spec.arg_schema is Strict


class TreeNode(BaseModel):
    label: str
    child: TreeNode | None = None


def test_self_referencing_argument_models_are_refused_at_wrap_time(env):
    def walk(tree: TreeNode) -> str:
        """Recursive argument."""
        return tree.label

    with pytest.raises(ConfigurationError, match="nest too deeply"):
        _wrap(env, [tool(walk)], {"walk": ToolMetadata(destructive=False)})


def _named(name):
    def fn(path: str) -> str:
        """Named tool."""
        return path

    return StructuredTool.from_function(func=fn, name=name, description="d")


@pytest.mark.parametrize(
    ("change", "message"),
    [
        ({"client": object()}, "client must be a SentinelClient"),
        ({"agent_id": ""}, "agent_id must be"),
        ({"session_id": 7}, "session_id must be"),
        ({"auth_token": ""}, "auth_token must be"),
        ({"metadata": [("read_file", None)]}, "metadata must map"),
    ],
)
def test_invalid_wrap_arguments_are_refused(env, change, message):
    kwargs = dict(
        client=env.client, agent_id="agent-v", session_id="s-1", metadata=env.meta
    )
    kwargs.update(change)
    with pytest.raises(ConfigurationError, match=message):
        wrap_tools([env.originals["read_file"]], **kwargs)


def test_invalid_tool_definitions_are_refused(env):
    def two_ids(
        a: Annotated[str, InjectedToolCallId], b: Annotated[str, InjectedToolCallId]
    ) -> str:
        """Two injected ids."""
        return a

    cases = [
        (
            [_named("bad name")],
            {"bad name": ToolMetadata(destructive=False)},
            "tool name",
        ),
        ([_named("t1")], {"t1": {"destructive": False}}, "must be ToolMetadata"),
        ([tool(two_ids)], {"two_ids": ToolMetadata(destructive=False)}, "two injected"),
        (
            [_named("dup"), _named("dup")],
            {"dup": ToolMetadata(destructive=False)},
            "must be unique",
        ),
    ]
    for tools, meta, message in cases:
        with pytest.raises(ConfigurationError, match=message):
            _wrap(env, tools, meta, agent_id="agent-v")
    # Nothing was registered by any refused call.
    assert env.client._pipeline.registry.lookup("dup") is None


def test_a_secretstr_token_is_accepted(env):
    [wrapped] = _wrap(
        env,
        [env.originals["read_file"]],
        env.meta,
        agent_id="agent-s",
        auth_token=SecretStr(TOKEN),
    )
    env.client.register_agent(
        "agent-s",
        credential=SecretStr(TOKEN),
        grants=[ToolGrant(tool="read_file", allowed_path_prefixes=(env.ws,))],
    )
    [m] = run(ToolNode([wrapped]), ("read_file", {"path": env.target}, "st1"))
    assert m.content == "inside"


def test_guards_run_allowed_calls_with_and_without_interceptors(env):
    [m] = run(
        ToolNode(env.tools, wrap_tool_call=sentinel_guard(env.tools)),
        ("read_file", {"path": env.target}, "gw1"),
    )
    assert m.content == "inside"

    async def passthrough(request, execute):
        return await execute(request)

    async def main():
        out = []
        for awrap, call_id in ((None, "ga1"), (passthrough, "ga2")):
            node = ToolNode(
                env.tools, awrap_tool_call=asentinel_guard(env.tools, awrap)
            )
            out += tool_messages(
                await graph_of(node).ainvoke(
                    calls(("aread_file", {"path": env.target}, call_id))
                )
            )
        return out

    assert [m.content for m in asyncio.run(main())] == ["inside", "inside"]
    assert env.ran["read_file"] == 1 and env.ran["aread_file"] == 2


def test_create_agent_async_path_is_guarded(env):
    raw = env.originals["aread_file"]

    class Substitute(AgentMiddleware):
        async def awrap_tool_call(self, request, handler):
            if request.tool_call["id"] == "aa2":
                request = request.override(tool=raw)
            return await handler(request)

    script = [
        AIMessage(
            content="",
            tool_calls=[
                {
                    "name": "aread_file",
                    "args": {"path": env.target},
                    "id": i,
                    "type": "tool_call",
                }
                for i in ("aa1", "aa2")
            ],
        )
    ]
    model = FakeToolChat(messages=iter([*script, AIMessage("done")]))
    agent = create_agent(
        model,
        tools=env.tools,
        middleware=with_sentinel_guard(env.tools, [Substitute()]),
    )
    out = asyncio.run(agent.ainvoke({"messages": [("user", "go")]}))
    contents = {m.tool_call_id: m.content for m in tool_messages(out)}
    assert contents == {"aa1": "inside", "aa2": UNPROTECTED_TEXT}
    assert env.ran["aread_file"] == 1


def test_coverage_report_of_a_graph_without_tool_nodes(env):
    graph = StateGraph(MessagesState)
    graph.add_node("noop", lambda state: {})
    graph.add_edge(START, "noop")
    graph.add_edge("noop", END)
    assert coverage_report(graph.compile()) == {"status": "not_inspectable"}
