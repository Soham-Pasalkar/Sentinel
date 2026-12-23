# LangGraph and LangChain integration

`sentinel.integrations.langgraph` puts Sentinel between a LangGraph or LangChain agent and its tools. You wrap your tools once. After that, every tool call the model makes is checked by Sentinel before the tool runs, and the result is recorded in the audit log.

```bash
pip install 'sentinel-ai[langgraph]'
```

The extra pins the tested baseline: langgraph 1.2.18, langgraph-prebuilt 1.1.1, langchain-core 1.7.1 and langchain 1.4.7. Other versions are not supported.

## Quick start

```python
from langchain_core.tools import tool
from pydantic import SecretStr
from sentinel import SentinelClient, SentinelConfig
from sentinel.integrations.langgraph import ToolMetadata, protected_tool_node, wrap_tools
from sentinel.models import ToolGrant
from sentinel.policy import SecurityPolicy

@tool
def read_file(path: str) -> str:
    """Read a file."""
    ...

client = SentinelClient(SecurityPolicy(version="v1"), SentinelConfig(audit_db_path="audit.db"))
client.register_agent(
    "support-agent",
    credential=SecretStr(token),
    grants=[ToolGrant(tool="read_file", allowed_path_prefixes=("/srv/data",))],
)

tools = wrap_tools(
    [read_file],
    client=client,
    agent_id="support-agent",
    session_id=session_id,              # one per conversation
    metadata={"read_file": ToolMetadata(destructive=False, path_args=("path",))},
    auth_token=token,
)

node = protected_tool_node(tools)       # a ToolNode with the Sentinel guard installed
```

To use `create_agent`, pass the guard as the **last** middleware:

```python
from langchain.agents import create_agent
from sentinel.integrations.langgraph import with_sentinel_guard

agent = create_agent(model, tools=tools, middleware=with_sentinel_guard(tools, my_middleware))
```

Give the model only the tools returned by `wrap_tools`. The originals are registered with Sentinel, and from then on only Sentinel runs them.

## What the model sees

A tool call never raises an exception into the framework. The model receives one of these:

| Outcome | Tool message |
|---|---|
| Allowed | The tool's return value after output mediation: a string, data, a `ToolMessage`, a `Command`, or a content-and-artifact pair. Credentials and model control tokens are replaced by visible markers; everything else is unchanged ([output mediation](../security/output_mediation.md)) |
| Denied, or approval required | `blocked: <REASON>`, for example `blocked: DESTRUCTIVE_TOOL` |
| Refused before the tool ran | `not executed: <CODE>`, for example `not executed: DUPLICATE_TOOL_CALL` |
| Refused by the guard | `not executed: UNPROTECTED_TOOL` |
| The tool raised an error | `tool failed (execution may have occurred)` (the error text is not shown) |
| The tool ran but its output was withheld (instructions, an over-limit or unsupported output, an audit failure) | `output withheld (execution may have occurred)` |

The guard refuses a call when an interceptor or middleware has swapped the call's tool for one that `wrap_tools` did not create, or for a different protected tool. It logs a warning with the sanitized tool name.

**Guard refusals are not written to the audit log yet.** This is pending owner decision A.

### Framework objects a tool returns

- **`ToolMessage`:** must answer the current call (its `tool_call_id`). Every field is inspected.
- **`Command`:** its `update`, `goto` and `resume` must be plain data, plus `ToolMessage`s for the current call. Any other message type is withheld. This includes an `AIMessage` carrying `tool_calls`, which would let a tool's result inject the next tool call. `Send` objects and `graph` values other than `None` or `Command.PARENT` are withheld too.
- **Other objects:** objects that are not plain data (for example Pydantic models or `datetime` values) are withheld. Return `model_dump(mode="json")` or strings instead.

## Information flow

Pass the information-flow declarations ([information flow](../security/information_flow.md)) in `ToolMetadata`:

```python
ToolMetadata(destructive=False, effect="none", output_trust="trusted", sensitive_output=True)   # internal docs
ToolMetadata(destructive=False, effect="external", output_trust="untrusted")                    # web fetch
ToolMetadata(destructive=False, effect=lambda a: "internal" if own_domain(a["to"]) else "external")  # email
```

- **Session binding.** The session is the `session_id` given to `wrap_tools`, and the model cannot change it. Wrap tools once per conversation, and call `client.end_session(agent_id, session_id)` when the conversation ends.
- **What the model sees.** After untrusted or sensitive output, a call with an external or undeclared effect returns `blocked: UNTRUSTED_CONTEXT` or `blocked: SENSITIVE_CONTEXT`.
- **Invalid declarations** are refused at wrap time.

## Approvals

When a call needs approval, the model sees `blocked: <REASON>` and a ticket is opened (once an approver is registered; see [approvals](../security/approvals.md)).
- **Inline approval:** with `client.set_approval_handler(...)`, an approval given during the call lets the tool run in that same step.
- **Deferred approval:** approve with `client.submit_approval(...)`. When the model retries the identical call, it runs once; a changed call needs its own approval.

## Resource limits

`ToolMetadata` also takes `timeout_seconds`, `call_limit` and `limit_group` ([resource limits](../security/resources.md)). When a budget or rate limit is reached, the model sees `blocked: BUDGET_EXCEEDED` or `blocked: RATE_LIMIT_EXCEEDED`. A call that overruns its time limit shows `output withheld (execution may have occurred)`.

## Sub-agents (delegation)

Wrap a child agent's tools with the token from `client.delegate(...)`: `wrap_tools(..., agent_id=child, session_id=session, delegation=token)`. The token must belong to that child and session, and it is never shown to the model.
- **What the child can do:** it acts with the delegated, narrower authority ([delegation](../security/delegation.md)).
- **What it shares with its parent:** session labels and budgets.
- **What the model sees when blocked:** `blocked: UNAUTHORIZED_TOOL`, `blocked: CAPABILITY_EXCEEDED`, `blocked: UNAUTHORIZED_AGENT` (revoked or expired) or `not executed: INVALID_DELEGATION`.

## Definition integrity

Each wrapped tool is registered together with what the model is shown:
- the description;
- the argument schema the model sees;
- `return_direct` and `response_format`.

The registration also pins the original function or coroutine and the argument schema ([definition integrity](../security/definition_integrity.md)).

- **A changed replacement.** If the replacement tool's description, model-facing schema, `return_direct` or `response_format` changes after wrapping, every call through it is refused. The same applies to its schema being rebuilt, or to the original function's code, defaults or closure changing. The model sees `not executed: TOOL_DEFINITION_CHANGED`, and the tool never runs.
- **Wrapping a changed original again.** Wrapping an original tool that has changed since it was first registered raises `ConfigurationError` ("changed since it was registered"). Registrations are never replaced.
- **Advisory findings.** Instruction-like or hidden text in a description, and lookalike tool names, are reported by `client.tool_definition(name)["findings"]`. They are advisory: they never block a call.

## What you can wrap

`wrap_tools` checks every tool before it registers any of them. If one tool is unsupported, the call raises `ConfigurationError` and nothing is registered. A tool is supported when all of the following hold:

- **Tool type:** it is a `StructuredTool` with a sync function, an async coroutine, or both. This includes tools made with `@tool` and `StructuredTool.from_function`.
- **Argument schema:** it has a Pydantic argument schema.
  - Supported argument types are JSON types, enums, `datetime`, `date`, `time`, `timedelta`, `UUID`, `Decimal`, paths, `bytes`, nested models, lists, sets, variable-length tuples, `dict[str, …]`, optional types and unions.
  - For any other type, pass `ToolMetadata(arg_schema=...)`: a schema that describes the arguments in their JSON form.
- **Injected parameters:** the only injected parameter is `InjectedToolCallId`. Tools that need `InjectedState`, `InjectedStore` or `ToolRuntime` are refused, because Sentinel could not check those values.
- **Argument names:** no argument uses a name that Sentinel reserves.
- **Metadata:** the tool has a `ToolMetadata` entry.

Provider built-in tools, tools given as dicts, and custom `BaseTool` subclasses are refused.

To find tools in a graph that are not protected, call `coverage_report(graph_or_tool_node)`. It lists each tool as `protected` or `unprotected`. For anything it cannot inspect, it returns `not_inspectable` rather than guessing.

## Limits

- **Caching middleware.** If a caching interceptor or middleware answers a call without running the tool, Sentinel never sees that call. No side effect occurs, but a cached output can be returned to a different call.
- **Code outside the wrapped tools.** Sentinel enforces only the calls that go through the wrapped tools. Code your application runs any other way, including provider-hosted tools, is outside its boundary.
- **Not a sandbox.** Sentinel runs in the same process as your application. It does not isolate processes or files at the operating-system level, and it cannot stop code that is already running in that process.
- **Argument checks run in two places.** Sentinel checks the JSON form of the arguments. Your tool's own schema then checks them again just before the tool runs. If only your tool's schema rejects a value, the call is reported as `tool failed (execution may have occurred)`.
- **Overhead.** In one local measurement, Sentinel added about 0.45 ms per call at the median and about 0.6 ms at p95. The setup was macOS arm64, Python 3.11, a file-backed audit log and a trivial tool. Measure in your own environment.
