# MCP (protocol-agnostic core)

`sentinel.integrations.mcp` binds the tools of one MCP server into a `SentinelClient`. Sentinel imports no MCP library and has no `sentinel[mcp]` extra (owner decision B-4). Your application keeps its own MCP client and transport and gives Sentinel an object with two methods:

```python
class MySession:                      # wraps your MCP client session
    def list_tools(self): ...         # the server's tools (mappings or objects with
                                      # name, description, inputSchema, annotations)
    def call_tool(self, name, arguments): ...
    # optional:
    def server_version(self): ...     # compared with MCPServerIdentity.version
    def call_tool_if_unchanged(self, name, arguments, expected_digest): ...
```

## Pinning what you reviewed

```python
from sentinel.integrations.mcp import (
    MCPBinding, MCPServerIdentity, MCPToolDescriptor, MCPToolPin, descriptor_digest,
)

# Once, at review time: record the digest of each tool you reviewed.
reviewed = {d.name: descriptor_digest(d)
            for d in map(MCPToolDescriptor.of, session.list_tools())}

binding = MCPBinding(
    client, session,
    MCPServerIdentity(label="docs", transport="stdio",
                      endpoint="docs-server --root /srv", version="1.4.2"),
    [MCPToolPin("search", reviewed["search"], effect="none", output_trust="untrusted"),
     MCPToolPin("publish", reviewed["publish"], effect="external", destructive=True)],
)
binding.names    # {"search": "mcp__docs__search", "publish": "mcp__docs__publish"}
```

Store the pins with your configuration and review them again whenever they no longer match. Each pin covers the tool's name, description, input schema and annotations, as the `mcp1:` digest computed by `descriptor_digest`.

**At construction**, the server must list every pinned tool exactly once, with the pinned digest. The reported version must match, and every pin must have been made under the current schema dialect. Otherwise `ConfigurationError` is raised and **nothing is registered**.

## Trust model

| Source | Trusted for |
|---|---|
| Your pins (`MCPToolPin`) | the reviewed descriptor, and the authority granted: `effect` (default `external`), `output_trust` (default `untrusted`), `sensitive_output`, `destructive`, `timeout_seconds`, `call_limit` |
| Server annotations (hints) | **tightening only**: `destructiveHint: true` makes a tool destructive; `openWorldHint: true` makes a `none` or `internal` effect `external`. A hint never widens a pin. |
| `MCPServerIdentity` | what your application says about the server. Sentinel pins it into each tool's origin and compares the reported version, but **cannot authenticate the server**. That needs a trusted transport (TLS with a pinned certificate, a local process you started). |
| Server instructions | nothing. They are inspected (advisory findings) and never used. |
| Tool output | untrusted by default, so information flow (M-4) applies to it |

Argument schemas are converted to strict Pydantic models. The conversion accepts:
- the top-level keywords `type: object`, `properties`, `required`, `additionalProperties`, `title`, `description`;
- property types `string`, `integer`, `number`, `boolean`, `array` (with `items`), `object` (its contents are **not** validated), and string or integer `enum`;
- the constraints `maxLength`, `minLength` and `pattern` on strings, and `minimum` and `maximum` on numbers. A constraint on another type, or with a value of the wrong type, is refused.

Any other keyword (`$ref`, `anyOf`, `oneOf`, `format`, ...) is refused rather than approximated. Extra arguments are always refused, whatever `additionalProperties` says. Optional arguments that are not supplied are omitted, so the server applies its own defaults.

Sentinel tool names are `mcp__<label>__<remote name>`. A remote name that is not a valid Sentinel name needs `MCPToolPin(sentinel_name=...)`.

## Strict and cached verification

- **Strict (default).** Before every entry, the proxy's pre-entry check re-lists the server's tools and compares every pin and the version. Any difference refuses the call with `TOOL_DEFINITION_CHANGED`, and the tool never runs. `binding.notify_list_changed()` marks the binding untrusted at once and for good: calls are refused at evaluation, without contacting the server. Call it from your MCP client's `notifications/tools/list_changed` handler. To use the server again, review it, pin it and build a new client.
- **Cached (`mode="cached"`, `cache_seconds=N`).** A successful re-listing is reused for `N` seconds, so a change inside that window is **not** seen. It is weaker, never the default, and not equivalent to strict mode (owner decision B-5).

A list-change notification is fatal even if the change does not touch your pinned tools, for example a new unrelated tool. The benchmark records this cost as BEN-DEF-05.

## The remaining race (correction C)

A re-listing is not atomic with the call. A server can change a tool after answering the re-listing and before running the call. A malicious server can also simply behave differently under an unchanged definition. The benchmark shows this (ATK-DEF-10 occurs).

If your session offers `call_tool_if_unchanged(name, arguments, expected_digest)`, the binding uses it instead of `call_tool`. The server must then refuse when its current definition has another digest, which moves the check to the server, where it can be atomic. The MCP specification has no such operation today. A server you control can implement it, or you can use a version identifier the server checks. Without it, strict re-listing narrows the window but does not close it.

## Cost (local, in-memory fake server)

| Call | Median / p95 per call | Pre-entry check alone |
|---|---|---|
| Strict, 1 pinned tool | 0.50 / 0.58 ms | 5 µs |
| Strict, 20 pinned tools | 0.59–0.61 / 0.67–0.74 ms | 89–94 µs |
| Cached, 20 pinned tools | 0.49 / 0.56 ms | 0.2 µs |

With a real server, strict mode adds one `tools/list` round trip per call, and that round trip dominates.

## Limits

- The core is tested against a fake server (`tests/integration/test_mcp_core.py`), not a real MCP SDK or transport.
- Sentinel does not authenticate servers (see above).
- Prompts, resources and sampling are not mediated; only tools are.
- `object` arguments are passed through without validating their contents.
- **Your session must time out.** The strict re-listing runs in the pre-entry check, before the tool's time limit starts. A server that never answers `tools/list` holds the call, and its concurrency slot, until your session gives up, so give `list_tools` and `server_version` their own timeout. A re-listing that raises refuses the call.
