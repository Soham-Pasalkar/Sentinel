# Public API and integrations

The package `sentinel` exports exactly the names in `sentinel.__all__`:
- `SentinelClient`, `SentinelConfig`, `SecurityPolicy`, `ToolGrant`;
- results and enums: `PipelineResult`, `Decision`, `Execution`, `Severity`;
- approvals: `ApprovalRequest`, `ApprovalResponse`, `Approver`, `ApprovalError`, `sign_approval`;
- delegation: `DelegationToken`, `DelegationError`;
- audit: `AuditEvent`;
- tenants: `TenantContext`, `TenantContextError`;
- errors: `SentinelError`, `ConfigurationError`, `RegistrationError`, `InvalidRequestError`, `AuditUnavailableError`;
- `__version__` (`0.1.0.dev0`).

The surface is pinned by `tests/unit/test_package_import.py` and `tests/e2e/test_client.py`. Every other module is internal. **The public API is pre-1.0 and unpublished** (classifier "Private :: Do Not Upload").

## Lifecycle

```python
from pydantic import BaseModel, ConfigDict, SecretStr
from sentinel import SentinelClient, SentinelConfig, SecurityPolicy, ToolGrant

class ReadArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")       # required: closed schemas
    path: str

with SentinelClient(SecurityPolicy(version="2026-11-19"),
                    SentinelConfig(audit_db_path="/var/lib/app/audit.db")) as client:
    client.register_tool("read_file", arg_schema=ReadArgs, destructive=False,
                         path_args=("path",), sync_fn=read_file,
                         effect="none", output_trust="trusted", sensitive_output=True)
    client.register_agent("agent-1", credential=SecretStr(TOKEN),
                          grants=[ToolGrant(tool="read_file", allowed_path_prefixes=("/srv/data",))])
    r = client.evaluate_request({"agent_id": "agent-1", "session_id": "s1", "tool": "read_file",
                                 "arguments": {"path": "/srv/data/a.txt"},
                                 "auth_token": TOKEN, "tool_call_id": "call-1"})
    r.decision, r.reason, r.execution, r.output_released, r.output
```

**Order matters.** Register tools first, then agents (I-1). Registrations are immutable, and a duplicate name raises `RegistrationError`.

## `SentinelClient` methods (`client.py`)

| Area | Methods |
|---|---|
| Registration | `register_tool(name, *, arg_schema, destructive, path_args=(), sync_fn=None, async_fn=None, effect=None, output_trust=None, sensitive_output=False, timeout_seconds=None, call_limit=None, limit_group=None, description=None)`; `register_agent(agent_id, *, credential=None, user_id=None, disabled=False, grants=())` (a credential is required while `require_credentials=True`); `tool_definition(name)` |
| Requests | `evaluate_request(raw, *, delegation=None)`; `end_session(agent_id, session_id)` |
| Approvals (M-5) | `register_approver`, `set_approval_handler`, `pending_approvals`, `submit_approval`, `redeem_approval`, `revoke_approval`, `approval_state` |
| Delegation (M-7) | `delegate`, `revoke_delegation`, `revoke_delegations_issued_by`, `delegation_status` |
| Policy (M-9) | `set_shadow_policy(policy \| None)` |
| Tenants (M-11) | `tenant`; `for_tenant(TenantContext, *, rules=None)` returns a `TenantClient` (same methods, that tenant's state only; immutable; `close()` is a no-op, because the parent owns it) |
| Audit | `audit_events(request_id=None, limit=100)`; `close()` (closes every tenant's store too) |

**`SecurityPolicy`:**
- `version`;
- `deny_at_severity=Severity.HIGH`;
- `require_approval_for_destructive=True`;
- `rules=()`: `PolicyRule`, tighten-only;
- `from_json` and `from_dict` (`sentinel.policy/1`), `digest`, `lint()`.

**`SentinelConfig`** (strict; invalid values raise `ConfigurationError`). Default values:

| Group | Fields and defaults |
|---|---|
| Audit | `audit_db_path='sentinel_audit.db'` (use an **absolute** path, see HO-2); `audit_chain=False`; `audit_checkpoint_path=None`; `audit_checkpoint_key=None` (≥ 32 characters); `audit_checkpoint_key_id='k1'`; `audit_checkpoint_every=1000` |
| Identity and guard | `require_credentials=True`; `guard_ttl_seconds=300`; `guard_capacity=10000` |
| Output | `output_mode='redact'` (or `'block'`); `max_output_chars=1_000_000`; `max_output_depth=32`; `max_output_nodes=100_000` |
| Information flow | `information_flow='enforce'` (`'off'` gives the v1 rows exactly; `'strict'`); session limits and TTL |
| Approvals | `approval_ttl_seconds=600`; pending limits |
| Resources | `max_calls_per_session=10_000`; agent window; concurrency 32 per session and 128 per agent; rates opt-in; `default_tool_timeout_seconds=300` |
| Delegation | `max_delegation_depth=3`; capacity; TTL 3,600 s |

## Results (`PipelineResult`, C1.6)

| Field | Values |
|---|---|
| `decision` | `allow`, `deny`, `require_approval`, or `None` for operational refusals |
| `reason` | the policy reason or refusal code |
| `error_code` | the refusal code, when there is one |
| `execution` | `not_started`, `succeeded`, `failed` or `unknown` |
| `output_released`, `output`, `audit_complete` | release status, the released output, audit completeness |

The refusal codes are in `models.py` `REFUSAL_CODES` and `NULL_DECISION_CODES`, among them:
- `INVALID_REQUEST`, `INTERNAL_ERROR`, `AUDIT_UNAVAILABLE`;
- `ACTION_MISMATCH`, `DECISION_ALREADY_USED`, `DUPLICATE_TOOL_CALL`, `GUARD_CAPACITY_EXHAUSTED`;
- `INVALID_DELEGATION`, `TOOL_DEFINITION_CHANGED`, `UNPROTECTED_TOOL`.

## Integrations

- **LangGraph** (`pip install 'sentinel-ai[langgraph]'`, exact pins `langgraph==1.2.18`, `langgraph-prebuilt==1.1.1`, `langchain-core==1.7.1`, `langchain==1.4.7`). See `docs/integrations/langgraph.md`. To use it:
  1. Wrap the tools: `wrap_tools(tools, client=client_or_view, agent_id=..., session_id=..., metadata={name: ToolMetadata(...)}, auth_token=...)`.
  2. Install the guard: `protected_tool_node(tools)`, or `create_agent(..., middleware=with_sentinel_guard(tools))`.
  3. Check coverage: `coverage_report(graph)` lists unprotected tools.
- **MCP.** See `docs/integrations/mcp.md`. `MCPBinding(client_or_view, session, MCPServerIdentity(...), [MCPToolPin(remote_name, descriptor_digest(...), ...)], mode="strict")`. The session must provide `list_tools` and `call_tool`, and may provide `server_version` and `call_tool_if_unchanged`.
- **Audit tools:**
  - `sentinel-audit verify --db FILE [--checkpoints FILE] [--keys-file F]`;
  - `sentinel-audit reconstruct --db FILE [...]`;
  - `sentinel.export`: `ExportPump`, `JsonLinesExporter`, `SiemExporter`;
  - `sentinel.erasure.SubjectKeyring` (one per tenant).

## Compatibility requirements

- **Do not change refusal codes, result fields, the C4.2 audit schema or the event sequences (C4.4) without an owner decision.**
- **The plain client is the `"default"` tenant,** and its audit path is unchanged.
- **The LangGraph extra is pinned exactly.** Other framework versions are untested and are refused where detectable.
