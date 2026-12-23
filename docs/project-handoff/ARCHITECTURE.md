# Architecture

All paths are under `src/sentinel/`. The core imports no agent framework. The only runtime dependency is `pydantic>=2.14,<3`.

## Components and authority

| Component | Module | Authoritative for |
|---|---|---|
| `SentinelClient`, `TenantClient` | `client.py` | the public API; builds one `Pipeline` per tenant |
| `Pipeline` | `pipeline.py` | **the sole orchestrator and the only audit writer**; stage order; result construction |
| Gateway | `gateway.py`, `bounds.py`, `action.py`, `paths.py` | request shape, G-2 size bounds, strict validation against the tool's schema, path canonicalisation, the `AuthorizedAction` and its digest |
| `IdentityStore` | `identity.py` | agent authentication (credential digests), grants, disabled agents |
| `ToolRegistry`, `ToolDefinition` | `registry.py`, `definition.py`, `lint.py` | tool registration (immutable, unique names); definition digests and integrity pins; advisory description and lookalike lint |
| `HeuristicDetector` | `detector.py` | **advisory** findings only (never a decision) |
| `PolicyEngine`, `SecurityPolicy` | `policy.py` | **every** ALLOW, DENY or REQUIRE_APPROVAL decision: a pure function, default deny |
| `SessionStore`, `resolve_effect` | `flow.py` | information-flow labels per (agent, session); effect resolution |
| `ApprovalStore`, `Approver` | `approval.py` | approval tickets (binding digest, TTL, single use) and approvers (HMAC) |
| `ResourceGovernor` | `resources.py` | budgets, rates and concurrency (atomic reservations) |
| `DelegationStore` | `delegation.py` | attenuated capabilities, MAC tokens, lineage, revocation |
| `ExecutionProxy`, `ToolCallGuard`, `ProxyRun` | `proxy.py` | **the sole tool executor**; single-use claims; duplicate-call guard; pre-entry checks; time limits; output mediation hook |
| `OutputMediator` | `output.py` | output bounds, DLP redaction or withholding, output labels |
| `AuditLogger`, `AuditStore` | `audit.py`, `audit_shape.py`, `store.py` | C4.2 rows (G-3 content rules); SQLite append-only store; reconstruction (C4.4) |
| Hash chain | `chain.py` | optional `audit_chain` side table, signed checkpoints, verifier |
| Export | `export.py` | read-only pump from the persisted store to exporters |
| Erasure | `erasure.py` | per-subject keys and pseudonyms (exports only) |
| Tenancy | `tenancy.py` | `TenantContext`, `TenantKey`, `TenantScopedMap`, tenant audit paths |
| CLI | `cli.py` | `sentinel-audit verify` and `reconstruct` (read-only) |
| LangGraph adapter | `integrations/langgraph.py` | `wrap_tools`, guard (`sentinel_guard`, `asentinel_guard`, `SentinelGuardMiddleware`, `protected_tool_node`), `coverage_report` |
| MCP core | `integrations/mcp.py` | `MCPBinding` with pinned remote tool definitions |

## Request lifecycle (`Pipeline._prepare`, `pipeline.py`)

Each stage commits its audit event before the next stage runs. A failed write ends the request (I-25), and the tool is never invoked when the failure came before `EXECUTION_STARTED`.

1. **`REQUEST_RECEIVED`.** The columns come from `_raw_columns` (G-3: registered names or placeholders only) and the detail from `_raw_detail` (structure only).
2. **Definition drift (M-8)**, checked before any validation. A changed registration, schema, callable, presentation or MCP trust state refuses with `TOOL_DEFINITION_CHANGED`.
3. **Gateway**, `validate_request`:
   - G-2 bounds;
   - unknown top-level keys refused;
   - arguments validated strictly against the registered Pydantic schema, with extra keys forbidden;
   - paths canonicalised;
   - `AuthorizedAction` built.

   Failure gives `INVALID_REQUEST`. The registration validated must be the one checked in step 2.
4. **Identity**, `IdentityStore.authenticate`, then, for a delegated call, delegation verification (MAC, holder, session, chain, expiry) and a check of the delegated definition digest. Writes `IDENTITY_RESOLVED`.
5. **Detector**, `HeuristicDetector.analyze`: one `FINDING` event per finding. Findings are advisory.
6. **Policy**, `PolicyEngine.evaluate`. Inputs: the context, the findings, the `ToolSpec`, the `AuthorizedAction`, and optionally `FlowInput`, `DelegationInput` and `RuleInput`. The first matching row wins:

   | Row | Condition | Result |
   |---|---|---|
   | 1 | not authenticated | DENY `UNAUTHORIZED_AGENT` |
   | 2 | no grant | DENY `UNAUTHORIZED_TOOL` |
   | 3 | path outside the grant | DENY `RESTRICTED_PATH` |
   | 3b | effect outside the delegation | DENY `CAPABILITY_EXCEEDED` |
   | 4 | finding ≥ `deny_at_severity` | DENY with the finding's code |
   | 4b | deny rule matches | DENY `POLICY_RULE` |
   | 5b | session information-flow labels | REQUIRE_APPROVAL with the flow reason |
   | 6 | destructive tool | REQUIRE_APPROVAL `DESTRUCTIVE_TOOL` |
   | 6b | approval rule matches | REQUIRE_APPROVAL `POLICY_RULE` |
   | 7 | otherwise | ALLOW `ALLOWED` |

   Then:
   - an approval converts only a matching REQUIRE_APPROVAL into ALLOW `APPROVED`;
   - a failed atomic resource reservation turns only an ALLOW into DENY `BUDGET_EXCEEDED` or `RATE_LIMIT_EXCEEDED`;
   - a shadow policy, if set, is evaluated and recorded but not enforced.

   Writes `DECISION`.
7. **Proxy claim**, `ExecutionProxy.claim`:
   - the ALLOW must match the exact action, digest included (else `ACTION_MISMATCH`);
   - the decision is claimed once (`DECISION_ALREADY_USED`);
   - the (agent, session, tool_call_id) guard refuses duplicates (`DUPLICATE_TOOL_CALL`) or a full guard (`GUARD_CAPACITY_EXHAUSTED`);
   - paths are re-resolved (`RESTRICTED_PATH`);
   - the claimed registration must be the one evaluated.
8. **`EXECUTION_STARTED`**, then **pre-entry checks** in `ProxyRun.execute` and `execute_async`:
   - definition integrity: the registration is still this tenant's, the pins verify, and for strict MCP the server is re-listed;
   - delegation still live (`INVALID_DELEGATION`).

   The tool then runs with its time limit (`TOOL_TIMEOUT`).
9. **Output.** `OutputMediator` redacts or withholds (`OUTPUT_FILTERED` or `OUTPUT_WITHHELD`), the session labels are updated, and `REQUEST_COMPLETED` is written. Output is released only if the tool succeeded, the mediator released it, and the audit is complete.

`evaluate_async` runs the same stages, with blocking work in executor jobs (I-28).

**Results** (`PipelineResult`, C1.6):
- `decision` is ALLOW, DENY, REQUIRE_APPROVAL, or `None` for operational refusals;
- `reason` and `error_code`;
- `execution`: `not_started`, `succeeded`, `failed` or `unknown`;
- `output_released` and `audit_complete`.

## State and data flow

All enforcement state is **in process memory, per `Pipeline`**. The persistent exceptions are the audit store, the chain, checkpoints, export cursors and the erasure keyring. Stores and their keys:
- **Identity:** `IdentityStore._agents` by `agent_id`.
- **Registry:** `ToolRegistry._tools` by name.
- **Session labels:** `SessionStore._entries` by `(agent, session)`.
- **Resources:** `ResourceGovernor._sessions` by `(agent, session)`, and `_agents`.
- **Guard and claims:** `ToolCallGuard._entries` by `(agent, session, tool_call_id)`, and the proxy's `_claimed` set of action digests.
- **Approvals:** `ApprovalStore` tickets (by ticket id and binding) and approvers.
- **Delegations:** `DelegationStore` capabilities, sessions, blocked issuers and a per-process MAC key.

The full inventory is in `docs/aidlc/02-construction/m11_tenancy_stage1.md` §1.

## Tenants (M-11 stage 2)

`SentinelClient.for_tenant(TenantContext("acme"), rules=[...])` returns an immutable `TenantClient` over a **dedicated pipeline** (`client.py`, `_tenant_pipeline`). Each tenant has its own identity store, registry, policy (baseline plus tighten-only tenant rules), stores, proxy, and audit store `<stem>.tenant-<id><suffix>` (contract C).
- **The default tenant** is the plain client, using `audit_db_path` unchanged.
- **Explicit tenant identity:** the tenant is in the approval binding (`pipeline.py`, `_binding`) and in the delegation MAC (`delegation.py`, `_mac`). Registry ownership is rechecked before entry.

## Integrations

- **LangGraph** (`pip install 'sentinel-ai[langgraph]'`, pinned versions).
  - `wrap_tools` registers replacement `StructuredTool`s. Each calls the pipeline, never the original directly; the original is wrapped as the registered entry point, which only the proxy invokes.
  - The guard refuses any tool that is not a Sentinel tool (`not executed: UNPROTECTED_TOOL`) and audits it through `Pipeline.refuse_unprotected` (contract A).
  - Adapter module state (`_PROTECTED`, `_BINDING`, `_REGISTERED`) is keyed by object identity.
- **MCP** (protocol-agnostic, no dependency).
  - `MCPBinding(client, session, MCPServerIdentity, [MCPToolPin])` verifies the server's tool descriptors against operator pins and registers the tools.
  - Strict mode re-lists before every entry. A list-change notification untrusts the binding permanently.
  - Conditional invocation is used when the session supports it.

## Audit and persistence

- **One SQLite file per tenant** (WAL, `synchronous=FULL`), with the approved C4.2 table `audit_events`, append-only through the API (`AuditStore.insert` and reads only).
- **Optional `audit_chain`** (`SentinelConfig(audit_chain=True)`): one SHA-256 link per event in the same transaction, plus HMAC-signed checkpoints in an external JSON Lines file.
- **Reconstruction:** `audit.reconstruct` classifies each request as not executed (guaranteed), recorded, or unknown (C4.4).
- **Export:** `ExportPump` reads persisted rows after a cursor bound to an `event_id`, and delivers at least once.
- **CLI:** `sentinel-audit` verifies and reconstructs read-only.
- **Nothing else is persistent.** A restart loses sessions, budgets, tickets and delegations (all fail closed).
