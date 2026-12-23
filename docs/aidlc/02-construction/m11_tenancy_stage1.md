# M-11 stage 1: tenant-isolation foundation

Scope (owner authorization): stage 1 only. Nothing here changes enforcement. Contract C and the shared-backend decision are open; contract D is not approved.

## 1. Security-state inventory (as implemented today)

Every store below is an attribute of one `Pipeline`, created by one `SentinelClient` and held in **process memory**, unless marked persistent. No key contains a tenant.

| State | Where; key | Persistence | Atomicity needed | Sensitive content | If two tenants shared it | Must be |
|---|---|---|---|---|---|---|
| Agents, credentials, grants | `IdentityStore._agents`: `agent_id` | process | registration (unique id) | credential digests, grants | same id: impersonation or refused registration; grants merged by name | isolated |
| Tool registry, definitions, lookalikes | `ToolRegistry._tools`: `name`; `_lookalikes` | process | registration (unique name) | callables, pins, findings | same name: one tenant's tool runs for the other; drift checks cross | isolated (shared baseline possible, §5) |
| Policy, shadow policy | `Pipeline._policy`, `_shadow` (one each) | process | swap is atomic | rules, versions | one tenant's rules govern the other | baseline + per-tenant tightening (§5) |
| Session labels (M-4) | `SessionStore._entries`: `(agent, session)`; `_agents` counts | process | label merge, capacity | which sessions saw sensitive or untrusted data | taint leaks, or de-taint across tenants | isolated |
| Budgets, rates, concurrency (M-6) | `ResourceGovernor._sessions`: `(agent, session)`; `_agents`: `agent`; `_pending` | process | **check and debit; release** | counts | exhaustion across tenants (DoS) | isolated |
| Duplicate-call guard | `ExecutionProxy` guard `_entries`: `(agent, session, tool_call_id)` with TTL | process | **claim once** | call ids | spurious `DUPLICATE_TOOL_CALL` across tenants | isolated |
| Single-use decisions | proxy `_claimed`: action digest (includes `request_id`) | process | **claim once** | digests | none (random request id); isolated anyway | isolated |
| Approval tickets | `ApprovalStore._live`: ticket id; `_by_binding`: binding digest; `_by_session`: `(agent, session)`; `_by_agent`; `_terminal` | process | **consume once**; pending limits | arguments (in memory), bindings | the binding has no tenant: an identical action in two tenants maps to one ticket | isolated, with the tenant in the binding |
| Approvers | `ApprovalStore._approvers`: `approver_id` | process | registration | HMAC secrets, scopes | one tenant's approver approves the other's calls | isolated |
| Delegations | `DelegationStore._caps`: capability id; `_by_session`: `(root, session)`; `_blocked`: agents; `_key`: per-store HMAC key | process | **create; revoke; verify before entry; chain charges** | lineage, budgets | tokens verify in any tenant sharing the store; revocation crosses | isolated (separate key per tenant) |
| Audit events | SQLite `audit_events` (`audit_db_path`) | **persistent** | insert (sole writer) | identifiers (G-3) | one log, mixed tenants | contract C |
| Hash chain; checkpoints | `audit_chain` table; checkpoint file + key | **persistent** | link in the event's transaction | hashes; MACs | one chain across tenants: verification exposes all | follows C |
| Export cursor | cursor file (`seq` + `event_id`) | **persistent** | atomic replace | positions | one tenant's cursor reads the other's rows | follows C |
| Erasure keyring | separate SQLite file: subject → key; tombstones; salt | **persistent** | erase (key and tombstone) | keys | erasing a shared subject id erases both tenants | isolated |
| MCP bindings | `MCPBinding._trusted`, `_verified_at` | process | notification | server pins | one tenant's notification untrusts the other's | per binding (already per client) |
| LangGraph adapter | module globals: `_PROTECTED` (tool id), `_BINDING` (tool id: client, agent, session), `_REGISTERED` (client: name to original); `_CALL_ID` context variable | process | none | object identity | keyed by object identity: no collision | already isolated by object |
| Detector, output mediator, linter | stateless (inputs from registry and config) | n/a | n/a | n/a | n/a | shareable |

**Indirect state:**
- the definition pins hold object identities, so they are per registration;
- binding digests include the agent and session but not the tenant;
- the delegation token MAC key is per process, so tokens never survive a restart and are never portable across stores;
- the audit `[unregistered]` and `[invalid]` placeholders are computed against the client's identity store.

**What holds today.** One `SentinelClient` per tenant, each with its own `audit_db_path`, already isolates every row above: none is module-global except the LangGraph tables, which are keyed by object identity. The open problem is **sharing** one process's or one backend's state across tenants (stage 2+), not single-process separation.

**Request boundary (tested).** A request cannot name a tenant: the gateway refuses unknown top-level keys (`tenant_id`, `tenant`), and strict argument schemas refuse extra arguments.

## 2. Tenant context boundary

- **Where it enters.** A `TenantContext` (`sentinel.tenancy`) is created only by trusted application code, at construction of a client, adapter binding, approval service or delegation (stage 2). It never comes from a request, a tool argument or model output.
- **Validation.** Exact `str`, lowercase ASCII (`[a-z0-9][a-z0-9._-]{0,62}`), so no case or Unicode folding can make two ids collide. The value is immutable. Being valid confers no authority: authentication stays per agent, and an agent is authenticated only within the tenant it was registered in.
- **Propagation.** A context variable carries it through threads started with a copied context, `asyncio` tasks and `asyncio.to_thread`. A plain new thread starts unbound and fails closed. Sessions, approvals and delegations will record the tenant at creation and compare it at every use (stage 2).
- **Failing closed.** There is no default: `current_tenant()` raises when nothing is bound. Binding a *different* tenant inside a bound one raises, so there is no silent substitution. Every `TenantScopedMap` operation requires an exact `TenantContext`.
- **Single-tenant callers.** They will be bound to `SINGLE_TENANT` (`"default"`) by the client, unchanged and invisible (stage 2). Nothing is wired in stage 1.
- **The four identities:**
  - **tenant:** whose state;
  - **agent:** who acts, unique within a tenant;
  - **session:** whose conversation, unique within a tenant and agent;
  - **delegation:** a capability within a tenant and a session.

## 3. Key space and interface (implemented, stage 1)

- **`TenantKey(tenant_id, parts)`.** Parts are `str` or `int` only. Equality is exact, and `encode()` gives `["sentinel.tkey/1", tenant, [parts...]]` in canonical JSON: deterministic, injective, and safe for SQL keys.
- **`TenantScopedMap`.**
  - `get`, `set` and `pop` each name exactly one tenant, and nothing can list or iterate across tenants.
  - `atomic(tenant)` holds that tenant's lock for multi-key read-modify-write, the same shape a SQL transaction will have.
  - A per-tenant capacity means a full partition refuses only its own tenant.
- **Deliberate omissions.** There is no backend abstraction beyond this, and no Redis semantics. Stage 2 converts each "isolated" row of §1 to tenant-qualified keys behind its existing class, and puts the tenant into approval bindings and delegation MACs.

## 4. Stage 1 evidence

- `tests/unit/test_tenancy.py` (20 tests):
  - strict ids, including `str` subclasses;
  - immutability and deterministic, injective keys;
  - no global fallback, and no substitution;
  - thread and async propagation without leaks;
  - identical ids in two tenants;
  - exhaustion isolation;
  - per-tenant atomic multi-key updates under 8-thread contention;
  - requests unable to name a tenant.
- `tests/security/test_tenant_isolation_planned.py` (7 cases) holds the stage 2 cases with their full assertions, as **strict** expected failures (they fail only with `NotImplementedError` from the planned `tenant_client`):
  - identical agent ids;
  - identical session ids;
  - approval replay across tenants;
  - delegation replay across tenants;
  - budget exhaustion;
  - definition and policy substitution;
  - audit and export-cursor access.

## 5. Decision package (stage 2)

### Contract C: audit tenant dimension

| | Separate store per tenant (recommended) | Shared store with a tenant column |
|---|---|---|
| C4.2 schema | unchanged | amended (new column; G-3 rules for it) |
| Hash chain | one chain per tenant; verifying one tenant exposes nothing else | one interleaved chain: verifying any tenant reads all, or per-tenant chains need a chain key |
| Reconstruction (C4.4) | unchanged, per file | needs a tenant filter everywhere |
| Export cursors | one per store; a cursor can never read another tenant's rows | a filtered cursor: one bug exports another tenant's rows |
| Retention and erasure | per file (drop a tenant = archive its file) | row-level, which append-only forbids |
| Isolation and blast radius | a corrupt or full store affects one tenant | one store failure (`AUDIT_UNAVAILABLE`) stops every tenant |
| Cost | many files; cross-tenant reporting needs aggregation | one file to operate |

### Shared backend

**Recommendation: SQL**, with PostgreSQL as the authoritative multi-host backend and SQLite for one host, rather than Redis.
- **Why.** These operations need linearizable read-modify-write and **cannot** use eventual consistency:
  - budget and concurrency check-and-debit, and its release;
  - single-use approval consumption;
  - the duplicate-call claim and the single-use decision claim;
  - the delegation revocation check before entry, and chain charges;
  - monotonic session-label merges (a lost update de-taints a session).
- **SQL** gives these as one transaction each (`SELECT ... FOR UPDATE`, or `SERIALIZABLE`), matching `TenantScopedMap.atomic`.
- **Redis** could serve them only with every operation as a server-side script on a single primary and no replica reads. Failover can lose acknowledged writes, which would mean double-spent budgets or replayable approvals.

### Policy and registry model

**Recommendation: a shared immutable baseline plus tenant-specific tightening.**
- **Policy.** Each tenant is evaluated under the operator's baseline `SecurityPolicy` plus that tenant's own tighten-only rules (contract K's rule model). A tenant can add deny or require-approval rules but can never remove a baseline rule; widening stays declined.
- **Registry.** Tools are registered per tenant (callables are tenant code, and definitions pin them), optionally including operator-provided baseline tools that tenants cannot replace (SEC-014).
- **Audit.** Each decision records both the baseline and tenant policy versions.

## 6. Decisions needed before stage 2

1. **Contract C:** a separate audit store per tenant (recommended), or a shared store with a tenant column (a C4.2 amendment).
2. **Shared backend:** SQL authoritative (recommended) or Redis, and whether stage 2 stays in-process (tenant-partitioned memory) before any shared backend.
3. **Policy and registry:** a shared baseline plus tenant tightening (recommended), or fully independent per tenant.
4. **Public binding API:** how trusted code selects a tenant, either `SentinelClient(..., tenant=TenantContext(...))` (one client per tenant over shared state) or `client.for_tenant(ctx)`. This is a public contract change.
5. **Approver scope:** whether approvers are per tenant only (recommended), or whether an operator approver may span tenants (that would need a tenant-scoped grant).

## 7. Stage 2: tenant-scoped enforcement (implemented, in memory)

Owner decisions: C (a separate audit store per tenant), SQL authoritative, a baseline plus tighten-only tenant rules, `client.for_tenant(ctx)`, and tenant-scoped approvers.

### How tenants are isolated

`client.for_tenant(ctx, rules=...)` returns an immutable `TenantClient` view. It sits over a **dedicated pipeline** for that tenant, built from the parent's configuration. Each tenant has its own:
- identity store and registry, which hold the definitions;
- policy engine, holding the baseline plus that tenant's rules;
- shadow policy and session store;
- resource governor and duplicate-call guard (the proxy);
- approval store, holding tickets and approvers;
- delegation store, with its own MAC key;
- audit store: `<audit stem>.tenant-<id><suffix>`, or memory, with its own chain, checkpoint file and export cursor.

Isolation is structural: no store is shared, so no key can collide or be reached across tenants. The tenant is also explicit where it crosses a trust boundary:
- **Approval binding:** includes the `tenant` key, and the policy version is `<baseline>+<tenant>`.
- **Delegation MAC:** its claims include the tenant.
- **Entry boundary:** the pre-entry check confirms the claimed tool is still this tenant's registration.

**The default tenant** is the parent client itself: existing clients are unchanged and keep `audit_db_path`.

**Binding.**
- A view cannot be reassigned or deleted, and `view.for_tenant(other)` raises.
- `TenantClient(...)` cannot be constructed directly.
- A tenant's rules are fixed when it is first created.
- Requests, tool arguments and models cannot name a tenant: the gateway rejects unknown keys.
- The adapters (`wrap_tools`, `MCPBinding`) accept a view, so a guard refusal is audited in that tenant's store.
- At most 10,000 tenants per client, created only by trusted code.

**The parent owns lifecycle:** `close()` on the parent closes every tenant's store, and `close()` on a view is a no-op.

**Policy.** A tenant's policy is the baseline's settings and rules, followed by the tenant's rules.
- A tenant rule id that repeats a baseline id is refused.
- Rules are tighten-only (contract K), so nothing a tenant adds can remove or weaken a baseline rule.

### Residual risks
- **Shared process resources.** Process-level CPU, memory and threads are shared; per-tenant budgets limit calls, not host resources.
- **Shared callables.** A callable object registered in two tenants is one object. Mutating it drifts both registrations, which is the correct outcome, but it is shared code, not shared authority.
- **Trusted-code assumptions.** The tenant view protects against confused-deputy and request-level substitution, not against code in the process (AT6).

## 8. SQL transaction boundaries (design only; not implemented)

Each row below is one transaction in a future SQL backend.

| Operation | Today (in memory) | Transaction (tenant id in every key) | Required isolation |
|---|---|---|---|
| Budget reservation | `ResourceGovernor` check and debit of session, agent and group counters plus concurrency, under one lock | `UPDATE counters SET used = used + 1 WHERE tenant=? AND key IN (...) AND used < limit` for every counter, all-or-nothing, with the rows locked in a fixed order | **Atomic conditional update** on every counter in one transaction (or `SERIALIZABLE`). A read-then-write without a lock double-spends |
| Budget release (refund or finish) | `Reservation.release(may_have_run)`, once | `UPDATE ... SET in_flight = in_flight - 1` (plus a refund when not started), guarded by a release-once flag on the reservation row | Conditional update keyed by reservation id (`WHERE released = false`) |
| Single-use approval consumption | `ApprovalStore.consume(ticket, binding)` | `UPDATE tickets SET state='consumed' WHERE tenant=? AND id=? AND state='approved' AND binding=? AND expires > now()`, which must affect exactly one row before the tool may run | **Atomic conditional update**; the row count is the authority |
| Duplicate-call claim and single-use decision claim | `ToolCallGuard` and proxy `_claimed` | `INSERT INTO claims (tenant, agent, session, call_id) ...`, with a unique key and expiry; a conflict is a refusal | A unique constraint plus an insert in the request's transaction |
| Delegation revocation check | `still_valid(ids)` before entry; `revoke` marks the subtree | Before entry: `SELECT ... FOR SHARE` on every chain row with `state='active' AND expires > now()`. Revocation: `UPDATE ... SET state='revoked'` for the subtree, taking `FOR UPDATE` on the same rows | Revocation and the pre-entry check must serialize (share and update locks, or `SERIALIZABLE`). A stale replica read lets a revoked capability run |
| Session-label update | `SessionStore` merge (monotonic union) | `INSERT ... ON CONFLICT (tenant, agent, session) DO UPDATE SET labels = labels \|\| excluded.labels` | An atomic upsert; never read-modify-write without a lock, because a lost update de-taints a session |
| Audit insert and chain link | one SQLite transaction per tenant store | unchanged per tenant (contract C) | as today |

**None of these may use eventual consistency or replica reads.** `TenantScopedMap.atomic` models one tenant-scoped transaction, but no store implements SQL yet, so this table is the contract a SQL implementation must meet. Meeting a generic storage interface is not enough.
