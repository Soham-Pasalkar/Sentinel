# Known limitations and residual risks

| Area | Limitation | Source or evidence |
|---|---|---|
| Process boundary | **Not a sandbox.** Code in the application process (AT6) can call tools directly, change Sentinel's state, and read keys and secrets. Enforcement covers only calls that go through `evaluate_request`, wrapped LangGraph tools, or MCP bindings. | `docs/security/*`, threat model |
| Framework coverage | Only LangGraph is integrated, at exact pinned versions. Caching interceptors that answer without running a tool are outside the boundary. Calls the framework rejects before the adapter are not audited (SEC-030). | `docs/integrations/langgraph.md` |
| Persistence | **Only the audit store is persistent.** Sessions, budgets, guard entries, approval tickets and delegations are in memory and lost on restart (failing closed). No shared state between processes or hosts. | `ARCHITECTURE.md` |
| Delegation keys | The MAC key is random per process (`DelegationStore._key`), so tokens die with the process. No durable or rotated key management. | `delegation.py` |
| Tenants | Isolation is per in-memory pipeline. **CPU, memory and threads are shared**: budgets limit calls, not host resources. Each tenant costs a full pipeline and a SQLite file. A callable registered in two tenants is shared code. **HO-1:** share no erasure keyring between tenants. **HO-2:** use an absolute `audit_db_path`. | `SECURITY_REVIEW.md` |
| Audit chain | Opt-in. **Tamper-evident, not tamper-proof.** Only history up to the last durable external checkpoint is protected: the truncation window is up to `audit_checkpoint_every - 1` events plus anything written since the last close or on-demand checkpoint. The checkpoint key sits in the process (AT6). | `docs/security/audit_integrity.md` |
| Erasure | Covers **exports only**. The primary store keeps agent and session ids (contract D is unapproved). Keyring backups made before an erasure still hold the key. Exported data stays, unlinkable. | `contract_d_proposal.md` |
| Retention | None. The store grows without bound. A full disk makes enforcement fail closed (`AUDIT_UNAVAILABLE`). | `audit_integrity.md` |
| Export | Delivery is at least once (deduplicate on `event_id`). Recovering from a cursor mismatch is a manual operator step. | `export.py` |
| MCP | Server identity is pinned, not authenticated. **The discovery-to-invocation race remains** unless the server implements `call_tool_if_unchanged`. Strict mode adds one `tools/list` round trip per call, and a hung listing blocks the call (the session must time out). Only tools are mediated, not prompts, resources or sampling. `object` arguments are not validated inside. | `docs/integrations/mcp.md`; harness ATK-DEF-10 occurs |
| Definition integrity | Pins compare object identities. Mutable state, globals and instance attributes a tool reads are not covered. | `docs/security/definition_integrity.md` |
| Detection and lint | Heuristic and advisory. Lookalike names and poisoned descriptions are reported, not blocked (harness ATK-DEF-06 occurs). | M-8 docs |
| Information flow | Session-scoped and conservative (a benign false positive, BEN-IFC-04). `end_session` is not audited. | `information_flow.md` |
| Time limits | Sync tool time limits are soft: the thread keeps running and the late result is withheld. | `resources.md` |
| Paths | T-07 residual: a symlink swap after re-verification and before the tool's `open` is not detected (a pre-existing strict expected-failure test). POSIX only for path-constrained tools. | `tests/unit/test_path_guard.py` |
| Benchmarks | Synthetic, scripted adversaries written by the developers; not an independent measure. Historical columns approximate earlier milestones. | `docs/benchmarks/harness_v0_report.md` |
| Validation | **Linux, Python 3.13 and remote CI not verified** for anything after `228c0c2`. CI does not install the LangGraph extra. Type checking is not configured. | `TESTING_AND_VALIDATION.md` |
