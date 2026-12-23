# Handoff security review (2026-11-19)

**Scope.** All 14 areas in the handoff brief, with depth weighted to the newest code: tenancy, export, erasure and the CLI.

**Method.** Every new probe below and the invariant checks were re-run on 2026-11-19:
- the per-milestone attacker-oriented reviews and mutation suites (M-3 to M-11);
- new targeted probes (`scratchpad` probe scripts, not kept in the repository);
- greps for the execution and audit-writer invariants (`SECURITY_INVARIANTS.md` rows 6 and 7);
- the full suite.

**Result.** No Critical or High finding was confirmed, so no code was changed in this review. The findings below are confirmed defects or accepted limitations, rated by their real impact.

## Confirmed findings

| ID | Severity | Component | Failure scenario | Evidence | Existing coverage | Recommended remediation | Status |
|---|---|---|---|---|---|---|---|
| HO-1 | **Medium** | `export.py` `export_record`, `erasure.py` `SubjectKeyring` (M-10) with tenants (M-11) | One `SubjectKeyring` is used for the exports of two tenants. The subject is the bare `agent_id`, so the same agent id in two tenants gets **the same pseudonym**, letting exports be linked across tenants, and `erase("bot")` in one tenant **also erases** the other tenant's subject. | Probe: two tenants with agent `bot`; exported pseudonyms equal; after `erase`, the other tenant's new records export as `ps1:erased`. | None (the export tests are single-tenant) | Qualify the keyring subject with the tenant (`ExportPump(..., tenant=ctx)`, subject `"<tenant>\n<agent>"`), or require one keyring per tenant and enforce it. **Owner decision:** the subject format changes existing export pseudonyms. Until then, operators must use **one keyring per tenant** (documented) | Open; documented |
| HO-2 | Low | `client.py` `for_tenant`, `tenancy.py` `tenant_audit_path` | A **relative** `audit_db_path` is resolved by SQLite against the working directory current when each tenant view is created. If the application changes directory between creating the client and a tenant view, the tenant's store lands elsewhere (probe: `x/rel.tenant-acme.db` instead of beside `rel.db`). There is no cross-tenant access, but audit files can scatter. | Probe | None | Derive tenant paths from the parent store's resolved absolute path (`self._pipeline.audit.store.path`). Narrow; needs a test | Open; documented (use an absolute `audit_db_path`) |
| HO-3 | Low | `client.py` `for_tenant` | After `client.close()`, `for_tenant(new)` still creates a working tenant pipeline with an open store; the existing views are closed. Lifecycle inconsistency only. | Probe | None | Refuse `for_tenant` after `close()` (`ConfigurationError`) | Open; documented |

## Verified (no defect found)

- **Proxy-only execution.** Callables are invoked only at `proxy.py` lines ~622 and ~664; adapters register shims (`integrations/langgraph.py` `_shims`).
- **Pipeline-only audit writes.** `AuditLogger.record` is called only from `pipeline.py`. The export pump, CLI and erasure never write the store (tests and greps).
- **Tenant views.**
  - Cannot be rebound or mutated.
  - A copy keeps the same tenant.
  - Calling the base `for_tenant` unbound on a view fails closed (`AttributeError`).
  - The gateway refuses `tenant_id` or `tenant` in requests and arguments.
- **Approval rules versus destructive approvers.** These were fixed during M-9 verification (rules now come after row 6). A regression test exists.
- **Mutation testing** was re-run for M-3 to M-11; results are in `TESTING_AND_VALIDATION.md`.

## Accepted limitations (not defects)

See `KNOWN_LIMITATIONS.md`. Among them:
- AT6 (code in the process);
- the MCP discovery-to-invocation race without server conditional invocation;
- per-process delegation keys;
- host resources shared between tenants;
- the chain being tamper-evident only up to the last external checkpoint;
- erasure covering exports only (contract D unapproved);
- `end_session` not being audited;
- sync time limits being soft;
- the T-07 symlink swap between re-verification and `open` (a pre-existing expected-failure test).
