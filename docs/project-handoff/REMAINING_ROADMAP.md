# Remaining roadmap (priority order; nothing here is authorised)

Each item needs explicit owner authorization recorded in `decision_record.md` §12 before work starts.

| # | Item | Why now | Dependencies or prerequisites | Owner decision needed |
|---|---|---|---|---|
| 1 | **Preserve the work**: review and commit the uncommitted state in reviewable units, using the patch chain (`PROJECT_STATE.md`) | 91 untracked and 29 modified files exist only in one working tree | owner review | authorization to commit and push |
| 2 | **Remote CI verification**: Linux and macOS × Python 3.11, 3.12 and 3.13; add the `langgraph` extra to CI (M-1 open item) | nothing after `228c0c2` has run in CI; Python 3.13 never ran | item 1; `.github/workflows/ci.yml` change (an M-0-scope file) | CI authorization; NFR-019 |
| 3 | Fix the handoff findings **HO-2** (absolute tenant audit paths) and **HO-3** (`for_tenant` after `close`) | small and contained | item 1 | none beyond authorization (no contract change) |
| 4 | Decide **HO-1** (tenant-qualified erasure subject) | cross-tenant pseudonym linkage and over-erasure in exports | item 1 | the subject format |
| 5 | Confirm the pending contract changes (AR-2, AR-3, AR-7, D-19/E, F, G, H, I, NFR-019, rev. 25) | the code implements them additively; the contracts lag | — | each one |
| 6 | **Independent security assessment** | all reviews so far were internal | items 1–2 | scope |
| 7 | **Shared SQL persistence**, with PostgreSQL as the intended multi-process or multi-host target and SQLite subject to a single-host suitability assessment | multi-instance deployments; durability of security state | transaction design `m11_tenancy_stage1.md` §8 (budgets, approval consumption, duplicate claims, delegation revocation, session labels: conditional or serializable updates only) | stage 3 authorization; schema; migration |
| 8 | **Durable, tenant-scoped delegation signing keys** | tokens die on restart; needed for a shared backend | item 7 | key storage, rotation and KMS choice (do not decide silently) |
| 9 | **Contract D** (primary-store pseudonymisation and keyed digest) | erasure for the primary store | `contract_d_proposal.md` | approval and the six sub-decisions (crypto dependency, migration, rotation, backups) |
| 10 | Audit retention | unbounded store growth | contract D or a separate retention decision | retention policy |
| 11 | Host-level CPU, memory and thread isolation between tenants | only if the deployment model needs it | deployment model | whether it is required |
| 12 | Additional integrations (M-12: CrewAI, Microsoft Agent Framework) and operational tooling (M-13: performance budget, `sentinel doctor`, packaging, migration notes); OpenTelemetry extra | based on actual demand | items 1–2 | demand and scope |
