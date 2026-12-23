# Decision register (summary)

**The authority is `docs/aidlc/01-inception/decision_record.md` §12** (the owner approval log, with verbatim owner words). Statuses of the sprint's contract changes are also in `docs/aidlc/02-construction/engineering_blueprint.md` §5. This page summarises them; where it differs from either, they win. Do not change any status without a new owner entry in §12.

## Inception and v1 core (C-01 to C-13)

- **Approved** (see §12): D-01, D-02 (provisional), D-03, D-04, D-05, D-06, D-07, D-08, D-09, D-11, D-12, D-13, D-14, D-16, D-17, D-18, D-19 (failure rule), D-20, D-21, D-23, D-24a/b/c/f, D-25 to D-31, Q-03c, the operational-refusal classification (C1.6–C1.8), NFR-006 thresholds, K1 to K4, interpretations I-1 to I-33, and G-2 (D-32 rev. 23, with qualifications).
- **Partly approved:** D-15, D-22, D-24i.
- **Pending owner confirmation:** decision record **rev. 25** (G-2 audit D-1 and **M-0**: how proxy errors before and after entry are recorded); some interpretations listed as pending in §12.

## Sprint contract changes (blueprint §5)

| ID | Subject | Status | Milestone |
|---|---|---|---|
| A | `UNPROTECTED_TOOL` plus an audited refusal before evaluation | **Approved, limited** to the four LangGraph guard paths (rev. 28); implemented | M-10 |
| AR-2 | `session_id` gains a security role | Implemented additively; **pending** confirmation of the default `enforce` | M-4 |
| AR-3 | the policy evaluates a decision context | Partly implemented (optional inputs); **pending** | M-4, M-5, M-9 |
| AR-4 | runtime revocation of registered agents' own grants | **Unapproved**; I-7 stays in force; only delegated capabilities are revocable | M-7 |
| AR-7 | new codes `INVALID_DELEGATION`, `BUDGET_EXCEEDED` | **Pending** | M-6, M-7 |
| B | tool definition integrity (B-1 to B-9) | **Approved** (rev. 26) | M-8 |
| C | tenant dimension: a separate audit store per tenant | **Approved** (rev. 29); implemented for new tenants | M-11 |
| D | pseudonymised primary-store columns and keyed digest | **NOT approved** (rev. 28); proposal only: `docs/security/contract_d_proposal.md` | — |
| D-19, E | output-filter mode; `OUTPUT_BLOCKED` | Implemented additively; **pending** | M-3 |
| F | M-4 additions (effects, labels, `end_session`) | **Pending** | M-4 |
| G | M-5 approvals API and events | **Pending** (only J's and K's amendments to it are approved) | M-5 |
| H | M-6 resource governance | **Pending** | M-6 |
| I | M-7 delegation API | **Pending** (only J's amendment to it is approved) | M-7 |
| J | M-8 API surface (`TOOL_DEFINITION_CHANGED`, `tool_definition`, MCP, ...) | **Approved** (rev. 27) | M-8 |
| K | M-9 policy rules, loader, shadow mode | **Approved** (rev. 27); widening rules **declined** | M-9 |
| NFR-019 | exact-pin LangGraph extra | **Pending** | M-1 |

## Other owner decisions in force

| Decision | Status (revision) |
|---|---|
| SEC-014 (registry integrity) | Approved (B-6, rev. 26/27) |
| Policy rules | Tighten-only; widening and exemptions **declined** (rev. 27) |
| M-10 directions (export, CLI, chain, crypto-erasure) | Approved (rev. 27) |
| Hash chain | Stays **opt-in**, `audit_chain=False` by default (rev. 28) |
| Shared backend | SQL authoritative (SQLite single-host, PostgreSQL multi-instance); Redis or eventual consistency never authoritative (rev. 29). **Not implemented** |
| Policy and registry model | Shared immutable baseline plus tenant tighten-only rules; tenant-scoped registries (rev. 29) |
| Tenant API and approvers | `client.for_tenant(ctx)`; approvers tenant-scoped (rev. 29) |
| Commits, pushes, PRs, remote CI | **NOT authorized** since the M-sprint began. Every §12 block repeats this |

## Decisions needed (not taken here)

- **Contract D** approval and its six sub-decisions (`contract_d_proposal.md` §11).
- **HO-1:** the tenant-qualified keyring subject format for exports.
- **Confirmation** of the pending contract changes (AR-2, AR-3, AR-7, D-19/E, F, G, H, I, NFR-019) and of rev. 25.
- **Durable delegation-key management; SQL backend authorization; host-level tenant isolation.**
