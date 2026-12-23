# Implementation status (evidence-based, 2026-11-19)

"Verified" means executable tests exist and passed locally on macOS arm64 with Python 3.11.14 and 3.12.13 on 2026-11-19. Nothing after `228c0c2` is committed or CI-verified. Per-module detail is in `docs/aidlc/02-construction/engineering_blueprint.md` §6, and per-feature behaviour in `docs/security/`.

## Committed (at or before HEAD `228c0c2`)

| Increment | Delivers | Source | Tests |
|---|---|---|---|
| C-01–C-12 (v1 core) | scaffold; action digest; models; path guard; registry; gateway; identity and grants; policy (default deny); SQLite audit and reconstruction; proxy and `tool_call_id` guard; pipeline (sync and async); `SentinelClient` | `action.py`, `models.py`, `paths.py`, `registry.py`, `gateway.py`, `identity.py`, `policy.py`, `store.py`, `audit.py`, `proxy.py`, `pipeline.py`, `client.py` | `tests/unit`, `tests/e2e`, `tests/security` |
| C-13, G-1, G-3 | advisory heuristic detector; audit confidentiality hardening | `detector.py`, `audit_shape.py`, `audit.py` | detector and audit-shape tests. CI was partial: macOS 3.12 and 3.13 were not run (`docs/aidlc/NEXT_SESSION.md` §4) |

## Uncommitted, verified locally

| Milestone | Implemented | Main source | Main tests | Partial or absent |
|---|---|---|---|---|
| G-2 | request bounds before validation (`INVALID_REQUEST` + `request_bound`) | `bounds.py`, `gateway.py` | `tests/unit/test_bounds.py`, `tests/security/test_request_bounds*.py` | owner rev. 25 items pending |
| M-0 | G-2 audit remediation: proxy errors before entry give `INTERNAL_ERROR`, `not_started`; after entry never `not_started` | `proxy.py`, `pipeline.py` | `tests/security/test_fault_injection.py`, `test_pipeline_fault_edges.py` | decision record rev. 25 **pending owner confirmation** |
| M-1 | LangGraph adapter: `wrap_tools`, guard and middleware, `coverage_report`, wrap-time refusals | `integrations/langgraph.py` | `tests/integration/test_langgraph_*.py` | CI does not install the `langgraph` extra (adapter tests skip in CI) |
| M-2 | adversarial harness (deterministic track, 135 scenarios, 8 configurations) | `benchmarks/` | `tests/benchmarks/test_harness.py`; `expected_v0.json` | no LLM track; scripted adversaries only |
| M-3 | output mediation: bounds, DLP redact or withhold, `OUTPUT_BLOCKED` | `output.py` | `tests/unit/test_output*.py`, `tests/security/test_output*.py` | heuristic content rules |
| M-4 | information flow: session labels, effects, row 5b | `flow.py` | `tests/unit/test_flow.py`, `tests/security/test_information_flow.py`, `tests/integration/test_langgraph_flow.py` | `end_session` is not audited |
| M-5 | approvals: HMAC-signed, digest-bound, single-use, expiring tickets | `approval.py` | `tests/security/test_approvals.py` | contract G pending |
| M-6 | budgets, rates, concurrency, time limits | `resources.py`, `proxy.py` | `tests/*/test_resource*.py` | sync time limits are soft; contract H pending |
| M-7 | delegation: attenuation, MAC tokens, lineage, revocation | `delegation.py` | `tests/*/test_delegation.py` | per-process MAC key; contract I pending; AR-4 unapproved |
| M-8 | definition integrity, description and lookalike lint, MCP core | `definition.py`, `lint.py`, `integrations/mcp.py` | `test_definition*.py`, `test_lint.py`, `test_mcp_core.py`, `test_langgraph_definition.py` | MCP race without server conditional invocation; lint is advisory |
| M-9 | tighten-only policy rules, JSON loader, `pol1:` digest, linter, shadow mode | `policy.py` | `test_policy_rules.py` (unit and security), `test_langgraph_policy.py` | widening rules declined |
| M-10 | optional hash chain and checkpoints; export (JSON Lines, SIEM, pump); erasure keyring (exports only); `sentinel-audit` CLI; contract A (audited guard refusals) | `chain.py`, `export.py`, `erasure.py`, `cli.py`, `store.py` | `test_audit_chain.py`, `test_audit_export.py`, `test_langgraph_unprotected.py` | **contract D not approved**; chain opt-in; no OpenTelemetry extra; no retention |
| M-11 stage 1 | `TenantContext`, `TenantKey`, `TenantScopedMap`, binding context variable | `tenancy.py` | `tests/unit/test_tenancy.py` | `TenantScopedMap` is not used by enforcement (foundation only) |
| M-11 stage 2 | `for_tenant` and `TenantClient`: per-tenant pipelines and audit stores; tenant in approval bindings and delegation MACs; baseline plus tenant rules | `client.py`, `pipeline.py`, `delegation.py` | `tests/security/test_tenant_isolation.py` | in-memory only; no SQL backend; no host-level isolation |

## Not implemented (planned in the blueprint; not authorised)

- **SQL shared backend** (M-11 stage 3+): a design for its transaction boundaries is in `docs/aidlc/02-construction/m11_tenancy_stage1.md` §8.
- **Durable, tenant-scoped delegation keys.**
- **Contract D:** pseudonymised primary-store columns and keyed digests (`docs/security/contract_d_proposal.md`).
- **Retention.**
- **M-12:** additional frameworks.
- **M-13:** production hardening (performance budget, `sentinel doctor`, migration notes, fresh-venv install test in CI).
- **Alerting.**
