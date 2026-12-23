# Security model

The authoritative threat model is `docs/aidlc/01-inception/threat_model.md` (threats T-01 to T-22, attacker classes AT1–AT6). This page summarises it as implemented on 2026-11-19.

## Protected assets

- **The side effects of registered tools:** files, network, messages, payments, and anything a tool can do.
- **Data that tools return:** secrets, PII and other sensitive output.
- **Security state:** grants, approvals, delegations, budgets, session labels, and the registered definitions.
- **The audit record:** its completeness, its confidentiality (G-3), and, when enabled, tamper evidence.

## Trust boundaries

| Trusted (configuration and code) | Untrusted |
|---|---|
| Application code that builds the client, registers tools and agents, sets policy, binds tenants (`for_tenant`), approves (`Approver`) and delegates | Model output: tool names, arguments and `tool_call_id`s |
| Tool implementations (their code), and their declared metadata (`destructive`, `effect`, `output_trust`, `path_args`) | Tool **output** and retrieved content (prompt injection) |
| The operator's MCP pins and server identity | MCP servers (their listings, descriptions, annotations and behaviour) |
| The audit host's filesystem, unless the hash chain and external checkpoints are used | Anything a request carries, including any attempt to name a tenant |

## Attacker capabilities considered

- **A steered or malicious model, and prompt injection in tool output.** It can request any tool with any arguments, repeat or race calls, and replay `tool_call_id`s.
- **A compromised or changing MCP server.** It can rug-pull definitions, poison descriptions, or race the strict re-listing.
- **A dependency, plugin or hot reload** that changes a registered tool's code or schema.
- **A different tenant's principals,** using identical agent, session or call ids, or replaying tickets and tokens.
- **Someone with write access to the audit file:** detected only by the optional chain and external checkpoints.

## Controls (where enforced)

| Threat | Control | Code |
|---|---|---|
| Unauthorized tool or argument | default-deny grants, strict schemas, path containment | `policy.py`, `gateway.py`, `paths.py` |
| Prompt injection driving a call | advisory detector (row 4); information-flow labels (row 5b); approvals | `detector.py`, `flow.py`, `approval.py` |
| Replay, duplicate or race | exact-action digest, single-use claims, duplicate guard, single-use tickets | `action.py`, `proxy.py`, `approval.py` |
| Privilege escalation through delegation | attenuation, MAC tokens, revocation re-checked before entry | `delegation.py`, `pipeline.py` |
| Resource exhaustion | G-2 request bounds; budgets, rates and concurrency; output bounds; time limits | `bounds.py`, `resources.py`, `output.py`, `proxy.py` |
| Sensitive output leakage | DLP redaction or withholding; sensitive and untrusted labels gating egress | `output.py`, `flow.py` |
| Definition drift, MCP rug-pull, replacement | definition pins and digests, immutable registry, strict MCP re-listing | `definition.py`, `registry.py`, `integrations/mcp.py` |
| Bypass through the framework | LangGraph guard (innermost) and `coverage_report`; wrap-time refusals; audited `UNPROTECTED_TOOL` | `integrations/langgraph.py` |
| Cross-tenant access | per-tenant pipelines and stores; tenant in bindings and MACs; immutable views | `client.py`, `tenancy.py` |
| Audit loss or tampering | pre-execution audit before entry, failing closed; optional hash chain plus checkpoints | `pipeline.py`, `store.py`, `chain.py` |

## Out of scope

- **Code running in the application process (AT6).** It can call tools directly, change Sentinel's state, and read keys. Sentinel is **not a sandbox**.
- **What the model provider sees** (T-29).
- **Model reasoning quality.**
- **Host-level isolation** between tenants (CPU, memory, threads).
- **Authenticating MCP servers:** that needs a trusted transport.
- **Physical erasure from backups:** see `KNOWN_LIMITATIONS.md`.

## Residual risks

See `KNOWN_LIMITATIONS.md` and the findings in `SECURITY_REVIEW.md`.
