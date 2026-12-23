# Sentinel: project handoff

**Sentinel** (distribution `sentinel-ai`, import `sentinel`, Python ≥ 3.11) is an **in-process Python library that mediates the tool calls of AI agents**. An application registers its tools and agents with a `SentinelClient`. Every tool call an agent (a model) makes is then evaluated before it runs:

1. **authentication** of the agent;
2. **default-deny policy** over explicit grants and declared tool metadata;
3. **advisory detection**;
4. **information flow**;
5. **approvals and budgets**.

The call is executed only by Sentinel's proxy, and only for the exact action that was allowed. Every step is written to an append-only SQLite audit store.

It addresses a specific problem: a model steered by prompt injection, or simply wrong, must not cause a tool side effect that the deployment did not authorise. It is **not** an OS sandbox, and it does not protect against code already running in the application process.

**State, 2026-11-19.** All work since commit `228c0c2` is **local and uncommitted** (29 modified and 91 untracked files). That covers G-2, M-0 to M-11 stage 2, and this handoff.
- **Tests:** 2,804 pass on macOS arm64 with Python 3.11.14 and 3.12.13, plus 1 pre-existing expected failure.
- **Not verified:** Linux, Python 3.13 and remote CI.
- **Paused:** feature work. Nothing in `REMAINING_ROADMAP.md` is authorised.

## Read in this order

| # | Document | Answers |
|---|---|---|
| 1 | [PROJECT_STATE.md](PROJECT_STATE.md) | the exact repository state; how to preserve and recover the uncommitted work |
| 2 | [ARCHITECTURE.md](ARCHITECTURE.md) | how a request moves through the system; which component is authoritative for what |
| 3 | [SECURITY_INVARIANTS.md](SECURITY_INVARIANTS.md) | what must never be weakened, with the code that enforces it |
| 4 | [SECURITY_MODEL.md](SECURITY_MODEL.md) | threat model, trust boundaries, controls, out-of-scope threats |
| 5 | [IMPLEMENTATION_STATUS.md](IMPLEMENTATION_STATUS.md) | what each milestone actually implemented, and its evidence |
| 6 | [API_AND_INTEGRATIONS.md](API_AND_INTEGRATIONS.md) | public API, configuration, LangGraph, MCP, tenants, audit tools |
| 7 | [DECISION_REGISTER.md](DECISION_REGISTER.md) | approved, pending, declined and unapproved decisions |
| 8 | [TESTING_AND_VALIDATION.md](TESTING_AND_VALIDATION.md) | setup and test commands; actual results; environment gaps |
| 9 | [SECURITY_REVIEW.md](SECURITY_REVIEW.md) | findings from the handoff security review |
| 10 | [KNOWN_LIMITATIONS.md](KNOWN_LIMITATIONS.md) | residual risks |
| 11 | [REMAINING_ROADMAP.md](REMAINING_ROADMAP.md) | unfinished work, in priority order (not authorised) |
| 12 | [DEVELOPMENT_GUIDE.md](DEVELOPMENT_GUIDE.md) | how to change the code without damaging it |
| 13 | [HANDOFF_CHECKLIST.md](HANDOFF_CHECKLIST.md) | verify you can continue safely |

## Authoritative sources (this package summarises them; on conflict they win)

- `docs/aidlc/01-inception/decision_record.md`: contracts C1–C4, decisions, and the **§12 owner approval log** (verbatim owner words).
- `docs/aidlc/01-inception/requirements.md`: requirement statuses.
- `docs/aidlc/02-construction/engineering_blueprint.md`: invariants (§1), modules (§3), contract changes and their status (§5), module status (§6).
- `docs/security/*.md`: per-feature behaviour documents.
- The source code under `src/sentinel/` and the tests under `tests/`.
