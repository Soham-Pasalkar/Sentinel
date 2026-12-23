# Resource limits

Sentinel stops an agent from calling tools without bound, whether through a runaway loop, a flood of parallel calls or a tool that never finishes. It does not rely on the model to stop itself. Every call the policy allows first **reserves** its resources atomically. A call that does not fit is denied (`decision=deny`) and never reaches the tool.

## Limits

All limits are `SentinelConfig` fields. Sentinel validates them when the configuration is created and refuses negative, zero, non-finite or contradictory values.

| Setting | Default | Unit and scope | Reset | When reached |
|---|---|---|---|---|
| `max_calls_per_session` | 10,000 | Calls per session | `end_session`, or idle expiry | `deny` / `BUDGET_EXCEEDED` |
| `max_external_calls_per_session` | same as above | Calls with an `external` **or undeclared** effect per session | As above | `deny` / `BUDGET_EXCEEDED` |
| `max_calls_per_agent_window` / `agent_window_seconds` | 100,000 / 3,600 | Calls per agent, across all its sessions | Fixed window | `deny` / `BUDGET_EXCEEDED` |
| `max_concurrent_per_session` / `max_concurrent_per_agent` | 32 / 128 | Calls running at once | When each call actually ends | `deny` / `RATE_LIMIT_EXCEEDED` |
| `session_rate_per_second` + `session_burst`, `agent_rate_per_second` + `agent_burst` | off | Token bucket: calls per second, with a burst | Continuous refill | `deny` / `RATE_LIMIT_EXCEEDED` |
| `default_tool_timeout_seconds` | 300 | Seconds per call | — | `TOOL_TIMEOUT` (see below) |
| `max_sessions` / `max_sessions_per_agent` / `session_ttl_seconds` | 100,000 / 10,000 / 86,400 | Tracked sessions (shared with M-4) | Idle expiry | New sessions are refused (`BUDGET_EXCEEDED`, dimension `sessions`) |

**The defaults are permissive so existing deployments keep working. Set budgets that fit your agents.** For example, an interactive assistant might use `max_calls_per_session=500` and `max_external_calls_per_session=50`.

**Per-tool declarations** (`register_tool` or `ToolMetadata`):

| Declaration | Meaning |
|---|---|
| `timeout_seconds` | This tool's time limit |
| `call_limit` with `limit_group` | At most `call_limit` calls per session, shared by every tool in the group |

Every tool in a group must declare the same limit, so an alias cannot join a group with a looser one. An undeclared alias still counts against the external budget.

## Accounting

- **When a call is charged.** A call is charged when its reservation is made: after the policy allows it, before it is claimed. An approval-required call is charged only when it is redeemed, so a pending approval costs nothing. If a redemption is refused for resources, the approval is kept for a later attempt.
- **Refunds.** A charge is refunded **only if the tool certainly did not start**: a duplicate call ID, an audit failure before execution, or a refusal by the proxy. Once the tool may have started, nothing is refunded, whatever happens: success, an exception, a timeout or a cancellation. Accounting is conservative and never refunds an uncertain outcome.
- **In-flight slots** are released only when the run actually ends:
  - a sync tool, when it returns, even late;
  - an async tool, when its coroutine has finished unwinding after cancellation.
- **Clock and session table.** Times come from a monotonic clock, so changing the system clock neither grants nor removes capacity. A session idle for `session_ttl_seconds` with nothing running is forgotten, and its budget starts again. Running sessions are never evicted; a full table refuses new sessions instead.
- **Ending a session.** `end_session` resets that session's budget, never while one of its calls is running. The agent's budget stays.
- **What the caller and the tool can't do.** Requests cannot raise limits. A tool's output or exception cannot change accounting.

## Timeouts

- **Async tools** are cancelled at the deadline. The result is `TOOL_TIMEOUT` with `execution=failed`, because the tool may already have acted. Capacity is released after the coroutine has unwound.
- **Sync tools cannot be stopped.** Python cannot safely kill a running thread. A sync tool that overruns keeps running to completion and keeps its capacity until then. Its result is then **withheld**: `TOOL_TIMEOUT` with `execution=succeeded`, `output_released=False`. This is a soft timeout, not a hard one; run untrusted or long-running work out of process if it must be stopped.
- **Withheld results** are never released or labelled. They pass through no other path, so mediation, information flow and approvals cannot be bypassed.
- **In LangGraph** the model sees `output withheld (execution may have occurred)`.

## Audit

- **`DECISION`** events for refused calls carry `{"resources": {"dimension", "scope", "limit"}}`. The dimension is one of `calls`, `external_calls`, `group_calls`, `concurrent`, `rate` or `sessions`; the scope is `session`, `agent` or `global`.
- **Timeouts** record an `ERROR` event with `{"limit_seconds": ...}`.
- **No arguments, outputs or identifiers beyond the existing columns are recorded.**
- **Corrupt resource state** fails closed as `INTERNAL_ERROR`, and nothing runs.

## Limits of this design

- **Sentinel counts only what it can observe:** tool calls at its boundary. It does not measure LLM tokens, provider billing, or resources a tool consumes downstream.
- **One process only.** Limits are in memory. A shared backend is planned for M-11.
- **Bursts across windows.** The agent window is fixed, so up to twice the budget can pass around a window boundary. Add a rate limit to bound bursts.
- **Cost of purging.** Purging idle sessions happens during a reservation. At the default capacity, a sweep of 100,000 idle sessions takes about 22 ms.
