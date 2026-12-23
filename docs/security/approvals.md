# Approvals

When the policy decides that a call needs approval, Sentinel opens a **ticket** for that one exact call. This happens for a destructive tool, or an external call in a session that has seen sensitive or untrusted data. A trusted approver decides the ticket with a signed response. The call then runs **once**, through the normal pipeline, after everything is checked again.

Approvals are off until you register an approver. Until then, `require_approval` simply means the call does not run, as before.

## Setup

```python
from pydantic import SecretStr
from sentinel import Approver

client.register_approver("ops-oncall", secret=SecretStr(APPROVER_SECRET))   # 32+ characters
# Optional scopes: reasons={"DESTRUCTIVE_TOOL"}, tools={"drop_table"}
```

- **Keep the secret in your approval service.** Whoever holds it can approve; never put it in agent or tool code.
- **Approver IDs are separate from agents.** An approver ID that is a registered agent's ID is refused.

## Deciding

**Out of band.** The usual flow:

```python
for request in client.pending_approvals(agent_id="support-bot"):
    show(request.summary, request.arguments)          # action-specific; credentials masked
    response = Approver("ops-oncall", secret).approve(request)   # or .reject(request)
    client.submit_approval(response)                  # raises ApprovalError if refused
```

- **The external variant.** An external service that authenticates the human (SSO, Slack, a web console) signs the same response with `sign_approval(request, "approve", approver_id=..., secret=...)` and returns it to your process.
- **Unshowable arguments.** When `request.arguments` is `None`, the arguments contain instruction-like text and could not be shown safely; the summary says so. Do not approve without inspecting the action another way.

**Inline.** The decision is made during the call:

```python
client.set_approval_handler(ask_human)   # returns a signed response, or None to decide later
```

- **Approve:** the call runs in the same `evaluate_request`, with `decision=allow` and `reason="APPROVED"`.
- **Reject or `None`:** the result stays `require_approval`.
- **Handler raises:** the ticket stays pending and nothing runs.

## Running the approved call

- **`client.redeem_approval(ticket_id)`** runs the ticket's exact stored call and returns its `PipelineResult`.
- **Re-submitting the identical call** (same agent, session, tool, arguments and context) also redeems an approved ticket. In LangGraph this is the model retrying the tool call after approval.
- **A changed call** (other arguments, another tool) never inherits the approval; it gets its own ticket.

Before anything runs, Sentinel evaluates identity, grants, paths, findings, session labels and the policy again. It then recomputes the ticket's binding. The binding is a SHA-256 digest over:
- the agent and the session;
- the tool and its definition fingerprint;
- the exact canonical arguments;
- the resolved effect;
- the session's labels and their validity;
- the information-flow mode;
- the policy version and settings;
- the reason approval was required.

If anything differs, the ticket is invalidated and nothing runs. Otherwise the ticket is consumed atomically, and only then does the call execute through the proxy, with the usual single-use and duplicate-call checks. An approval never overrides a deny.

## Lifecycle

- **States:** `pending` → `approved` or `rejected`; `approved` → `consumed`. Any live ticket can become `expired` (`approval_ttl_seconds`, default 600), `revoked` (`client.revoke_approval`, or `client.end_session` for all of a session's tickets) or `invalidated` (stale binding, or an audit write that failed). No other transition is possible.
- **Bounds:** at most `max_pending_approvals` live tickets (1,000), `max_pending_approvals_per_session` (20) and `max_pending_approvals_per_agent` (100). Identical requests share one ticket. Beyond a bound, no ticket is opened and nothing runs.
- **Refused responses:** `ApprovalError.cause` is one of `malformed`, `unknown_approver`, `bad_signature`, `unknown_ticket`, `binding_mismatch`, `self_approval`, `not_authorised`, `stale_response`, `expired`, `not_pending` or `audit_unavailable`.

## Audit

Lifecycle events are recorded under the ticket ID:

| Event | When |
|---|---|
| `APPROVAL_REQUESTED` | A ticket is opened |
| `APPROVAL_DECIDED` | A decision is recorded, with the approver |
| `APPROVAL_REFUSED` | A forged or unauthorised response, or a failed handler; the ticket is unchanged |
| `APPROVAL_INVALIDATED` | Expiry, revocation, the session ending, or a stale binding |
| `APPROVAL_CONSUMED` | The ticket is used; the redeeming request's ID is recorded |

- The redeeming request's `DECISION` carries `{"approval": {"ticket", "state"}}`.
- No arguments, outputs, destinations or digests are recorded.
- Request reconstruction ignores these events.
- If an approval event cannot be committed, the approval is unusable: an unrecorded decision is invalidated, and an unrecorded consumption runs nothing.

## Trust and limits

- **A secret is not a person.** In one process, whoever holds an approver's secret *is* that approver; an in-process handler proves no human identity. Use an external service that authenticates people and keeps the secret if you need that assurance. Sentinel, tools and agents share the process, and code already running in it is out of scope.
- **Not exactly-once.** Single use means the authorisation is used once, not that the external effect happens exactly once. A run interrupted after the tool started has an uncertain outcome. The ticket is consumed before execution, so it is never reusable: request a new approval.
- **Lost approvals.** A redemption refused after consumption leaves the approval spent. Examples are a duplicate `tool_call_id` and an audit failure. This is the safe direction.
- **Memory only.** Tickets live in process memory; a restart loses them.
- **No blanket approvals.** There are no approvals for categories, no standing grants and no "approve all similar".
- **Approver mistakes.** Sentinel cannot judge whether the human understood the request. Keep requests rare: narrow `sensitive_output` and declare `internal` effects where true.
