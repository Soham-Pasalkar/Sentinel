# Delegation

A registered **parent** agent can let a **child** agent do part of its work in one session, with **less** authority. Your trusted orchestration code does this by calling `client.delegate`, which returns a `DelegationToken`. Pass the token with the child's tool calls, through `evaluate_request(raw, delegation=token)` or `wrap_tools(..., delegation=token)`. The model never sees the token and has no API to make one.

```python
token = client.delegate(
    "lead", child_agent_id="researcher", session_id=session_id,
    tools={"search", "read_doc"},          # a subset of lead's grants
    effects={"none", "internal"},          # no external sends
    max_calls=50, max_external_calls=0, ttl_seconds=600, max_depth=1,
    issuer_auth_token=LEAD_TOKEN,
)
child_tools = wrap_tools(tools, client=client, agent_id="researcher",
                         session_id=session_id, metadata=meta,
                         auth_token=RESEARCHER_TOKEN, delegation=token)
```

## What a child gets

| Dimension | Rule (enforced when the delegation is created) |
|---|---|
| Tools | A subset of the issuer's: the root's grants, or the parent capability's tools. Path limits are inherited from the root agent's grants. |
| Effects | A subset of `{"none", "internal", "external"}`, and of the parent's. In a delegated call, an undeclared effect counts as `external`. |
| `max_calls`, `max_external_calls` | No larger than the parent's: the root's session budgets, or the parent capability's. |
| Expiry | Never later than the parent's. A root delegation lasts at most `max_delegation_ttl_seconds` (1 hour). |
| Depth | A chain has at most `max_delegation_depth` links (3), and a child can only lower its own maximum. |
| Identity | The issuer must authenticate (`issuer_auth_token`) and, for a nested delegation, hold the parent token. The child must be a registered agent and appears only once in its chain (no cycles). |

- **What is refused.** Anything that is not a subset, or that cannot be compared, is refused with a `DelegationError`. Its `cause` is one of: `tools_exceed_parent`, `effects_exceed_parent`, `budget_exceeds_parent`, `expiry_exceeds_parent`, `depth_exceeded`, `cycle`, `wrong_holder`, `wrong_session`, `unknown_holder`, `issuer_unauthenticated`, `issuer_blocked`, `capacity`, `audit_unavailable` or `malformed`.
- **Under a token, only the token's authority applies.** The child's own registered grants play no part. A child that should only ever act under delegation should be registered with no grants.

## A delegated call

Each delegated call is checked at three points:
- **When it is evaluated:**
  1. the child authenticates with its own credential;
  2. the token is verified: its MAC, holder, session, and every link of the chain for being live and unexpired;
  3. the policy then evaluates the call with the child's attenuated envelope.
- **When resources are reserved**, against the root and every capability in the chain.
- **In the proxy, immediately before the tool is entered**, where the chain is checked again.

| Situation | Result |
|---|---|
| A tool not in the token | `deny` / `UNAUTHORIZED_TOOL` |
| An effect not in the token | `deny` / `CAPABILITY_EXCEEDED` |
| A forged, modified, transferred, expired or revoked token, a wrong session, or a child that fails authentication | `deny` / `UNAUTHORIZED_AGENT`; the `DECISION` detail says which |
| Revoked after the decision but before entry | `not executed: INVALID_DELEGATION` |
| The capability's own budget, or an ancestor's, is spent | `deny` / `BUDGET_EXCEEDED`, scope `delegation` |

## Shared context and budgets

- **The root's session.** A delegated call runs in the **root agent's session**. It sees the root session's information-flow labels and adds to them, so a child that reads sensitive data gates the parent's external calls, and the reverse. A child cannot clear them. Its own session ID plays no part.
- **Shared budgets.** It spends the root session's and root agent's budgets (calls, external calls, concurrency, rate) **and** every capability's budget in its chain. Two children of one parent share the parent capability's budget.
- **No uncertain refunds.** A call that may have started is never refunded.

## Approvals

- **A request names the real actor.** An approval request for a delegated call names the child and shows the delegation chain in `ApprovalRequest.delegation_chain` and in the summary.
- **Bound to the lineage.** The approval is bound to that capability lineage. An approval given under one token cannot be used by the parent, another child, or the same child under a different token.
- **Revocation wins.** At redemption the whole chain is verified again, so a revoked delegation is not executed, even with an approval.

## Revocation (AR-4 interpretation)

| Call | Effect |
|---|---|
| `client.revoke_delegation(token)` | Revokes this capability and everything delegated from it |
| `client.revoke_delegations_issued_by(agent_id, block_new=False)` | Revokes every capability that agent issued (and their subtrees); `block_new=True` also refuses its future delegations |
| `client.end_session(agent_id, session_id)` | Also revokes every capability rooted in that session, and its approval tickets |

**The boundary.**
- A call whose pre-entry check passed before the revocation completed may still run.
- A call already running is not stopped, and nothing undoes an external effect.
- Every check after the revocation fails.

**What revocation never touches.** Revocation applies to capabilities only. **A registered agent's own registration and grants are never changed**: the approved interpretation I-7 still forbids that. Withdrawing an agent's own authority at runtime would amend I-7 and is a pending owner decision (AR-4).

## Lifecycle and bounds

- **States.** A capability is active until it is revoked or expires. Ended capabilities are removed, so a token for one is simply unknown and refused. There is no growing revocation list.
- **Bounds.** At most `max_delegations` (10,000) live capabilities, and `max_delegations_per_session` (256) per root session.
- **Inspection.** `client.delegation_status(token)` returns safe metadata only: chain, tools, effects, budgets used, depth and remaining lifetime.

## Audit

- **Lifecycle events, keyed by capability ID:** `DELEGATION_CREATED` (issuer, root, depth, number of tools, effects, budgets, parent ID), `DELEGATION_REJECTED` (cause) and `DELEGATION_REVOKED` (`revoked`, `issuer_revoked`, `session_ended` or `expired`).
- **Delegated calls** carry `{"delegation": {"state", "capability", "root", "depth"}}` on their `DECISION`, and `{"delegated": true}` on `IDENTITY_RESOLVED`.
- **Never recorded:** token MACs, credentials, arguments or outputs.
- **A delegation that cannot be recorded is not created.**

## Trust boundary

- **Same-process trust.** Tokens are unforgeable for anything that only sees tokens: the model, tool outputs, and other agents' requests. They carry an HMAC with a per-process random key, and Sentinel holds the authoritative record. Code running in the same Python process can read that key and the store, so this is **not** isolation between mutually malicious components.
- **One process only.** Revocation takes effect in this process; there is no distributed or cross-process revocation.
- **Orchestration is trusted configuration.** The model never chooses who delegates what. Keep tokens in orchestration code, never in prompts or tool outputs.
