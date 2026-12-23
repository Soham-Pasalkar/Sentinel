# Information flow (session security context)

Sentinel remembers, for each agent session, whether the agent has been shown **untrusted** or **sensitive** tool output. While that is true, a call whose effect could send data out of your organisation needs approval, even if the tool is granted. This stops the common exfiltration pattern: an agent reads a secret, or is steered by injected content, and then sends data out through an email, HTTP, chat or upload tool it is legitimately allowed to use.

## What you declare

Declare these when you register each tool, with `SentinelClient.register_tool` or with `ToolMetadata` in the LangGraph adapter.

| Declaration | Values | Meaning |
|---|---|---|
| `effect` | `"external"` | Data can leave your trust boundary: email, HTTP requests (including GETs with model-chosen URLs or queries), uploads, publishing, public chat, payments, web search with model-chosen queries |
| | `"internal"` | Data goes only to a destination inside your boundary |
| | `"none"` | No outbound data effect: local reads, local writes, computation |
| | a function | Called with a copy of the call's validated arguments; returns one of the three values above. Use it for destinations: for example, `"internal"` only when the recipient is exactly one address at your own domain |
| | not declared | **Unknown.** Treated as `"external"` whenever the session is labelled |
| `output_trust` | `"untrusted"` | Content controlled by others: web pages, inbound email, tickets, third-party APIs |
| | `"trusted"` | Your own systems |
| | not declared | Unknown provenance |
| `sensitive_output` | `True` | The output may contain confidential data, such as internal documents, customer records or credentials |

```python
client.register_tool("read_doc", arg_schema=ReadArgs, destructive=False, sync_fn=read_doc,
                     effect="none", output_trust="trusted", sensitive_output=True)
client.register_tool("fetch_url", arg_schema=UrlArgs, destructive=False, sync_fn=fetch,
                     effect="external", output_trust="untrusted")
client.register_tool("send_email", arg_schema=MailArgs, destructive=False, sync_fn=send,
                     effect=lambda a: "internal" if is_own_domain(a["to"]) else "external",
                     output_trust="trusted")
```

## What happens

1. **When a tool's output is released, the session gains labels:**
   - `untrusted` if the tool is declared untrusted, or if output mediation removed hidden text or model control tokens from the output;
   - `sensitive` if the tool is declared sensitive, or if output mediation redacted credentials or personal data from it.
   - Output that is withheld adds no label, because the agent never saw it.
   - Labels are recorded before the output is returned. If they cannot be recorded, the output is withheld (`OUTPUT_BLOCKED`, cause `session_capacity`).
2. **On every later call in that session**, the policy checks the call's effect against the session's labels:

   | Effect | Session sensitive | Session untrusted | Session clean |
   |---|---|---|---|
   | `external` or unknown | `require_approval` / `SENSITIVE_CONTEXT` | `require_approval` / `UNTRUSTED_CONTEXT` | allowed (v1 rules) |
   | `internal` or `none` | allowed | allowed | allowed |

   - If the stored session state is not valid, an external or unknown call gets `require_approval` / `SESSION_CONTEXT_INVALID`.
   - All existing rules still come first: identity, grants, paths, findings.
   - These outcomes are policy decisions, not refusals. In the LangGraph adapter the model sees `blocked: SENSITIVE_CONTEXT`. With an approver registered, a human can approve that one call ([approvals](approvals.md)); otherwise it does not run.
3. **The decision does not depend on the arguments.** Sentinel cannot see how the model combined, encoded or paraphrased what it read, so it does not try to match values. Nesting, splitting, base64 or rewording therefore cannot get around the rule.

## Sessions

- **Keys.** Labels are kept per authenticated `agent_id` and `session_id`. One agent can never read or change another agent's sessions. Requests cannot carry, set or clear labels.
- **Choose `session_id` in trusted code, one per conversation.** The LangGraph adapter binds it when tools are wrapped, so the model cannot change it. If your code starts a new `session_id` in the middle of a conversation, the labels are lost while the model still remembers what it read.
- **Labels only grow.** They are cleared only by `client.end_session(agent_id, session_id)`, which you call from trusted code when the conversation ends, or by `session_ttl_seconds` of inactivity (default 24 hours).
- **Bounds:**
  - `max_sessions` (default 100,000) and `max_sessions_per_agent` (default 10,000) limit the stored sessions; each takes about 0.5 KB.
  - Sessions without labels use no state.
  - When a bound is reached, new labelling output is withheld rather than released untracked.

## Modes

`SentinelConfig(information_flow=...)`:
- **`"enforce"`** (default; pending owner confirmation): the behaviour described above.
- **`"strict"`**: output from tools with unknown provenance also counts as untrusted.
- **`"off"`**: the v1 policy rules exactly. No labels are kept and no flow detail is audited.

## Audit

- **`DECISION`** events carry `{"flow": {"effect", "labels", "context"}}`.
- **`OUTPUT_FILTERED`** events carry the labels a release added, and `"provenance": "unknown"` for undeclared tools.
- **No arguments, outputs or destinations are recorded.**
- **Gaps:** `end_session` is not audited. A gated call is recorded as a `require_approval` decision whose reason names the information-flow rule.

## Limits

- **Session-level, conservative propagation.** After a sensitive read, an unrelated external call in the same session also needs approval. In the benchmark this blocks one benign task. Use `internal` effects and narrow `sensitive_output` declarations to keep it useful.
- **Declarations are trusted configuration.** Two mistakes break the guarantee:
  - declaring a tool that can send data out as `none` or `internal`;
  - a destination classifier that can be fooled, such as a suffix check that accepts `x@corp.example.evil.example`.
- **Internal effects are never gated.** Injected content can still steer messages to colleagues.
- **What Sentinel does not see:**
  - data that reaches the model without going through a Sentinel tool (the user's prompt, retrieval outside tools);
  - results served by a framework cache without running the tool;
  - activity of a sub-agent with its own `agent_id`. Declare delegation tools `external` until delegation support (M-7) shares labels.
- **Other gaps:**
  - expiry and `end_session` clear labels, even if the model still remembers what it read;
  - no tenant dimension yet (decision C);
  - it is not an operating-system sandbox and does not cover code running outside Sentinel's tools.
