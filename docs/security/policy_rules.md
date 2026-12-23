# Policy rules, loading and shadow mode

A `SecurityPolicy` can carry deployment **rules** (M-9). A rule either **denies** matching calls or **requires approval** for them. Rules only tighten: they never allow anything, and an agent still needs a grant (identity configuration, I-7) before any rule is consulted. A policy without rules makes exactly the v1 decisions.

```json
{
  "format": "sentinel.policy/1",
  "version": "2026-11-19.1",
  "deny_at_severity": "HIGH",
  "require_approval_for_destructive": true,
  "rules": [
    {"id": "intern-no-external-mail", "effect": "deny",
     "tools": ["send_email"], "agents": ["intern"], "effects": ["external"]},
    {"id": "ask-before-payments", "effect": "require_approval", "tools": ["pay"]}
  ]
}
```

```python
policy = SecurityPolicy.from_json(open("policy.json", "rb").read())
# or in code: SecurityPolicy(version="v", rules=[{...}, ...])
client = SentinelClient(policy, config)
```

## Matching

A rule matches a call only when **every** condition it states holds:

| Field | Values | Matches |
|---|---|---|
| `tools` (required) | `"*"` or a list of tool names | the called tool |
| `agents` | `"*"` (default) or a list of agent ids | the requesting agent **or any agent in its delegation chain** |
| `effects` | `"*"` (default) or a list of `none`, `internal`, `external`, `unknown` | the call's resolved effect, including per-call classifiers. Information flow does not need to be on. `unknown` (an undeclared effect) also matches a rule that lists `external`. |
| `destructive` | `true`, `false` or omitted | the tool's declared flag |

**Delegation.** For a delegated call, the agents condition is checked against every agent in the chain. A rule on `intern` therefore also covers a child that `intern` delegated to, so a restricted agent cannot launder a call through a sub-agent.

## Where rules sit in the decision (C1.5)

1. **Rows 1–4 come first:** authentication, grant, paths, delegation effects and findings.
2. **Row 4b:** the first matching `deny` rule gives **DENY `POLICY_RULE`**.
3. **Row 5b, information flow:** `SENSITIVE_CONTEXT`, `UNTRUSTED_CONTEXT`, `SESSION_CONTEXT_INVALID`.
4. **Row 6, destructive tools.**
5. **Row 6b:** the first matching `require_approval` rule gives **REQUIRE_APPROVAL `POLICY_RULE`**, then row 7, ALLOW. It is approved like any other reason (`register_approver(reasons={"POLICY_RULE"})` scopes an approver to it).

A deny rule therefore wins over every approval requirement. An approval rule only adds approval to a call v1 would allow. When v1 already requires approval (rows 5b or 6), the v1 reason is kept, so a rule never changes which approvers may decide a call.

**Audit.** The `DECISION` audit detail names the deciding rule (`"policy_rule": "<id>"`). Rule ids are restricted to `[A-Za-z0-9][A-Za-z0-9_.-]{0,63}`.

**Approval binding.** When the policy has rules, approvals are bound to the policy's digest (`policy.digest`, `pol1:` + SHA-256 of the canonical document). An approval given under one rule set never runs under another.

## Loading and validation (hostile configurations fail closed)

`SecurityPolicy.from_json` and `from_dict` accept exactly the `sentinel.policy/1` format. Anything else raises `ConfigurationError("invalid security policy")`, which never repeats the content. That covers:
- unknown keys (grants, for instance, belong to identity);
- duplicate JSON keys;
- `NaN` or `Infinity`;
- more than 1,000,000 bytes or 1,000 rules;
- duplicate rule ids;
- empty or duplicate name lists;
- an unknown effect or severity;
- an `allow` rule;
- malformed UTF-8;
- nesting or numbers beyond the parser's limits.

A policy is immutable. To change it, build a new client.

## Linting (advisory)

`policy.lint(tools=registered_names, agents=registered_agents)` returns `PolicyIssue(code, rule, related)` entries:

| Code | Meaning |
|---|---|
| `shadowed_by_deny` | an approval rule that a deny rule always overrides |
| `redundant` | covered by an earlier rule with the same effect, so it never decides |
| `already_required` | an approval rule only for destructive tools, which need approval anyway |
| `denies_everything` | a deny rule with no conditions |
| `unknown_tool`, `unknown_agent` | a name that is not registered (only when names are given) |

The linter never changes a decision. It compares rules pairwise, which takes about 0.5 s for 1,000 rules, so run it when a policy is written, not on each call.

## Shadow mode

```python
client.set_shadow_policy(SecurityPolicy.from_json(candidate_json))
```

Every policy decision is also made with the candidate and recorded in the `DECISION` audit detail:

```json
"shadow": {"version": "...", "decision": "deny", "reason": "POLICY_RULE", "policy_rule": "...", "agrees": false}
```

- `agrees` compares the candidate's decision and reason with the enforced policy's decision, before approvals and resource limits.
- The candidate never changes what happens. If it fails to evaluate, the detail is `{"version": "...", "error": true}`.
- `set_shadow_policy(None)` stops shadow evaluation. Swapping it during traffic is safe: each request reads it once.

## Cost (local, macOS arm64, Python 3.11, measured under load)

- **Per call:** with 1,000 non-matching rules, about +85 µs per call over no rules; with 10 rules, within noise. Rules are scanned in order.
- **Loading:** a 1,000-rule document (100 KiB) loads in about 3 ms.
- **Memory:** the policy holds about 1.3 MiB.

## Limits

- Rules match exact tool names and agent ids. There are no patterns or argument conditions; path limits stay on grants.
- Rules cannot widen authority. Exempting a call from v1 rows (for example, one destructive tool from approval) is an open owner decision, not part of M-9.
- There is no runtime replacement of the enforced policy; build a new client.
