# Tool definition integrity

When a tool is registered, Sentinel records exactly what was registered: its authority, its presentation and its origin. It refuses any call made after that registration has changed. The check runs when the call is evaluated, when it is claimed, and again immediately before the tool is entered. A changed tool is never validated with its changed schema, never charged against a budget, and never run.

The refusal is `TOOL_DEFINITION_CHANGED`. It is an operational refusal: the decision is `None`, the execution is `not_started`, and the output is never released. It is not a policy denial, and no detector finding or description lint can cause it.

Registrations are immutable. There is no API to replace, update or re-register a tool, and a duplicate name is an error (SEC-014). To change a tool, build a new client.

## What is recorded

Each registration gets a `ToolDefinition` with a digest `td1:<sha256>`. The digest covers three component digests:

| Component | Contents |
|---|---|
| Authority | name; the argument schema in Pydantic validation mode; the schema dialect (Pydantic major.minor); `destructive`; `path_args`; `effect`, or the classifier's qualified name; `output_trust`; `sensitive_output`; `timeout_seconds`; `call_limit`; `limit_group` |
| Presentation | `description`; for LangGraph, the schema the model sees, `return_direct` and `response_format` |
| Origin | `inprocess`, or for MCP the pinned server identity, the remote name and the descriptor pin |

A definition that cannot be fingerprinted is refused at registration (`RegistrationError("the tool definition cannot be fingerprinted")`). That includes a schema with no JSON schema, non-JSON presentation data, or a description that is not a string.

The digest identifies what was registered. The **pins** detect when a live object no longer matches it:

| Object | What is pinned (by identity) | Detected |
|---|---|---|
| Function | `__code__`; the `__defaults__` tuple and each default; the `__kwdefaults__` dict and each value; each closure cell and the object it holds | changed code, a changed or added default, a rebound closure variable |
| Bound method | the function and the instance | another function or instance |
| `functools.partial` | the function, the positional arguments, each keyword value; the function is pinned recursively | any of them replaced |
| Callable instance | its class and the class's `__call__` (read statically) | `__call__` replaced on the class |
| Anything else (builtins, C callables) | identity only; reported as a limitation `sync_fn:identity_only` | replacement only |
| Argument schema (and every nested model) | the class's own `__pydantic_validator__`, `__pydantic_core_schema__` and `__pydantic_serializer__`; how `model_validate` resolves; every decorator validator function and every `Annotated` validator function, pinned as functions | `model_rebuild`, a reassigned validator, a `model_validate` override, a validator whose code or defaults changed |

These are the results of probing Pydantic 2.14 directly (correction B). `model_rebuild(force=True)` replaces the validator. Swapping a field validator's `__code__` changes validation without changing the validator object or the JSON schema, so the validator functions are pinned themselves. Editing `model_fields` metadata without a rebuild has no effect on validation, so it is not a change.

**The guarantee.** Rebinding any pinned object is a change, even to an equal value:
- a function's code, its `__defaults__` or `__kwdefaults__` (replaced, or a key added, removed or rebound), or a closure variable;
- a bound method's function or instance;
- a callable instance's class, or that class's `__call__` (including that function's own defaults);
- a partial's function, positional arguments or keywords;
- the effect classifier.

These are tested in `tests/unit/test_definition.py`.

**Not detected (trust boundary).** Pins compare identities, not contents. Changes inside mutable state that a tool reads are not seen:
- a list held in a closure cell and mutated in place;
- the contents of a mutable default (`def f(x, opts=[])`, then `opts.append(...)`);
- a module global the function looks up when it runs;
- attributes of a bound method's instance;
- objects the function calls.

Code running in the application process can also change Sentinel itself (AT6). Definition integrity detects **drift**, such as a dependency, plugin or hot reload changing a registered tool. It is not a defence against malicious code in the same process.

## Where it is checked

| Point | Check | Detail in `REQUEST_COMPLETED` |
|---|---|---|
| Evaluation, before the gateway validates anything | the registry entry is the one fingerprinted (`belongs_to`); the pins (`verify`); for MCP, the binding's trusted state (no list-change notification) | `{"definition": "registry" \| "schema" \| "sync_fn" \| "async_fn" \| "effect_classifier" \| "remote" \| "presentation"}` |
| After the gateway | the registration validated is the one checked | `registry` |
| After identity, for a delegated call | the delegation's recorded digest for this tool equals the current digest | `delegated_definition` |
| Claim | the proxy claimed exactly the registration that was evaluated (correction D: exact execution identity); otherwise the claim is abandoned | — |
| Proxy, immediately before entry (sync and async) | `belongs_to`, `verify`, and for strict MCP a fresh re-listing | — |

A refusal before entry releases the resource reservation as never started, so nothing is charged. The pre-entry check runs before the M-7 revocation check.

## Approvals and delegation

- **Approvals (M-5).** The binding digest now includes the authoritative definition digest, replacing M-5's partial `_definition` fingerprint, which left out limits, the dialect and presentation (owner decision B-9). At redemption, a registration whose digest differs invalidates the ticket. A registration whose pins fail is refused with `TOOL_DEFINITION_CHANGED` before the binding is compared. The ticket then stays `approved` and unused: it can only ever run the definition it was approved for, because every redemption repeats the checks.
- **Delegation (M-7).** A delegation records the digest of each delegated tool at creation. A delegated call to a tool whose digest has changed is refused (`delegated_definition`). Creating a nested delegation from a parent whose recorded digests no longer match fails with `DelegationError("definition_changed")`.

## Description and name inspection (advisory)

At registration, Sentinel inspects the description, the schema's `description` and `title` texts, the schema shown to the model and, for MCP, the server's instructions. It reports at most these codes:
- `prompt_injection`;
- `control_tokens`;
- `hidden_text` (invisible or bidirectional characters);
- `sensitive_data`.

A registered name whose ASCII skeleton matches another's is reported as `lookalike_name`. The skeleton is case-folded, ignores `_` and `-`, and maps `rn`→`m`, `vv`→`w`, `0`→`o`, `1`→`l`, `i`→`l`, `5`→`s`.

The findings are advisory (owner decision B-2). They never authorize, deny or reject a registration. They appear in two places:
- `client.tool_definition(name)`, a safe summary: digest, component digests, origin, dialect, limitations, findings, lookalikes and `intact`;
- the `DECISION` audit detail as `definition_findings` (codes only).

Inspection is bounded to 2,000 texts and 200,000 characters per registration.

## Audit

Audit records contain codes only: the changed component, finding codes and `TOOL_DEFINITION_CHANGED`. They never contain a description, schema contents, arguments or output. There is no `TOOL_REGISTERED` event (owner decision B-7).

## Persisted pins

The schema dialect (`pydantic-<major>.<minor>`) is part of the authority digest, and `MCPToolPin` carries the dialect it was made under. A pin made under another Pydantic minor version never matches, so the system fails closed (owner decision B-8): review the tools again and re-pin after a Pydantic upgrade. The golden digests in `tests/unit/test_definition.py` are identical on Python 3.11 and 3.12.

## Cost (local, macOS arm64, Python 3.11 and 3.12)

- **Registration:** about 0.35–0.4 ms per tool, including the definition and inspection.
- **Memory:** about 1.6 KiB per definition (3.7–6 KiB per registration in total).
- **Per call:** `verify()` takes about 2.5 µs and `belongs_to()` about 0.3 µs. Each runs at evaluation and again before entry. The end-to-end median per call went from 491 µs to 498 µs, within noise.

MCP costs are listed in [`../integrations/mcp.md`](../integrations/mcp.md).
