# G-2 Specification Addendum — F1 Gateway Ordering, Resource Accounting and Audit Contracts

| | |
|---|---|
| Phase | Construction — G-2 pre-implementation specification |
| Date | 2026-11-19 |
| Decision owner | Soham Pasalkar |
| Status | **Proposed — pending owner review.** It specifies the three mandatory qualifications attached to D-32 (decision record §12 and the D-32 rev. 23 status block). It does not change any approved decision. **Implementation (G2-Q10), commit and push are NOT authorized.** *Implemented locally 2026-11-19 (uncommitted; testing strategy §20); qualification 2 outstanding.* *Rev. 2 (2026-11-19):* U-1 closed with the D-32 rev. 23 identifiers; the path-length rule placed in `canonicalise` only, so grant registration is unchanged; the traversal check order made exact; the runtime-verification evidence specified (§8); implementation steps added (§9). |
| Baseline | Decision record rev. 23; implementation plan rev. 34; `g2_request_bounds_assessment.md`; HEAD `228c0c2` with uncommitted documentation only |
| Evidence | Read-only inspection of `src/`. Scratch checks outside the repository (Python 3.11.14, macOS), labelled **[M]** below. **[S]** = source inspection, **[P]** = derivation, **[R]** = recommendation. |

## 0. Summary

- **Qualification 1 (F1).** It can be met **without any registry, model or registration change**:
  - The tool-name rule already exists, bounded at 64 characters, and every registered name satisfies it.
  - Registry entries are frozen and can never be replaced.
  - `path_args` is checked against the schema at registration.
  - The exemption set is exactly the set of keys the gateway already canonicalises, so the D-32 compatibility proof holds.
- **Qualification 3 (accounting).** Fully specified below.
  - **[M]** The integer digit count is exact, without `str()`. A fixed log₁₀2 constant was found to be **wrong at 13,301 bits**, so the specification uses an estimate-then-compare method that was exact on every boundary.
  - **[M]** The traversal definitions reproduce the detector's own node count (19,882 of 19,882 random cases) and depth verdict (20,000 of 20,000).
- **Audit metadata.** A single mandatory field, `{"request_bound": <name>}`, on the REQUEST_COMPLETED of a G-2 refusal only.
- **Vocabulary (U-1, closed in rev. 2).** The audit identifiers are exactly the ten recorded in D-32 rev. 23: `depth`, `nodes`, `chars`, `encoded_chars`, `int_bits`, `large_int_digits`, `cycle`, `unsupported_type`, `nonstring_key`, `path_length`. No alternative identifiers are used.
- **Qualification 2 (Linux and macOS × Python 3.11, 3.12, 3.13 at runtime)** is not met. §8 specifies the evidence required, and U-7 records that it needs CI, which in turn needs commit and push authorization.

## 1. F1 gateway specification (qualification 1)

### 1.1 Repository facts [S]

| Question | Evidence | Finding |
|---|---|---|
| Accepted type of a tool name | `audit_shape.valid_tool_name` (`audit_shape.py:101-107`); `registry.lookup` (`registry.py:198-202`) | Exact `str` only (`type(x) is str`). Subclasses are rejected without calling any method. |
| Existing length limit | `valid_tool_name`: `len(value) <= 64`, then `[A-Za-z0-9_-]{1,64}` `fullmatch` | **An existing bounded rule** (G-3, D-07 rev. 20). The length is checked before the regular expression, which then runs on at most 64 characters. **No new limit is needed.** |
| Normalisation | None anywhere (no case folding, stripping or Unicode normalisation) | Names are compared exactly. Nothing makes an invalid name acceptable. |
| Registered names obey the rule | `ToolRegistry.register` refuses names that fail `valid_tool_name` (`registry.py:156-159`) | A request name that fails the rule can never match a registration, so refusing it before lookup is outcome-equivalent. |
| Lookup bounded | `self._tools.get(name)`: one dictionary lookup. Today it hashes the whole request string first (`gateway.py:128`), unbounded. | With the name rule first, at most 64 characters are hashed. |
| Callbacks or schema construction during lookup | Lookup returns a stored `RegisteredTool`. `schema_keys` is computed once at registration (`registry.py:183-190`). | None. |
| Metadata immutability | `RegisteredTool` is `@dataclass(frozen=True, slots=True)` (`registry.py:76`). `ToolSpec` is a frozen, strict Pydantic model (`models.py:110-112, 183-195`). `path_args: tuple[NonEmptyStr, ...]`. `SchemaKeys` is frozen with a read-only `named` map. The registry has no replace or remove API (`registry.py:192-195`). | Immutable for the pipeline's lifetime through Sentinel's API. Concurrent registration only *adds* names. Mutating private attributes needs same-process code (AT6, out of scope). |
| Schema/path consistency | `ToolSpec._check_schema` (`models.py:197-206`): `extra="forbid"`, and every `path_args` name must be a field whose annotation is exactly `str`. `schema_keys` computes `paths` from the same `path_args` (`audit_shape.py:228`). | Checked once at registration. Duplicate names in `path_args` are not refused (harmless; §1.4). A `path_args` field that has an alias is accepted at registration (§1.4, U-6). |

### 1.2 Proposed gateway sequence

`validate_request` keeps its signature and stays the only place where requests are validated (C-06). The pipeline remains the sole orchestrator and audit writer (D-16).

| # | Step | Today (`gateway.py`) | Refusal |
|---|---|---|---|
| 1 | Request shape: mapping; required and optional keys; `session_id` rule; `arguments` an exact `dict`; `auth_token` an exact `str` if present | 107-126, unchanged | `INVALID_REQUEST`, no `request_bound` |
| 2 | Tool-name rule `valid_tool_name(fields["tool"])` | **new position** (was implicit in the lookup) | `INVALID_REQUEST`, fixed text "tool is not registered", no `request_bound` (outcome-equivalent to today) |
| 3 | `tool = registry.lookup(name)`; `None` means refusal | 128-130 | `INVALID_REQUEST`, unchanged |
| 4 | Trusted metadata: `spec = tool.spec`; `path_names = frozenset(spec.path_args)` (§1.3) | — | an inconsistent registry is a Sentinel defect: `INTERNAL_ERROR` (§1.3) |
| 5 | **G-2 preflight** `check_arguments(arguments, path_names)` (§2, §3) | **new** | `INVALID_REQUEST` with `request_bound` |
| 6 | Strict schema validation `spec.arg_schema.model_validate(arguments, strict=True)` | 133-136, unchanged | `INVALID_REQUEST`, unchanged |
| 7 | Path canonicalisation per `spec.path_args`: missing name means refusal; `canonicalise(value)` | 138-143 | `INVALID_REQUEST`, unchanged |
| 8 | Canonical path length ≤ 4,096, inside `canonicalise` after `realpath` | **new** | `INVALID_REQUEST` with `request_bound = "path_length"` |
| 9 | `AuthorizedAction(...)` | 145-150, unchanged | unchanged (`ActionEncodingError`) |
| 10 | `SecurityRequest(...)`, then the existing pipeline | 151-158, unchanged | unchanged |

```mermaid
flowchart TD
    RR["REQUEST_RECEIVED committed<br/>(G-3 bounded summary; unchanged)"] --> S1
    S1["1 Shape, session_id, arguments is dict, auth_token"] -->|fail| R0["INVALID_REQUEST<br/>(no request_bound)"]
    S1 --> S2["2 valid_tool_name: exact str, len ≤ 64, regex"]
    S2 -->|fail| R0
    S2 --> S3["3 registry.lookup (dict.get on ≤ 64 chars)"]
    S3 -->|None| R0
    S3 --> S4["4 path_names = frozenset(tool.spec.path_args)<br/>(trusted, frozen, registration-checked)"]
    S4 --> S5["5 G-2 preflight: iterative, exact types,<br/>length before iteration, cycles,<br/>raw / encoded / integer / depth / node budgets,<br/>registered path values ≤ 4,096 and exempt"]
    S5 -->|bound exceeded| RB["INVALID_REQUEST, decision=None<br/>REQUEST_COMPLETED detail {request_bound}"]
    S5 --> S6["6 Strict Pydantic validation"]
    S6 -->|fail| R0
    S6 --> S7["7 canonicalise each path_arg (realpath)"]
    S7 --> S8["8 canonical length ≤ 4,096"]
    S8 -->|exceeded| RB
    S8 --> S9["9 AuthorizedAction (canonical JSON, SHA-256)"]
    S9 --> S10["10 SecurityRequest → identity → detector → policy → proxy"]
```

The preflight therefore runs **before** every expensive step (6 to 9). The only work before it is O(1) after the trusted mapping calls of step 1: a 64-character name check and one dictionary lookup.

### 1.3 Trusted metadata

1. The tool is identified only by the exact registered name that passed steps 2 and 3. The request contributes **only** the name string, and only exact matches succeed.
2. `path_names` comes **only** from `tool.spec.path_args` of the `RegisteredTool` returned in step 3. The **same object** is used for the preflight (step 5) and for canonicalisation (step 7), so the keys exempted are exactly the keys canonicalised. That identity is what the D-32 compatibility proof needs. The detector scans the canonical value of exactly these keys and the raw value of every other string.
3. No field of the request (`arguments`, `tool_call_id`, the mapping) can add, remove or rename an exempt key. A key that merely *looks* like a path is ordinary data.
4. **Defensive consistency check [R]:** before step 5, require `type(spec.path_args) is tuple`, every element an exact non-empty `str`, and `len(spec.path_args) ≤ 100` (`MAX_FIELDS`). Registration already guarantees all three. If any fails, raise an internal error, which the pipeline maps to `INTERNAL_ERROR` (Q-03c): a corrupted registry is a Sentinel defect, not a request property. No request is ever *exempted* on the basis of inconsistent metadata.
5. Metadata cannot change during evaluation through Sentinel's API (§1.1). No architectural change is proposed.

### 1.4 Path argument accounting

| Case | Behaviour |
|---|---|
| Top-level key `k` with `k ∈ path_names` and an exact `str` value `v` | Counts as nodes (key 1, value 1). The key `k` counts towards the raw and encoded totals like any key. The value `v` is **exempt** from the raw and encoded totals. If `len(v) > 4,096`, refuse with `path_length`. |
| Registered path argument missing | Nothing to exempt. Later refused by schema validation (step 6) or "a path argument is missing" (step 7), as today. |
| Registered path argument with a non-`str` value | **Not exempt.** Traversed and counted like any value (a dict or list is fully bounded). Later refused by strict validation (annotation `str`). |
| Same name nested deeper (`{"cfg": {"path": "…"}}`) | Ordinary nested data: counted, not exempt. |
| Similar names (`Path`, `path ` with a trailing space, `path​`, `páth`) | Ordinary: exact `str` equality only, no normalisation. |
| Several registered path arguments | Each exempt value is bounded independently at 4,096 characters. The exempt total is therefore ≤ 4,096 × |path_names| ≤ 409,600 raw characters (≤ 6 × that escaped). Duplicate names in `path_args` collapse in the set (harmless). |
| Raw path longer than 4,096 characters | Refused in the preflight (`path_length`) before any validation or `realpath`. `canonicalise` repeats the input check (defence in depth), placed **in `canonicalise` itself after `_absolute_path_problem`, not inside `_absolute_path_problem`**. That helper is shared with grant-prefix registration (`paths.py:133`), and adding the rule there would change C2.1 registration, which no decision approved. |
| Canonical path longer than 4,096 characters | Refused at step 8 (`path_length`): `canonicalise` checks `len(realpath(path)) ≤ 4,096` before returning. In the proxy's `reverify`, the same check makes `canonicalise` raise an `InvalidRequestError` subclass, which `reverify` already maps to `False` (`paths.py:187-190`), so the result is `RESTRICTED_PATH` (unchanged C2.7 semantics). Grant prefixes (`_canonical_prefix`) are **not** length-checked by G-2. |
| A path field with a validation alias (U-6) | Exempt keys are **field names**, as the gateway's canonicalisation already uses. A request using the alias key is not exempt (it is counted, which is conservative), and today it fails at step 7 ("a path argument is missing"). No change proposed. |

### 1.5 Failure behaviour

Every preflight refusal, and the step-8 refusal, raises an internal `RequestBoundsError(InvalidRequestError)` carrying one fixed bound name (§4). The pipeline's existing `except InvalidRequestError` path (`pipeline.py:725-726`) gives `decision=None`, `reason = error_code = "INVALID_REQUEST"`, `execution="not_started"`, `output_released=False`, and the C4.3 "invalid" lifecycle. It never produces a policy DENY.

Other codes keep their meaning:
- an unexpected `Exception` (including `MemoryError` or a registry defect) is `INTERNAL_ERROR` (`pipeline.py:818-819`);
- `AUDIT_UNAVAILABLE` is unchanged (`pipeline.py:829-846`);
- a `BaseException` is re-raised with nothing claimed (`pipeline.py:820-827`).

## 2. Integer accounting (qualification 3)

Applies to values with `type(x) is int`. `bool` is a separate exact type: it is a node only, with no integer accounting.

### 2.1 Width

- **[P]** `w(x) = x.bit_length()`, which is the bit length of |x| for every integer (CPython defines `(-n).bit_length() == n.bit_length()`). O(1), with no conversion.

| Value | w | Per-integer rule (w ≤ 14,285) | "Wider than 64 bits" (w > 64) |
|---|---|---|---|
| `0` | 0 | accept | no |
| `1`, `-1` | 1 | accept | no |
| `2**64 - 1`, `-(2**64 - 1)` | 64 | accept | **no** |
| `-(2**63)` | 64 | accept | no |
| `2**64`, `-(2**64)` | 65 | accept | **yes** |
| `2**14285 - 1` | 14,285 | accept (may still have 4,301 digits; see §2.4) | yes |
| `2**14285`, `-(2**14285)` | 14,286 | **refuse** (`int_bits`) | — |

**Deliberate:** the 64-bit threshold applies to the **magnitude**, not to a signed or two's-complement range. `-(2**64 - 1)` is exempt, although it is outside int64.

### 2.2 Digits of integers wider than 64 bits

**[P] Definition.** For w > 64, `digits(x)` is the exact number of decimal digits of |x|, with no sign and no leading zeros. Zero and integers with w ≤ 64 contribute 0. Each **occurrence** counts: a shared integer object referenced twice counts twice, consistently with per-visit node counting (§3).

**Algorithm (no `str`, independent of `sys.get_int_max_str_digits()`):**

```text
m = -x if x < 0 else x                       # magnitude; exact int arithmetic
d = ((w - 1) * 3010299956639812) // 10**16 + 1   # estimate only; never trusted alone
while m >= 10**d:        d += 1              # correct upwards
while d > 1 and m < 10**(d - 1): d -= 1      # correct downwards
total += d
if total > 100_000: refuse ("large_int_digits")
```

- **[M]** The comparison correction makes the result exact whatever the estimate's error. It matched `len(str(abs(x)))` on every bit-length edge (2^(w−1), 2^w − 1, negatives) for w = 1 to 14,285, on every 10^k − 1, 10^k and 10^k + 1 within range, and on 20,000 random values: 0 mismatches.
- **[M]** **A pure formula is unsafe:** `w*30103//100000 + 1` gives 4,005 at w = 13,301, where the true maximum is 4,004. The constant is only an estimate.
- **No overflow:** Python integers are unbounded, and the check runs after every addition, so the running total never exceeds 100,000 + 4,301 before refusal.

### 2.3 Complexity [P, M]

1. A per-integer check is O(1) (`bit_length`). An integer over 14,285 bits is refused before any arithmetic.
2. Digit counting runs only for 64 < w ≤ 14,285, so d ≤ 4,301. Each integer costs at most a few `10**k` computations (k ≤ 4,302) and comparisons (O(d)).
3. Each counted integer has at least 20 digits (2^64 has 20), so at most 5,000 are counted before the budget refuses. The total work is bounded by the 100,000-digit budget and the 14,285-bit width.
4. **[M]** 23 maximum-width integers took about 1 ms; 5,000 integers of 65 bits about 0.6 ms.

### 2.4 Later serialization

The preflight does not consult `int_max_str_digits`. If the application has set a lower limit, `canonical_json` refuses at step 9 (`ActionEncodingError`, `INVALID_REQUEST`, no `request_bound`), which fails closed exactly as today. A 14,285-bit integer with 4,301 digits is refused there under the default setting, also as today.

## 3. Traversal semantics (qualification 3)

**Units, chosen to match the detector** (`detector.py:354-412, 497-503`):

| # | Question | Rule |
|---|---|---|
| 1 | Root `arguments` dict a node? | **No.** Depth 0, not counted. |
| 2 | Dictionary keys nodes? | **Yes, 1 each**, at every level. |
| 3 | Dictionary values nodes? | **Yes, 1 each.** |
| 4 | Nested lists and dicts nodes? | **Yes, 1 each, as the value or element that they are**; their contents are counted separately. |
| 5 | Scalars nodes? | **Yes, 1 each** (`str`, `int`, `float`, `bool`, `None`, including exempt path values). |
| 6 | Depth of a top-level value | **1** |
| 7 | Depth of a nested value | depth of its container + 1. **Every value has a depth**, including scalars; the limit applies to every value (≤ 64). |
| 8 | Keys and depth | A key has no depth of its own and never adds depth. |
| 9 | Repeated references | Counted **per occurrence**, including nodes, characters and digits. A shared subtree is charged every time it is reached, so DAG expansion is bounded. |
| 10 | Cycles | Refuse `cycle` when a container's `id` is already on the **current path** (`active`, at most 64 ids; added on push, removed on pop). Sharing that is not a cycle is allowed. |

**Mechanics (normative; rev. 2 makes the order exact):**
1. **State.** `nodes = raw = encoded = digits = 0`; `active = {id(arguments)}` (the root is on the path, so a value that references the root is a cycle); and an explicit stack of (iterator, depth, kind, id). The root is pushed with depth 0. **Never recursion.**
2. **Root charge.** Refuse `nodes` if `2·len(arguments) > 100,000`, before iterating.
3. **Charges are checks, not pre-payments.** A container's length charge only checks that its children *can* fit (`nodes + charge ≤ 100,000`). Each key or value then adds 1 when it is reached, so nothing is counted twice.
4. **Per dictionary entry `(k, v)` of a container at depth d**, in insertion order:
   - (a) `k` must be an exact `str`, else refuse `nonstring_key`;
   - (b) `nodes += 1`, refuse `nodes` if over 100,000;
   - (c) account `k` as a string (item 6);
   - (d) if d = 0 and `k ∈ path_names` and `type(v) is str`, the value is the **exempt path value**: refuse `path_length` if `len(v) > 4,096`, else `nodes += 1` (refuse `nodes` if over) and continue with the next entry, with no character accounting for `v`;
   - (e) otherwise handle `v` at depth d + 1 (item 5).

   The key's characters are counted (step c) **before** the frozenset membership test (step d), so hashing even an oversized key is already bounded by the raw budget.
5. **Per value `v` at depth e** (a list element, or a dict value from 4e):
   - (a) `nodes += 1`, refuse `nodes` if over 100,000;
   - (b) by **exact** type:
     - `str`: item 6;
     - `int`: §2 (`int_bits`, then `large_int_digits`);
     - `float`, `bool`, `None`: nothing;
     - `list` or `dict`: in this order:
       1. refuse `cycle` if `id(v) ∈ active`;
       2. refuse `nodes` if `nodes + (2·len(v) for a dict, len(v) for a list) > 100,000`;
       3. refuse `depth` if `len(v) > 0 and e = 64` (its children would be at 65);
       4. push it, with `active.add(id(v))`; on pop, `active.discard(id(v))`;
     - **anything else** (subclasses, `tuple`, `bytes`, `set`, `Decimal`, `datetime`, `Enum`, custom objects): refuse `unsupported_type`. No method of the object is called first.
6. **String accounting** (keys, and values other than the exempt path value):
   - `raw += len(s)`, then refuse `chars` if `raw > 4,000,000`;
   - **only then** `encoded += escaped_body_len(s)`, then refuse `encoded_chars` if `encoded > 6,000,000`;
   - `escaped_body_len(s) = len(s) + s.count('"') + s.count('\\') + Σ_{c ∈ \b\f\n\r\t} s.count(c) + 5·Σ_{c ∈ other U+0000–U+001F} s.count(c)`. When `s.isprintable()` is true, the two control-character sums are 0 and are skipped: every C0 character is `Cc`, so it is not printable.
   - All of these are built-in methods of exact `str`, and the preceding raw check bounds the scan.
7. **Nothing is truncated or skipped.** The result is accept, or refuse with the first violated rule in this order.

**[M] Compatibility with the detector:**
- with the detector's limit (32) substituted, the depth rule's verdict equals the detector's on 20,000 of 20,000 random structures;
- the node count equals the detector's `values` counter on all 19,882 structures that both accepted.

**Deliberate differences:**
- (a) The traversal follows insertion order, not sorted order. This changes neither totals nor the accept/refuse outcome, only **which** bound is named when several are exceeded (U-3).
- (b) List lengths are also checked before iteration; the detector checks only dict lengths. This is earlier, with the same outcome.
- (c) Registered path values are exempt from the character totals (F1); the detector scans their canonical form.

**Examples** (`P` = a registered path argument):

| Arguments | Nodes | Max value depth | Raw / encoded characters | Result |
|---|---|---|---|---|
| `{}` | 0 | 0 | 0 / 0 | accept |
| `{"a": 1}` | 2 | 1 | 1 / 1 | accept |
| `{"a": [1, 2]}` | 4 | 2 | 1 / 1 | accept |
| `{"a": {"b": "x\n"}}` | 4 | 2 | 4 / 5 (`\n` escapes to 2) | accept |
| `s=[1]; {"a": s, "b": s}` | 6 | 2 | 2 / 2 | accept (sharing) |
| `l=[]; l.append(l); {"a": l}` | 3 when refused | — | — | refuse `cycle` |
| `{"a": <64 nested lists, innermost empty>}` | 65 | 64 | 1 / 1 | accept |
| `{"a": <64 nested lists, innermost [0]>}` | — | would be 65 | — | refuse `depth` (at push) |
| `{"a": list(range(99_999))}` | 100,001 | — | — | refuse `nodes` before iterating |
| `{"P": "/tmp/x", "n": 5}`, P = `path` | 4 | 1 | 5 / 5 (key `path` counts, value exempt) | accept |
| `{"cfg": {"path": "/x"*3000}}` | 4 | 2 | 6,007 / 6,007 (nested, not exempt) | accept (bounded as ordinary data) |
| `{"path": "/" + "a"*4096}` (P) | 2 | 1 | 4 / 4 | refuse `path_length` |
| `{"a": True, "b": 2**64}` | 4 | 1 | 2 / 2; digits 20 | accept |

## 4. Audit metadata

**[S] Model:**
- `AuditLogger.record` (`audit.py:277-346`) masks `dict(detail)` (`mask`, `audit.py:169-214`) and stores canonical JSON in the `detail` column (C4.2).
- `_terminal_refusal` (`pipeline.py:829-846`) currently writes REQUEST_COMPLETED **without** detail. Only the pipeline writes (D-16).

**[R] Proposed schema:**

```text
REQUEST_COMPLETED(decision=NULL, reason="INVALID_REQUEST", execution="not_started",
                  detail={"request_bound": <name>})
```

1. **Mandatory** on every G-2 refusal, from the preflight or step 8. **Absent** on every other refusal, including the step 1-3 shape, name and registry refusals, schema failures, missing paths and `ActionEncodingError`. Existing records are therefore unchanged.
2. **Exactly one field.** No counts, limits, sizes, positions, labels, key names, type names, values or path fragments.
3. **The value is never derived from input:**
   - `RequestBoundsError.__init__` accepts only an element of the module's `frozenset` of names, and raises `ValueError` otherwise (a programming error, caught by tests);
   - the pipeline writes the detail only when `type(exc) is RequestBoundsError`, re-checking membership before writing, and otherwise writes no detail;
   - the exception message is fixed text and is never written.
4. **Masking and truncation:** the detail passes through the unchanged `mask()`. **[M]** `request_bound` is not a sensitive key, every name (either vocabulary) passes unchanged, and the longest is 16 characters, so the 1,024-character truncation never applies. Masking is not relied on for confidentiality: the closed vocabulary is.
5. **What it reveals:** only which class of limit was exceeded. REQUEST_RECEIVED (G-3, written before the gateway) already records the structural summary, including path-argument lengths, so `path_length` adds nothing beyond it.
6. **Sole writer unchanged:** the gateway raises; the pipeline passes the detail to `_terminal_refusal` (a new optional parameter); `AuditLogger` writes. The C4.3 order is unchanged.

**Acceptable:** `{"request_bound": "encoded_chars"}`

**Rejected designs and why:**
- `{"request_bound": "unsupported_type", "type": "EvilClass"}`: the class name is attacker- or application-controlled text.
- `{"request_bound": "path_length", "argument": "path", "length": 5000}`: names an argument and a size beyond the closed vocabulary.
- `{"request_bound": str(exc)}`, or any name built by formatting: not provably drawn from the fixed set.
- `{"request_bound": "nodes", "at": "arguments.#3[17]"}`: location data (even positional) is not needed and widens the format.

## 5. Contract interaction analysis

| Contract | Effect | Conflict? |
|---|---|---|
| D-07 / C1.4 exact action, canonical JSON, SHA-256 | Preflight only refuses; it never alters, copies or normalises. Steps 9-10 are unchanged. | None |
| D-25 single-use decisions | No claim before or after a refusal (proxy not reached) | None |
| D-31 duplicate-call guard | Not reached for refusals; `tool_call_id` untouched (G2-Q8 deferred) | None |
| C2 path containment | Canonicalisation, containment (C2.5) and re-verification (C2.7) unchanged. New: the 4,096 input and output length rule (approved G2-Q5). `reverify` maps the new refusal to `RESTRICTED_PATH` as before. | None |
| C-13 detector scan completeness | Every request the detector can scan completely passes the character and encoded totals (D-32 rev. 23 proof, with F1). Nodes and depth reproduce the detector's units. Rules, evidence and SC-01 are unchanged. | None |
| Operational refusal versus DENY (C1.6 rev. 6) | All G-2 refusals are `decision=None`, `INVALID_REQUEST` | None |
| Pre-execution audit failure (C1.7, SEC-005) | A REQUEST_COMPLETED write failure after a G-2 refusal gives `AUDIT_UNAVAILABLE` (existing `_audit_failed`). A REQUEST_RECEIVED failure gives `AUDIT_UNAVAILABLE` before the gateway runs. | None |
| Post-execution withholding (C1.6) | Not reachable (nothing executes) | None |
| D-16 sole writer | Unchanged (§4 item 6) | None |
| G-3 confidentiality (I-19 rev. 20) | One closed-vocabulary field | None |
| D-32 rev. 23 bound vocabulary | Exactly the ten recorded identifiers (U-1 closed) | None |
| C2.1 grant-prefix registration | Unchanged: the length rule is in `canonicalise` only (§1.4) | None (rev. 2 correction) |

## 6. Unresolved decision register

| ID | Issue | Evidence | Proposed resolution | Security implication | Owner? |
|---|---|---|---|---|---|
| U-1 | **Closed (rev. 2).** An earlier brief listed different names. | D-32 rev. 23, item 4 (`decision_record.md`) | The ten D-32 rev. 23 identifiers, exactly: `depth`, `nodes`, `chars`, `encoded_chars`, `int_bits`, `large_int_digits`, `cycle`, `unsupported_type`, `nonstring_key`, `path_length` | None | No |
| U-2 | Exact digits versus a bit-length charge | §2.2 measurements | Exact digits (estimate + comparison), as specified. Alternative: charge the maximum digits for the bit length (simpler, but over-counts by up to 1 and is still not computable by a pure constant). | None; both bounded | Confirm |
| U-3 | The reported bound when several are exceeded depends on dict insertion order (accept/refuse does not) | §3 difference (a) | Accept: specify that the outcome is order-independent and the name is the first violation in insertion-order traversal; tests assert the set of possible names | None | Confirm |
| U-4 | `path_length` detail also for the step-8 canonical refusal | §1.4 | Yes (same bound, same name) | None | Confirm |
| U-5 | Tool-name rule failures carry no `request_bound` | §1.2 step 2 | Correct: not a resource bound; outcome-equivalent to "not registered" | None | Confirm |
| U-6 | `path_args` fields with a validation alias are accepted at registration but unusable (fail closed at step 7) | `models.py:197-206`; `gateway.py:139-142` | No change in G-2 (no exemption for alias keys; conservative). Optionally refuse aliased path fields at registration later (a C-05 change) | None (fail-closed) | Optional |
| U-7 | Qualification 2: runtime verification on Linux and macOS × 3.11, 3.12, 3.13 | No Linux or 3.13 here. The CI matrix (`.github/workflows`) covers all six combinations but runs only on pushed commits. | Satisfy it with the evidence in §8 on the implementation commit. That needs the owner's commit and push authorization for a verification push (it may be a non-default branch), in addition to Q10. | Gates acceptance of the implementation | **Yes** |
| U-10 | The **proposed** testing strategy §20 (rev. 22) says grant prefixes longer than 4,096 characters give `ConfigurationError`. That contradicts the rev. 2 placement, which leaves C2.1 unchanged. | `testing_strategy.md` §20 (`test_path_guard.py` row) | Drop that test line when the testing strategy is aligned after this addendum's review. No prefix behaviour changes. | None (documentation only) | No (alignment) |
| U-8 | Non-finite floats and lone surrogates are not checked in the preflight | `action.py:56-58, 104-110` | Leave to `canonical_json` (bounded after the preflight); `INVALID_REQUEST` without `request_bound` | None | Confirm |
| U-9 | The defensive registry-consistency failure maps to `INTERNAL_ERROR` | §1.3 item 4 | As specified (Q-03c) | Fails closed | Confirm |

## 7. Acceptance criteria (for a future, separately authorized implementation)

**F1 and ordering**
- **AC-1** An invalid tool name (non-`str`, `str` subclass, length 0 or 65, characters outside `[A-Za-z0-9_-]`) is refused **before** `registry.lookup` (spy) with `INVALID_REQUEST` and no `request_bound`. A 10⁷-character name hashes nothing beyond 64 characters.
- **AC-2** For a G-2 violation, `model_validate`, `canonicalise`, `canonical_json` and `AuthorizedAction` are never called (spies). The preflight is called after the lookup and before validation.
- **AC-3** The exempt set is exactly `frozenset(tool.spec.path_args)` of the looked-up object. Nested same-name keys, similar names, alias keys and non-`str` path values are counted. A request cannot make any key exempt.
- **AC-4** A registered path value of 4,096 characters is accepted and 4,097 refused (`path_length`) before validation. A canonical result over 4,096 (symlink fixture) is refused at step 8 with `path_length`, and gives `RESTRICTED_PATH` from `reverify`. Grant-prefix registration behaviour is unchanged (existing C-04 and C-07 tests pass unmodified).
- **AC-5** The defensive metadata check gives `INTERNAL_ERROR` on corrupted `path_args` (patched), never an exemption.

**Integers**
- **AC-6** Accept at 14,285 bits and refuse at 14,286, for positive and negative values; `bool` is never treated as `int`.
- **AC-7** `digits` equals `len(str(abs(x)))` (computed in the test with the digit limit lifted) on every bit-length edge and every power-of-ten edge in range. Integers with w ≤ 64 (including `-(2**64 - 1)`) contribute 0; 2^64 contributes 20.
- **AC-8** A total of exactly 100,000 digits is accepted and 100,001 refused (`large_int_digits`). Shared integers count per occurrence.
- **AC-9** The preflight's result is unchanged under `sys.set_int_max_str_digits` set to 0, 640 and 4,300. Downstream refusal under 640 is `INVALID_REQUEST` without `request_bound`.

**Traversal**
- **AC-10** Node and depth counts equal the table in §3 for each example. Node counts equal the detector's `values` and the depth verdict equals the detector's at limit 32, on a seeded corpus of at least 20,000 structures.
- **AC-11** Exactly 100,000 nodes is accepted and 100,001 refused, with an oversized list or dict refused before its first element is touched (seam).
- **AC-12** A value at depth 64 is accepted. A non-empty container at depth 64 is refused (`depth`); an empty one is accepted.
- **AC-13** Self, two-node and dict-value cycles give `cycle`. Non-cyclic sharing is accepted and charged per occurrence. A 10⁹-leaf shared DAG is refused quickly (`nodes`).
- **AC-14** Objects whose `__len__`, `__iter__`, `__eq__`, `__hash__`, `__repr__`, `__index__`, `count` or `isprintable` record calls are refused as `unsupported_type` (or `nonstring_key` for keys) with **zero** calls.
- **AC-15** Raw characters: exactly 4,000,000 accepted, 4,000,001 refused. Escaped characters: exactly 6,000,000 accepted, 6,000,001 refused. Escaped length equals `canonical_json`'s body length for every code point. The F1 counterexamples A and B of the final verification are accepted and still ALLOWED.

**Audit and results**
- **AC-16** Each G-2 refusal gives `decision=None`, `INVALID_REQUEST`, `not_started`, no tool call. The committed events are exactly REQUEST_RECEIVED → REQUEST_COMPLETED with `detail == {"request_bound": <name>}`, the name in the approved set, and no other key.
- **AC-17** Every non-G-2 `INVALID_REQUEST` keeps `detail` NULL.
- **AC-18** Canary content in refused requests never reaches SQLite, `audit_events` or the fallback log.
- **AC-19** `RequestBoundsError` with a name outside the set raises at construction.
- **AC-20** Audit write failures give `AUDIT_UNAVAILABLE` as today; sync and async entries behave identically.
- **AC-21** D-07 golden digests of accepted requests are unchanged; detector rules and evidence are unchanged; D-25 and D-31 state is untouched by refusals.

**Verification (qualification 2)**
- **AC-22** The above pass on Linux and macOS × Python 3.11, 3.12 and 3.13, including the lemma pins (maximum NFD length 4; no escapable character in any canonical decomposition) and the exhaustive serializer test.

## 8. Runtime verification evidence (qualification 2)

**Done so far.** These are design-verification scripts outside the repository, **not** an implementation test run:

| Environment | Executed | Not executed |
|---|---|---|
| macOS, CPython 3.11.14 (Unicode 14.0) | serializer escaping for every code point through Sentinel's `canonical_json` (keys and values); lone surrogates refused (2,048 of 2,048); NFKC lemmas; F1 counterexamples A and B; integer digit method on every edge; traversal equivalence with the detector; memory and RSS; symlink fixtures | — |
| macOS, CPython 3.12.13 (Unicode 15.0) | serializer escaping for every code point via stdlib `json` with Sentinel's options (no Pydantic in that interpreter); NFKC lemmas; `realpath` and symlink fixtures | anything through Sentinel itself |
| macOS, CPython 3.13 (Unicode 15.1) | **none.** Source-level only: `_json.c` and `encoder.py` escaping identical to 3.11; the Unicode 15.1 data file has the same lemmas; the 3.13 `realpath` algorithm, extracted from source, was run on 3.11 | everything |
| Linux, any version | **none** | everything |
| macOS, CPython 3.14 | lemmas and stdlib serializer (extra; not a supported version) | — |

**Required to satisfy qualification 2** (on the implementation commit, all six combinations: ubuntu-latest and macos-latest × 3.11, 3.12, 3.13):
1. A CI run on the **exact implementation SHA** in which all jobs (Ruff plus six test jobs) conclude `success`. Record the run URL, the SHA, each job's runner OS and Python version, and its pass/xfail counts.
2. Present and passing in every test job:
   - the **lemma pins**: maximum NFD length 4 on the running Unicode database; no escapable character in any canonical decomposition; escapable characters NFKC-invariant with combining class 0;
   - the **exhaustive serializer test** (A11 count equals `canonical_json` for every code point, keys and values);
   - the **integer edge tests** (AC-6 to AC-9);
   - the **traversal and detector-equivalence corpus** (AC-10);
   - the **F1 counterexample tests** (AC-15);
   - the **audit tests** (AC-16 to AC-20).
3. The **symlink regression tests** on both OSes: a deterministic `lstat` count with no links; at most two resolutions per path argument (spy); and outcomes for a chain fixture limited to `INTERNAL_ERROR` (3.11/3.12 recursion limit), `RESTRICTED_PATH` or a contained ALLOW (3.13). Record the observed per-version outcome rather than assuming it.
4. Each job logs `sys.version` and `unicodedata.unidata_version`, so that the Unicode version behind each lemma result is part of the record.
5. Only results from that run may be reported as verified. Source-level 3.13 analysis and the macOS scratch runs above remain supporting evidence.

## 9. Implementation steps (only after Q10 is explicitly authorized)

1. **`src/sentinel/bounds.py`** (internal; not exported):
   - the constants (64; 100,000; 4,000,000; 6,000,000; 14,285; 100,000; 4,096);
   - `BOUND_NAMES` (a `frozenset` of the ten identifiers);
   - `RequestBoundsError(InvalidRequestError)`, which validates `bound ∈ BOUND_NAMES`;
   - `check_arguments(arguments, path_names)`, exactly as §2 and §3 specify, with a test seam for "length before iteration".
2. **`gateway.py`:**
   - the `valid_tool_name` check before `registry.lookup`;
   - the §1.3 metadata check;
   - `check_arguments(arguments, frozenset(spec.path_args))` before `model_validate`;
   - no other change.
3. **`paths.py`:** in `canonicalise` only, the raw input length check and the canonical result length check, both raising `RequestBoundsError("path_length")`. `_absolute_path_problem`, `_canonical_prefix` and `reverify` stay unchanged.
4. **`pipeline.py`:** `except InvalidRequestError as exc:` passes `detail={"request_bound": exc.bound}` to `_terminal_refusal` (a new optional `detail` parameter) only when `type(exc) is RequestBoundsError` and `exc.bound ∈ BOUND_NAMES`. No other orchestration change.
5. **`scripts/check_coverage.py`:** add `bounds.py` at 90% (G2-Q9).
6. **Tests:** AC-1 to AC-22. Fail-before evidence on the current code for the measured cases. Mutation checks (testing strategy §20 list, plus the rev. 2 ordering rules).
7. **Documentation alignment:** D-32 status; requirements SEC-035; threat model T-22; testing strategy §20 (including U-10); README limitations, with the per-request wording; `NEXT_SESSION.md`.
8. **Local verification:** Ruff and format, the full suite, the NFR-006 gate. Then an independent review. Then, **only with commit and push authorization**, the CI run of §8.

## 10. What this addendum does not change

No approved decision, the decision record, the implementation plan, the threat model, the testing strategy, SEC-035 or the README. Those alignments follow owner review of this addendum, as the brief requires. Nothing under `src/` or `tests/`.
