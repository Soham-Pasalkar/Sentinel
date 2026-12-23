# G-2 Request Bounds — Discovery and Design Assessment

| | |
|---|---|
| Phase | Construction — pre-release hardening item G-2 (discovery and design only) |
| Date | 2026-11-19 |
| Decision owner | Soham Pasalkar |
| Status | **Proposed — pending owner approval.** Nothing here is approved. No application code or test was changed. The proposed decision is D-32 (decision record, rev. 22, *Proposed*). |
| Baseline | Branch `c01-project-scaffold`, HEAD `228c0c276ee9c7637745139af3b5c6522c9ed796` (documentation-only successor of the implementation commit `086457950e450606aafad2e396a89c270a657c26`). CI run [44366371187](https://github.com/Soham-Pasalkar/Sentinel/actions/runs/44366371187) on exactly `228c0c2`: all 7 jobs concluded `success` (checked with `gh run view` on 2026-11-19; per-job test counts not re-read). |
| Related | Threat model T-22 (rev. 18); implementation plan G-2 (rev. 33); testing strategy §20 (rev. 22); decision record D-32 (rev. 22, Proposed) |

## 0. Summary

G-2 is a real, measured availability gap. It is **not** primarily in audit masking any more: since G-3, REQUEST_RECEIVED only masks a bounded structural summary. The unbounded work is in the **gateway** and in the **repeated canonical encodings** done by the gateway, policy and proxy. Three findings are worse than T-22 records today:

1. **Path canonicalisation is quadratic in the number of path components.** `os.path.realpath` (`paths.py:103`) runs before the detector. A 498,112-character path (`/a` × 249,000: inside the detector's 1,000,000-character budget) took **9.6 s** and was **ALLOWED**. `realpath` then runs again in the proxy re-check (`proxy.py:454-459`).
2. **Large integers are not bounded by anything except CPython's 4,300-digit `str` limit**, and the detector does not count them. 4,000 integers of about 4,300 digits took **4.7 s** and were **ALLOWED**. The cost is in the five canonical encodings and five to seven decodes, each of which converts every integer.
3. **The depth at which deep nesting becomes `INVALID_REQUEST` depends on the caller's stack.** It is a `RecursionError` in `action._check` (measured: depth 950 → DENY `SCAN_INCOMPLETE`, depth 990 → `INVALID_REQUEST`, Python 3.11.14, main thread). It is not a defined limit.

**Proposed fix (D-32).** A fixed, internal, iterative **argument preflight** as the first step of the gateway after the existing shape checks. It runs before tool lookup, Pydantic, path canonicalisation and action encoding. It inspects only exact built-in types, and checks every container's `len` against the remaining budget before iterating it. It refuses with the existing `INVALID_REQUEST` (an operational refusal, `decision=None`), and adds a path-length rule to C2.3.

The ceilings sit **above** the C-13 detector limits. As a result, any request the detector can scan completely gets the same outcome as today, with exactly two intended exceptions: over-long paths and very large integers (§6.4). There is no new public API, configuration or dependency, and no change to D-07 binding, D-25/D-31, audit ordering or the detector.

## 1. Scope, method and evidence

- **Read:** every module on the request path (`client.py`, `pipeline.py`, `gateway.py`, `audit.py`, `audit_shape.py`, `action.py`, `paths.py`, `models.py`, `registry.py`, `identity.py`, `detector.py`, `policy.py`, `proxy.py`, `config.py`) and the decision record, threat model, implementation plan, testing strategy and `NEXT_SESSION.md`.
- **Measured:** scratch scripts outside the repository import `src/` and call `SentinelClient.evaluate_request` against throwaway SQLite files. Environment: macOS (Darwin 27), Python 3.11.14, Pydantic 2.14.1; `realpath` scaling also on Python 3.12.13. **Python 3.13 was not measured locally.** Times are single wall-clock runs, and peaks are `tracemalloc` peaks (Python allocations only). They are indicative, not benchmarks. A run measured under `tracemalloc` is slower; the timings quoted below come from runs without it.
- **Not done:** no change to `src/` or `tests/`; no commit or push.

**Handover statements corrected by this investigation:**

| Handover / document statement | Found |
|---|---|
| "Audit masking on the raw request" happens before limits (prompt §6; D-24e scanning-contract scope note, rev. 19; `NEXT_SESSION.md` §2d) | Stale since G-3. `_raw_detail` (`pipeline.py:1077-1093`) builds a summary bounded at 100 top-level keys and 4,096 characters per path, and only that summary is masked (`audit.py:313-320`). Masking no longer contributes to G-2. T-22 rev. 17 already says this; the D-24e note and `NEXT_SESSION.md` do not. |
| CI for the C-13/G-1/G-3 checkpoint is "partially verified" (implementation plan rev. 32, testing strategy rev. 21, `NEXT_SESSION.md`) | Superseded: run 44366371187 on `228c0c2` (documentation-only successor) passed all 7 jobs. The documents do not record this yet (§13, item 10). |
| T-22: "Deep nesting is refused (`INVALID_REQUEST`)" | Only beyond a stack-dependent depth (~950–990 here); depths 33 to ~950 are DENY `SCAN_INCOMPLETE`. |

## 2. Current request-processing data flow

Sync entry; the async entry runs the same `_prepare` in an executor job (`pipeline.py:518-545`).

```text
SentinelClient.evaluate_request(raw)                     client.py:234-248   isinstance(raw, Mapping)
└─ Pipeline.evaluate → _prepare                          pipeline.py:389-399, 704-827
   ├─ request_id, received_at assigned                   pipeline.py:708
   ├─ _raw_columns(raw)            [bounded, G-3]        pipeline.py:1046-1075  raw.get ×3; identity_problem; valid_tool_name
   ├─ _raw_detail(raw, flow)       [bounded, G-3]        pipeline.py:1077-1093  summarize_arguments, path_metadata, "tool_call_id" in raw
   ├─ _write(REQUEST_RECEIVED)     [bounded detail]      pipeline.py:713 → audit.py:277-346 (mask, json.dumps, SQLite insert; fallback log 389-406)
   ├─ validate_request(raw)                              gateway.py:82-159
   │   ├─ shape: set(raw), key sets, fields dict          gateway.py:107-114     (trusted mapping, C1.2)
   │   ├─ session_id rule; arguments is exact dict; token  gateway.py:115-126
   │   ├─ registry.lookup(tool)                           gateway.py:128 → registry.py:198-202
   │   ├─ arg_schema.model_validate(arguments, strict)    gateway.py:133        ◄ UNBOUNDED (schema-dependent)
   │   ├─ dict(arguments)                                 gateway.py:138
   │   ├─ canonicalise(path) per path_arg                 gateway.py:139-143 → paths.py:84-103  ◄ UNBOUNDED, quadratic
   │   ├─ AuthorizedAction(...)                           gateway.py:145-150 → action.py:165-180 ◄ UNBOUNDED
   │   │    _check ×2 (recursive), json.dumps(sort_keys) ×2, UTF-8 encode ×3, SHA-256 ×1
   │   └─ SecurityRequest(arguments=action.arguments)     gateway.py:151-158 → action.py:206-208 (json.loads) ◄ UNBOUNDED
   ├─ identity.authenticate(request)                      pipeline.py:736 → identity.py:193-219 (SHA-256 of auth_token)
   ├─ _write(IDENTITY_RESOLVED)
   ├─ detector.analyze(request, context)  [bounded: 32 / 10,000 / 1,000,000]  pipeline.py:743 → detector.py:486-528
   ├─ _write(FINDING)×n                   [bounded evidence]
   ├─ policy.evaluate                                     pipeline.py:757 → policy.py:94-130, 183-207
   │    action_digest(request.arguments) (1 encoding + digest); action.arguments (json.loads) ×1–2  ◄ UNBOUNDED
   ├─ path_canonicalised            [bounded, G-3]        pipeline.py:766-770
   ├─ _write(DECISION); non-ALLOW → REQUEST_COMPLETED
   ├─ proxy.claim                                         pipeline.py:806 → proxy.py:643-711
   │    _bound: action.arguments + 2 × action_digest      proxy.py:570-598     ◄ UNBOUNDED
   │    action.arguments (json.loads)                     proxy.py:687
   └─ _write(EXECUTION_STARTED) → run.execute()           proxy.py:513-531
        _paths_unchanged: json.loads + realpath per path  proxy.py:454-459     ◄ UNBOUNDED, quadratic
        action.arguments (json.loads) → tool(**arguments) proxy.py:520
Failure paths: InvalidRequestError → _terminal_refusal (pipeline.py:725-726, 829-846);
               Exception → _internal_error (818-819, 848-876; ERROR detail = D-29 fields, bounded);
               BaseException before a claim → re-raised, nothing more written (820-827).
```

**Passes over the full arguments for one ALLOWED request:** five canonical encodings (gateway 2, policy 1, proxy 2), each a recursive `_check` plus `json.dumps(sort_keys=True)`; nine UTF-8 encodes; four SHA-256 digests; five `json.loads` decodes (seven for path tools); one Pydantic validation; `realpath` twice per path argument. **Before the detector:** Pydantic, `realpath`, two encodings and one decode. **For a request the detector denies** (for example SC-01), the policy input check still adds one encoding and one or two decodes before the DENY.

## 3. Attack surface

| Input | Source (C1.2) | Reaches |
|---|---|---|
| `raw["arguments"]` and everything nested | **Model** (through trusted application code, normally `json.loads` of the tool call, so a tree of built-in values) | Pydantic, path canonicalisation, all encodings, detector |
| `raw["tool"]` | **Model** | `registry.lookup` (hash of the string), audit column (bounded, G-3) |
| `raw` mapping object itself | Trusted application code | `get`, `in`, `[]`, iteration (C1.2 rev. 20: not defended) |
| `agent_id`, `session_id`, `auth_token`, `tool_call_id` | Trusted application or adapter | `session_id` bounded (1–128, G-3); `agent_id` bounded for audit only; `auth_token` SHA-256; `tool_call_id` unbounded, kept in the D-31 guard |
| Application-built argument objects (shared references, cycles, subclasses) | Trusted application code | Same paths as model data; JSON parsing cannot produce them, application code can |

The primary attacker is AT1 (a manipulated model) controlling `tool` and `arguments`. The application objects matter because the prompt and C1.2 require Sentinel to bound work on ordinary built-in request data even when the application, not the model, built it.

## 4. Resource-consumption table (current code)

*Bounded* means a fixed ceiling independent of the request. *Before limits* means before the detector's limits apply. *User code* means whether a non-Sentinel Python method can run on request objects there. *Writes* means whether the step writes to SQLite or `logging`.

| # | Operation (file:line) | Input | Worst-case time / memory | Bounded today? | Before limits? | User code? | Writes? |
|---|---|---|---|---|---|---|---|
| 1 | `isinstance(raw, Mapping)` (`client.py:246`) | outer mapping | O(1); ABC subclass hook | n/a (trusted) | yes | ABC hooks of the trusted mapping class | no |
| 2 | `_raw_columns` (`pipeline.py:1046-1075`) | `raw.get` ×3; `identity_problem` (`audit_shape.py:84-98`, length first); `valid_tool_name` (`:101-107`, length first); registry and agent lookups | O(1) after the mapping calls | **yes** (G-3) | yes | trusted mapping `get` | no |
| 3 | `_raw_detail` (`pipeline.py:1077-1093`): `summarize_arguments` (`audit_shape.py:265-304`), `path_metadata` (`:310-337`) | `arguments` | ≤ 100 keys inspected; `len` only; ≤ 4,096 characters per path | **yes** (G-3) | yes | none on arguments (exact types only); trusted mapping `get`, `in` | no |
| 4 | REQUEST_RECEIVED write (`audit.py:300-346`): `mask(dict(detail))`, `json.dumps`, insert; fallback log (`:389-406`) | bounded detail | O(1) relative to the request | **yes** | yes | none | **yes** (SQLite; log on failure) |
| 5 | Gateway shape (`gateway.py:107-114`) | outer mapping | O(#keys of `raw`) through the trusted mapping | trusted | yes | trusted mapping | no |
| 6 | `registry.lookup(fields["tool"])` (`gateway.py:128`) | model-supplied tool string | O(len) once (string hash, then cached) | **no** (linear) | yes | none (exact `str` only, `registry.py:200`) | no |
| 7 | `arg_schema.model_validate(arguments, strict=True)` (`gateway.py:133`) | arguments | Schema-dependent: typed containers are traversed and copied; `Any` values are not inspected; one error object per offending item (1,000,000 extra keys: 0.07 s); schema-author validators run here | **no** | **yes** | **yes**: the schema author's validators (trusted code) | no |
| 8 | `dict(arguments)` (`gateway.py:138`) | top-level dict | O(k) shallow copy | no | yes | none | no |
| 9 | `canonicalise` (`paths.py:67-103`): `"\x00" in path`, `os.fsencode`, **`os.path.realpath`** | each path argument | **Quadratic in components:** 16k / 32k / 64k / 128k components → 0.030 / 0.113 / 0.368 / 1.337 s (3.11; 3.12 similar: 0.101 / 0.322 / 1.100 s for 32k / 64k / 128k); one `lstat` per component | **no** | **yes** | none | no |
| 10 | `AuthorizedAction.__init__` (`action.py:165-180`) → `_action_document` → `canonical_json` ×2 (`:84-113`): recursive `_check` (`:51-81`), `json.dumps(sort_keys)`, `encode`; SHA-256 | validated arguments | O(E log k) time; memory ≈ several × encoded size E, with the canonical text **retained** in the action (UCS-4 if any non-BMP character); integers converted to decimal at quadratic cost per integer; shared references re-encoded each time (DAG expansion); recursion stops at a stack-dependent depth | **no** (except CPython's 4,300-digit `int` limit and the recursion limit) | **yes** | none (exact types) | no |
| 11 | `action.arguments` → `json.loads` (`action.py:206-208`) for `SecurityRequest` (`gateway.py:151-158`); `SecurityRequest` validation (`models.py:147-180`) | canonical text | O(E); a full new object graph; integer parsing quadratic per integer | **no** | **yes** | none | no |
| 12 | `identity.authenticate` (`identity.py:193-219`) | `agent_id`, `auth_token` | O(len) hash and SHA-256 | trusted | yes | none | no |
| 13 | Detector (`detector.py:486-528`; limits `:69-72`; dictionary preflight `:381-401`) | `request.arguments` | ≤ 10,000 values, depth 32, 1,000,000 NFKC characters; integers not counted | **yes** | — | none | no |
| 14 | FINDING / IDENTITY_RESOLVED / DECISION writes | bounded details | O(1) | yes | — | none | **yes** |
| 15 | `policy._check_inputs` (`policy.py:117-126`): `action_digest(request.arguments)`, `action.arguments`; row 3 (`:197-201`) `action.arguments` | arguments | 1 encoding + 1–2 decodes | **no** | after detector, **before the decision** | none | no |
| 16 | `proxy._bound` (`proxy.py:570-598`), `claim` (`:687`) | arguments | 2 encodings + 2 decodes | **no** | after DECISION (ALLOW only) | none | no |
| 17 | `run.execute` (`proxy.py:454-459, 513-531`): decode, `reverify` → `realpath` again, decode, tool call | arguments | 1–2 decodes; **quadratic `realpath` again** | **no** | after EXECUTION_STARTED | the tool (trusted) | no |
| 18 | `_internal_error` (`pipeline.py:848-876`), `_terminal_refusal` (`:829-846`) | diagnostics, code | O(1) | yes | — | none | **yes** |

**Measured on current code (end-to-end `evaluate_request`; no `tracemalloc` unless a peak is given):**

| Request (tool schema field) | Time | Peak | Outcome |
|---|---|---|---|
| `list` of 1,000,000 ints (`Any`) | 2.95 s (under `tracemalloc`) | 79.8 MB | DENY `SCAN_INCOMPLETE` |
| `list` of 4,000,000 ints (`Any`) | 1.28 s | — | DENY `SCAN_INCOMPLETE` |
| `dict` of 1,000,000 short entries (`dict[str, Any]`) | 1.04 s | — | DENY `SCAN_INCOMPLETE` |
| one 50,000,000-character string | 0.40 s | — | DENY `SCAN_INCOMPLETE` |
| one 10,000,000-character control-character string | 0.21 s | 190 MB | DENY `SCAN_INCOMPLETE` |
| one 1,000,000-character string of control characters ending in 1 non-BMP character (**at the detector's character limit**) | 0.055 s | 76 MB | DENY `SCAN_INCOMPLETE` (all the encoding work is done before the detector refuses) |
| 4,000 ints of ~4,300 digits (**inside detector limits**) | **4.74 s** | — | **ALLOW** |
| path `/a` × 249,000 (498,112 characters; **inside detector limits**) | **9.62 s** | — | **ALLOW** |
| shared-reference list DAG, 10⁶ leaves built from 6 lists of 10 references | 0.37 s (linear in the expansion; 10⁹ leaves would not finish) | — | DENY `SCAN_INCOMPLETE` |
| nesting depth 950 / 990 (`Any`) | < 1 ms | — | DENY `SCAN_INCOMPLETE` / `INVALID_REQUEST` |
| self-referential list | < 1 ms | — | `INVALID_REQUEST` (`_check` cycle) |
| int of 15,000 bits / 1,000,000 bits | < 1 ms | — | `INVALID_REQUEST` (`str` digit limit) |

**Conclusion.** Rows 7, 9, 10 and 11 are unbounded and run before any limit. Rows 15 to 17 multiply the cost for whatever reaches them. Only the trusted mapping (rows 1, 2, 5) can run user code before the gateway, and only schema validators (row 7) during it.

## 5. Proposed bounded-processing architecture

### 5.1 Enforcement point

The preflight is a new step in `validate_request` (C-06), placed **after** the existing shape, `session_id`, `arguments is dict` and `auth_token` checks (`gateway.py:107-126`) and **before** `registry.lookup` (`:128`):

```text
REQUEST_RECEIVED (bounded, unchanged)
validate_request:
  1   shape, session_id rule, arguments is exact dict, auth_token type     (unchanged)
  1b  G-2 argument preflight  ── refuse ─► InvalidRequestError ─► REQUEST_COMPLETED(None, INVALID_REQUEST)
  2   tool-name rule, then registry lookup                                (rule added first: outcome-equivalent)
  3   strict schema validation                                            (unchanged; now on bounded input)
  4   path arguments: length rule (≤ 4,096), canonicalise, canonical length rule (C2.3 amended)
  5   AuthorizedAction, SecurityRequest                                   (unchanged code; now on bounded input)
```

Why the gateway rather than the pipeline, and why after REQUEST_RECEIVED:
- **REQUEST_RECEIVED stays first (C1.1, C4.3)**, and its work is already bounded (G-3), so nothing needs to run before it.
- **The gateway owns request validation (C-06), and the pipeline stays an orchestrator (C-11, D-16).** A G-2 refusal takes the existing `InvalidRequestError` path (`pipeline.py:725-726`), so no new orchestration branch, event type or result shape is needed.
- **The preflight inspects exactly the object that is validated and encoded** (`fields["arguments"]`, `gateway.py:114, 119`), not a second read of the mapping.

**Implementation placement:** a new internal module `src/sentinel/bounds.py`. It is not exported, has no configuration, and defines the constants, `check_arguments(arguments) -> None`, and an internal `RequestBoundsError(InvalidRequestError)` that carries a fixed `bound` name. The path rule goes in `paths.py`, because `canonicalise` is shared by the gateway and the proxy's `reverify` (C2.8 spirit).

### 5.2 The preflight algorithm

```text
check_arguments(arguments):            # arguments is an exact dict (gateway step 1)
  nodes = 0; chars = 0; large_digits = 0
  require 2·len(arguments) ≤ MAX_NODES                     # len before iteration
  stack = [(iterator over arguments, depth 1, id)]; active = {id(arguments)}
  while stack:
    take next item from the top iterator (pop when exhausted; discard its id from active)
    for a dict entry: key must be exact str → chars += len(key); nodes += 1
    nodes += 1 (the value); refuse "nodes" if nodes > MAX_NODES
    by exact type(value):
      str            → chars += len(value)                                  # O(1)
      int            → b = value.bit_length(); refuse "int_bits" if b > MAX_INT_BITS
                        if b > 64: large_digits += ⌊b·0.30103⌋ + 1           # upper bound of decimal digits
      float, bool, None → nothing
      list, dict     → refuse "cycle" if id(value) in active
                        refuse "depth" if depth + 1 > MAX_DEPTH
                        refuse "nodes" if nodes + (2 if dict else 1)·len(value) > MAX_NODES   # before iterating
                        push (iterator, depth + 1); active.add(id(value))
      anything else  → refuse "unsupported_type"     (subclasses included; no method is called)
    refuse "chars" if chars > MAX_CHARS; refuse "large_int_digits" if large_digits > MAX_LARGE_INT_DIGITS
```

Properties:
- **Exact types only.** Every test is `type(x) is <built-in>`, and only `len`, `bit_length`, `id` and built-in iteration are applied to exact built-in objects. No `__len__`, `__iter__`, `__eq__`, `__hash__`, `__repr__` or `__index__` of a request object runs. This is the G-3 discipline.
- **Iterative.** An explicit stack whose height is at most `MAX_DEPTH`, so no `RecursionError` and no dependence on the caller's stack.
- **Early exit.** A container is refused before its first element is touched if its `len` cannot fit the remaining node budget. A 10,000,000-element list was refused in 1.3 µs, a 100,000,000-character string in 0.8 µs, depth 100,000 in 20 µs, and a 10,000,000-bit integer in 0.9 µs (prototype).
- **Shared references** are allowed and counted once per visit, so a DAG's logical size is what is bounded. **Cycles** are detected exactly through the `active` set of container ids on the current path (at most `MAX_DEPTH` entries).
- **No copy, no serialisation, no string scanning.** Strings are measured with `len` only. Surrogates, NaN/infinity and invalid UTF-8 are left to `canonical_json`, which refuses them exactly as today, now in bounded time.
- **Counting units match the detector:** a dict key, a value or a container each count as one node; the root is not counted; the top-level value is at depth 1.

### 5.3 Reuse of a bounded representation (considered, not proposed)

The preflight does not build a representation that masking, validation or encoding could reuse. A single-pass "check and encode" would replace `canonical_json` and touch the D-07 digest (the exact-action binding) for a constant-factor gain, which is a bad trade for G-2. With bounded input, the five encodings and five to seven decodes are each bounded (§7), so their count is a performance matter for NFR-011, not an availability gap (§12, alternative A6).

### 5.4 Contract to preserve

The canonical encoding, the digest input (`agent_id`, `arguments`, `request_id`, `tool`) and the values passed to the tool do not change. The preflight never alters, normalises or copies a value. It only refuses.

## 6. Proposed limits and rationale

| ID | Limit | Proposed value | Rationale | Uncertainty |
|---|---|---|---|---|
| G2-L1 | Nesting depth (top-level value = 1) | **64** | 2× the detector's 32, so depths 33–64 keep today's DENY `SCAN_INCOMPLETE`. Far below the ~950 where `RecursionError` begins today, even on deep host stacks. Replaces a stack-dependent boundary with a fixed one. | Low. Depths 65 to ~950 change from DENY `SCAN_INCOMPLETE` to `INVALID_REQUEST` (both not executed). |
| G2-L2 | Nodes (keys + values + containers, root excluded, per visit) | **100,000** | 10× the detector's 10,000 values, the same unit. Measured at the ceiling: 0.031–0.039 s and 8–13 MB end to end. Prototype preflight at most about 17 ms. | Low. The preflight's own cost should be re-measured in the implementation. |
| G2-L3 | Characters (raw code points of `str` keys and values, aggregate) | **4,000,000** | The detector limits **NFKC** characters to 1,000,000, and refuses a string whose *raw* length exceeds the remaining budget. NFKC can shrink text at most 4:1: the maximum canonical decomposition length is 4 code points, checked over all code points on Python 3.11.14 (`"ᾏ"` → 1). So any request the detector can scan has at most 4,000,000 raw characters. At this value, **no request the detector accepts is refused by G2-L3.** | **Owner choice (G2-Q2).** Worst measured case at 4,000,000: 0.27 s and **304 MB** transient peak (control characters, which JSON escapes to 6 characters, plus one non-BMP character, which makes the retained canonical string UCS-4). At 2,000,000: 0.11 s and 152 MB, but text that NFKC contracts by more than 2:1 (for example fully decomposed Korean or Vietnamese) and that the detector accepts would be refused. Today the same input at the detector's own limit already peaks at 76 MB. |
| G2-L4 | Bits per integer | **14,285** | Integers with more bits always have more than 4,300 decimal digits (2¹⁴²⁸⁵ ≈ 10⁴³⁰⁰·²¹), which CPython's default `int_max_str_digits` already refuses at encoding today (measured: 2¹⁴²⁸⁵ − 1 → `INVALID_REQUEST`). Under the default setting the outcome is unchanged; the refusal happens earlier. It also holds if the application raises or disables CPython's limit. | Low. If an application has disabled CPython's limit, integers above 14,285 bits that it accepts today would be refused. |
| G2-L5 | Decimal digits of integers wider than 64 bits (aggregate) | **100,000** | Integer↔decimal conversion is quadratic per integer and runs about 10 times per ALLOWED request. Measured: 23 integers of 4,300 digits take 0.027 s, versus 4.7 s for 4,000 of them today. Integers of 64 bits or fewer (≤ 20 digits) are exempt: their cost is linear and already bounded by G2-L2 (99,998 64-bit integers: 0.039 s). 2,564 128-bit integers fit (0.004 s). | Medium. This is a new, intended refusal of very large integer arrays that today are ALLOWED after seconds of work. |
| G2-L6 | Path argument length (before and after canonicalisation) | **4,096 characters** | The same bound as G-3's `PATH_ANALYSIS_LIMIT`; Linux `PATH_MAX`. Bounds the quadratic `realpath`: 2,048 components take 0.002 s. A longer path cannot be opened in one system call anyway. Checking the canonical length too means an action never carries a path longer than 4,096 characters, even when symlinks expand it. | Low. macOS `PATH_MAX` is 1,024; this is a Sentinel processing bound, not an OS limit. It changes ALLOW / DENY `RESTRICTED_PATH` to `INVALID_REQUEST` for longer paths. |
| G2-L7 | Value types | exact `dict` (exact `str` keys), `list`, `str`, `int`, `float`, `bool`, `None` | The same set `canonical_json` accepts (`action.py:40-81`), so refusing anything else earlier **changes no outcome**. It is also required, because the preflight cannot measure an object without calling its methods. | None. |

**Why these ceilings and not the detector's own limits:** if G-2 refused at the detector's limits, every request the detector reports as `SCAN_INCOMPLETE` (a policy DENY with an audited FINDING, D-24e point 5) would become an operational `INVALID_REQUEST`. That silently changes an approved contract. With ceilings above the detector limits, `SCAN_INCOMPLETE` keeps its meaning for requests between the two, and G-2 only adds a hard ceiling on the work done to reach that answer (alternative A9 in §12).

### 6.4 Compatibility guarantee (proposed as a testable invariant)

> For every request whose `arguments` the C-13 detector can scan completely, the G-2 preflight changes the outcome only if (a) a path argument is longer than 4,096 characters before or after canonicalisation, or (b) its integers wider than 64 bits total more than 100,000 decimal digits, or (c) the application has raised or disabled CPython's `int_max_str_digits` and an integer exceeds 14,285 bits.

Every other request either is refused today for the same reason (types, keys, cycles, huge integers) or was already a non-executing outcome (DENY `SCAN_INCOMPLETE`, or `INVALID_REQUEST` beyond the recursion limit) and is now `INVALID_REQUEST` at a fixed ceiling.

## 7. Complexity and memory bounds

**Preflight.** Time O(min(n, N)) for N = `MAX_NODES` (each node costs O(1): type check, `len`, `bit_length`). A container whose `len` exceeds the remaining budget is refused before it is iterated, so total iteration ≤ N. Memory O(D) for D = `MAX_DEPTH` (one iterator and one id per level). Typical small request: about 1.5 µs (prototype), against about 0.45 ms for the whole pipeline.

**Accepted request (analytic upper bound of the canonical encoding).** With C ≤ 4,000,000 characters, N ≤ 100,000 nodes and G ≤ 100,000 large-integer digits:
- each string encodes to at most 6·len + 2 characters (control-character escapes);
- each integer of 64 bits or fewer to at most 21 characters, and each float to at most 24;
- structure adds at most a few characters per node.

So E ≤ 6C + ~50N + G ≈ 29 million code points, at most about 30 MB of UTF-8. The Python `str` holding it can use up to 4 bytes per code point when any non-BMP character is present. That is the source of the measured 304 MB worst case, together with the retained `_canonical_arguments`, the digest document and transient decode graphs. Per-integer conversion cost is bounded by G2-L4 and the aggregate by G2-L5.

**Measured at the ceilings (Python 3.11.14):** node ceiling 0.031–0.039 s and ≤ 13 MB; 2,000,000 characters 0.014–0.109 s and 8–152 MB; 4,000,000 characters 0.027–0.273 s and 16–304 MB; ~99,000 large-integer digits 0.027 s; depth 63 < 1 ms; 4,096-character path 0.006 s end to end.

**Limits that remain:** throughput (many bounded requests per second) is not bounded by G-2; rate limits are C-15 (FR-019). Concurrent requests multiply the per-request peak.

## 8. Failure semantics

All G-2 refusals are **operational refusals**: `decision=None`, `reason = error_code = "INVALID_REQUEST"`, `execution="not_started"`, `output_released=False`. They are **never** a policy DENY (C1.6 rev. 6, C1.8). The exception text is fixed (`"arguments exceed a request processing bound"`, or `"path argument is too long"`) and never contains a value, key, size or type name (SEC-008). Pydantic, the action, the detector, policy and the proxy are not reached, and nothing is claimed, so D-25 and D-31 are untouched.

| Condition | `bound` name | Result | Audit (C4.3, unchanged order) |
|---|---|---|---|
| Too many nodes, or a container too large for the remaining budget | `nodes` | INVALID_REQUEST | REQUEST_RECEIVED → REQUEST_COMPLETED(NULL, INVALID_REQUEST, not_started) |
| Excessive nesting | `depth` | same | same |
| Oversized string, or aggregate characters | `chars` | same | same |
| Oversized integer | `int_bits` | same | same |
| Aggregate large-integer digits | `large_int_digits` | same | same |
| Cycle | `cycle` | same | same |
| Unsupported value type (including subclasses of built-ins) | `unsupported_type` | same | same |
| Non-`str` dictionary key | `nonstring_key` | same | same |
| Path argument too long (before or after canonicalisation) | `path_length` | same | same |
| Interrupted by a `BaseException` during the preflight | — | re-raised unchanged; nothing claimed | REQUEST_RECEIVED only. C4.4: no DECISION, so "not executed" (unchanged behaviour, `pipeline.py:820-827`) |
| Unable to establish a bound: an unexpected `Exception` inside the preflight (for example `MemoryError`) | — | `decision=None`, INTERNAL_ERROR (Q-03c) | REQUEST_RECEIVED → ERROR (D-29 fields, stage `gateway`) → REQUEST_COMPLETED(NULL, INTERNAL_ERROR) (unchanged path) |
| REQUEST_RECEIVED write fails | — | `decision=None`, AUDIT_UNAVAILABLE; the preflight never runs | fallback log of the bounded detail (unchanged) |
| REQUEST_COMPLETED write fails after a G-2 refusal | — | `decision=None`, AUDIT_UNAVAILABLE, `audit_complete=False` (`_terminal_refusal` → `_audit_failed`) | fallback log of the bounded row (unchanged) |
| Invalid request shape (not a mapping, missing or unknown keys, arguments not an exact dict) | — | unchanged: `TypeError` at the client for a non-mapping; otherwise INVALID_REQUEST from the existing step 1, before the preflight | unchanged |

**Audit detail (owner decision G2-Q4).** Recommended: REQUEST_COMPLETED for a G-2 refusal carries `detail = {"request_bound": "<bound name>"}`, one of the nine fixed names above, with no sizes or counts. Without it, operators cannot tell a G-2 refusal from a schema failure, and legitimate large requests become hard to diagnose. The field is bounded (≤ 20 characters), contains no request content and passes the existing masking unchanged. It is a C4.3 detail amendment. The event order and every column are unchanged.

## 9. Audit behaviour

- Event order is unchanged: REQUEST_RECEIVED is always first, and a refused request ends with exactly one REQUEST_COMPLETED (C4.3 "invalid" branch). There is no IDENTITY_RESOLVED, FINDING or DECISION.
- REQUEST_RECEIVED is unchanged (G-3 summary). For arguments with more than 100 top-level keys it already records `oversized: true` without inspecting keys.
- Nothing request-derived is written beyond G-3's structural metadata and, if G2-Q4 is approved, the fixed bound name.
- Pre-execution audit failure still prevents everything after it (SEC-005), and the fallback log stays bounded.
- I-18, I-19, NFR-017, D-29 and the C4.4 reconstruction rules are unchanged. `reconstruct` classifies G-2 refusals as "not executed (no DECISION)".

## 10. Compatibility impact and affected contracts

**Public API:** none. No new export, configuration field, error code, result field or exception in `sentinel.__all__`. `RequestBoundsError` is internal; callers see `INVALID_REQUEST` exactly as for other gateway refusals.

| Contract | Effect | Kind |
|---|---|---|
| C1.1 request identity | Unchanged: ids are assigned before validation; REQUEST_RECEIVED first | — |
| C1.2 trust boundary | Clarification: G-2 bounds `arguments` with exact-type checks only. The outer mapping and the trusted fields (`agent_id`, `auth_token`, `tool_call_id`) are not bounded by G-2. Concurrent mutation of argument objects by application threads is outside the boundary. | **Documentation amendment** |
| C1.3 / D-08 schemas | Unchanged. Validation still happens once and strictly, now on bounded input. Schema-author validators remain trusted code. | — |
| C1.6 / C1.8 results | No new code or field. INVALID_REQUEST gains the G-2 causes. | **Contract amendment (list of INVALID_REQUEST causes)** |
| C2.3 request path validation (D-18) | **Amended:** a path argument longer than 4,096 characters, or whose canonical form is longer, is INVALID_REQUEST. D-18 was approved as "adopt C2 as written, with no new semantics", so this needs explicit approval (G2-Q5). | **Security-contract amendment; public behaviour change** |
| C2.4, C2.5–C2.8 | Unchanged (canonical path in the action; containment; re-resolution) | — |
| C4.2 columns | Unchanged | — |
| C4.3 lifecycle | Order unchanged. Optional REQUEST_COMPLETED `request_bound` detail (G2-Q4). | **Detail amendment if approved** |
| C-06 gateway contract | New step 1b; tool-name rule before lookup (outcome-equivalent); path-length rule | **Implementation change; contract text update** |
| C-09 audit | Unchanged (no new masking or event) | — |
| C-11 pipeline | Unchanged orchestration; passes the bound name to `_terminal_refusal` if G2-Q4 is approved | Implementation detail |
| D-07 / C1.4 exact action | Unchanged: same canonical encoding, digest input and values; G-2 only refuses earlier | — |
| D-16 sole orchestrator and audit writer | Unchanged | — |
| D-18 filesystem | See C2.3 | Amendment |
| D-24e / D-24h detector | Semantics unchanged for every request that reaches the detector. Requests above the G-2 ceilings no longer reach it (INVALID_REQUEST instead of DENY `SCAN_INCOMPLETE`). The rev. 19 scope note ("REQUEST_RECEIVED masking … process the whole request; there is no request-size ceiling") must be replaced. | **Contract amendment (scope note); public behaviour change above the ceilings** |
| D-25, D-31, I-12 to I-17 (proxy) | Unchanged: nothing is claimed for a refused request | — |
| I-10 / I-13 consistency checks | Unchanged; they now run on bounded input | — |
| I-18 / I-19 / NFR-017 | Unchanged | — |
| SEC-008 | Upheld: fixed refusal text, no values in the detail | — |
| SEC-005 | Upheld: REQUEST_RECEIVED is still committed before any further stage | — |
| NFR-016 concurrency | Unchanged; the preflight is pure and stateless | — |
| T-22 | Mitigated for model-controlled built-in data (rev. 18) | Documentation |
| New SEC-035 (proposed) | "Pre-decision processing of request arguments is bounded by fixed ceilings checked before validation, canonicalisation and encoding" | **New requirement (proposed)** |

**Public behaviour changes, exhaustively:**
- Depth 65 to ~950: DENY `SCAN_INCOMPLETE` becomes INVALID_REQUEST.
- More than 100,000 nodes or 4,000,000 characters: DENY `SCAN_INCOMPLETE` becomes INVALID_REQUEST.
- Paths longer than 4,096 characters: ALLOW or DENY `RESTRICTED_PATH` becomes INVALID_REQUEST.
- More than 100,000 large-integer digits: possibly ALLOW becomes INVALID_REQUEST.
- Integers above 14,285 bits when the application disabled CPython's limit: possibly ALLOW becomes INVALID_REQUEST.

Every other change only moves an existing INVALID_REQUEST earlier.

## 11. Test matrix (summary; full plan in testing strategy §20)

| Area | Cases |
|---|---|
| Each limit at the boundary | depth 64/65; nodes 100,000/100,001 (list, dict, mixed, nested); characters 4,000,000/4,000,001 (one string, keys only, aggregate); integer bits 14,285/14,286, negative integers; large-integer digits at and over the budget, 64- vs 65-bit integers; path 4,096/4,097 before canonicalisation; canonical form over 4,096 through a symlink |
| Early exit | 10⁷-element list, 10⁸-character string, depth 10⁵, a 10⁷-bit integer, a 10⁹-leaf shared DAG: each refused well under a generous time ceiling, with no Pydantic, action or detector call (spies) |
| Exact types | Subclasses of `dict`, `list`, `str` and `int`, `bytes`, `tuple`, `set`, `Decimal`, `datetime`, `Enum`, custom objects whose `__len__`/`__iter__`/`__eq__`/`__hash__`/`__repr__`/`__index__` raise or record: refused as `unsupported_type`, with **no method called** |
| Cycles and sharing | Self-cycle, two-node cycle, a cycle under a dict value → `cycle`; non-cyclic shared references accepted and counted per visit |
| Outcome equivalence | Types, keys, cycles and integers above 14,285 bits: same INVALID_REQUEST as before. Detector inclusion: requests at the detector limits (depth 32, 10,000 values, 1,000,000 NFKC characters, 4:1-contracting text of ~4,000,000 raw characters) give the same outcome as before. The band (depth 33–64; 10,001–100,000 nodes; 1,000,001–4,000,000 characters) stays DENY `SCAN_INCOMPLETE`. |
| Pipeline and audit | The event sequence is exactly REQUEST_RECEIVED → REQUEST_COMPLETED(NULL, INVALID_REQUEST, not_started); no other event; tool spy 0; result invariants (C1.6); `request_bound` detail (if approved); canaries in refused content never reach SQLite, `audit_events` or the fallback log; REQUEST_RECEIVED failure → AUDIT_UNAVAILABLE; REQUEST_COMPLETED failure after a refusal → AUDIT_UNAVAILABLE, `audit_complete=False`; an injected `Exception` → INTERNAL_ERROR; an injected `BaseException` → re-raised, nothing claimed; sync and async entries identical |
| Unchanged contracts | D-07 digests of accepted requests are identical before and after (golden digests); D-25 and D-31 untouched by refusals; the detector's limits and evidence unchanged |
| Regression and timing | The adversarial shapes of §4 at and just over the ceilings finish under generous ceilings (guards, not proofs); a `realpath` guard at 4,096 characters |
| Platform facts | Maximum canonical decomposition length is still 4 on the running Python (pins the G2-L3 argument); CPython's default `int_max_str_digits` assumption is recorded |
| Mutation | Each limit removed or off by one; `len` check after iteration; `isinstance` in place of `type(...) is`; recursion in place of the stack; preflight moved after validation; the `active` set removed; the path canonical-length check removed; refusal mapped to DENY; bound name or sizes leaking into the detail |

## 12. Alternatives considered and rejected

| # | Alternative | Rejected because |
|---|---|---|
| A1 | `len(json.dumps(arguments))` or similar at entry | Performs the very serialisation G-2 must avoid: unbounded time and memory, recursion, cycles, DAG expansion, quadratic integer conversion |
| A2 | `sys.getsizeof` or a memory estimate | Shallow; does not bound traversal; misleading |
| A3 | Check in the pipeline before REQUEST_RECEIVED | Would break "REQUEST_RECEIVED always first" (C4.3) or need a second, pre-audit refusal path; REQUEST_RECEIVED is already bounded (G-3) |
| A4 | Rely on schema constraints (`max_length`, nested models) | Optional, the schema author's choice; cannot bound `Any`; does not bound `realpath` or encoding |
| A5 | Move the detector earlier or lower its limits | Changes D-24e (the detector scans validated canonical values) and SC-01 semantics |
| A6 | One bounded representation reused by validation and encoding (a single-pass checking encoder) | Rewrites `canonical_json`, the D-07 digest code, for a constant-factor gain; high risk to exact-action binding. A possible later NFR-011 optimisation, not G-2 |
| A7 | Configurable limits in `SentinelConfig` | Public API change; v1 detector limits are fixed too (OD-4). Can be revisited after release with measurements |
| A8 | Time-based watchdog or timeout | Cannot interrupt C code holding the GIL; non-deterministic; not testable as a contract |
| A9 | Ceilings equal to the detector limits | Turns every `SCAN_INCOMPLETE` DENY into an operational INVALID_REQUEST, silently changing D-24e point 5; offered only as an owner option |
| A10 | New public code `REQUEST_TOO_LARGE` | Public change: `NULL_DECISION_CODES`, `REFUSAL_CODES`, `PipelineResult` invariants, adapter text (C3.5). The audit detail (G2-Q4) gives the diagnosis without it; offered as G2-Q3 |
| A11 | Exact encoded-size accounting (scanning strings for escapes or non-BMP characters) | An extra O(C) pass over content and more complexity; the analytic bound plus G2-L3 suffices. Revisit if the 304 MB worst case is unacceptable (G2-Q2) |
| A12 | Checking surrogates, NaN or infinity in the preflight | Not a resource issue; `canonical_json` refuses them today, now in bounded time; avoids a second definition of validity |
| A13 | Bounding `agent_id`, `auth_token`, `tool_call_id` and the outer mapping in G-2 | Trusted inputs (C1.2); `session_id` and the audit form of `agent_id` are already bounded (G-3). `tool_call_id` length is a separate adapter question (G2-Q8) |

## 13. Remaining limitations (after G-2, if approved)

1. **Trusted mapping.** The methods of the outer request mapping (`get`, `in`, `[]`, iteration) run before and outside G-2 (C1.2). A hostile mapping can still consume resources. G-2 does not defend against malicious same-process code (AT6), and Sentinel is not an OS sandbox.
2. **Trusted fields.** `agent_id` (any length reaches the encodings; its audit form is bounded), `auth_token` (SHA-256, linear), `tool_call_id` (any length, kept in the D-31 guard for up to its TTL × capacity), and the `tool` string (one linear hash; the tool-name rule will now precede the lookup).
3. **Schema-author code.** Custom Pydantic validators and constraints (including a `python-re` regex engine) run on bounded input but can still be slow. They are trusted code.
4. **Concurrent mutation.** If application code mutates argument objects from another thread between the preflight and encoding, the bound does not hold for the mutated data. This is outside the boundary.
5. **Bounded is not cheap.** An accepted request can still cost about 0.27 s and 304 MB transiently at the character ceiling (if 4,000,000 is chosen), mostly from repeated encodings and UCS-4 amplification of the retained canonical text. Concurrency multiplies this.
6. **Throughput.** Many bounded requests are not limited by G-2. Rate limits (C-15, FR-019) are per agent and not implemented yet.
7. **GIL.** The preflight and the encodings hold the GIL for bounded but non-zero time (up to tens of milliseconds at the ceilings).
8. **Platform assumptions.** The G2-L3 inclusion argument depends on a maximum canonical decomposition length of 4 (Unicode data of the running Python; pinned by a test). `realpath` scaling was measured on 3.11 and 3.12, not 3.13.
9. **Tools and output filter** are outside G-2 (C-14 covers output).
10. **Documentation debt found in passing (not G-2):** the implementation plan (rev. 32), testing strategy (rev. 21) and `NEXT_SESSION.md` still record the C-13/G-1/G-3 CI evidence as partial, although run 44366371187 passed all 7 jobs on `228c0c2`. The D-24e scope note and `NEXT_SESSION.md` §2d still name REQUEST_RECEIVED masking as a G-2 cost.
11. **Historical audit databases** are unaffected.
12. **The unkeyed action digest** (D-07 rev. 20 disclosure) is unaffected.

## 14. Open decisions requiring owner approval

| ID | Question | Recommendation |
|---|---|---|
| G2-Q1 | Approve D-32: a fixed internal G-2 resource contract enforced by a gateway preflight (§5), with no public API, configuration or dependency | **Approve** |
| G2-Q2 | Character ceiling G2-L3 | **4,000,000** (no request the detector can scan is refused; worst case measured 0.27 s / 304 MB). Alternative 2,000,000 (0.11 s / 152 MB; may refuse heavily decomposed text the detector accepts) |
| G2-Q3 | Refusal code | **Keep `INVALID_REQUEST`** (no public change). Alternative: a new `REQUEST_TOO_LARGE` code (A10) |
| G2-Q4 | Record `{"request_bound": "<name>"}` in REQUEST_COMPLETED for G-2 refusals (C4.3 detail amendment) | **Approve** |
| G2-Q5 | Amend C2.3 (D-18): path arguments longer than 4,096 characters, before or after canonicalisation, are INVALID_REQUEST | **Approve** (it fixes a measured 9.6 s ALLOW case) |
| G2-Q6 | Integer rules: ≤ 14,285 bits each; ≤ 100,000 decimal digits in total across integers wider than 64 bits | **Approve** |
| G2-Q7 | Depth 64 and nodes 100,000; amend the D-24e scope note: requests above the G-2 ceilings are refused before the detector (INVALID_REQUEST); between the detector limits and the ceilings, SC-01 applies as today | **Approve** |
| G2-Q8 | Out of G-2 core: bound `tool_call_id` length? | **Defer to C-16** (adapter-supplied; provider ids are short) and document the residual |
| G2-Q9 | Add `bounds.py` to the NFR-006 per-file ≥ 90% branch-coverage list; add SEC-035 to the requirements | **Approve** |
| G2-Q10 | Authorize implementation (code, tests, documentation, local verification) with commit and push as separate decisions | Owner's call |

## 15. Recommended next step

The owner reviews this assessment and answers G2-Q1 to G2-Q10. On approval, record the answers verbatim in decision record §12 (rev. 22 → approved), and implement exactly the approved D-32 in one increment:
- `bounds.py`;
- gateway step 1b and the tool-name rule;
- the `paths.py` length rule;
- the pipeline detail, if G2-Q4 is approved;
- the coverage list;
- tests per testing strategy §20, with fail-before evidence and mutation checks;
- documentation, including the stale CI and D-24e notes in §13 item 10.

Then run a local verification and an independent review before any commit.
