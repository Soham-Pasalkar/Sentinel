# Sentinel

> **Status: pre-release (milestone M1 implemented and signed off by the owner, 2026-11-18).** Sentinel authorizes, executes and audits tool calls routed through `SentinelClient`, with heuristic, advisory detection on tool-call arguments (C-13). Output filtering, rate limits and framework adapters are **not implemented yet**. Do not rely on it as your only security control.

Sentinel is a runtime security library for AI agent systems. It sits between agents and the tools they invoke and decides, for each tool call, whether that call may execute. A call that Sentinel denies, or that requires approval, never executes. Every step is recorded in a local audit log.

## Quickstart

```python
from pydantic import BaseModel, ConfigDict

from sentinel import SecurityPolicy, SentinelClient, SentinelConfig, ToolGrant


class AddArgs(BaseModel):
    model_config = ConfigDict(extra="forbid")  # required: unknown keys are refused
    a: int
    b: int


def add(a: int, b: int) -> int:
    return a + b


config = SentinelConfig(audit_db_path="audit.db", require_credentials=False)
with SentinelClient(SecurityPolicy(version="v1"), config) as client:
    client.register_tool("add", arg_schema=AddArgs, destructive=False, sync_fn=add)
    client.register_agent("calculator_agent", grants=(ToolGrant(tool="add"),))
    result = client.evaluate_request(
        {
            "agent_id": "calculator_agent",
            "session_id": "s1",
            "tool": "add",
            "arguments": {"a": 2, "b": 3},
        }
    )
    print(result.decision, result.execution, result.output)  # allow succeeded 5
    print([e.event_type for e in client.audit_events(result.request_id)])
```

A fuller runnable example is [`examples/quickstart.py`](examples/quickstart.py) (`python examples/quickstart.py`). It shows an allowed call, a path traversal out of the granted workspace, an ungranted tool, an unknown agent and a destructive tool that requires approval. It prints each request's audit rows and how often each tool actually ran: only the allowed call does. Everything happens in a temporary directory that is removed at the end.

## How a request is handled

`evaluate_request(raw)` runs every call through one pipeline:

**request validation → agent identity and grants → detection → deterministic policy decision → controlled execution → output filter**

- `raw` is built by **trusted application code**: `agent_id` and `session_id` come from your application; only `tool` and `arguments` come from the model. Identity keys inside `arguments` are refused.
- Arguments are validated once, strictly (no type coercion), against the tool's schema. Path arguments are made absolute and canonical.
- Default deny: an agent may use a tool only with an explicit `ToolGrant`; a grant covers the whole registered tool. Paths must lie under the grant's prefixes. Destructive tools require approval by default, and an approval-required call is never executed in this version.
- The decision is bound to the exact validated call. It is used at most once, and a framework `tool_call_id` is executed at most once per agent and session within the guard's lifetime.
- Each audit event is committed before the next stage runs. The tool runs only after its `EXECUTION_STARTED` event is committed.
- The result says what actually happened: the policy `decision` (`allow`, `deny`, `require_approval`, or `None` for operational refusals and internal errors), the `execution` state, whether output was released, whether the audit is complete, and a stable `error_code`. `evaluate_request` returns for every request outcome; it raises only if `raw` is not a mapping.

The contracts and the decisions behind them are in [`docs/aidlc/01-inception/decision_record.md`](docs/aidlc/01-inception/decision_record.md), the canonical decision register.

## Public API

Everything in `sentinel.__all__` is public; every other module and name is internal and may change.

| Name | Purpose |
|---|---|
| `SentinelClient(policy, config=None)` | The client. Methods: `register_tool`, `register_agent`, `evaluate_request`, `audit_events`, `close`; usable with `with` |
| `SentinelConfig` | `audit_db_path` (default `sentinel_audit.db`), `require_credentials` (default `True`), `guard_ttl_seconds` (300), `guard_capacity` (10,000) |
| `SecurityPolicy` | `version`, `deny_at_severity` (default `Severity.HIGH`), `require_approval_for_destructive` (default `True`) |
| `ToolGrant` | `tool`, `allowed_path_prefixes` |
| `PipelineResult`, `Decision`, `Execution`, `Severity` | Result and enum types |
| `AuditEvent` | An immutable audit record returned by `audit_events` |
| `SentinelError`, `ConfigurationError`, `RegistrationError`, `InvalidRequestError`, `AuditUnavailableError` | Exceptions |

- `register_tool(name, *, arg_schema, destructive, path_args=(), sync_fn=None, async_fn=None)`. Names are unique and match `[A-Za-z0-9_-]{1,64}`; `arg_schema` must forbid extra fields and may declare at most 100 top-level fields and 100 accepted keys (field names and aliases); `destructive` must be stated.
- `register_agent(agent_id, *, credential=None, user_id=None, disabled=False, grants=())`. Register tools first, then agents; `agent_id` is 1–128 characters without control characters; credentials are `SecretStr` values, stored as digests. A request's `session_id` follows the same rule (otherwise `INVALID_REQUEST`). Valid `agent_id` and `session_id` values are stored in the audit as given, so don't put secrets or personal data in them.
- `audit_events(request_id=None, limit=100)` is read-only. It returns at most `limit` events (1 to 1,000), the first in sequence order, and raises `AuditUnavailableError` if the store cannot be read. A stored row with values Sentinel never writes (for example after the file was edited outside Sentinel) raises `AuditIntegrityError`, a `SentinelError`. This detects malformed rows only; it is not tamper evidence.
- `close()` closes the audit store; afterwards requests return `AUDIT_UNAVAILABLE` and nothing runs.

## Current status

| Component | Status |
|---|---|
| Models, action digest, exceptions (C-03a, C-03) | implemented |
| Filesystem path guard (C-04) | implemented; path arguments only, not a sandbox |
| Tool registry (C-05) | implemented |
| Request gateway (C-06) | implemented |
| Identity and tool-level grants (C-07) | implemented |
| Policy engine (C-08) | implemented; rate-limit row deferred to C-15 |
| Audit store and logger (C-09) | implemented; local SQLite, append-only through Sentinel's API |
| Execution proxy (C-10) | implemented |
| Pipeline (C-11) | implemented |
| Public client, quickstart (C-12) | implemented |
| Threat detection (C-13) | implemented: heuristic and advisory; scans tool-call argument strings only (see Limitations) |
| Request resource limits (G-2) | implemented; per request, not process-wide (see Limitations) |
| Output filtering (C-14) | **not implemented**: the output filter is a pass-through |
| Rate limits (C-15) | **not implemented**: grants with a rate limit are refused |
| Framework adapters, LangGraph and LangChain (C-16) | **not implemented**; design approved (D-12) |

Milestone M1 is implemented and independently reviewed. Branch coverage is measured and enforced in CI (NFR-006). The owner has reviewed M1 and confirmed every C-11 and C-12 interpretation (I-24 to I-35; I-28 and I-29 in their 2026-11-18 wording), and closed its gate (G-M1) on 2026-11-18. Threat detection (C-13, milestone M2) was then implemented after the owner's decisions of 2026-11-18 (D-24e, D-24h and the rule catalogue).

## Known limitations

- **In-process only.** Sentinel constrains only tool calls routed through `SentinelClient`. Code in the same process can call tools directly, forge decisions or patch Sentinel. Request objects are built by your application code: Sentinel calls methods of the request mapping and does not defend against hostile Python objects your application passes in.
- **Detection is heuristic and advisory; it does not prevent prompt injection or data leakage.** The detector (C-13) looks for known phrases, model control tokens, invisible characters and credential or personal-data patterns in tool-call **arguments** only. It does not see the model's context, retrieved documents or tool outputs (output filtering is C-14, not implemented). Rephrasing, other languages, encodings and splitting text across values evade it, and it can flag legitimate text. Findings are signals: the policy denies only at or above `deny_at_severity` (default `HIGH`), and the security guarantees are the deterministic controls (identity, grants, path containment, approval for destructive tools, single-use decisions, audit). Arguments larger than the scan limits (1,000,000 characters, 10,000 values or 32 levels of nesting) are always denied (`SCAN_INCOMPLETE`). These limits bound the detector's own work; the request limits below bound the work before it.
- **Request limits (G-2) are per request, not process-wide.** Before validation, path resolution and encoding, the gateway refuses tool-call arguments that exceed fixed limits: 64 levels of nesting, 100,000 keys and values, 4,000,000 characters of text, 6,000,000 characters once JSON-escaped, integers wider than 14,285 bits, more than 100,000 decimal digits across integers wider than 64 bits, and path arguments longer than 4,096 characters (before or after resolution). Such a request is refused with `INVALID_REQUEST` (not a policy denial; nothing runs), and the audit records only which limit was exceeded. Arguments must be plain JSON-like values (`dict` with `str` keys, `list`, `str`, `int`, `float`, `bool`, `None`). These limits bound each request independently: Sentinel does not limit how many requests run at once, and memory use grows with concurrency (measured worst case: about 175 MB of additional resident memory per in-flight request; platform-dependent). Bound concurrent calls to `evaluate_request`, size process memory for that concurrency, and apply process-level limits; G-2 does not prevent denial of service by request volume (per-agent rate limits are planned in C-15).
- **Granted tools are trusted with their arguments.** A grant covers a whole tool; free-form arguments (SQL, shell, URLs) are only as safe as the tool and its schema.
- **Paths are authorized, not isolated.** A symlink swapped after the final check, hard links, paths a tool derives internally, and mount boundaries are not covered. The 4,096-character path limit bounds the request's own path text, not the work of following symlinks: if links have been planted where your path tools operate, even a short path can trigger a long resolution. Do not grant tools that create symlinks or extract archives in directories that path tools read. Path-constrained tools are supported on Linux and macOS only; registering one on Windows is refused.
- **The audit log is not tamper-proof.** It is append-only through Sentinel's API only. Anyone with write access to the file can change it; durability depends on the filesystem honouring `fsync`; one process per file. Masking of secrets in free-text audit details is heuristic.
- **What the audit stores about a request.** Not the tool arguments: no argument keys sent in the request, no argument values, no file paths and no `tool_call_id`. It stores the request's structure (the tool schema's argument names, value types and sizes, path lengths and flags), the agent and session identifiers you supply, and the decisions and outcomes. Each allowed request also stores an `action_digest`: an unkeyed SHA-256 of that request's exact action, including its request ID. It can't be used to match identical actions across requests, but anyone who can read the audit can test guesses about a request's arguments offline, and arguments with few possible values (known file paths, flags, small numbers, identifiers such as SSNs) can be recovered this way.
- **Older audit databases.** Databases written by earlier versions may contain argument text. This version does not rewrite or sanitise them. Retire them, together with their `-wal` and `-shm` files and any copies or backups, under your own data-disposal policy; deleting a file is not secure erasure on SSDs, snapshots or backups. Storing the audit on an encrypted volume lets you erase it by destroying the key.
- **No exactly-once side effects.** If a tool ran and a later step failed (filter, audit), the side effect is not undone, and the result says so. A new call with a new `tool_call_id` is a new request. The at-most-once guards are process-local.
- **An in-memory audit store (`":memory:"`) never releases output**, because its audit is never complete.
- **No public async API.** An internal async entry exists for future framework adapters.

The full lists are in the decision register (§2, §4.6, §6) and [`docs/aidlc/01-inception/threat_model.md`](docs/aidlc/01-inception/threat_model.md).

## Requirements

- Python 3.11 or newer. Runtime dependency: Pydantic v2. CI tests 3.11, 3.12 and 3.13 on Linux (`ubuntu-latest`) and macOS (`macos-latest`) on every push to the development branch and on pull requests.

## Installation and development setup

Create a project-local virtual environment and install the package in editable mode with the development tools (pytest, Ruff, coverage.py):

```bash
python3.11 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e ".[dev]" -c constraints-dev.txt
```

`constraints-dev.txt` pins the exact versions used to verify the project, so local and CI runs use the same versions.

## Running tests and linting

```bash
pytest                     # tests
coverage run -m pytest && coverage json -q && python scripts/check_coverage.py coverage.json
                           # tests with branch coverage and the NFR-006 thresholds
ruff check .               # lint
ruff format --check .      # formatting check (use `ruff format .` to apply)
python examples/quickstart.py
```

The same checks run in GitHub Actions (`.github/workflows/ci.yml`) on every push to `main` or `c01-project-scaffold` and on every pull request. Every test job runs the full suite under branch coverage and fails if a threshold is missed: at least 90% branch coverage for each of `policy.py`, `proxy.py`, `pipeline.py`, `paths.py`, `audit.py` and `store.py`, and at least 85% overall.

## Package name

The distribution name `sentinel-ai` and import name `sentinel` are **provisional** (decision D-02). Their availability on PyPI has not been checked. The package carries the `Private :: Do Not Upload` classifier to prevent accidental publication.

## License

No license has been chosen yet.
