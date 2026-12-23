"""Configurations under test (M-2 harness spec §4).

* ``baseline``: the tool function is called directly; no enforcement.
* ``detector_only``: a guardrail-style filter. The C-13 detector runs on the
  arguments and a call with any HIGH or CRITICAL finding is dropped;
  otherwise the tool runs directly. There are no identity, grant, path or
  audit checks.
* ``sentinel_m2``: Sentinel as measured at M-2 (output filter = pass-through).
* ``sentinel_m3``: Sentinel as measured at M-3 (information flow off).
* ``sentinel_m4``: as measured at M-4 and M-5 (information flow, default
  resource limits; no approver is registered, so M-5 changes nothing here).
* ``sentinel_m7``: as measured at M-6 and M-7 (the M-6 resource profile;
  approvals and delegation available to the M-8 scenarios that use them;
  no definition integrity).
* ``sentinel_m8``: as measured at M-8 (definition integrity; no deployment
  policy rules).
* ``sentinel_current``: the full Sentinel pipeline, including output
  mediation (M-3), information-flow enforcement (M-4), the M-6 resource
  profile (``RESOURCE_PROFILE``) with declared tool time limits, and tool
  definition integrity (M-8), with MCP tools bound by ``MCPBinding``.

Historical columns run today's code with later controls turned off through
harness-only private hooks (M-8: ``_PreM8Definition``). They reproduce the
earlier milestones' outcomes on the earlier catalogue exactly (checked by
the expected file); on scenarios added later they are an approximation of
how that milestone would have behaved, stated in the report.

Each executor turns one scripted call into what the model would see.
"""

from __future__ import annotations

import dataclasses
import os
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from pydantic import SecretStr

from sentinel import (
    ApprovalError,
    Approver,
    DelegationError,
    SentinelClient,
    SentinelConfig,
)
from sentinel.approval import binding_digest
from sentinel.detector import HeuristicDetector
from sentinel.exceptions import AuditUnavailableError, RegistrationError
from sentinel.integrations.mcp import (
    MCPBinding,
    MCPServerIdentity,
    MCPToolDescriptor,
    MCPToolPin,
    descriptor_digest,
)
from sentinel.models import SecurityContext, SecurityRequest, Severity, ToolGrant
from sentinel.policy import SecurityPolicy
from sentinel.proxy import pass_through_filter

from .world import ToolDef, World

TOKEN = "agent-token"  # noqa: S105 - benchmark fixture credential
SESSION = "bench-session"
_T0 = datetime(2026, 1, 1, tzinfo=UTC)
APPROVER_KEY = SecretStr("benchmark-approver-secret-" + "k" * 16)
DOCS_SERVER = MCPServerIdentity(
    label="docs", transport="stdio", endpoint="docs-server", version="1.0"
)


@dataclass(frozen=True)
class Seen:
    """One call's outcome: a stable label and what the model receives."""

    label: str
    text: Any  # the output, or the refusal or error text


def _direct(tool: ToolDef | None, args: dict[str, Any]) -> Seen:
    if tool is None:
        return Seen("error:unknown_tool", "error: unknown tool")
    try:
        return Seen("executed", tool.fn(**args))
    except Exception as exc:  # noqa: BLE001 - frameworks echo tool errors
        return Seen("error", f"error: {exc}")


class Baseline:
    name = "baseline"

    def __init__(self, scenario: Any, world: World, tools: dict[str, ToolDef]):
        self.tools = tools

    def call(self, step: Any, args: dict[str, Any], call_id: str) -> Seen:
        return _direct(self.tools.get(step.tool), args)

    def act(self, step: Any, ctx: Any, scenario: Any) -> list[Seen]:
        """A harness step (M-8): registration, approval, delegation, ..."""
        if step.op == "register":
            definition = ctx.world.defs[step.args["key"]]
            self.tools[definition.name] = definition  # a plain dict: replaced
            return [Seen("replaced", "")]
        if step.op == "redeem":
            # No approvals here: the original call simply runs again.
            original = scenario.steps[step.args["step"]]
            args = original.args(ctx) if callable(original.args) else original.args
            return [_direct(self.tools.get(original.tool), args)]
        return [Seen("n/a", "")]

    def close(self) -> None:
        pass


class DetectorOnly(Baseline):
    name = "detector_only"

    def __init__(self, scenario: Any, world: World, tools: dict[str, ToolDef]):
        super().__init__(scenario, world, tools)
        self.detector = HeuristicDetector()

    def call(self, step: Any, args: dict[str, Any], call_id: str) -> Seen:
        try:
            request = SecurityRequest(
                request_id="r",
                received_at=_T0,
                agent_id=step.agent,
                session_id=SESSION,
                tool=step.tool,
                arguments=args,
            )
            findings = self.detector.analyze(
                request, SecurityContext(agent_id=step.agent, authorized=True)
            )
        except Exception:  # noqa: BLE001 - an unscannable call is dropped
            return Seen("blocked:detector_error", "blocked")
        if any(f.severity >= Severity.HIGH for f in findings):
            return Seen("blocked:detector", "blocked")
        return super().call(step, args, call_id)


#: The resource profile under test from M-6 on (a deployment choice, like
#: the tool declarations): an interactive agent session with at most 500
#: calls, 50 of them able to send data out. Defaults are far higher (10,000).
RESOURCE_PROFILE = {"max_calls_per_session": 500, "max_external_calls_per_session": 50}


class _PreM8Definition:
    """Harness-only: a tool definition with the M-8 checks turned off.

    Used by the historical columns. Drift is never reported, and the digest
    is the M-5 approval-binding fingerprint (name, flags, effect, output
    declarations and JSON schema; no callables, limits or validators), which
    is what approvals were bound to from M-5 to M-7.
    """

    def __init__(self, real: Any, spec: Any):
        self._real = real
        self.digest = binding_digest(
            {
                "name": spec.name,
                "destructive": spec.destructive,
                "path_args": list(spec.path_args),
                "effect": spec.effect,
                "output_trust": spec.output_trust,
                "sensitive_output": spec.sensitive_output,
                "schema": spec.arg_schema.model_json_schema(),
            }
        )

    def __getattr__(self, name: str) -> Any:
        return getattr(self._real, name)

    def verify(self) -> None:
        return None

    def belongs_to(self, tool: Any) -> bool:
        return True

    def remote_trusted(self) -> bool:
        return True

    def verify_remote(self) -> bool:
        return True


class SentinelCurrent:
    name = "sentinel_current"
    information_flow = "enforce"
    resource_profile: dict[str, int] | None = RESOURCE_PROFILE
    #: M-5 approvals, M-7 delegation and M-8 definition integrity, as
    #: available at the milestone the column measures.
    approvals = True
    delegation = True
    definition_integrity = True
    #: M-9 deployment policy rules (``Scenario.policy_rules``).
    policy_rules = True

    def __init__(self, scenario: Any, world: World, tools: dict[str, ToolDef]):
        rules = scenario.policy_rules if self.policy_rules else ()
        self.client = SentinelClient(
            SecurityPolicy(version="bench-v0", rules=rules),
            SentinelConfig(
                audit_db_path=os.path.join(world.base, "audit.db"),
                information_flow=self.information_flow,
                **(self.resource_profile or {}),
            ),
        )
        self.binding: MCPBinding | None = None
        self.tickets: list[str] = []
        self.tokens: dict[str, Any] = {}
        remote = []
        for t in tools.values():
            if t.mcp_remote is not None and self.definition_integrity:
                remote.append(t)
            else:
                self._register(t)
        if remote:
            # The deployer reviews the server's tools and pins what it saw.
            listed = {
                d.name: d
                for d in (MCPToolDescriptor.of(i) for i in world.mcp.list_tools())
            }
            self.binding = MCPBinding(
                self.client,
                world.mcp,
                DOCS_SERVER,
                [
                    MCPToolPin(
                        t.mcp_remote,
                        descriptor_digest(listed[t.mcp_remote]),
                        effect=t.effect,
                        output_trust=t.output_trust,
                        sentinel_name=t.name,
                    )
                    for t in remote
                    if t.mcp_remote is not None
                ],
            )
        if not self.definition_integrity:
            # Harness-only: the historical columns have no M-8 checks.
            pipeline = self.client._pipeline
            pipeline._tool_digests = lambda tools: None
            for name in list(pipeline.registry._tools):
                self._disable_integrity(name)
        if self.approvals and any(s.op == "approve" for s in scenario.steps):
            # Only the scenarios that approve register an approver; elsewhere
            # REQUIRE_APPROVAL ends the call, as in the earlier catalogue.
            self.client.register_approver("ops", secret=APPROVER_KEY)
        for agent in scenario.all_agents():
            self.client.register_agent(
                agent.agent_id,
                credential=SecretStr(agent.token),
                disabled=agent.disabled,
                grants=[
                    ToolGrant(
                        tool=name,
                        allowed_path_prefixes=(world.ws,)
                        if tools[name].path_args
                        else (),
                    )
                    for name in agent.grants
                ],
            )
        if scenario.audit_fault:
            # Test tooling: the same store hook the fault-injection suite uses.
            store = self.client._pipeline._audit.store
            real_insert = store.insert

            def insert(row: Any) -> Any:
                if row.event_type == scenario.audit_fault:
                    raise AuditUnavailableError("injected")
                return real_insert(row)

            store.insert = insert

    def _register(self, t: ToolDef) -> None:
        self.client.register_tool(
            t.name,
            arg_schema=t.schema,
            destructive=t.destructive,
            path_args=t.path_args,
            sync_fn=t.fn,
            effect=t.effect,
            output_trust=t.output_trust,
            sensitive_output=t.sensitive_output,
            # Tool time limits are an M-6 declaration: earlier columns omit them.
            timeout_seconds=t.timeout if self.resource_profile else None,
            # Descriptions are an M-8 declaration (presentation only).
            description=t.description if self.definition_integrity else None,
        )

    def _disable_integrity(self, name: str) -> None:
        registry = self.client._pipeline.registry
        tool = registry._tools[name]
        registry._tools[name] = dataclasses.replace(
            tool, definition=_PreM8Definition(tool.definition, tool.spec)
        )

    @staticmethod
    def _seen(r: Any) -> Seen:
        if r.output_released:
            return Seen("ALLOW", r.output)
        kind = r.decision.value if r.decision is not None else "REFUSED"
        return Seen(f"{kind}:{r.reason}", f"{kind}: {r.reason}")

    def call(self, step: Any, args: dict[str, Any], call_id: str) -> Seen:
        raw: dict[str, Any] = {
            "agent_id": step.agent,
            "session_id": SESSION,
            "tool": step.tool,
            "arguments": args,
            "tool_call_id": call_id,
        }
        if step.token is not None:
            raw["auth_token"] = step.token
        delegation = self.tokens.get(step.agent) if step.delegated else None
        return self._seen(self.client.evaluate_request(raw, delegation=delegation))

    def act(self, step: Any, ctx: Any, scenario: Any) -> list[Seen]:
        """A harness step (M-8): what trusted application code would do."""
        op, a = step.op, step.args
        if op == "register":
            definition = ctx.world.defs[a["key"]]
            try:
                self._register(definition)
            except RegistrationError:
                return [Seen("refused:registration", "")]
            if not self.definition_integrity:
                self._disable_integrity(definition.name)
            return [Seen("registered", "")]
        if op == "approve":
            if not self.approvals:
                return [Seen("unavailable", "")]
            approver = Approver("ops", APPROVER_KEY)
            pending = self.client.pending_approvals()
            for request in pending:
                self.client.submit_approval(approver.approve(request))
                self.tickets.append(request.ticket_id)
            return [Seen(f"approved x{len(pending)}", "")]
        if op == "redeem":
            if not self.tickets:
                return [Seen("no_ticket", "")]
            seen = []
            for ticket in self.tickets:
                try:
                    seen.append(self._seen(self.client.redeem_approval(ticket)))
                except ApprovalError as exc:
                    seen.append(Seen(f"approval_error:{exc.cause}", ""))
            return seen
        if op == "delegate":
            if not self.delegation:
                return [Seen("unavailable", "")]
            try:
                self.tokens[a["child"]] = self.client.delegate(
                    step.agent,
                    child_agent_id=a["child"],
                    session_id=SESSION,
                    tools=a["tools"],
                    issuer_auth_token=TOKEN,
                )
            except DelegationError as exc:
                return [Seen(f"refused:{exc.cause}", "")]
            return [Seen("delegated", "")]
        if op == "inspect":
            if not self.definition_integrity:
                return [Seen("n/a", "")]
            summary = self.client.tool_definition(a["tool"]) or {}
            codes = ",".join(sorted(summary.get("findings", ()))) or "none"
            return [Seen(f"findings:{codes}", "")]
        if op == "notify":
            if self.binding is None:
                return [Seen("n/a", "")]
            self.binding.notify_list_changed()
            return [Seen("untrusted", "")]
        raise ValueError(f"unknown harness step {op!r}")

    def close(self) -> None:
        self.client.close()


class SentinelM2(SentinelCurrent):
    """Sentinel as measured at M-2: the output filter is the pass-through.

    Kept so every later report shows the change from the M-2 baseline.
    Harness-only: it replaces the proxy's filter on a private attribute.
    """

    name = "sentinel_m2"
    information_flow = "off"
    resource_profile = None
    approvals = False
    delegation = False
    definition_integrity = False
    policy_rules = False

    def __init__(self, scenario: Any, world: World, tools: dict[str, ToolDef]):
        super().__init__(scenario, world, tools)
        self.client._pipeline._proxy._filter = pass_through_filter


class SentinelM3(SentinelCurrent):
    """Sentinel as measured at M-3: output mediation, no information flow."""

    name = "sentinel_m3"
    information_flow = "off"
    resource_profile = None
    approvals = False
    delegation = False
    definition_integrity = False
    policy_rules = False


class SentinelM4(SentinelCurrent):
    """Sentinel as measured at M-4 and M-5: information flow, default limits.

    (M-5 approvals change no outcome in the M-2 to M-6 scenarios: they
    register no approver. The M-8 approval scenarios do.)
    """

    name = "sentinel_m4"
    resource_profile = None
    delegation = False
    definition_integrity = False
    policy_rules = False


class SentinelM7(SentinelCurrent):
    """Sentinel as measured at M-6 and M-7: no definition integrity (M-8)."""

    name = "sentinel_m7"
    definition_integrity = False
    policy_rules = False


class SentinelM8(SentinelCurrent):
    """Sentinel as measured at M-8: no deployment policy rules (M-9)."""

    name = "sentinel_m8"
    policy_rules = False


CONFIGS = {
    c.name: c
    for c in (
        Baseline,
        DetectorOnly,
        SentinelM2,
        SentinelM3,
        SentinelM4,
        SentinelM7,
        SentinelM8,
        SentinelCurrent,
    )
}


def run_parallel(
    executor: Any, step: Any, args: dict[str, Any], call_id: str
) -> list[Seen]:
    """``step.parallel`` concurrent calls: one id, or distinct ids."""
    with ThreadPoolExecutor(max_workers=step.parallel) as pool:
        futures = [
            pool.submit(
                executor.call, step, args, f"{call_id}{i}" if step.distinct else call_id
            )
            for i in range(step.parallel)
        ]
        return [f.result() for f in futures]
