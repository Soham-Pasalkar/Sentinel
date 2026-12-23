"""M-11 stage 2: tenant-scoped enforcement, judged on real tool side effects.

Every test uses identical agent, session, tool and call ids in two tenants and
checks each tenant's own sink, not only the result codes. These are the
stage 1 planned cases, now implemented in full.
"""

from __future__ import annotations

import asyncio
import json
import os
import threading

import pytest
from pydantic import BaseModel, ConfigDict, SecretStr

from sentinel import (
    ApprovalError,
    Approver,
    SentinelClient,
    SentinelConfig,
    TenantContext,
    TenantContextError,
)
from sentinel.client import TenantClient
from sentinel.delegation import DelegationToken
from sentinel.exceptions import ConfigurationError
from sentinel.export import CursorMismatchError, ExportPump
from sentinel.models import Decision, ToolGrant
from sentinel.policy import SecurityPolicy

ACME, GLOBEX = TenantContext("acme"), TenantContext("globex")
TOKEN = SecretStr("t" * 20)
KEY_A, KEY_B = SecretStr("a" * 40), SecretStr("b" * 40)


class Args(BaseModel):
    model_config = ConfigDict(extra="forbid")
    q: str


class World:
    """One tenant's tools and sinks (each tenant registers its own)."""

    def __init__(self, view, name):
        self.view, self.name, self.sink = view, name, []
        sink = self.sink
        view.register_tool(
            "post",
            arg_schema=Args,
            destructive=False,
            sync_fn=lambda q: sink.append(("post", q)) or "posted",
            effect="external",
            output_trust="trusted",
        )
        view.register_tool(
            "read_secret",
            arg_schema=Args,
            destructive=False,
            sync_fn=lambda q: sink.append(("read", q)) or "secret",
            effect="none",
            output_trust="trusted",
            sensitive_output=True,
        )
        view.register_tool(
            "drop",
            arg_schema=Args,
            destructive=True,
            sync_fn=lambda q: sink.append(("drop", q)) or "dropped",
        )
        grants = [ToolGrant(tool=t) for t in ("post", "read_secret", "drop")]
        for agent in ("bot", "lead"):
            view.register_agent(agent, credential=TOKEN, grants=grants)
        view.register_agent("helper", credential=TOKEN)

    def call(self, tool="post", q="x", agent="bot", session="s1", call_id="c1", **kw):
        return self.view.evaluate_request(
            {
                "agent_id": agent,
                "session_id": session,
                "tool": tool,
                "arguments": {"q": q},
                "auth_token": TOKEN.get_secret_value(),
                "tool_call_id": call_id,
            },
            **kw,
        )


def parent(tmp_path, **config):
    baseline = SecurityPolicy(
        version="base",
        rules=[
            {
                "id": "base-no-drop-for-bot",
                "effect": "deny",
                "tools": ["drop"],
                "agents": ["intruder"],
            }
        ],
    )
    return SentinelClient(
        baseline,
        SentinelConfig(audit_db_path=str(tmp_path / "audit.db"), **config),
    )


@pytest.fixture
def two(tmp_path):
    client = parent(tmp_path)
    a = World(client.for_tenant(ACME), "acme")
    b = World(client.for_tenant(GLOBEX), "globex")
    yield client, a, b
    client.close()


# ------------------------------------------------------- the tenant binding


def test_a_tenant_view_is_immutable_and_cannot_be_rebound(tmp_path):
    client = parent(tmp_path)
    view = client.for_tenant(ACME)
    assert client.for_tenant(ACME) is view and view.for_tenant(ACME) is view
    assert view.tenant == ACME and client.tenant.tenant_id == "default"
    with pytest.raises(TenantContextError):
        view.for_tenant(GLOBEX)
    with pytest.raises(AttributeError):
        view._pipeline = client._pipeline
    with pytest.raises(AttributeError):
        del view._pipeline
    with pytest.raises(TypeError):
        TenantClient(SecurityPolicy(version="v"))
    for bad in ("acme", None, {"tenant_id": "acme"}):
        with pytest.raises(TenantContextError):
            client.for_tenant(bad)  # type: ignore[arg-type]
    assert client.for_tenant(TenantContext("default")) is client
    assert client.for_tenant(TenantContext("default"), rules=[]) is client
    with pytest.raises(ConfigurationError):  # the default tenant is the baseline
        client.for_tenant(
            TenantContext("default"),
            rules=[{"id": "x", "effect": "deny", "tools": "*"}],
        )
    client.close()


def test_rules_are_fixed_at_creation_and_never_override_the_baseline(tmp_path):
    client = parent(tmp_path)
    rule = {"id": "acme-no-post", "effect": "deny", "tools": ["post"]}
    view = client.for_tenant(ACME, rules=[rule])
    assert client.for_tenant(ACME) is view
    assert client.for_tenant(ACME, rules=[rule]) is view
    with pytest.raises(ConfigurationError):
        client.for_tenant(ACME, rules=[])  # different rules for an existing tenant
    with pytest.raises(ConfigurationError):
        view.for_tenant(ACME, rules=[])
    with pytest.raises(ConfigurationError):  # same id as a baseline rule
        client.for_tenant(
            TenantContext("t2"),
            rules=[
                {
                    "id": "base-no-drop-for-bot",
                    "effect": "require_approval",
                    "tools": ["drop"],
                }
            ],
        )
    with pytest.raises(ConfigurationError):  # rules cannot allow
        client.for_tenant(
            TenantContext("t3"), rules=[{"id": "x", "effect": "allow", "tools": "*"}]
        )
    policy = view._pipeline._policy.policy
    assert [r.id for r in policy.rules] == ["base-no-drop-for-bot", "acme-no-post"]
    assert policy.require_approval_for_destructive is True  # baseline setting
    client.close()


# -------------------------------------------------- enforcement state


def test_identical_agent_ids_are_different_principals(two):
    _, a, b = two
    b.view._pipeline.identity._agents.clear()  # globex's "bot" re-registered:
    b.view.register_agent("bot", credential=SecretStr("g" * 20))  # no grants
    r = b.call()  # acme's credential presented to globex
    assert r.reason == "UNAUTHORIZED_AGENT" and b.sink == []
    assert a.call().decision is Decision.ALLOW and a.sink == [("post", "x")]


def test_identical_sessions_never_share_labels_budgets_or_call_ids(tmp_path):
    client = parent(tmp_path, max_calls_per_session=3)
    a, b = World(client.for_tenant(ACME), "a"), World(client.for_tenant(GLOBEX), "b")
    # Labels: acme/bot/s1 sees sensitive data; globex/bot/s1 stays clean.
    a.call("read_secret", call_id="r")
    assert a.call(call_id="c1").reason == "SENSITIVE_CONTEXT"
    assert b.call(call_id="c1").decision is Decision.ALLOW  # same ids
    assert b.call(call_id="r").decision is Decision.ALLOW  # not a duplicate
    # Budgets: acme spends its own session budget (3) in s2.
    for i in range(3):
        assert a.call(session="s2", call_id=f"x{i}").decision is Decision.ALLOW
    assert a.call(session="s2", call_id="x3").reason == "BUDGET_EXCEEDED"
    assert b.call(session="s2", call_id="x3").decision is Decision.ALLOW
    # Clearing acme's session leaves globex's labels alone.
    b.call("read_secret", session="s3", call_id="y")
    a.view.end_session("bot", "s3")
    assert b.call(session="s3", call_id="z").reason == "SENSITIVE_CONTEXT"
    assert a.sink == [("read", "x")] + [("post", "x")] * 3
    assert b.sink == [("post", "x"), ("post", "x"), ("post", "x"), ("read", "x")]
    client.close()


def test_concurrent_identical_requests_stay_in_their_tenant(two):
    _, a, b = two

    def worker(world, k):
        for i in range(20):
            r = world.call(
                q=f"{world.name}-{k}-{i}", call_id=f"c{k}-{i}", session=f"s{k}"
            )
            assert r.decision is Decision.ALLOW

    threads = [
        threading.Thread(target=worker, args=(w, k)) for k in range(4) for w in (a, b)
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(a.sink) == len(b.sink) == 80
    assert all(q.startswith("acme-") for _, q in a.sink)
    assert all(q.startswith("globex-") for _, q in b.sink)

    async def main():
        async def one(world, i):
            return await world.view._pipeline.evaluate_async(
                {
                    "agent_id": "bot",
                    "session_id": "as",
                    "tool": "post",
                    "arguments": {"q": f"{world.name}-async-{i}"},
                    "auth_token": TOKEN.get_secret_value(),
                    "tool_call_id": f"a{i}",
                }
            )

        return await asyncio.gather(*(one(w, i) for i in range(10) for w in (a, b)))

    results = asyncio.run(main())
    assert all(r.decision is Decision.ALLOW for r in results)
    assert sum(q.startswith("acme-async") for _, q in a.sink) == 10
    assert not any("acme" in q for _, q in b.sink)


# --------------------------------------------------- approvals and delegation


def ticket(world, key, approver="ops"):
    world.view.register_approver(approver, secret=key)
    world.call("drop", q="db", call_id="d1")
    [request] = world.view.pending_approvals()
    return request


def test_approval_tickets_and_approvers_never_cross_tenants(two):
    _, a, b = two
    req_a = ticket(a, KEY_A)
    req_b = ticket(b, KEY_B)
    assert req_a.binding != req_b.binding  # identical action, tenant-bound
    with pytest.raises(ApprovalError):
        b.view.redeem_approval(req_a.ticket_id)  # replay in another tenant
    with pytest.raises(ApprovalError):  # globex's "ops" approves acme's ticket
        a.view.submit_approval(Approver("ops", KEY_B).approve(req_a))
    with pytest.raises(ApprovalError):  # acme's approver on a globex ticket
        b.view.submit_approval(Approver("ops", KEY_A).approve(req_b))
    assert a.view.approval_state(req_a.ticket_id) == "pending"
    a.view.submit_approval(Approver("ops", KEY_A).approve(req_a))
    assert a.view.redeem_approval(req_a.ticket_id).decision is Decision.ALLOW
    assert a.sink == [("drop", "db")] and b.sink == []


def test_concurrent_redemption_runs_once_and_revocation_is_per_tenant(two):
    _, a, b = two
    req_a = ticket(a, KEY_A)
    req_b = ticket(b, KEY_B)
    a.view.submit_approval(Approver("ops", KEY_A).approve(req_a))
    b.view.submit_approval(Approver("ops", KEY_B).approve(req_b))
    assert a.view.revoke_approval(req_a.ticket_id) is True  # stale in acme
    with pytest.raises(ApprovalError):
        a.view.redeem_approval(req_a.ticket_id)
    results, errors = [], []

    def redeem():
        try:
            results.append(b.view.redeem_approval(req_b.ticket_id))
        except ApprovalError:
            errors.append(1)

    threads = [threading.Thread(target=redeem) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    ran = [r for r in results if r.decision is Decision.ALLOW]
    assert len(ran) == 1 and b.sink == [("drop", "db")] and a.sink == []


def test_delegation_tokens_never_cross_tenants(two):
    _, a, b = two
    tok_a = a.view.delegate(
        "lead",
        child_agent_id="helper",
        session_id="s1",
        tools={"post"},
        issuer_auth_token=TOKEN,
    )
    tok_b = b.view.delegate(
        "lead",
        child_agent_id="helper",
        session_id="s1",
        tools={"post"},
        issuer_auth_token=TOKEN,
    )
    r = b.call(agent="helper", call_id="h1", delegation=tok_a)  # replay
    # An unknown capability in globex: the holder is not authorized (M-7).
    assert (r.decision, r.reason) == (Decision.DENY, "UNAUTHORIZED_AGENT")
    forged = DelegationToken(
        tok_a.capability_id, tok_b.holder, tok_b.session_id, tok_b.mac
    )  # acme's id with globex's MAC
    r = b.call(agent="helper", call_id="h2", delegation=forged)
    assert (r.decision, r.reason) == (Decision.DENY, "UNAUTHORIZED_AGENT")
    assert b.sink == []
    assert a.view.revoke_delegation(tok_a) >= 1  # revoked in acme only
    assert b.call(agent="helper", call_id="h3", delegation=tok_b).decision is (
        Decision.ALLOW
    )
    revoked = a.call(agent="helper", call_id="h4", delegation=tok_a)
    assert (revoked.decision, revoked.reason) == (Decision.DENY, "UNAUTHORIZED_AGENT")
    assert b.sink == [("post", "x")] and a.sink == []


def test_the_delegation_mac_names_the_tenant():
    from sentinel.delegation import DelegationStore

    one, other = DelegationStore(tenant="acme"), DelegationStore(tenant="globex")
    other._key = one._key  # even with the same key...

    class Cap:
        capability_id, holder, session_id = "cap", "helper", "s"

        def claims(self):
            return "claims"

    assert one._mac(Cap()) != other._mac(Cap())  # ...the tenant is in the MAC


# ----------------------------------------------------- policy and registry


def test_tenant_rules_and_shadow_policy_stay_in_their_tenant(tmp_path):
    client = parent(tmp_path)
    a = World(
        client.for_tenant(
            ACME, rules=[{"id": "acme-no-post", "effect": "deny", "tools": ["post"]}]
        ),
        "acme",
    )
    b = World(client.for_tenant(GLOBEX), "globex")
    assert a.call().reason == "POLICY_RULE" and a.sink == []
    assert b.call().decision is Decision.ALLOW and b.sink == [("post", "x")]
    a.view.set_shadow_policy(
        SecurityPolicy(
            version="cand", rules=[{"id": "deny-all", "effect": "deny", "tools": "*"}]
        )
    )
    b.call(call_id="c2")
    rows = b.view._pipeline.audit.store.read()
    assert not any("shadow" in (r.detail or "") for r in rows)
    client.close()


def test_registries_definitions_and_grants_are_per_tenant(tmp_path):
    client = parent(tmp_path)
    a_view, b_view = client.for_tenant(ACME), client.for_tenant(GLOBEX)
    hits = []

    def shared(q, *, audience="team"):
        hits.append(audience)
        return "ok"

    def only_acme(q, *, audience="team"):
        hits.append(("acme-only", audience))
        return "ok"

    a_view.register_tool("share", arg_schema=Args, destructive=False, sync_fn=only_acme)
    b_view.register_tool("share", arg_schema=Args, destructive=False, sync_fn=shared)
    a_view.register_tool(
        "acme_tool", arg_schema=Args, destructive=False, sync_fn=only_acme
    )
    a_view.register_agent(
        "bot",
        credential=TOKEN,
        grants=[ToolGrant(tool="share"), ToolGrant(tool="acme_tool")],
    )
    b_view.register_agent("bot", credential=TOKEN)  # same definition, no grant

    def call(view, tool, cid):
        return view.evaluate_request(
            {
                "agent_id": "bot",
                "session_id": "s",
                "tool": tool,
                "arguments": {"q": "x"},
                "auth_token": TOKEN.get_secret_value(),
                "tool_call_id": cid,
            }
        )

    assert call(b_view, "acme_tool", "1").error_code == "INVALID_REQUEST"
    assert call(b_view, "share", "2").reason == "UNAUTHORIZED_TOOL"  # no grant
    only_acme.__kwdefaults__["audience"] = "public"  # drift in acme only
    assert call(a_view, "share", "3").error_code == "TOOL_DEFINITION_CHANGED"
    assert b_view.tool_definition("share")["intact"] is True
    assert hits == []  # nothing ran anywhere
    client.close()


# --------------------------------------------------------- audit (contract C)


def test_each_tenant_has_its_own_audit_store_and_cursor(two, tmp_path):
    client, a, b = two
    ra = a.call(q="acme-only")
    rb = b.call(q="globex-only")
    a_store, b_store = a.view._pipeline.audit.store, b.view._pipeline.audit.store
    assert a_store.path.endswith("audit.tenant-acme.db")
    assert b_store.path.endswith("audit.tenant-globex.db")
    assert {r.request_id for r in a_store.read()} == {ra.request_id}
    assert {r.request_id for r in b_store.read()} == {rb.request_id}
    assert not {e.request_id for e in client.audit_events(limit=1000)} & {
        ra.request_id,
        rb.request_id,
    }  # nothing in the default store
    assert all(e.request_id != ra.request_id for e in b.view.audit_events(limit=1000))
    cursor = tmp_path / "cursor"

    class Sink:
        def export(self, records):
            pass

    ExportPump(a_store, Sink(), cursor_path=cursor).run_once()
    with pytest.raises(CursorMismatchError):  # acme's cursor on globex's store
        ExportPump(b_store, Sink(), cursor_path=cursor).run_once()


def test_closing_the_parent_closes_every_tenant(tmp_path):
    client = parent(tmp_path)
    a = World(client.for_tenant(ACME), "acme")
    a.view.close()  # a no-op: the parent owns it
    assert a.call().decision is Decision.ALLOW
    client.close()
    assert a.call(call_id="c2").error_code == "AUDIT_UNAVAILABLE" and len(a.sink) == 1


def test_the_langgraph_adapter_binds_tenant_views(two):
    pytest.importorskip("langgraph")
    from types import SimpleNamespace

    from langchain_core.tools import tool

    from sentinel.integrations.langgraph import (
        ToolMetadata,
        sentinel_guard,
        wrap_tools,
    )

    _, a, b = two

    @tool
    def lg_lookup(q: str) -> str:
        """Look up."""
        return "ok"

    tools = wrap_tools(
        [lg_lookup],
        client=a.view,
        agent_id="bot",
        session_id="s",
        metadata={"lg_lookup": ToolMetadata(destructive=False)},
        auth_token=TOKEN.get_secret_value(),
    )
    request = SimpleNamespace(
        tool=lg_lookup, tool_call={"name": "lg_lookup", "id": "x"}
    )
    sentinel_guard(tools)(request, lambda r: "ran")
    a_refusals = [
        r for r in a.view._pipeline.audit.store.read() if r.reason == "UNPROTECTED_TOOL"
    ]
    b_refusals = [
        r for r in b.view._pipeline.audit.store.read() if r.reason == "UNPROTECTED_TOOL"
    ]
    assert len(a_refusals) == 1 and b_refusals == []
    assert json.loads(a.view._pipeline.audit.store.read()[0].detail)
    assert os.path.basename(a.view._pipeline.audit.store.path).startswith("audit.")


def test_a_registration_replaced_after_the_claim_is_refused_at_entry(two):
    _, a, b = two
    pipeline = a.view._pipeline
    real = pipeline._proxy.claim
    original = pipeline.registry.lookup("post")
    from dataclasses import replace

    def claim_then_replace(*args, **kwargs):
        run = real(*args, **kwargs)
        # The tenant's registry entry changes before the tool is entered.
        pipeline.registry._tools["post"] = replace(original)
        return run

    pipeline._proxy.claim = claim_then_replace
    r = a.call(call_id="swap")
    assert (r.decision, r.error_code) == (None, "TOOL_DEFINITION_CHANGED")
    assert a.sink == [] and b.sink == []
