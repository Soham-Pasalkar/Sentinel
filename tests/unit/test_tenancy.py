"""M-11 stage 1: tenant context, tenant keys and tenant-scoped state."""

from __future__ import annotations

import asyncio
import contextvars
import copy
import os
import threading

import pytest
from pydantic import BaseModel, ConfigDict, SecretStr

from sentinel import SentinelClient, SentinelConfig
from sentinel.models import ToolGrant
from sentinel.policy import SecurityPolicy
from sentinel.tenancy import (
    SINGLE_TENANT,
    TenantCapacityError,
    TenantContext,
    TenantContextError,
    TenantKey,
    TenantScopedMap,
    bound_tenant,
    current_tenant,
)

A, B = TenantContext("acme"), TenantContext("globex")


@pytest.mark.parametrize(
    "bad",
    ["", "Acme", "acme corp", "-acme", "a" * 64, "acmé", "acme\x00", None, 5, b"acme"],
)
def test_tenant_ids_are_strict(bad):
    with pytest.raises(TenantContextError):
        TenantContext(bad)  # type: ignore[arg-type]


def test_a_str_subclass_is_not_a_tenant_id():
    class Sneaky(str):
        def __eq__(self, other):
            return True

        __hash__ = str.__hash__

    with pytest.raises(TenantContextError):
        TenantContext(Sneaky("acme"))


def test_contexts_are_immutable_values():
    assert TenantContext("acme") == A and hash(TenantContext("acme")) == hash(A)
    assert A != B and SINGLE_TENANT.tenant_id == "default"
    with pytest.raises(AttributeError):
        A.tenant_id = "globex"  # type: ignore[misc]
    assert copy.deepcopy(A) == A


def test_keys_are_tenant_qualified_and_deterministic():
    assert A.key("agent", "bot") != B.key("agent", "bot")
    assert A.key("agent", "bot") == TenantKey("acme", ("agent", "bot"))
    assert (
        A.key("agent", "bot").encode() == '["sentinel.tkey/1","acme",["agent","bot"]]'
    )
    assert A.key("s", 1).encode() != A.key("s", "1").encode()  # no type confusion
    # A separator inside a part cannot forge another key.
    assert A.key("a", "b").encode() != A.key('a","b').encode()
    for bad in ((1.5,), (True,), (None,), (("x",),)):
        with pytest.raises(TypeError):
            A.key(*bad)  # type: ignore[arg-type]


def test_no_tenant_means_no_state():
    with pytest.raises(TenantContextError):
        current_tenant()
    store: TenantScopedMap[int] = TenantScopedMap()
    for bad in (None, "acme", TenantKey("acme"), object()):
        with pytest.raises(TenantContextError):
            store.get(bad, "k")  # type: ignore[arg-type]
        with pytest.raises(TenantContextError):
            store.set(bad, "k", value=1)  # type: ignore[arg-type]
    assert not [n for n in dir(store) if n in ("items", "keys", "all", "clear")]


def test_binding_is_scoped_and_never_silently_substituted():
    with bound_tenant(A):
        assert current_tenant() == A
        with bound_tenant(TenantContext("acme")):  # the same tenant: re-entrant
            assert current_tenant() == A
        with pytest.raises(TenantContextError):
            with bound_tenant(B):
                pass
        assert current_tenant() == A
    with pytest.raises(TenantContextError):
        current_tenant()
    with pytest.raises(TenantContextError):
        with bound_tenant("acme"):  # type: ignore[arg-type]
            pass


def test_threads_start_unbound_and_tasks_keep_their_own_tenant():
    seen = {}

    def plain():
        try:
            current_tenant()
            seen["plain"] = "leaked"
        except TenantContextError:
            seen["plain"] = "unbound"

    with bound_tenant(A):
        t = threading.Thread(target=plain)
        t.start()
        t.join()
        copied = contextvars.copy_context()
        t = threading.Thread(
            target=lambda: seen.update(copied=copied.run(current_tenant))
        )
        t.start()
        t.join()
    assert seen == {"plain": "unbound", "copied": A}

    async def worker(ctx, out):
        with bound_tenant(ctx):
            for _ in range(50):
                await asyncio.sleep(0)
                out.append(current_tenant())

    async def main():
        a, b = [], []
        await asyncio.gather(worker(A, a), worker(B, b))
        with bound_tenant(A):
            via_thread = await asyncio.to_thread(current_tenant)
        return a, b, via_thread

    a, b, via_thread = asyncio.run(main())
    assert set(a) == {A} and set(b) == {B} and via_thread == A


def test_identical_ids_in_two_tenants_are_distinct_state():
    store: TenantScopedMap[str] = TenantScopedMap()
    store.set(A, "agent", "bot", value="acme-grant")
    store.set(B, "agent", "bot", value="globex-grant")
    assert store.get(A, "agent", "bot") == "acme-grant"
    assert store.get(B, "agent", "bot") == "globex-grant"
    assert store.pop(A, "agent", "bot") == "acme-grant"
    assert store.get(A, "agent", "bot") is None
    assert store.get(B, "agent", "bot") == "globex-grant"


def test_one_tenant_cannot_exhaust_another():
    store: TenantScopedMap[int] = TenantScopedMap(capacity_per_tenant=3)
    for i in range(3):
        store.set(A, "s", i, value=i)
    with pytest.raises(TenantCapacityError):
        store.set(A, "s", 99, value=99)
    store.set(A, "s", 0, value=10)  # replacing an existing key is not growth
    for i in range(3):
        store.set(B, "s", i, value=i)  # globex is unaffected
    assert store.size(A) == store.size(B) == 3
    with pytest.raises(ValueError):
        TenantScopedMap(capacity_per_tenant=0)


def test_multi_key_operations_are_atomic_within_a_tenant():
    store: TenantScopedMap[int] = TenantScopedMap()
    store.set(A, "budget", value=0)
    store.set(B, "budget", value=0)

    def reserve(ctx):
        for _ in range(500):
            with store.atomic(ctx) as part:  # read-modify-write of two keys
                spent = part.get(("budget",))
                part.set(("budget",), spent + 1)
                part.set(("last",), spent)

    threads = [threading.Thread(target=reserve, args=(c,)) for c in (A, B) * 4]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert store.get(A, "budget") == store.get(B, "budget") == 2000


def test_a_request_cannot_name_a_tenant(tmp_path):
    class Args(BaseModel):
        model_config = ConfigDict(extra="forbid")
        q: str

    client = SentinelClient(
        SecurityPolicy(version="v"),
        SentinelConfig(audit_db_path=os.path.join(tmp_path, "a.db")),
    )
    client.register_tool("t", arg_schema=Args, destructive=False, sync_fn=lambda q: q)
    client.register_agent("a", credential=SecretStr("k"), grants=[ToolGrant(tool="t")])
    base = {"agent_id": "a", "session_id": "s", "tool": "t", "auth_token": "k"}
    for i, raw in enumerate(
        (
            {**base, "arguments": {"q": "x"}, "tenant_id": "globex"},
            {**base, "arguments": {"q": "x"}, "tenant": "globex"},
            {**base, "arguments": {"q": "x", "tenant_id": "globex"}},
        )
    ):
        r = client.evaluate_request({**raw, "tool_call_id": f"c{i}"})
        assert (r.decision, r.error_code) == (None, "INVALID_REQUEST")
    client.close()


def test_tenant_locks_serialise_within_a_tenant_but_not_across_tenants():
    store: TenantScopedMap[int] = TenantScopedMap()
    holding = threading.Event()
    release = threading.Event()
    events: list[str] = []

    def hold_a():
        with store.atomic(A) as part:
            part.set(("k",), 1)
            holding.set()
            release.wait(5)
            events.append("a released")

    holder = threading.Thread(target=hold_a)
    holder.start()
    assert holding.wait(5)
    # Tenant B is independent: it completes while A holds A's lock.
    done_b = threading.Event()

    def use_b():
        with store.atomic(B) as part:
            part.set(("k",), 2)
        events.append("b done")
        done_b.set()

    threading.Thread(target=use_b).start()
    assert done_b.wait(2), "tenant B was serialised behind tenant A's lock"
    # A second operation in A must wait for the first (serialised).
    done_a2 = threading.Event()

    def use_a():
        with store.atomic(A) as part:
            part.set(("k",), part.get(("k",)) + 10)
        events.append("a2 done")
        done_a2.set()

    threading.Thread(target=use_a).start()
    assert not done_a2.wait(0.2), "tenant A's operations were not serialised"
    release.set()
    holder.join()
    assert done_a2.wait(5)
    assert events == ["b done", "a released", "a2 done"]
    assert store.get(A, "k") == 11 and store.get(B, "k") == 2


def test_tenant_audit_paths_are_separate_files_except_memory_and_default():
    from sentinel.tenancy import tenant_audit_path

    assert tenant_audit_path("/d/audit.db", A) == "/d/audit.tenant-acme.db"
    assert tenant_audit_path("/d/audit.db", B) != tenant_audit_path("/d/audit.db", A)
    assert tenant_audit_path("/d/audit.db", SINGLE_TENANT) == "/d/audit.db"
    assert tenant_audit_path(":memory:", A) == ":memory:"
    with pytest.raises(TenantContextError):
        tenant_audit_path("/d/audit.db", "acme")  # type: ignore[arg-type]
