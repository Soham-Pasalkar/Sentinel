"""M-7 capability store: attenuation, lineage, forgery, revocation, bounds."""

from __future__ import annotations

import threading
from dataclasses import replace

import pytest

from sentinel.delegation import DelegationStore, DelegationToken

AGENTS = {"root", "a", "b", "c", "d", "e"}
ROOT_TOOLS = frozenset({"read", "send", "drop"})


class Clock:
    def __init__(self):
        self.now = 100.0

    def __call__(self):
        return self.now


def store(**kw):
    kw.setdefault("clock", Clock())
    return DelegationStore(**kw)


def make(s, issuer="root", holder="a", session="s1", parent=None, **kw):
    kw.setdefault("tools", {"read", "send"})
    args = dict(
        effects=None,
        max_calls=None,
        max_external=None,
        ttl_seconds=None,
        max_depth=None,
    )
    args.update(kw)
    return s.create(
        issuer=issuer,
        holder=holder,
        session_id=session,
        parent=parent,
        root_tools=ROOT_TOOLS if parent is None else None,
        root_limits=(100, 10),
        is_agent=AGENTS.__contains__,
        **args,
    )


def ok(result):
    token, cause, _ = result
    assert cause is None and isinstance(token, DelegationToken), cause
    return token


def refused(result):
    token, cause, _ = result
    assert token is None
    return cause


# ------------------------------------------------------------ attenuation


def test_a_root_delegation_inherits_and_narrows():
    s = store()
    t = ok(make(s, tools={"read"}, effects={"none"}, max_calls=5, max_external=0))
    status = s.status(t)
    assert status["tools"] == ["read"] and status["effects"] == ["none"]
    assert (status["max_calls"], status["max_external_calls"]) == (5, 0)
    assert status["chain"] == ["root", "a"] and status["depth"] == 1


@pytest.mark.parametrize(
    ("child_kw", "cause"),
    [
        ({"tools": {"read", "drop"}}, "tools_exceed_parent"),
        ({"tools": {"unknown"}}, "tools_exceed_parent"),
        ({"effects": {"none", "external"}}, "effects_exceed_parent"),
        ({"effects": {"telepathy"}}, "unknown_effect"),
        ({"max_calls": 6}, "budget_exceeds_parent"),
        ({"max_external": 2}, "budget_exceeds_parent"),
        ({"ttl_seconds": 61}, "expiry_exceeds_parent"),
        ({"max_depth": 3}, "depth_exceeded"),
    ],
)
def test_a_child_can_never_widen_its_parent(child_kw, cause):
    s = store()
    parent = ok(
        make(
            s,
            tools={"read", "send"},
            effects={"none", "internal"},
            max_calls=5,
            max_external=1,
            ttl_seconds=60,
            max_depth=2,
        )
    )
    kw = {"tools": {"read"}, **child_kw}
    assert refused(make(s, issuer="a", holder="b", parent=parent, **kw)) == cause


def test_a_root_cannot_delegate_what_it_was_not_granted():
    s = store()
    assert refused(make(s, tools={"admin"})) == "tools_exceed_parent"
    assert refused(make(s, max_calls=101)) == "budget_exceeds_parent"
    assert refused(make(s, ttl_seconds=10**9)) == "expiry_exceeds_parent"
    assert refused(make(s, max_depth=4)) == "depth_exceeded"


@pytest.mark.parametrize(
    "kw",
    [
        {"tools": set()},
        {"tools": {1}},
        {"tools": 5},
        {"max_calls": -1},
        {"max_calls": 1.5},
        {"ttl_seconds": 0},
        {"ttl_seconds": float("inf")},
        {"max_external": 9, "max_calls": 3},
    ],
)
def test_malformed_requests_are_refused(kw):
    assert refused(make(store(), **kw)) in ("malformed", "budget_exceeds_parent")


def test_depth_cycles_and_unknown_holders():
    s = store(max_depth=2)
    one = ok(make(s, holder="a"))
    two = ok(make(s, issuer="a", holder="b", parent=one))
    assert refused(make(s, issuer="b", holder="c", parent=two)) == "depth_exceeded"
    assert refused(make(s, issuer="a", holder="root", parent=one)) == "cycle"
    assert refused(make(s, issuer="a", holder="a", parent=one)) == "cycle"
    assert refused(make(s, holder="nobody")) == "unknown_holder"


def test_a_child_cannot_delegate_with_someone_elses_token():
    s = store()
    one = ok(make(s, holder="a"))
    assert refused(make(s, issuer="b", holder="c", parent=one)) == "wrong_holder"
    assert refused(make(s, issuer="a", holder="c", parent=one, session="s2")) == (
        "wrong_session"
    )


# ------------------------------------------------------------ verification


def test_forged_modified_or_transferred_tokens_fail():
    s = store()
    t = ok(make(s))
    assert s.verify(t, "a", "s1").leaf.holder == "a"
    assert s.verify(replace(t, mac="0" * 64), "a", "s1") == "forged"
    assert s.verify(replace(t, holder="b"), "b", "s1") == "forged"
    assert s.verify(replace(t, session_id="s2"), "a", "s2") == "forged"
    assert s.verify(t, "b", "s1") == "wrong_holder"
    assert s.verify(t, "a", "s2") == "wrong_session"
    assert s.verify(replace(t, capability_id="dlg_made_up"), "a", "s1") == "unknown"
    assert s.verify({"capability_id": t.capability_id}, "a", "s1") == "malformed"
    other = store()
    assert other.verify(t, "a", "s1") == "unknown"  # another process's key


def test_tokens_hide_their_mac():
    t = ok(make(store()))
    assert t.mac not in repr(t)


def test_expiry_is_checked_along_the_chain():
    clock = Clock()
    s = store(clock=clock)
    one = ok(make(s, ttl_seconds=10))
    two = ok(make(s, issuer="a", holder="b", parent=one, ttl_seconds=5))
    clock.now += 6
    assert s.verify(two, "b", "s1") == "expired"
    assert s.verify(one, "a", "s1").leaf.holder == "a"
    clock.now += 5
    assert s.verify(one, "a", "s1") == "expired"


# ------------------------------------------------------------ revocation


def test_revoking_an_ancestor_ends_the_subtree():
    s = store()
    one = ok(make(s, holder="a"))
    two = ok(make(s, issuer="a", holder="b", parent=one))
    three = ok(make(s, issuer="b", holder="c", parent=two))
    sibling = ok(make(s, issuer="root", holder="d"))
    ended = s.revoke(two.capability_id)
    assert {c.capability_id for c in ended} == {two.capability_id, three.capability_id}
    assert s.verify(three, "c", "s1") == "unknown"
    assert s.verify(one, "a", "s1").leaf.holder == "a"
    assert s.verify(sibling, "d", "s1").leaf.holder == "d"
    assert not s.still_valid((one.capability_id, two.capability_id))


def test_revoking_by_issuer_and_blocking_new_ones():
    s = store()
    ok(make(s, holder="a"))
    ok(make(s, holder="b", session="s2"))
    assert len(s.revoke_issued_by("root", block=True)) == 2
    assert refused(make(s, holder="c")) == "issuer_blocked"
    assert len(s) == 0


def test_ending_a_session_revokes_only_its_capabilities():
    s = store()
    one = ok(make(s, holder="a", session="s1"))
    other = ok(make(s, holder="b", session="s2"))
    assert len(s.end_session("root", "s1")) == 1
    assert s.verify(one, "a", "s1") == "unknown"
    assert s.verify(other, "b", "s2").leaf.holder == "b"


def test_state_is_bounded():
    s = store(capacity=3, per_session=2)
    ok(make(s, holder="a"))
    ok(make(s, holder="b"))
    assert refused(make(s, holder="c")) == "capacity"  # per session
    ok(make(s, holder="c", session="s2"))
    assert refused(make(s, holder="d", session="s3")) == "capacity"  # total


def test_expired_capabilities_are_purged_when_creating():
    clock = Clock()
    s = store(capacity=1, clock=clock)
    ok(make(s, holder="a", ttl_seconds=1))
    clock.now += 2
    _, cause, ended = make(s, holder="b")
    assert cause is None and len(ended) == 1


# ------------------------------------------------------------ budgets


def test_charges_hit_every_capability_and_refunds_undo_them():
    s = store()
    one = ok(make(s, holder="a", max_calls=3, max_external=1))
    two = ok(make(s, issuer="a", holder="b", parent=one, max_calls=2, max_external=1))
    ids = s.verify(two, "b", "s1").ids
    assert s.charge(ids, external=True) is None
    assert s.charge(ids, external=True) == "delegated_external_calls"
    assert s.charge(ids, external=False) is None
    assert s.charge(ids, external=False) == "delegated_calls"  # the child's 2
    assert s.status(one)["calls"] == 2  # the parent saw both
    s.refund(ids, external=False)
    assert s.status(two)["calls"] == 1


def test_concurrent_children_cannot_overrun_a_shared_parent_budget():
    s = store()
    parent = ok(make(s, holder="a", max_calls=20))
    kids = [
        ok(make(s, issuer="a", holder=h, parent=parent, max_calls=20)) for h in "bcd"
    ]
    chains = [s.verify(k, k.holder, "s1").ids for k in kids]
    granted = []
    lock = threading.Lock()
    barrier = threading.Barrier(60)

    def go(i):
        barrier.wait()
        if s.charge(chains[i % 3], external=False) is None:
            with lock:
                granted.append(i)

    threads = [threading.Thread(target=go, args=(i,)) for i in range(60)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(granted) == 20 and s.status(parent)["calls"] == 20


# ------------------------------------------------------------ review (M-7)


def test_review_ended_children_do_not_accumulate_in_their_parent():
    s = store()
    parent = ok(make(s, holder="a", max_depth=2))
    for _ in range(50):
        child = ok(make(s, issuer="a", holder="b", parent=parent))
        s.revoke(child.capability_id)
    assert len(s._caps[parent.capability_id].children) == 0
