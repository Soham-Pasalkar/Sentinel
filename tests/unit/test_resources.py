"""M-6 resource governor: limits, atomic reservations, rates, expiry."""

from __future__ import annotations

import threading

import pytest

from sentinel.exceptions import ConfigurationError
from sentinel.resources import (
    BUDGET_EXCEEDED,
    RATE_LIMIT_EXCEEDED,
    Limits,
    Refusal,
    Reservation,
    ResourceGovernor,
)

K = ("agent", "s1")


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


def gov(clock=None, **limits):
    return ResourceGovernor(Limits(**limits), clock=clock or Clock())


@pytest.mark.parametrize(
    "kwargs",
    [
        {"session_calls": 0},
        {"session_calls": -1},
        {"session_calls": 1.5},
        {"agent_concurrent": True},
        {"agent_window_seconds": 0},
        {"agent_window_seconds": float("inf")},
        {"ttl_seconds": float("nan")},
        {"session_rate": 1.0},  # burst missing
        {"session_burst": 5},  # rate missing
        {"agent_rate": -1.0, "agent_burst": 5},
        {"agent_rate": 1.0, "agent_burst": 0},
        {"session_external_calls": 11, "session_calls": 10},
    ],
)
def test_invalid_or_inconsistent_limits_are_refused(kwargs):
    with pytest.raises(ConfigurationError):
        Limits(**kwargs)


def test_the_governor_needs_real_limits():
    with pytest.raises(ConfigurationError):
        ResourceGovernor({"session_calls": 5})  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("limits", "external", "expected"),
    [
        ({"session_calls": 2}, False, (BUDGET_EXCEEDED, "calls", "session")),
        (
            {"session_external_calls": 2, "session_calls": 5},
            True,
            (BUDGET_EXCEEDED, "external_calls", "session"),
        ),
        ({"agent_calls": 2}, False, (BUDGET_EXCEEDED, "calls", "agent")),
    ],
)
def test_budgets_refuse_the_call_after_the_limit(limits, external, expected):
    g = gov(**limits)
    for _ in range(2):
        r = g.reserve(K, external=external)
        assert isinstance(r, Reservation)
        r.release(may_have_run=True)
    refused = g.reserve(K, external=external)
    assert isinstance(refused, Refusal)
    assert (refused.reason, refused.dimension, refused.scope) == expected


def test_internal_calls_do_not_spend_the_external_budget():
    g = gov(session_external_calls=1, session_calls=5)
    assert isinstance(g.reserve(K, external=True), Reservation)
    assert isinstance(g.reserve(K, external=False), Reservation)
    assert isinstance(g.reserve(K, external=True), Refusal)


def test_group_limits():
    g = gov()
    assert isinstance(
        g.reserve(K, external=False, group="mail", group_limit=1), Reservation
    )
    refused = g.reserve(K, external=False, group="mail", group_limit=1)
    assert isinstance(refused, Refusal) and refused.dimension == "group_calls"


def test_concurrency_is_released_only_when_the_run_ends():
    g = gov(session_concurrent=1, agent_concurrent=1)
    first = g.reserve(K, external=False)
    assert isinstance(first, Reservation)
    second = g.reserve(K, external=False)
    assert isinstance(second, Refusal) and second.reason == RATE_LIMIT_EXCEEDED
    first.release(may_have_run=True)
    assert isinstance(g.reserve(K, external=False), Reservation)


def test_refunds_only_when_the_call_never_started():
    g = gov(session_calls=1)
    r = g.reserve(K, external=False)
    r.release(may_have_run=False)
    assert g.usage(K)["session_calls"] == 0
    r = g.reserve(K, external=False)
    r.release(may_have_run=True)
    assert g.usage(K)["session_calls"] == 1
    assert isinstance(g.reserve(K, external=False), Refusal)


def test_release_is_idempotent():
    g = gov()
    r = g.reserve(K, external=True)
    r.release(may_have_run=False)
    r.release(may_have_run=False)
    r.release(may_have_run=True)
    assert g.usage(K) == {
        "session_calls": 0,
        "session_external_calls": 0,
        "session_in_flight": 0,
        "agent_window_calls": 0,
        "agent_in_flight": 0,
    }


def test_a_release_while_the_lock_is_held_is_deferred_not_lost():
    g = gov()
    r = g.reserve(K, external=False)
    with g._lock:
        r.release(may_have_run=True)  # e.g. a finalizer on a busy thread
        assert g._sessions[K].in_flight == 1
    assert g.usage(K)["session_in_flight"] == 0


@pytest.mark.parametrize("threads", [64, 200])
def test_concurrent_reservations_never_exceed_a_budget(threads):
    g = gov(session_calls=50, session_concurrent=32, agent_concurrent=128)
    barrier = threading.Barrier(threads)
    granted = []
    lock = threading.Lock()

    def go():
        barrier.wait()
        r = g.reserve(K, external=False)
        if isinstance(r, Reservation):
            with lock:
                granted.append(r)
            r.release(may_have_run=True)

    ts = [threading.Thread(target=go) for _ in range(threads)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    assert len(granted) == 50 and g.usage(K)["session_calls"] == 50


def test_rate_limits_refill_and_cannot_be_raced():
    clock = Clock()
    g = gov(clock, session_rate=2.0, session_burst=3, agent_rate=100.0, agent_burst=100)
    results = [g.reserve(K, external=False) for _ in range(5)]
    assert [isinstance(r, Reservation) for r in results] == [True] * 3 + [False] * 2
    assert results[3].dimension == "rate" and results[3].reason == RATE_LIMIT_EXCEEDED
    for r in results[:3]:
        r.release(may_have_run=True)
    clock.now += 1.0  # two more tokens
    assert (
        sum(isinstance(g.reserve(K, external=False), Reservation) for _ in range(3))
        == 2
    )


def test_a_clock_going_backwards_grants_nothing():
    clock = Clock()
    g = gov(clock, agent_rate=1.0, agent_burst=1)
    assert isinstance(g.reserve(K, external=False), Reservation)
    clock.now -= 10_000
    assert isinstance(g.reserve(K, external=False), Refusal)


def test_the_agent_window_resets_after_its_length():
    clock = Clock()
    g = gov(clock, agent_calls=1, agent_window_seconds=60)
    g.reserve(K, external=False).release(may_have_run=True)
    assert isinstance(g.reserve(("agent", "s2"), external=False), Refusal)
    clock.now += 61
    assert isinstance(g.reserve(("agent", "s3"), external=False), Reservation)


def test_idle_sessions_are_forgotten_but_never_while_in_flight():
    clock = Clock()
    g = gov(clock, ttl_seconds=10, session_calls=1)
    busy = g.reserve(K, external=False)
    clock.now += 100
    g.reserve(("agent", "other"), external=False)  # triggers a purge
    assert g.usage(K)["session_in_flight"] == 1  # still tracked
    busy.release(may_have_run=True)
    clock.now += 100
    g.reserve(("agent", "other2"), external=False)
    assert g.usage(K)["session_calls"] == 0  # forgotten after idling


def test_session_table_bounds_fail_closed():
    g = gov(max_sessions=2, per_agent=2)
    assert isinstance(g.reserve(("a", "1"), external=False), Reservation)
    assert isinstance(g.reserve(("a", "2"), external=False), Reservation)
    refused = g.reserve(("a", "3"), external=False)
    assert isinstance(refused, Refusal) and refused.dimension == "sessions"
    g2 = gov(max_sessions=10, per_agent=1)
    g2.reserve(("noisy", "1"), external=False)
    assert isinstance(g2.reserve(("noisy", "2"), external=False), Refusal)
    assert isinstance(g2.reserve(("quiet", "1"), external=False), Reservation)


def test_ending_a_session_never_frees_in_flight_capacity():
    g = gov(session_calls=1)
    r = g.reserve(K, external=False)
    assert g.end_session(K) is False
    r.release(may_have_run=True)
    assert g.end_session(K) is True
    assert isinstance(g.reserve(K, external=False), Reservation)


def test_refusal_detail_holds_only_fixed_metadata():
    g = gov(session_calls=1)
    g.reserve(K, external=False)
    refused = g.reserve(K, external=False)
    assert refused.detail() == {"dimension": "calls", "scope": "session", "limit": 1}


# ------------------------------------------------------------ review (M-6)


def test_review_a_released_session_does_not_shield_stale_ones_from_purge():
    clock = Clock()
    g = gov(clock, ttl_seconds=10, max_sessions=3, per_agent=3)
    old = g.reserve(("a", "old"), external=False)
    g.reserve(("a", "s2"), external=False).release(may_have_run=True)
    g.reserve(("a", "s3"), external=False).release(may_have_run=True)
    clock.now += 20  # s2 and s3 are stale; "old" is still running
    old.release(may_have_run=True)  # refreshes "old", which is first in order
    assert isinstance(g.reserve(("a", "new"), external=False), Reservation)


def test_session_and_agent_concurrency_are_separate_limits():
    g = gov(session_concurrent=1, agent_concurrent=10)
    held = g.reserve(K, external=False)
    refused = g.reserve(K, external=False)
    assert refused.dimension == "concurrent" and refused.scope == "session"
    assert isinstance(g.reserve(("agent", "s2"), external=False), Reservation)
    held.release(may_have_run=True)
    g2 = gov(session_concurrent=10, agent_concurrent=1)
    g2.reserve(("agent", "x"), external=False)
    refused = g2.reserve(("agent", "y"), external=False)
    assert refused.dimension == "concurrent" and refused.scope == "agent"


def test_the_session_rate_limit_applies_per_session():
    clock = Clock()
    g = gov(clock, session_rate=1.0, session_burst=1)
    assert isinstance(g.reserve(K, external=False), Reservation)
    refused = g.reserve(K, external=False)
    assert refused.dimension == "rate" and refused.scope == "session"
    assert isinstance(g.reserve(("agent", "s2"), external=False), Reservation)
