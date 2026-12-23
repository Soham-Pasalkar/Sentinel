"""M-4 session store, effect resolution and the information-flow policy row."""

from __future__ import annotations

import threading
from datetime import UTC, datetime

import pytest
from pydantic import BaseModel, ConfigDict

from sentinel.action import AuthorizedAction
from sentinel.exceptions import RegistrationError
from sentinel.flow import FlowInput, SessionStore, _Entry, resolve_effect
from sentinel.models import (
    ALLOWED,
    DESTRUCTIVE_TOOL,
    SENSITIVE_CONTEXT,
    SESSION_CONTEXT_INVALID,
    UNAUTHORIZED_AGENT,
    UNTRUSTED_CONTEXT,
    CapabilityEnvelope,
    Decision,
    SecurityContext,
    SecurityRequest,
    ToolGrant,
    ToolSpec,
)
from sentinel.policy import PolicyEngine, SecurityPolicy
from sentinel.registry import ToolRegistry

K = ("agent", "s1")
U, S, N = frozenset({"untrusted"}), frozenset({"sensitive"}), frozenset({"unknown"})


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


# ------------------------------------------------------------ store


def test_a_missing_session_is_clean_and_uses_no_state():
    store = SessionStore()
    assert store.labels(K) == (frozenset(), True)
    assert store.add(K, frozenset()) and len(store) == 0


def test_labels_accumulate_and_never_shrink_within_a_session():
    store = SessionStore()
    assert store.add(K, U) and store.add(K, S) and store.add(K, U)
    assert store.labels(K) == (U | S, True)


def test_sessions_and_agents_are_isolated():
    store = SessionStore()
    store.add(K, S)
    assert store.labels(("agent", "s2")) == (frozenset(), True)
    assert store.labels(("other", "s1")) == (frozenset(), True)
    assert store.end(("other", "s1")) is False and store.labels(K)[0] == S


def test_end_forgets_only_that_session():
    store = SessionStore()
    store.add(K, S)
    store.add(("agent", "s2"), U)
    assert store.end(K) is True and store.end(K) is False
    assert store.labels(K) == (frozenset(), True)
    assert store.labels(("agent", "s2"))[0] == U


def test_idle_sessions_expire_and_activity_extends_them():
    clock = Clock()
    store = SessionStore(ttl_seconds=10, clock=clock)
    store.add(K, S)
    clock.now += 9
    assert store.labels(K)[0] == S  # refreshed
    clock.now += 9
    assert store.labels(K)[0] == S
    clock.now += 11
    assert store.labels(K) == (frozenset(), True)
    assert len(store) == 0


def test_capacity_fails_closed_and_expired_entries_free_it():
    clock = Clock()
    store = SessionStore(capacity=2, ttl_seconds=10, clock=clock)
    assert store.add(("a", "1"), S) and store.add(("b", "1"), S)
    assert store.add(("c", "1"), S) is False
    assert store.add(("a", "1"), U)  # an existing session can still grow
    clock.now += 11
    assert store.add(("c", "1"), S) and len(store) == 1


def test_one_agent_cannot_exhaust_the_store():
    store = SessionStore(capacity=100, per_agent=3)
    assert all(store.add(("noisy", str(i)), S) for i in range(3))
    assert store.add(("noisy", "4"), S) is False
    assert store.add(("quiet", "1"), S)


def test_corrupted_state_fails_closed_and_is_never_overwritten():
    store = SessionStore()
    store.add(K, S)
    store._entries[K] = _Entry(frozenset({"trusted-by-attacker"}), 1e18)
    labels, valid = store.labels(K)
    assert not valid and labels >= {"sensitive", "untrusted"}
    assert store.add(K, U) is False
    store._entries[K] = "garbage"
    assert store.labels(K)[1] is False and store.add(K, U) is False
    assert store.end(K) and store.labels(K) == (frozenset(), True)


def test_unknown_labels_are_refused():
    with pytest.raises(ValueError):
        SessionStore().add(K, frozenset({"trusted"}))


def test_concurrent_additions_never_lose_a_label():
    store = SessionStore()
    labels = [U, S, N] * 20
    threads = [threading.Thread(target=store.add, args=(K, x)) for x in labels]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert store.labels(K)[0] == U | S | N


def test_concurrent_new_sessions_respect_the_capacity():
    store = SessionStore(capacity=50, per_agent=50)
    results = []
    lock = threading.Lock()

    def work(i):
        ok = store.add(("a", str(i)), S)
        with lock:
            results.append(ok)

    threads = [threading.Thread(target=work, args=(i,)) for i in range(200)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert results.count(True) == 50 == len(store)


# ------------------------------------------------------------ effects


@pytest.mark.parametrize(
    ("declared", "expected"),
    [
        (None, "unknown"),
        ("external", "external"),
        ("internal", "internal"),
        ("none", "none"),
        ("EXTERNAL", "external"),
        (lambda a: "internal", "internal"),
        (lambda a: "nonsense", "external"),
        (lambda a: None, "external"),
        (lambda a: 1 / 0, "external"),
        (lambda a: type("S", (str,), {})("none"), "external"),
    ],
)
def test_effect_resolution_fails_safe(declared, expected):
    assert resolve_effect(declared, lambda: {"to": "x"}) == expected


# ------------------------------------------------------------ policy row


class Args(BaseModel):
    model_config = ConfigDict(extra="forbid")
    to: str


def decide(flow, *, destructive=False, authorized=True):
    spec = ToolSpec(name="send", arg_schema=Args, destructive=destructive)
    action = AuthorizedAction(
        request_id="r", agent_id="a", tool="send", arguments={"to": "x"}
    )
    request = SecurityRequest(
        request_id="r",
        received_at=datetime(2026, 1, 1, tzinfo=UTC),
        agent_id="a",
        session_id="s",
        tool="send",
        arguments={"to": "x"},
    )
    context = SecurityContext(
        agent_id="a",
        authorized=authorized,
        envelope=CapabilityEnvelope(agent_id="a", grants=(ToolGrant(tool="send"),))
        if authorized
        else None,
    )
    d = PolicyEngine(SecurityPolicy(version="v")).evaluate(
        request, context, (), spec, action=action, flow=flow
    )
    return d.decision, d.reason


def flow(effect, labels=frozenset(), valid=True, mode="enforce"):
    return FlowInput(effect=effect, labels=labels, valid=valid, mode=mode)


@pytest.mark.parametrize(
    ("f", "expected"),
    [
        (None, (Decision.ALLOW, ALLOWED)),
        (flow("external"), (Decision.ALLOW, ALLOWED)),
        (flow("external", S), (Decision.REQUIRE_APPROVAL, SENSITIVE_CONTEXT)),
        (flow("external", U), (Decision.REQUIRE_APPROVAL, UNTRUSTED_CONTEXT)),
        (flow("external", U | S), (Decision.REQUIRE_APPROVAL, SENSITIVE_CONTEXT)),
        (flow("unknown", U), (Decision.REQUIRE_APPROVAL, UNTRUSTED_CONTEXT)),
        (flow("internal", U | S), (Decision.ALLOW, ALLOWED)),
        (flow("none", U | S), (Decision.ALLOW, ALLOWED)),
        (flow("external", N), (Decision.ALLOW, ALLOWED)),
        (
            flow("external", N, mode="strict"),
            (Decision.REQUIRE_APPROVAL, UNTRUSTED_CONTEXT),
        ),
        (
            flow("external", U | S, valid=False),
            (Decision.REQUIRE_APPROVAL, SESSION_CONTEXT_INVALID),
        ),
        (flow("none", U | S, valid=False), (Decision.ALLOW, ALLOWED)),
    ],
)
def test_information_flow_row(f, expected):
    assert decide(f) == expected


def test_earlier_rows_still_win_and_destructive_keeps_its_row():
    assert decide(flow("external", S), authorized=False) == (
        Decision.DENY,
        UNAUTHORIZED_AGENT,
    )
    assert decide(flow("none", S), destructive=True) == (
        Decision.REQUIRE_APPROVAL,
        DESTRUCTIVE_TOOL,
    )


def test_flow_input_must_be_the_real_type():
    with pytest.raises(TypeError):
        decide({"effect": "none", "labels": frozenset(), "valid": True})


# ------------------------------------------------------------ registration


@pytest.mark.parametrize(
    "kwargs",
    [
        {"effect": "per_call"},
        {"effect": "egress"},
        {"effect": 3},
        {"output_trust": "maybe"},
        {"sensitive_output": "yes"},
    ],
)
def test_invalid_declarations_are_refused(kwargs):
    with pytest.raises(RegistrationError):
        ToolRegistry().register(
            "t", arg_schema=Args, destructive=False, sync_fn=lambda to: to, **kwargs
        )


def test_a_classifier_is_kept_beside_the_spec():
    registry = ToolRegistry()

    def classify(arguments):
        return "internal"

    spec = registry.register(
        "t", arg_schema=Args, destructive=False, sync_fn=lambda to: to, effect=classify
    )
    assert spec.effect == "per_call" and registry.lookup("t").effect_fn is classify


# ------------------------------------------------------------ review (M-4)


def test_review_one_corrupted_entry_does_not_break_other_sessions():
    clock = Clock()
    store = SessionStore(capacity=10, ttl_seconds=5, clock=clock)
    store._entries[("ghost", "x")] = "garbage"  # inconsistent: no agent count
    clock.now += 10
    assert store.add(("a", "1"), S) is True
    assert store.labels(("a", "1")) == (S, True)
    assert store.labels(("ghost", "x"))[1] is False
    assert store.end(("ghost", "x")) is True


# ------------------------------------------------------------ approval row (M-5)


def decide_with_approval(f, approval, **kw):
    from sentinel.approval import ApprovalInput

    spec = ToolSpec(
        name="send", arg_schema=Args, destructive=kw.get("destructive", False)
    )
    action = AuthorizedAction(
        request_id="r", agent_id="a", tool="send", arguments={"to": "x"}
    )
    request = SecurityRequest(
        request_id="r",
        received_at=datetime(2026, 1, 1, tzinfo=UTC),
        agent_id="a",
        session_id="s",
        tool="send",
        arguments={"to": "x"},
    )
    authorized = kw.get("authorized", True)
    context = SecurityContext(
        agent_id="a",
        authorized=authorized,
        envelope=CapabilityEnvelope(agent_id="a", grants=(ToolGrant(tool="send"),))
        if authorized
        else None,
    )
    d = PolicyEngine(SecurityPolicy(version="v")).evaluate(
        request,
        context,
        (),
        spec,
        action=action,
        flow=f,
        approval=None if approval is None else ApprovalInput(reason=approval),
    )
    return d.decision, d.reason


def test_an_approval_for_the_same_reason_allows():
    from sentinel.models import APPROVED

    assert decide_with_approval(flow("external", S), SENSITIVE_CONTEXT) == (
        Decision.ALLOW,
        APPROVED,
    )


def test_an_approval_for_another_reason_is_not_sufficient():
    assert decide_with_approval(flow("external", S), DESTRUCTIVE_TOOL) == (
        Decision.REQUIRE_APPROVAL,
        SENSITIVE_CONTEXT,
    )


def test_an_approval_never_turns_a_deny_or_changes_an_allow():
    assert decide_with_approval(
        flow("external", S), SENSITIVE_CONTEXT, authorized=False
    ) == (
        Decision.DENY,
        UNAUTHORIZED_AGENT,
    )
    # Even an approval carrying the deny's own reason never turns it into ALLOW.
    assert decide_with_approval(
        flow("external", S), UNAUTHORIZED_AGENT, authorized=False
    ) == (
        Decision.DENY,
        UNAUTHORIZED_AGENT,
    )
    assert decide_with_approval(flow("none"), ALLOWED) == (Decision.ALLOW, ALLOWED)
    with pytest.raises(TypeError):
        PolicyEngine(SecurityPolicy(version="v")).evaluate(
            None,
            None,
            (),
            None,
            action=None,
            approval="yes",  # type: ignore[arg-type]
        )
