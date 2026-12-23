"""M-5 approval store: lifecycle transitions, signatures, bounds, client API."""

from __future__ import annotations

import time
from datetime import UTC, datetime

import pytest
from pydantic import SecretStr

from sentinel import (
    ApprovalError,
    ApprovalRequest,
    Approver,
    ConfigurationError,
    SentinelClient,
    SentinelConfig,
    SentinelError,
    sign_approval,
)
from sentinel.approval import _TRANSITIONS, APPROVAL_STATES, ApprovalStore, _Ticket
from sentinel.policy import SecurityPolicy

KEY = SecretStr("s" * 40)


class Clock:
    def __init__(self):
        self.now = time.time()

    def __call__(self):
        return self.now


def make(binding="b" * 64, agent="a", session="s"):
    def build(tid, created, expires):
        return ApprovalRequest(
            ticket_id=tid,
            binding=binding,
            agent_id=agent,
            session_id=session,
            tool="delete",
            effect="none",
            destructive=True,
            reason="DESTRUCTIVE_TOOL",
            labels=(),
            arguments={"key": "db"},
            created_at=created,
            expires_at=expires,
        )

    return build


def opened(store, binding="b" * 64, session="s"):
    ticket, created, _ = store.open(
        binding=binding,
        make=make(binding, session=session),
        arguments={"key": "db"},
        tool_call_id="c1",
        auth_token=None,
        origin_request_id="r1",
        key=("a", session),
    )
    return ticket, created


def store_with_approver(**kw):
    store = ApprovalStore(**kw)
    store.register_approver("alice", KEY)
    return store


def not_agent(_):
    return False


def test_every_transition_outside_the_table_is_refused():
    states = set(APPROVAL_STATES)
    for start in states:
        for target in states:
            store = ApprovalStore()
            ticket, _ = opened(store)
            ticket.state = start
            allowed = target in _TRANSITIONS.get(start, ())
            if allowed:
                store._move(ticket, target)
                assert ticket.state == target
            else:
                with pytest.raises(ApprovalError, match="invalid_transition"):
                    store._move(ticket, target)


def test_terminal_tickets_leave_every_index():
    store = ApprovalStore()
    ticket, _ = opened(store)
    store.end(ticket, "revoked")
    tid = ticket.request.ticket_id
    assert len(store) == 0 and store.state(tid) == "revoked"
    assert store._by_binding == {} and store._by_session == {}
    again, created = opened(store)
    assert created and again.request.ticket_id != tid


def test_identical_bindings_share_a_ticket_and_ids_are_unguessable():
    store = ApprovalStore()
    first, created = opened(store)
    second, created_again = opened(store)
    assert created and not created_again and first is second
    other, _ = opened(store, binding="c" * 64)
    ids = {first.request.ticket_id, other.request.ticket_id}
    assert len(ids) == 2 and all(len(t) > 20 and t.startswith("apr_") for t in ids)


def test_decide_consume_and_expiry():
    clock = Clock()
    store = store_with_approver(ttl_seconds=10, clock=clock)
    ticket, _ = opened(store)
    response = Approver("alice", KEY).approve(ticket.request)
    assert store.verify(response, not_agent) is ticket
    assert store.decide(ticket, "approve", "alice") == "approved"
    with pytest.raises(ApprovalError, match="not_pending"):
        store.decide(ticket, "reject", "alice")
    assert not store.consume(ticket, "x" * 64)  # another binding
    assert store.consume(ticket, "b" * 64)
    assert not store.consume(ticket, "b" * 64)
    late, _ = opened(store, binding="d" * 64)
    store.decide(late, "approve", "alice")
    clock.now += 11
    assert not store.consume(late, "d" * 64)
    _, expired = store.live()
    assert [t.request.ticket_id for t in expired] == [late.request.ticket_id]


def test_signatures_cover_every_field():
    store = store_with_approver()
    ticket, _ = opened(store)
    good = sign_approval(ticket.request, "approve", approver_id="alice", secret=KEY)
    assert store.verify(good, not_agent) is ticket
    assert good.signature not in repr(good)  # not printed
    with pytest.raises(ValueError):
        sign_approval(ticket.request, "maybe", approver_id="alice", secret=KEY)


def test_bounds_and_registration_rules():
    store = ApprovalStore(capacity=3, per_session=2)
    assert opened(store, "1" * 64)[0] and opened(store, "2" * 64)[0]
    assert opened(store, "3" * 64)[0] is None  # per session
    assert opened(store, "4" * 64, session="t")[0]
    assert opened(store, "5" * 64, session="u")[0] is None  # total
    for bad in (
        ("", KEY),
        ("x" * 129, KEY),
        ("ok", SecretStr("short")),
        ("ok", "s" * 40),
    ):
        with pytest.raises(ValueError):
            store.register_approver(*bad)
    store.register_approver("ok", KEY)
    with pytest.raises(ValueError):
        store.register_approver("ok", KEY)


def test_terminal_history_is_bounded(monkeypatch):
    from sentinel import approval

    monkeypatch.setattr(approval, "_MAX_TERMINAL", 3)
    store = ApprovalStore()
    for i in range(6):
        ticket, _ = opened(store, binding=str(i) * 64)
        store.end(ticket, "revoked")
    assert len(store._terminal) == 3


def test_summary_is_specific_and_says_once():
    request = make()(
        "apr_x",
        datetime(2026, 1, 1, tzinfo=UTC),
        datetime(2026, 1, 1, 0, 10, tzinfo=UTC),
    )
    text = request.summary
    assert "'delete' once" in text and "destructive" in text
    assert "this one call only" in text and "2026-01-01T00:10:00" in text


def test_client_refuses_agents_as_approvers_and_exposes_the_errors(tmp_path):
    assert issubclass(ApprovalError, SentinelError)
    with SentinelClient(
        SecurityPolicy(version="v"),
        SentinelConfig(audit_db_path=str(tmp_path / "a.db")),
    ) as client:
        client.register_agent("bot", credential=SecretStr("t"))
        with pytest.raises(ConfigurationError):
            client.register_approver("bot", secret=KEY)
        with pytest.raises(ConfigurationError):
            client.register_approver("alice", secret=SecretStr("short"))
        client.register_approver("alice", secret=KEY)
        with pytest.raises(ApprovalError):
            client.redeem_approval("apr_none")
        assert client.approval_state("apr_none") is None
        assert client.revoke_approval("apr_none") is False
        assert client.pending_approvals() == ()
        with pytest.raises(ConfigurationError):
            client.set_approval_handler("not callable")  # type: ignore[arg-type]


def test_a_ticket_keeps_arguments_out_of_its_repr():
    store = ApprovalStore()
    ticket, _ = opened(store)
    ticket.arguments = {"key": "cnry-ticket-arg"}
    assert isinstance(ticket, _Ticket) and "cnry-ticket-arg" not in repr(ticket)
    assert "c1" not in repr(ticket)
