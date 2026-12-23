"""M-10 stages 3-5 and 7: erasure, export, the CLI, and their interactions.

Everything runs against real files. Canaries in arguments, credentials and
tool output must never appear in an export or in CLI output.
"""

from __future__ import annotations

import io
import json
import os
import sqlite3
import threading

import pytest
from pydantic import BaseModel, ConfigDict, SecretStr

from sentinel import Approver, SentinelClient, SentinelConfig
from sentinel.chain import open_read_only, read_checkpoints, verify_chain
from sentinel.cli import main as cli
from sentinel.erasure import ERASED, SubjectKeyring
from sentinel.export import (
    EXPORT_SCHEMA,
    ExportPump,
    JsonLinesExporter,
    SiemExporter,
    export_record,
)
from sentinel.models import Decision, ToolGrant
from sentinel.policy import SecurityPolicy
from sentinel.store import AuditRow

TOKEN = "cnry-credential-tok"  # noqa: S105 - a canary credential
ARG = "cnry-argument-value"
OUT = "cnry-tool-output"
KEY = "e" * 40
APPROVER = SecretStr("a" * 40)


class Args(BaseModel):
    model_config = ConfigDict(extra="forbid")
    q: str


def make(tmp_path, **extra):
    (tmp_path / "anchors").mkdir(exist_ok=True)
    config = dict(
        audit_db_path=str(tmp_path / "audit.db"),
        audit_chain=True,
        audit_checkpoint_path=str(tmp_path / "anchors" / "cp.jsonl"),
        audit_checkpoint_key=SecretStr(KEY),
        audit_checkpoint_every=10,
    )
    config.update(extra)
    c = SentinelClient(
        SecurityPolicy(
            version="m10",
            rules=[{"id": "no-pay", "effect": "deny", "tools": ["pay"]}],
        ),
        SentinelConfig(**config),
    )
    c.register_tool(
        "t",
        arg_schema=Args,
        destructive=False,
        sync_fn=lambda q: OUT,
        effect="none",
        output_trust="trusted",
    )
    c.register_tool("pay", arg_schema=Args, destructive=True, sync_fn=lambda q: OUT)
    c.register_tool("drop", arg_schema=Args, destructive=True, sync_fn=lambda q: OUT)
    for agent in ("alice", "bob", "child"):
        grants = (
            []
            if agent == "child"
            else [ToolGrant(tool=n) for n in ("t", "pay", "drop")]
        )
        c.register_agent(agent, credential=SecretStr(TOKEN), grants=grants)
    return c


def call(c, agent="alice", tool="t", n=0, session="s", **kw):
    return c.evaluate_request(
        {
            "agent_id": agent,
            "session_id": session,
            "tool": tool,
            "arguments": {"q": f"{ARG}-{n}"},
            "auth_token": TOKEN,
            "tool_call_id": f"{agent}-{tool}-{n}",
        },
        **kw,
    )


def store(c):
    return c._pipeline.audit.store


def no_canaries(text):
    return all(x not in text for x in (TOKEN, ARG, OUT))


class Collect:
    def __init__(self, fail=0):
        self.batches = []
        self.fail = fail

    def export(self, records):
        if self.fail:
            self.fail -= 1
            raise ConnectionError("collector down")
        self.batches.append([dict(r) for r in records])

    @property
    def records(self):
        return [r for b in self.batches for r in b]


# ------------------------------------------------------------- erasure


def test_pseudonyms_are_stable_keyed_and_erasable(tmp_path):
    ring = SubjectKeyring(tmp_path / "keys.db")
    p1 = ring.pseudonym("alice", "alice", label="agent")
    assert p1.startswith("ps1:") and p1 == ring.pseudonym(
        "alice", "alice", label="agent"
    )
    assert p1 != ring.pseudonym("bob", "alice", label="agent")
    assert p1 != ring.pseudonym("alice", "alice", label="session")
    key = (
        sqlite3.connect(tmp_path / "keys.db")
        .execute("SELECT key FROM subject_keys WHERE subject='alice'")
        .fetchone()[0]
    )
    assert ring.erase("alice") is True and ring.erased("alice")
    assert ring.pseudonym("alice", "alice", label="agent") == ERASED  # never re-keyed
    ring.close()
    raw = b"".join(
        (tmp_path / name).read_bytes()
        for name in os.listdir(tmp_path)
        if name.startswith("keys.db")
    )
    assert bytes(key) not in raw  # the key is gone from the file, journal included
    assert b"alice" not in raw  # the tombstone does not name the subject
    reopened = SubjectKeyring(tmp_path / "keys.db")
    assert reopened.erased("alice") and reopened.erase("alice") is False
    reopened.close()


def test_rotation_unlinks_old_pseudonyms_and_needs_a_live_key(tmp_path):
    ring = SubjectKeyring(tmp_path / "keys.db")
    before = ring.pseudonym("bob", "s1")
    ring.rotate("bob")
    assert ring.pseudonym("bob", "s1") != before
    ring.erase("bob")
    with pytest.raises(KeyError):
        ring.rotate("bob")
    for bad in ("", "x" * 257, None):
        with pytest.raises(ValueError):
            ring.pseudonym(bad, "v")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        SubjectKeyring(tmp_path / "missing" / "keys.db")
    ring.close()


# ------------------------------------------------------------- export


def test_exports_hold_only_persisted_fields_and_never_canaries(tmp_path):
    c = make(tmp_path)
    for i in range(3):
        assert call(c, n=i).decision is Decision.ALLOW
    assert call(c, tool="pay").reason == "POLICY_RULE"
    out = tmp_path / "export.jsonl"
    pump = ExportPump(store(c), JsonLinesExporter(out), batch_size=7)
    while pump.run_once():
        pass
    lines = out.read_text().splitlines()
    assert len(lines) == len(store(c).read())
    records = [json.loads(line) for line in lines]
    assert {r["schema"] for r in records} == {EXPORT_SCHEMA}
    assert set(records[0]) == {*AuditRow.__dataclass_fields__, "schema"}
    assert no_canaries(out.read_text())
    c.close()


def test_pseudonymised_export_and_erasure_during_export(tmp_path):
    c = make(tmp_path)
    ring = SubjectKeyring(tmp_path / "keys.db")
    call(c, "alice", n=1)
    call(c, "bob", n=1)
    sink = Collect()
    pump = ExportPump(store(c), sink, batch_size=500, keyring=ring)
    pump.run_once()
    first = sink.records
    assert all(r["agent_id"] is None or r["agent_id"].startswith("ps1:") for r in first)
    assert all(
        r["session_id"] is None or r["session_id"].startswith("ps1:") for r in first
    )
    assert any(r["session_id"] for r in first)
    text = json.dumps(first)
    assert "alice" not in text and '"bob"' not in text and no_canaries(text)
    alice = {r["agent_id"] for r in first if r["agent_id"]} - {
        ring.pseudonym("bob", "bob", label="agent")
    }
    assert len(alice) == 1  # one stable pseudonym per subject
    ring.erase("alice")  # erasure between two export batches
    call(c, "alice", n=2)
    call(c, "bob", n=2)
    pump.run_once()
    later = sink.records[len(first) :]
    assert {r["agent_id"] for r in later if r["agent_id"]} == {
        ERASED,
        ring.pseudonym("bob", "bob", label="agent"),
    }
    # The earlier pseudonym can no longer be recomputed from the keyring.
    assert ring.pseudonym("alice", "alice", label="agent") == ERASED
    # Erasure touched no audit row or chain link.
    c.close()
    conn = open_read_only(tmp_path / "audit.db")
    report = verify_chain(
        conn, read_checkpoints(tmp_path / "anchors" / "cp.jsonl"), {"k1": KEY.encode()}
    )
    conn.close()
    assert report.ok
    ring.close()


def test_an_exporter_outage_loses_nothing_and_never_blocks_enforcement(tmp_path):
    c = make(tmp_path)
    sink = Collect(fail=3)
    pump = ExportPump(
        store(c), sink, batch_size=4, poll_seconds=0.01, max_backoff_seconds=0.02
    )
    pump.start()
    for i in range(10):  # enforcement continues during the outage
        assert call(c, n=i).decision is Decision.ALLOW
    total = len(store(c).read())
    deadline = 0
    while len(sink.records) < total and deadline < 500:
        threading.Event().wait(0.01)
        deadline += 1
    assert pump.stop() is True
    assert [r["seq"] for r in sink.records] == list(range(1, total + 1))
    assert all(len(b) <= 4 for b in sink.batches)  # bounded batches
    status = pump.status()
    assert status["failures"] == 3 and status["delivered"] == total
    assert status["last_error"] is None and not status["behind"]
    c.close()


def test_restart_resumes_and_redelivers_at_least_once(tmp_path, monkeypatch):
    c = make(tmp_path)
    for i in range(4):
        call(c, n=i)
    cursor = tmp_path / "cursor"
    sink = Collect()
    pump = ExportPump(store(c), sink, cursor_path=cursor, batch_size=5)
    pump.run_once()  # batch 1 delivered, cursor saved
    real = pump._save_cursor

    def crash(*args):
        raise OSError("crash after the exporter accepted")

    monkeypatch.setattr(pump, "_save_cursor", crash)
    with pytest.raises(OSError):
        pump.run_once()  # batch 2 delivered, cursor not saved
    monkeypatch.setattr(pump, "_save_cursor", real)
    restarted = ExportPump(store(c), sink, cursor_path=cursor, batch_size=5)
    while restarted.run_once():
        pass
    ids = [r["event_id"] for r in sink.records]
    assert len(set(ids)) == len(store(c).read())  # nothing lost
    assert len(ids) == len(set(ids)) + 5  # batch 2 delivered twice: dedupe on id
    cursor.write_text("garbage")
    with pytest.raises(ValueError):
        ExportPump(store(c), sink, cursor_path=cursor)
    c.close()


def test_export_never_writes_the_store(tmp_path):
    c = make(tmp_path)
    call(c)
    c.close()
    reopened = make(tmp_path)  # opening appends nothing
    pump = ExportPump(store(reopened), Collect(), batch_size=2)
    while pump.run_once():
        pass
    assert len(store(reopened).read()) == 6
    reopened._pipeline.audit.store._conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    reopened.close()
    conn = open_read_only(tmp_path / "audit.db")
    assert conn.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0] == 6
    conn.close()


def test_siem_envelopes_and_bad_detail(tmp_path):
    sent = []
    SiemExporter(sent.append, source="prod").export([{"seq": 1, "event_id": "e"}])
    [envelope] = [json.loads(x) for x in sent[0].decode().splitlines()]
    assert envelope == {"source": "prod", "event": {"seq": 1, "event_id": "e"}}
    row = AuditRow(
        1,
        "e",
        "r",
        "DECISION",
        "t",
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        "not json ‮",
        1,
    )
    assert export_record(row)["detail"] is None
    stream = io.StringIO()
    JsonLinesExporter(stream).export([{"x": "‮\x00"}])
    assert "\\u202e" in stream.getvalue() and "\x00" not in stream.getvalue()
    with pytest.raises(ValueError):
        SiemExporter("nope")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        ExportPump(None, object())  # type: ignore[arg-type]


# ----------------------------------------------------------------- CLI


def run_cli(*argv, env=None, monkeypatch=None):
    if env is not None and monkeypatch is not None:
        monkeypatch.setenv("SENTINEL_CHECKPOINT_KEYS", json.dumps(env))
    out = io.StringIO()
    code = cli(list(argv), out=out)
    return code, [json.loads(x) for x in out.getvalue().splitlines()], out.getvalue()


def test_cli_verify_reports_and_never_writes(tmp_path, monkeypatch):
    c = make(tmp_path)
    for i in range(3):
        call(c, n=i)
    c.close()
    db = str(tmp_path / "audit.db")
    cps = str(tmp_path / "anchors" / "cp.jsonl")
    mtime = os.stat(db).st_mtime_ns
    code, [report], text = run_cli(
        "verify",
        "--db",
        db,
        "--checkpoints",
        cps,
        env={"k1": KEY},
        monkeypatch=monkeypatch,
    )
    assert code == 0 and report["ok"] and report["anchored"] and KEY not in text
    code, [bare], _ = run_cli("verify", "--db", db)
    assert code == 0 and "warning" in bare
    assert os.stat(db).st_mtime_ns == mtime  # read-only
    with sqlite3.connect(db) as conn:
        conn.execute("UPDATE audit_events SET reason = 'X' WHERE seq = 2")
    code, [bad], _ = run_cli("verify", "--db", db)
    assert code == 1 and bad["problem"] == "modified" and bad["at_seq"] == 2


def test_cli_reconstruct_is_bounded_filtered_and_safe(tmp_path):
    c = make(tmp_path)
    c.register_approver("ops", secret=APPROVER)
    for i in range(3):
        call(c, n=i)
    call(c, tool="pay")
    call(c, tool="drop")  # REQUIRE_APPROVAL
    [ticket] = c.pending_approvals()
    c.submit_approval(Approver("ops", APPROVER).approve(ticket))
    c.redeem_approval(ticket.ticket_id)
    c.close()
    db = str(tmp_path / "audit.db")
    code, lines, text = run_cli("reconstruct", "--db", db)
    assert code == 0 and no_canaries(text)
    requests = [x for x in lines if "request_id" in x]
    allowed = {
        "request_id",
        "decision",
        "reason",
        "execution",
        "basis",
        "completed",
        "output",
        "integrity",
    }
    assert requests and all(set(x) == allowed for x in requests)
    assert {x["reason"] for x in requests} >= {"ALLOWED", "POLICY_RULE"}
    assert lines[-1]["lifecycle"] >= 1  # the approval ticket's events
    _, limited, _ = run_cli("reconstruct", "--db", db, "--limit", "2")
    assert limited[-1]["requests"] == 2
    rid = requests[0]["request_id"]
    _, one, _ = run_cli("reconstruct", "--db", db, "--request-id", rid)
    assert [x["request_id"] for x in one if "request_id" in x] == [rid]
    _, none, _ = run_cli("reconstruct", "--db", db, "--since", "2999-01-01")
    assert none == [{"command": "reconstruct", "requests": 0, "lifecycle": 0}]
    # A window starting mid-request is reported, never misclassified.
    code, partial, _ = run_cli("reconstruct", "--db", db, "--after-seq", "2")
    assert code == 1 and partial[0]["integrity"] == "failed"


@pytest.mark.parametrize(
    "argv",
    [
        ["reconstruct", "--db", "x", "--limit", "0"],
        ["reconstruct", "--db", "x", "--limit", "100001"],
        ["reconstruct", "--db", "x", "--after-seq", "-1"],
        ["verify"],
        ["nope"],
    ],
)
def test_cli_rejects_bad_usage(argv, capsys):
    code, lines, _ = run_cli(*argv)
    assert code == 2


def test_cli_errors_never_echo_paths_or_keys(tmp_path, monkeypatch):
    secret_path = str(tmp_path / "cnry-path" / "audit.db")
    code, [err], text = run_cli("verify", "--db", secret_path)
    assert code == 2 and err == {"command": "verify", "error": "FileNotFoundError"}
    monkeypatch.setenv("SENTINEL_CHECKPOINT_KEYS", "not json cnry-key")
    c = make(tmp_path)
    c.close()
    code, [err], text = run_cli("verify", "--db", str(tmp_path / "audit.db"))
    assert code == 2 and "cnry" not in text


# --------------------------------------------- integrated compatibility


def test_chain_covers_approvals_delegation_definitions_and_policy(tmp_path):
    c = make(tmp_path)
    c.register_approver("ops", secret=APPROVER)
    call(c, n=0)
    call(c, tool="pay")  # M-9 deny rule
    call(c, tool="drop")  # M-5 approval
    [ticket] = c.pending_approvals()
    c.submit_approval(Approver("ops", APPROVER).approve(ticket))
    assert c.redeem_approval(ticket.ticket_id).decision is Decision.ALLOW
    token = c.delegate(
        "alice",
        child_agent_id="child",
        session_id="s",
        tools={"t"},
        issuer_auth_token=TOKEN,
    )
    assert call(c, "child", n=5, delegation=token).decision is Decision.ALLOW
    tool = c._pipeline.registry.lookup("t")
    tool.sync_fn.__defaults__ = ("x",)  # M-8 drift
    assert call(c, n=6).error_code == "TOOL_DEFINITION_CHANGED"
    c.close()
    code, [report], _ = run_cli(
        "verify",
        "--db",
        str(tmp_path / "audit.db"),
        "--checkpoints",
        str(tmp_path / "anchors" / "cp.jsonl"),
        env={"k1": KEY},
        monkeypatch=pytest.MonkeyPatch(),
    )
    assert code == 0 and report["ok"]
    code, lines, text = run_cli("reconstruct", "--db", str(tmp_path / "audit.db"))
    assert code == 0 and no_canaries(text)
    reasons = {x.get("reason") for x in lines}
    assert {"POLICY_RULE", "APPROVED", "TOOL_DEFINITION_CHANGED"} <= reasons


def test_a_session_without_an_agent_is_never_exported_in_clear(tmp_path):
    ring = SubjectKeyring(tmp_path / "keys.db")
    row = AuditRow(
        1,
        "e",
        "r",
        "REQUEST_RECEIVED",
        "t",
        None,
        "sess-cnry",
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        1,
    )
    assert export_record(row, ring)["session_id"] is None
    with pytest.raises(KeyError):
        ring.rotate("never-seen")  # no live key: nothing to rotate
    with pytest.raises(ValueError):
        ring.pseudonym("a", 5)  # type: ignore[arg-type]
    ring.close()


def test_pump_settings_and_lifecycle(tmp_path):
    c = make(tmp_path)
    with pytest.raises(ValueError):
        ExportPump(store(c), Collect(), batch_size=0)
    (tmp_path / "cursor").write_text("-3")
    with pytest.raises(ValueError):
        ExportPump(store(c), Collect(), cursor_path=tmp_path / "cursor")
    with pytest.raises(ValueError):
        JsonLinesExporter(tmp_path / "missing" / "out.jsonl")
    pump = ExportPump(store(c), Collect(), poll_seconds=0.01)
    assert pump.stop() is True  # never started
    pump = ExportPump(store(c), Collect(), poll_seconds=0.01)
    pump.start()
    pump.start()  # idempotent
    assert pump.stop() is True
    c.close()


def test_cli_keys_file_until_filter_and_bad_keys(tmp_path):
    c = make(tmp_path)
    call(c)
    c.close()
    db, cps = str(tmp_path / "audit.db"), str(tmp_path / "anchors" / "cp.jsonl")
    keys = tmp_path / "keys.json"
    keys.write_text(json.dumps({"k1": KEY}))
    code, [report], _ = run_cli(
        "verify", "--db", db, "--checkpoints", cps, "--keys-file", str(keys)
    )
    assert code == 0 and report["anchored"]
    keys.write_text(json.dumps(["not", "an", "object"]))
    code, [err], _ = run_cli(
        "verify", "--db", db, "--checkpoints", cps, "--keys-file", str(keys)
    )
    assert code == 2 and err["error"] == "ValueError"
    keys.write_text("x" * 70_000)
    assert run_cli("verify", "--db", db, "--keys-file", str(keys))[0] == 2
    _, lines, _ = run_cli("reconstruct", "--db", db, "--until", "1970-01-01")
    assert lines == [{"command": "reconstruct", "requests": 0, "lifecycle": 0}]


# ------------------------------------------- exporter reliability (Phase 2)


def test_a_prolonged_outage_alerts_once_and_recovers_completely(tmp_path):
    c = make(tmp_path)
    sink = Collect(fail=40)
    alerts = []
    pump = ExportPump(
        store(c),
        sink,
        batch_size=8,
        poll_seconds=0.001,
        max_backoff_seconds=0.002,
        alert_backlog=30,
        on_alert=alerts.append,
    )
    pump.start()
    for i in range(40):  # 240 events written during the outage
        assert call(c, n=i).decision is Decision.ALLOW
    total = store(c).last_seq()
    for _ in range(2000):
        if len(sink.records) >= total:
            break
        threading.Event().wait(0.005)
    assert pump.stop() is True
    assert [r["seq"] for r in sink.records] == list(range(1, total + 1))
    assert len(alerts) >= 1 and alerts[0]["backlog"] > 30
    assert alerts[0]["consecutive_failures"] >= 1 and alerts[0]["last_error"]
    status = pump.status()
    assert status["backlog"] == 0 and status["consecutive_failures"] == 0
    assert status["failures"] == 40 and status["last_success"]
    c.close()


def test_status_reports_backlog_and_the_oldest_pending_record(tmp_path):
    c = make(tmp_path)
    for i in range(3):
        call(c, n=i)
    pump = ExportPump(store(c), Collect(), batch_size=5)
    before = pump.status()
    assert before["backlog"] == 18 and before["oldest_pending_seq"] == 1
    assert before["oldest_pending_age_seconds"] is not None
    pump.run_once()
    after = pump.status()
    assert after["backlog"] == 13 and after["oldest_pending_seq"] == 6
    c.close()


def test_a_slow_consumer_never_slows_enforcement(tmp_path):
    import time

    c = make(tmp_path)

    class Slow:
        def export(self, records):
            time.sleep(0.2)

    pump = ExportPump(store(c), Slow(), batch_size=1, poll_seconds=0.001)
    pump.start()
    started = time.perf_counter()
    for i in range(20):
        assert call(c, n=i).decision is Decision.ALLOW
    elapsed = time.perf_counter() - started
    assert pump.stop(timeout=2) is True
    assert elapsed < 2.0  # 20 calls did not wait for 0.2 s exports
    assert pump.status()["backlog"] > 0  # the backlog absorbed it
    c.close()


def test_restart_with_pending_records_delivers_the_rest(tmp_path):
    c = make(tmp_path)
    for i in range(5):
        call(c, n=i)
    cursor = tmp_path / "cursor"
    sink = Collect()
    first = ExportPump(store(c), sink, cursor_path=cursor, batch_size=7)
    first.run_once()
    for i in range(5, 8):  # more records while "stopped"
        call(c, n=i)
    second = ExportPump(store(c), sink, cursor_path=cursor, batch_size=7)
    while second.run_once():
        pass
    seqs = [r["seq"] for r in sink.records]
    assert seqs == list(range(1, store(c).last_seq() + 1))
    c.close()


def test_a_restored_or_replaced_store_stops_export_loudly(tmp_path):
    c = make(tmp_path)
    for i in range(3):
        call(c, n=i)
    cursor = tmp_path / "cursor"
    sink = Collect()
    pump = ExportPump(store(c), sink, cursor_path=cursor, batch_size=100)
    pump.run_once()
    exported = len(sink.records)
    c.close()
    # The audit store is replaced by an older backup (here: a new, empty one).
    for name in os.listdir(tmp_path):
        if name.startswith("audit.db"):
            os.remove(tmp_path / name)
    for name in os.listdir(tmp_path / "anchors"):
        os.remove(tmp_path / "anchors" / name)
    restored = make(tmp_path)
    for i in range(5):  # seqs 1..30 are reused by new records
        call(restored, n=10 + i)
    alerts = []
    again = ExportPump(
        store(restored),
        sink,
        cursor_path=cursor,
        batch_size=100,
        on_alert=alerts.append,
    )
    from sentinel.export import CursorMismatchError

    with pytest.raises(CursorMismatchError):
        again.run_once()
    assert len(sink.records) == exported  # nothing skipped, nothing sent
    again._maybe_alert()
    assert alerts and alerts[0]["cursor_mismatch"] is True
    restored.close()


def test_storage_exhaustion_fails_enforcement_closed_and_export_adds_no_storage(
    tmp_path,
):
    from sentinel.exceptions import AuditUnavailableError

    c = make(tmp_path)
    call(c, n=0)
    sink = Collect(fail=10**6)  # the exporter is down for good
    pump = ExportPump(store(c), sink, batch_size=10)
    with pytest.raises(ConnectionError):
        pump.run_once()
    files = sorted(os.listdir(tmp_path))
    real = store(c).insert

    def disk_full(row):
        raise AuditUnavailableError("disk full")

    store(c).insert = disk_full
    r = call(c, n=1)
    assert r.error_code == "AUDIT_UNAVAILABLE" and r.decision is None
    store(c).insert = real
    assert sorted(os.listdir(tmp_path)) == files  # the pump wrote no file
    assert pump.status()["backlog"] == store(c).last_seq()
    c.close()


def test_malformed_cursor_files_are_refused(tmp_path):
    c = make(tmp_path)
    cursor = tmp_path / "cursor"
    for text in (
        '{"v": 1, "seq": 3}',
        '{"v": 2, "seq": 0, "event_id": null}',
        '{"v": 1, "seq": 0, "event_id": "x"}',
        '{"v": 1, "seq": 2, "event_id": 5}',
    ):
        cursor.write_text(text)
        with pytest.raises(ValueError):
            ExportPump(store(c), Collect(), cursor_path=cursor)
    c.close()
