"""M-10 stage 2: the audit hash chain and external checkpoints.

Every attack edits the real SQLite file with a separate connection, as an
attacker with file access would, and verification reads it read-only.
"""

from __future__ import annotations

import json
import os
import sqlite3
import threading

import pytest
from pydantic import BaseModel, ConfigDict, SecretStr

from sentinel import SentinelClient, SentinelConfig
from sentinel.chain import (
    GENESIS,
    CheckpointFile,
    link_hash,
    make_checkpoint,
    open_read_only,
    read_checkpoints,
    verify_chain,
)
from sentinel.exceptions import ConfigurationError
from sentinel.models import Decision, ToolGrant
from sentinel.policy import SecurityPolicy
from sentinel.store import COLUMNS, AuditStore

TOKEN = "tok"  # noqa: S105 - test credential
KEY = "c" * 40
KEYS = {"k1": KEY.encode()}


class Args(BaseModel):
    model_config = ConfigDict(extra="forbid")
    q: str


def client(tmp_path, every=5, **extra):
    config = dict(
        audit_db_path=str(tmp_path / "audit.db"),
        audit_chain=True,
        audit_checkpoint_path=str(tmp_path / "anchors" / "checkpoints.jsonl"),
        audit_checkpoint_key=SecretStr(KEY),
        audit_checkpoint_every=every,
    )
    config.update(extra)
    (tmp_path / "anchors").mkdir(exist_ok=True)
    c = SentinelClient(SecurityPolicy(version="v"), SentinelConfig(**config))
    c.register_tool("t", arg_schema=Args, destructive=False, sync_fn=lambda q: "ok")
    c.register_agent("a", credential=SecretStr(TOKEN), grants=[ToolGrant(tool="t")])
    return c


def calls(c, n, start=0):
    for i in range(start, start + n):
        r = c.evaluate_request(
            {
                "agent_id": "a",
                "session_id": "s",
                "tool": "t",
                "arguments": {"q": str(i)},
                "auth_token": TOKEN,
                "tool_call_id": f"c{i}",
            }
        )
        assert r.decision is Decision.ALLOW


def verify(tmp_path, with_checkpoints=True, keys=KEYS):
    cps = (
        read_checkpoints(tmp_path / "anchors" / "checkpoints.jsonl")
        if with_checkpoints
        else ()
    )
    conn = open_read_only(tmp_path / "audit.db")
    try:
        return verify_chain(conn, cps, keys)
    finally:
        conn.close()


def event_count(tmp_path):
    conn = open_read_only(tmp_path / "audit.db")
    try:
        return conn.execute("SELECT COUNT(*) FROM audit_events").fetchone()[0]
    finally:
        conn.close()


def attacker(tmp_path):
    return sqlite3.connect(tmp_path / "audit.db", isolation_level=None)


@pytest.fixture
def chained(tmp_path):
    c = client(tmp_path)
    calls(c, 4)  # 4 calls, 6 events each
    c.close()
    return tmp_path


def test_an_untouched_chain_verifies_and_is_anchored(chained):
    report = verify(chained)
    assert report.ok and report.events == event_count(chained) == 24
    assert report.head_seq == 24
    assert report.anchored and report.checkpoints_verified == 5  # 4 periodic + final
    lines = (chained / "anchors" / "checkpoints.jsonl").read_text().splitlines()
    assert all(set(json.loads(line)) >= {"seq", "hash", "mac"} for line in lines)
    assert KEY not in "".join(lines)  # the key never leaves the process


@pytest.mark.parametrize(
    ("attack", "problem"),
    [
        ("UPDATE audit_events SET reason = 'DENIED' WHERE seq = 7", "modified"),
        ("UPDATE audit_events SET seq = 99 WHERE seq = 20", "orphan_link"),
        ("DELETE FROM audit_events WHERE seq = 7", "orphan_link"),
        (
            "DELETE FROM audit_events WHERE seq = 7; "
            "DELETE FROM audit_chain WHERE event_seq = 7",
            "broken_link",
        ),
        (
            "INSERT INTO audit_events (event_id, request_id, event_type, occurred_at,"
            " schema_version) VALUES ('x', 'r', 'DECISION', '2026-01-01', 1)",
            "unchained_event",
        ),
        (
            # Swap two events' content (reordering).
            "UPDATE audit_events SET event_type = CASE seq WHEN 3 THEN"
            " (SELECT event_type FROM audit_events WHERE seq = 4) ELSE"
            " (SELECT event_type FROM audit_events WHERE seq = 3) END"
            " WHERE seq IN (3, 4)",
            "modified",
        ),
        ("UPDATE audit_chain SET version = 'x' WHERE event_seq = 2", "unknown_version"),
    ],
)
def test_tampering_inside_the_chain_is_detected_without_checkpoints(
    chained, attack, problem
):
    with attacker(chained) as conn:
        conn.executescript(attack)
    report = verify(chained, with_checkpoints=False)
    assert not report.ok and report.problem == problem


def _rechain(conn):
    prev = GENESIS
    query = f"SELECT {', '.join(COLUMNS)} FROM audit_events ORDER BY seq"  # noqa: S608
    rows = conn.execute(query)
    for record in rows.fetchall():
        columns = dict(zip(COLUMNS, record, strict=True))
        head = link_hash(prev, columns)
        conn.execute(
            "UPDATE audit_chain SET prev = ?, hash = ? WHERE event_seq = ?",
            (prev, head, columns["seq"]),
        )
        prev = head


def test_complete_replacement_needs_external_checkpoints(chained):
    with attacker(chained) as conn:
        conn.execute("UPDATE audit_events SET decision = 'deny' WHERE seq = 3")
        _rechain(conn)  # the attacker recomputes every link
    unanchored = verify(chained, with_checkpoints=False)
    assert unanchored.ok  # internally consistent: the chain alone cannot tell
    anchored = verify(chained)
    assert not anchored.ok and anchored.problem == "checkpoint_mismatch"


def test_truncation_needs_external_checkpoints(chained):
    with attacker(chained) as conn:
        conn.execute("DELETE FROM audit_events WHERE seq > 12")
        conn.execute("DELETE FROM audit_chain WHERE event_seq > 12")
    assert verify(chained, with_checkpoints=False).ok
    report = verify(chained)
    assert report.problem == "truncated" and report.at_seq == 15


def test_forged_and_unknown_checkpoints_fail(chained):
    path = chained / "anchors" / "checkpoints.jsonl"
    original = path.read_text()
    forged = make_checkpoint(20, "f" * 64, key_id="k1", key=b"attacker-key-" * 4)
    path.write_text(original + forged.to_line() + "\n")
    assert verify(chained).problem == "checkpoint_forged"
    path.write_text(original)
    assert verify(chained, keys={}).problem == "checkpoint_key_unknown"
    path.write_text(original + "not json\n")
    with pytest.raises(ValueError):
        read_checkpoints(path)


def test_key_rotation_keeps_old_checkpoints_verifiable(tmp_path):
    c = client(tmp_path)
    calls(c, 2)
    c.close()
    new_key = "n" * 40
    c = client(
        tmp_path, audit_checkpoint_key=SecretStr(new_key), audit_checkpoint_key_id="k2"
    )
    calls(c, 2, start=2)
    c.close()
    both = {"k1": KEY.encode(), "k2": new_key.encode()}
    report = verify(tmp_path, keys=both)
    assert report.ok and report.events == event_count(tmp_path) == 24
    lost = verify(tmp_path, keys={"k2": new_key.encode()})
    assert lost.problem == "checkpoint_key_unknown"  # never silently accepted


def test_a_tampered_or_unchained_store_refuses_to_open(chained):
    with attacker(chained) as conn:
        # The open-time check covers the tail (cheap); the verifier covers all.
        conn.execute(
            "UPDATE audit_events SET reason = 'X' "
            "WHERE seq = (SELECT MAX(seq) FROM audit_events)"
        )
    with pytest.raises(ConfigurationError, match="chain does not match"):
        AuditStore(str(chained / "audit.db"), chain=True)
    with pytest.raises(ConfigurationError, match="open it with the chain enabled"):
        AuditStore(str(chained / "audit.db"))


def test_enabling_the_chain_on_an_existing_store_links_its_history(tmp_path):
    plain = AuditStore(str(tmp_path / "audit.db"))
    plain.close()
    c = SentinelClient(
        SecurityPolicy(version="v"),
        SentinelConfig(audit_db_path=str(tmp_path / "audit.db")),
    )
    c.register_tool("t", arg_schema=Args, destructive=False, sync_fn=lambda q: "ok")
    c.register_agent("a", credential=SecretStr(TOKEN), grants=[ToolGrant(tool="t")])
    calls(c, 2)
    c.close()
    (tmp_path / "anchors").mkdir()
    c = client(tmp_path)
    calls(c, 1, start=2)
    c.close()
    report = verify(tmp_path)
    assert report.ok and report.events == event_count(tmp_path) == 18


def test_a_checkpoint_outage_never_changes_enforcement(tmp_path, caplog):
    c = client(tmp_path, every=1)
    os.rmdir(tmp_path / "anchors")  # the checkpoint destination disappears
    calls(c, 3)  # every call still allowed and executed
    c.close()
    assert "audit checkpoint could not be written" in caplog.text
    assert verify(tmp_path, with_checkpoints=False).ok


def test_concurrent_writes_keep_one_linear_chain(tmp_path):
    c = client(tmp_path, every=50, max_concurrent_per_session=64)

    def worker(k):
        calls(c, 10, start=k * 100)

    threads = [threading.Thread(target=worker, args=(k,)) for k in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    c.close()
    report = verify(tmp_path)
    assert report.ok and report.events == event_count(tmp_path) == 480
    assert report.anchored


def test_a_store_outage_refuses_calls_and_leaves_the_chain_valid(tmp_path):
    c = client(tmp_path)
    calls(c, 1)
    c._pipeline.audit.store.close()
    r = c.evaluate_request(
        {
            "agent_id": "a",
            "session_id": "s",
            "tool": "t",
            "arguments": {"q": "x"},
            "auth_token": TOKEN,
            "tool_call_id": "after",
        }
    )
    assert r.error_code == "AUDIT_UNAVAILABLE" and r.decision is None
    assert verify(tmp_path, with_checkpoints=False).ok


@pytest.mark.parametrize(
    "bad",
    [
        {"audit_checkpoint_key": None},
        {"audit_checkpoint_key": SecretStr("short")},
        {"audit_chain": False},
        {"audit_checkpoint_key_id": "bad id"},
        {"audit_checkpoint_path": "SAME"},
        {"audit_checkpoint_path": "audit.db-checkpoints"},
    ],
)
def test_checkpoint_settings_are_validated(tmp_path, bad):
    config = dict(
        audit_db_path=str(tmp_path / "audit.db"),
        audit_chain=True,
        audit_checkpoint_path=str(tmp_path / "cp.jsonl"),
        audit_checkpoint_key=SecretStr(KEY),
    )
    config.update(bad)
    if config["audit_checkpoint_path"] == "SAME":
        config["audit_checkpoint_path"] = config["audit_db_path"]
    elif config["audit_checkpoint_path"] == "audit.db-checkpoints":
        config["audit_checkpoint_path"] = str(tmp_path / "audit.db-checkpoints")
    with pytest.raises(ConfigurationError):
        SentinelConfig(**config)


def test_a_checkpoint_can_be_written_on_demand(tmp_path):
    c = client(tmp_path, every=1000)
    calls(c, 1)
    assert c._pipeline.audit.store.checkpoint() is True
    c.close()
    assert len(read_checkpoints(tmp_path / "anchors" / "checkpoints.jsonl")) == 2
    plain = AuditStore(":memory:")
    assert plain.checkpoint() is False and plain.head() is None
    plain.close()


def test_checkpoint_file_needs_an_existing_directory(tmp_path):
    with pytest.raises(ValueError):
        CheckpointFile(tmp_path / "missing" / "cp.jsonl")


def test_a_store_whose_last_link_has_another_version_refuses_to_open(chained):
    with attacker(chained) as conn:
        conn.execute(
            "UPDATE audit_chain SET version = 'sentinel.chain/0' "
            "WHERE event_seq = (SELECT MAX(event_seq) FROM audit_chain)"
        )
    with pytest.raises(ConfigurationError, match="chain does not match"):
        AuditStore(str(chained / "audit.db"), chain=True)


def test_a_deleted_checkpointed_event_is_detected_even_if_rechained(chained):
    with attacker(chained) as conn:
        conn.execute("DELETE FROM audit_events WHERE seq = 10")
        conn.execute("DELETE FROM audit_chain WHERE event_seq = 10")
        _rechain(conn)  # consistent again, but checkpoint 10 has nothing to match
    assert verify(chained, with_checkpoints=False).ok
    every = read_checkpoints(chained / "anchors" / "checkpoints.jsonl")
    report = verify(chained)  # with all checkpoints: diverges at the next one
    assert report.problem == "checkpoint_mismatch" and report.at_seq == 15
    only_10 = [cp for cp in every if cp.seq == 10]
    conn = open_read_only(chained / "audit.db")
    try:
        report = verify_chain(conn, only_10, KEYS)  # the event itself is gone
    finally:
        conn.close()
    assert report.problem == "checkpoint_mismatch" and report.at_seq == 10


def test_an_unchained_database_has_no_chain_to_verify(tmp_path):
    AuditStore(str(tmp_path / "audit.db")).close()
    report = verify(tmp_path, with_checkpoints=False)
    assert not report.ok and report.problem == "no_chain"


@pytest.mark.parametrize(
    "line",
    [
        '{"version": "sentinel.checkpoint/1", "seq": 0, "hash": "h",'
        ' "created_at": "t", "key_id": "k1", "mac": "m"}',
        '{"version": "sentinel.checkpoint/2", "seq": 1, "hash": "h",'
        ' "created_at": "t", "key_id": "k1", "mac": "m"}',
        '{"version": "sentinel.checkpoint/1", "seq": 1, "hash": "h",'
        ' "created_at": "t", "key_id": "k1", "mac": "m", "extra": 1}',
        '{"version": "sentinel.checkpoint/1", "seq": 1, "hash": 5,'
        ' "created_at": "t", "key_id": "k1", "mac": "m"}',
        '{"seq": 1}',
        "x" * 5000,
    ],
)
def test_malformed_checkpoint_files_are_refused(tmp_path, line):
    path = tmp_path / "cp.jsonl"
    path.write_text("\n" + line + "\n")  # blank lines are skipped
    with pytest.raises(ValueError):
        read_checkpoints(path)


def test_checkpoint_keys_and_frequency_are_validated(tmp_path):
    from sentinel.chain import Checkpointer

    with pytest.raises(ValueError):
        make_checkpoint(1, "h", key_id="k", key=b"short")
    with pytest.raises(ValueError):
        Checkpointer(
            CheckpointFile(tmp_path / "cp"), key_id="k", key=b"k" * 32, every=0
        )
