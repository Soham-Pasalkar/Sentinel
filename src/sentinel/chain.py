"""Audit hash chain and external checkpoints (M-10; owner direction, rev. 27).

The chain lives in its own table, ``audit_chain``, beside the approved C4.2
``audit_events`` table, which is unchanged. The store writes each event's
link in the same transaction as the event (``AuditStore(chain=True)``), so the
pipeline stays the only writer and no committed event is ever unlinked.

**Link.** ``hash_n = SHA-256(version, newline, hash_{n-1}, newline,
canonical_json(row_n))`` with version ``sentinel.chain/1``. The genesis
predecessor is 64 zeros, and the row is every C4.2 column, ``seq``
included, so modification, insertion, deletion and reordering inside the
chain all show up as a broken or recomputed link.

**Checkpoints.** A chain alone cannot detect a complete replacement: whoever
can rewrite the database can recompute every link, and can also truncate it.
A checkpoint (``seq``, ``hash``, time, key id, HMAC-SHA256) written **outside
the audit store** fixes the chain head at that time. Verification against
checkpoints detects truncation (a checkpoint beyond the head), replacement (a
different hash at a checkpointed ``seq``) and forged checkpoints (a bad MAC).

**Trust assumptions (not tamper-proof).** Tamper *evidence* holds only for
history covered by a checkpoint the attacker could neither alter nor forge:
checkpoints stored where the attacker cannot write, and a checkpoint key the
attacker does not hold. Code in the application process holds the key (AT6).
Changes after the last checkpoint are detectable only if they break the chain
internally. The chain hashes stored values, so cryptographic erasure of data
outside the table (``sentinel.erasure``) never affects it.

**Keys.** Checkpoints carry a key id. Rotate by writing new checkpoints under a
new id and keeping old keys for verification; a checkpoint whose key is lost
cannot be verified, and the report says so (it is never treated as valid).

This module is internal; the public surfaces are ``SentinelConfig`` and the
``sentinel-audit`` command.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import sqlite3
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from sentinel.action import canonical_json

CHAIN_VERSION = "sentinel.chain/1"
CHECKPOINT_VERSION = "sentinel.checkpoint/1"
GENESIS = "0" * 64
MIN_KEY_BYTES = 32
MAX_CHECKPOINT_LINE = 4_096
MAX_CHECKPOINTS = 1_000_000

CREATE_CHAIN = (
    "CREATE TABLE audit_chain ("
    "event_seq INTEGER PRIMARY KEY NOT NULL, "
    "prev TEXT NOT NULL, hash TEXT NOT NULL, version TEXT NOT NULL)"
)
CHAIN_SCHEMA = (
    ("event_seq", "INTEGER"),
    ("prev", "TEXT"),
    ("hash", "TEXT"),
    ("version", "TEXT"),
)


def row_document(columns: Mapping[str, Any]) -> str:
    """The canonical text of one event row (every C4.2 column)."""
    return canonical_json(dict(columns))


def link_hash(prev: str, columns: Mapping[str, Any]) -> str:
    """The link hash of a row given its predecessor's hash."""
    text = f"{CHAIN_VERSION}\n{prev}\n{row_document(columns)}"
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


# ----------------------------------------------------------- checkpoints


@dataclass(frozen=True, slots=True)
class Checkpoint:
    """One external checkpoint of the chain head."""

    seq: int
    hash: str
    created_at: str
    key_id: str
    mac: str
    version: str = CHECKPOINT_VERSION

    def _signed(self) -> bytes:
        return canonical_json(
            {
                "version": self.version,
                "seq": self.seq,
                "hash": self.hash,
                "created_at": self.created_at,
                "key_id": self.key_id,
            }
        ).encode("utf-8")

    def to_line(self) -> str:
        """One JSON line (no secrets: the MAC, never the key)."""
        return canonical_json(
            {
                "version": self.version,
                "seq": self.seq,
                "hash": self.hash,
                "created_at": self.created_at,
                "key_id": self.key_id,
                "mac": self.mac,
            }
        )


def _check_key(key: bytes) -> bytes:
    if type(key) is not bytes or len(key) < MIN_KEY_BYTES:
        raise ValueError("a checkpoint key needs at least 32 bytes")
    return key


def make_checkpoint(
    seq: int, head: str, *, key_id: str, key: bytes, now: datetime | None = None
) -> Checkpoint:
    """Sign the chain head ``(seq, head)`` with ``key``."""
    created = (now or datetime.now(UTC)).isoformat()
    unsigned = Checkpoint(seq, head, created, key_id, "")
    mac = hmac.new(_check_key(key), unsigned._signed(), hashlib.sha256).hexdigest()
    return Checkpoint(seq, head, created, key_id, mac)


def checkpoint_valid(checkpoint: Checkpoint, keys: Mapping[str, bytes]) -> str | None:
    """``None`` if the MAC verifies, else ``key_unknown`` or ``forged``."""
    key = keys.get(checkpoint.key_id)
    if key is None:
        return "key_unknown"
    expected = hmac.new(
        _check_key(key), checkpoint._signed(), hashlib.sha256
    ).hexdigest()
    return None if hmac.compare_digest(expected, checkpoint.mac) else "forged"


class CheckpointFile:
    """Append-only JSON-lines checkpoint file, kept outside the audit store."""

    def __init__(self, path: str | os.PathLike[str]) -> None:
        """Remember the path; the directory must exist."""
        resolved = Path(os.fspath(path)).absolute()
        if not resolved.parent.is_dir():
            raise ValueError("checkpoint directory does not exist")
        self.path = str(resolved)

    def append(self, checkpoint: Checkpoint) -> None:
        """Append and fsync one checkpoint."""
        line = (checkpoint.to_line() + "\n").encode("utf-8")
        fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        try:
            os.write(fd, line)
            os.fsync(fd)
        finally:
            os.close(fd)


def read_checkpoints(path: str | os.PathLike[str]) -> tuple[Checkpoint, ...]:
    """Parse a checkpoint file (bounded); ``ValueError`` if malformed."""
    out = []
    with open(os.fspath(path), "rb") as handle:
        for raw in handle:
            if len(out) >= MAX_CHECKPOINTS or len(raw) > MAX_CHECKPOINT_LINE:
                raise ValueError("checkpoint file exceeds its bounds")
            if not raw.strip():
                continue
            try:
                doc = json.loads(raw)
                fields = (
                    doc["version"],
                    doc["seq"],
                    doc["hash"],
                    doc["created_at"],
                    doc["key_id"],
                    doc["mac"],
                )
            except (ValueError, KeyError, TypeError):
                raise ValueError("malformed checkpoint") from None
            version, seq, head, created, key_id, mac = fields
            if (
                set(doc) != {"version", "seq", "hash", "created_at", "key_id", "mac"}
                or version != CHECKPOINT_VERSION
                or type(seq) is not int
                or seq < 1
                or not all(type(v) is str for v in (head, created, key_id, mac))
            ):
                raise ValueError("malformed checkpoint")
            out.append(Checkpoint(seq, head, created, key_id, mac, version))
    return tuple(out)


# ----------------------------------------------------------- verification


@dataclass(frozen=True, slots=True)
class ChainReport:
    """The result of ``verify_chain``. ``ok`` only if nothing failed."""

    ok: bool
    problem: str | None
    at_seq: int | None
    events: int
    head_seq: int | None
    head_hash: str | None
    checkpoints_verified: int
    anchored: bool  # some verified checkpoint covers part of the chain

    def summary(self) -> dict[str, Any]:
        """A JSON-safe summary (no event content)."""
        return {
            "ok": self.ok,
            "problem": self.problem,
            "at_seq": self.at_seq,
            "events": self.events,
            "head_seq": self.head_seq,
            "head_hash": self.head_hash,
            "checkpoints_verified": self.checkpoints_verified,
            "anchored": self.anchored,
        }


def open_read_only(path: str | os.PathLike[str]) -> sqlite3.Connection:
    """A read-only connection to an audit database file."""
    resolved = Path(os.fspath(path)).absolute()
    if not resolved.is_file():
        raise FileNotFoundError("audit database not found")
    return sqlite3.connect(f"{resolved.as_uri()}?mode=ro", uri=True)


def _fail(problem: str, seq: int | None, events: int, verified: int) -> ChainReport:
    return ChainReport(False, problem, seq, events, None, None, verified, False)


def verify_chain(
    conn: sqlite3.Connection,
    checkpoints: Iterable[Checkpoint] = (),
    keys: Mapping[str, bytes] | None = None,
) -> ChainReport:
    """Verify every link, then every checkpoint, streaming the rows.

    Problems: ``no_chain``, ``unchained_event`` (an event without a link:
    inserted outside the store), ``orphan_link`` (a link without its event:
    deleted), ``unknown_version``, ``broken_link`` (a predecessor that does
    not match: deleted or reordered), ``modified`` (a row that no longer
    hashes to its link), ``checkpoint_key_unknown``, ``checkpoint_forged``,
    ``truncated`` (a checkpoint beyond the head) and ``checkpoint_mismatch``
    (another chain at a checkpointed position: replaced).
    """
    from sentinel.store import COLUMNS  # avoid an import cycle

    keys = dict(keys or {})
    table = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='audit_chain'"
    ).fetchone()
    if not table:
        return _fail("no_chain", None, 0, 0)
    marks: dict[int, list[Checkpoint]] = {}
    verified = 0
    for cp in checkpoints:
        problem = checkpoint_valid(cp, keys)
        if problem is not None:
            return _fail(f"checkpoint_{problem}", cp.seq, 0, verified)
        verified += 1
        marks.setdefault(cp.seq, []).append(cp)
    orphan = conn.execute(
        "SELECT event_seq FROM audit_chain WHERE event_seq NOT IN "
        "(SELECT seq FROM audit_events) ORDER BY event_seq LIMIT 1"
    ).fetchone()
    if orphan:
        return _fail("orphan_link", orphan[0], 0, verified)
    cursor = conn.execute(
        f"SELECT {', '.join('e.' + c for c in COLUMNS)}, c.prev, c.hash, c.version "  # noqa: S608
        "FROM audit_events e LEFT JOIN audit_chain c ON c.event_seq = e.seq "
        "ORDER BY e.seq"
    )
    prev, events, head_seq, anchored = GENESIS, 0, None, False
    for record in cursor:
        columns = dict(zip(COLUMNS, record[: len(COLUMNS)], strict=True))
        link_prev, link, version = record[len(COLUMNS) :]
        seq = columns["seq"]
        if link is None:
            return _fail("unchained_event", seq, events, verified)
        if version != CHAIN_VERSION:
            return _fail("unknown_version", seq, events, verified)
        if link_prev != prev:
            return _fail("broken_link", seq, events, verified)
        if link_hash(link_prev, columns) != link:
            return _fail("modified", seq, events, verified)
        for cp in marks.get(seq, ()):
            if not hmac.compare_digest(cp.hash, link):
                return _fail("checkpoint_mismatch", seq, events, verified)
            anchored = True
        prev, events, head_seq = link, events + 1, seq
    beyond = [s for s in marks if head_seq is None or s > head_seq]
    if beyond:
        return _fail("truncated", min(beyond), events, verified)
    missing = [s for s in marks if s not in _seen(conn, marks)]
    if missing:  # a checkpoint names a seq that no longer exists (deleted)
        return _fail("checkpoint_mismatch", min(missing), events, verified)
    return ChainReport(True, None, None, events, head_seq, prev, verified, anchored)


def _seen(conn: sqlite3.Connection, marks: Mapping[int, Any]) -> set[int]:
    if not marks:
        return set()
    seqs = sorted(marks)
    found: set[int] = set()
    for i in range(0, len(seqs), 500):
        part = seqs[i : i + 500]
        query = (
            "SELECT seq FROM audit_events WHERE seq IN "  # noqa: S608 - placeholders
            f"({', '.join('?' for _ in part)})"
        )
        found.update(r[0] for r in conn.execute(query, part))
    return found


class Checkpointer:
    """Writes signed checkpoints of the chain head to a ``CheckpointFile``.

    Every ``every`` events (``link``), at close (``final``) and on request
    (``write``). The store calls it after each commit and ignores its
    failures, so a checkpoint outage never changes an enforcement outcome;
    it only leaves a longer stretch of the chain unanchored.
    """

    def __init__(
        self, file: CheckpointFile, *, key_id: str, key: bytes, every: int
    ) -> None:
        """Keep the destination, key and frequency."""
        if type(every) is not int or every < 1:
            raise ValueError("every must be a positive int")
        self._file = file
        self._key_id = key_id
        self._key = _check_key(key)
        self._every = every
        self.written = 0

    def write(self, seq: int, head: str) -> None:
        """Sign and append a checkpoint of ``(seq, head)`` now."""
        self._file.append(
            make_checkpoint(seq, head, key_id=self._key_id, key=self._key)
        )
        self.written += 1

    def link(self, seq: int, head: str) -> None:
        """After each committed event: checkpoint every ``every`` events."""
        if seq % self._every == 0:
            self.write(seq, head)

    def final(self, seq: int, head: str) -> None:
        """At close: checkpoint the final head."""
        self.write(seq, head)
