"""Audit store: the append-only ``audit_events`` table in SQLite (C-09).

Implements decision record C4.2 (schema), C4.5 (storage defaults) and C4.6
(limits) with D-09, D-11 and D-20 (audit writes), using the standard-library
``sqlite3`` module (NFR-002; no SQLAlchemy).

* One table, ``audit_events``, exactly as C4.2, with an index on
  ``request_id``. No foreign keys.
* Schema version (interpretation I-20): ``PRAGMA user_version`` = 1 plus the
  per-row ``schema_version`` column. A database with another version, or
  with different columns, is refused at construction (``ConfigurationError``)
  and every insert re-checks the version inside its transaction.
* ``journal_mode=WAL`` and ``synchronous=FULL``: an insert is committed, and
  durable as far as the filesystem honours ``fsync``, when ``insert`` returns.
* Insert and read only: there is no update or delete API (SEC-018).
  Append-only through Sentinel's API only; anyone with write access to the
  file can change it (C4.6 item 1). Not tamper-proof.
* Serialized writes: one connection per store, used under one lock, so
  inserts from many threads are consistent (D-20). Multi-process use relies
  only on SQLite's own file locking; it is not coordinated or supported
  (C4.6 item 3).
* The default path ``sentinel_audit.db`` is resolved to an absolute path at
  construction and logged at INFO; nothing happens at import. ``":memory:"``
  is accepted only explicitly, logs a WARNING and reports ``durable=False``.

Errors are fixed text: no SQL, file path or value (SEC-008). This module is
internal.
"""

from __future__ import annotations

import logging
import os
import sqlite3
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from sentinel import chain as _chain
from sentinel.exceptions import AuditUnavailableError, ConfigurationError

__all__ = [
    "COLUMNS",
    "DEFAULT_AUDIT_DB_PATH",
    "MEMORY",
    "SCHEMA_VERSION",
    "AuditRow",
    "AuditStore",
]

_LOG = logging.getLogger(__name__)

DEFAULT_AUDIT_DB_PATH = "sentinel_audit.db"
MEMORY = ":memory:"
SCHEMA_VERSION = 1

#: C4.2 columns in order: (name, SQL type, NOT NULL).
_SCHEMA = (
    ("seq", "INTEGER", True),
    ("event_id", "TEXT", True),
    ("request_id", "TEXT", True),
    ("event_type", "TEXT", True),
    ("occurred_at", "TEXT", True),
    ("agent_id", "TEXT", False),
    ("session_id", "TEXT", False),
    ("tool", "TEXT", False),
    ("decision", "TEXT", False),
    ("reason", "TEXT", False),
    ("policy_version", "TEXT", False),
    ("action_digest", "TEXT", False),
    ("execution", "TEXT", False),
    ("detail", "TEXT", False),
    ("schema_version", "INTEGER", True),
)
COLUMNS = tuple(name for name, _, _ in _SCHEMA)

_CREATE_TABLE = """
CREATE TABLE audit_events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL,
    event_id TEXT NOT NULL UNIQUE,
    request_id TEXT NOT NULL,
    event_type TEXT NOT NULL,
    occurred_at TEXT NOT NULL,
    agent_id TEXT,
    session_id TEXT,
    tool TEXT,
    decision TEXT,
    reason TEXT,
    policy_version TEXT,
    action_digest TEXT,
    execution TEXT,
    detail TEXT,
    schema_version INTEGER NOT NULL
)
"""
_CREATE_INDEX = "CREATE INDEX audit_events_request_id ON audit_events (request_id)"
_INSERT = (
    f"INSERT INTO audit_events ({', '.join(COLUMNS[1:])}) "  # noqa: S608 - constant
    f"VALUES ({', '.join('?' for _ in COLUMNS[1:])})"
)
_SELECT = f"SELECT {', '.join(COLUMNS)} FROM audit_events"  # noqa: S608 - constant


@dataclass(frozen=True, slots=True)
class AuditRow:
    """One ``audit_events`` row (C4.2). ``detail`` is the stored JSON text."""

    seq: int | None
    event_id: str
    request_id: str
    event_type: str
    occurred_at: str
    agent_id: str | None
    session_id: str | None
    tool: str | None
    decision: str | None
    reason: str | None
    policy_version: str | None
    action_digest: str | None
    execution: str | None
    detail: str | None
    schema_version: int


def _check_row(row: AuditRow) -> None:
    """Refuse rows whose values are not the C4.2 types (fixed text)."""
    for name, sql_type, required in _SCHEMA[1:]:
        value = getattr(row, name)
        if value is None:
            if required:
                raise ValueError("audit row is missing a required column")
        elif sql_type == "TEXT" and type(value) is not str:
            raise ValueError("audit row has a non-text value in a text column")
        elif sql_type == "INTEGER" and type(value) is not int:
            raise ValueError("audit row has a non-integer value in an integer column")
    if row.schema_version != SCHEMA_VERSION:
        raise ValueError("audit row has an unsupported schema version")


class AuditStore:
    """The SQLite audit store. One connection, serialized by a lock."""

    def __init__(
        self,
        path: str | os.PathLike[str] = DEFAULT_AUDIT_DB_PATH,
        *,
        busy_timeout_seconds: float = 5.0,
        chain: bool = False,
        checkpointer: Any = None,
    ) -> None:
        """Open (and if needed create) the store.

        Args:
            path: the database file, or ``":memory:"`` explicitly. A relative
                path is resolved against the working directory now.
            busy_timeout_seconds: how long a write waits for SQLite's lock.
            chain: keep the M-10 hash chain (``sentinel.chain``) in the
                ``audit_chain`` side table, one link per event, written in
                the event's transaction. A chained file must always be
                opened chained, and it is refused if its chain does not end
                where the event log ends (fail closed).
            checkpointer: with ``chain``, an object with ``link(seq, hash)``
                (after each committed event) and ``final(seq, hash)`` (at
                close); its failures never affect a write.

        Raises:
            ConfigurationError: the path is invalid, the file cannot be
                opened or configured, the schema is not the C4.2 one, or the
                chain is missing, unexpected or does not match.
        """
        if type(chain) is not bool:
            raise ConfigurationError("chain must be a bool")
        self._chain = chain
        self._checkpointer = checkpointer if chain else None
        if isinstance(path, os.PathLike):
            path = os.fspath(path)
        if type(path) is not str or not path or "\x00" in path:
            raise ConfigurationError("audit_db_path must be a non-empty path")
        if type(busy_timeout_seconds) not in (int, float) or not (
            0 <= busy_timeout_seconds < float("inf")
        ):
            raise ConfigurationError("busy_timeout_seconds must be a finite number")
        self._memory = path == MEMORY
        if self._memory:
            self._path = MEMORY
            _LOG.warning("audit store is in memory: records do not survive the process")
        else:
            resolved = Path(path).absolute()  # no "~" expansion
            if not resolved.parent.is_dir():
                raise ConfigurationError("audit store directory does not exist")
            if resolved.exists() and not resolved.is_file():
                raise ConfigurationError("audit store path is not a file")
            self._path = str(resolved)
        self._lock = threading.Lock()
        self._closed = False
        try:
            self._conn = sqlite3.connect(
                self._path,
                timeout=float(busy_timeout_seconds),
                isolation_level=None,  # explicit BEGIN/COMMIT below
                check_same_thread=False,  # shared under self._lock only
            )
        except (sqlite3.Error, OSError):
            raise ConfigurationError("audit store cannot be opened") from None
        try:
            self._configure()
        except ConfigurationError:
            self._conn.close()
            raise
        except sqlite3.Error:
            self._conn.close()
            raise ConfigurationError("audit store cannot be configured") from None
        if not self._memory:
            _LOG.info("audit store opened at %s", self._path)

    # ----------------------------------------------------------- setup

    def _configure(self) -> None:
        conn = self._conn
        mode = conn.execute("PRAGMA journal_mode=WAL").fetchone()[0]
        if not self._memory and str(mode).lower() != "wal":
            raise ConfigurationError("audit store cannot use WAL")
        conn.execute("PRAGMA synchronous=FULL")
        version = conn.execute("PRAGMA user_version").fetchone()[0]
        exists = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='audit_events'"
        ).fetchone()
        if version == 0 and not exists:
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute(_CREATE_TABLE)
                conn.execute(_CREATE_INDEX)
                conn.execute(f"PRAGMA user_version={SCHEMA_VERSION}")
                conn.execute("COMMIT")
            except sqlite3.Error:
                conn.execute("ROLLBACK")
                raise
            self._configure_chain()
            return
        if version != SCHEMA_VERSION or not exists:
            raise ConfigurationError("audit store has an unsupported schema")
        columns = tuple(
            (name, sql_type.upper(), bool(notnull) or name == "seq")
            for _, name, sql_type, notnull, _, _ in conn.execute(
                "PRAGMA table_info(audit_events)"
            )
        )
        index = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='index' "
            "AND name='audit_events_request_id'"
        ).fetchone()
        if columns != _SCHEMA or not index:
            raise ConfigurationError("audit store has an unsupported schema")
        self._configure_chain()

    def _configure_chain(self) -> None:
        """Create, backfill or check the hash chain (M-10); fail closed."""
        conn = self._conn
        present = conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='audit_chain'"
        ).fetchone()
        if not self._chain:
            if present:
                raise ConfigurationError(
                    "this audit store is chained; open it with the chain enabled"
                )
            return
        if not present:
            # First chained open: link every existing event from genesis.
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute(_chain.CREATE_CHAIN)
                prev = _chain.GENESIS
                for record in conn.execute(_SELECT + " ORDER BY seq").fetchall():
                    columns = dict(zip(COLUMNS, record, strict=True))
                    head = _chain.link_hash(prev, columns)
                    conn.execute(
                        "INSERT INTO audit_chain VALUES (?, ?, ?, ?)",
                        (columns["seq"], prev, head, _chain.CHAIN_VERSION),
                    )
                    prev = head
                conn.execute("COMMIT")
            except sqlite3.Error:
                conn.execute("ROLLBACK")
                raise
            return
        shape = tuple(
            (name, sql_type.upper())
            for _, name, sql_type, _, _, _ in conn.execute(
                "PRAGMA table_info(audit_chain)"
            )
        )
        if shape != _chain.CHAIN_SCHEMA:
            raise ConfigurationError("audit chain has an unsupported schema")
        last_event = conn.execute("SELECT MAX(seq) FROM audit_events").fetchone()[0]
        last = conn.execute(
            "SELECT event_seq, prev, hash, version FROM audit_chain "
            "ORDER BY event_seq DESC LIMIT 1"
        ).fetchone()
        if last_event is None and last is None:
            return
        if last is None or last[0] != last_event or last[3] != _chain.CHAIN_VERSION:
            raise ConfigurationError("audit chain does not match the event log")
        record = conn.execute(_SELECT + " WHERE seq = ?", (last_event,)).fetchone()
        if (
            _chain.link_hash(last[1], dict(zip(COLUMNS, record, strict=True)))
            != (last[2])
        ):
            raise ConfigurationError("audit chain does not match the event log")

    # ---------------------------------------------------------- properties

    @property
    def path(self) -> str:
        """The resolved absolute database path, or ``":memory:"``."""
        return self._path

    @property
    def durable(self) -> bool:
        """Whether records survive the process (``False`` for ``:memory:``)."""
        return not self._memory

    # ------------------------------------------------------------- writes

    def insert(self, row: AuditRow) -> int:
        """Commit one event row and return its ``seq``.

        Raises:
            ValueError: the row does not have the C4.2 column types.
            AuditUnavailableError: the row could not be committed (store
                closed, locked, read-only, schema changed, I/O error).
        """
        if type(row) is not AuditRow:
            raise TypeError("insert takes an AuditRow")
        _check_row(row)
        values = tuple(getattr(row, name) for name in COLUMNS[1:])
        with self._lock:
            if self._closed:
                raise AuditUnavailableError("audit store is closed")
            conn = self._conn
            try:
                conn.execute("BEGIN IMMEDIATE")
                try:
                    version = conn.execute("PRAGMA user_version").fetchone()[0]
                    if version != SCHEMA_VERSION:
                        raise AuditUnavailableError("audit store schema changed")
                    seq = conn.execute(_INSERT, values).lastrowid
                    head = None
                    if self._chain:
                        head = self._link(conn, int(seq), values)
                    conn.execute("COMMIT")
                except BaseException:
                    if conn.in_transaction:
                        conn.execute("ROLLBACK")
                    raise
            except sqlite3.Error:
                raise AuditUnavailableError(
                    "audit event could not be committed"
                ) from None
        if head is not None and self._checkpointer is not None:
            try:
                self._checkpointer.link(int(seq), head)
            except Exception:  # noqa: BLE001 - a checkpoint never fails a write
                _LOG.warning("audit checkpoint could not be written")
        return int(seq)

    @staticmethod
    def _link(conn: sqlite3.Connection, seq: int, values: tuple[object, ...]) -> str:
        """Append the chain link for event ``seq`` (inside its transaction)."""
        row = conn.execute(
            "SELECT hash FROM audit_chain ORDER BY event_seq DESC LIMIT 1"
        ).fetchone()
        prev = _chain.GENESIS if row is None else row[0]
        columns = dict(zip(COLUMNS, (seq, *values), strict=True))
        head = _chain.link_hash(prev, columns)
        conn.execute(
            "INSERT INTO audit_chain VALUES (?, ?, ?, ?)",
            (seq, prev, head, _chain.CHAIN_VERSION),
        )
        return head

    @property
    def chained(self) -> bool:
        """Whether this store keeps the M-10 hash chain."""
        return self._chain

    def head(self) -> tuple[int, str] | None:
        """The chain head ``(seq, hash)``, or ``None`` (empty or unchained)."""
        if not self._chain:
            return None
        with self._lock:
            if self._closed:
                raise AuditUnavailableError("audit store is closed")
            try:
                row = self._conn.execute(
                    "SELECT event_seq, hash FROM audit_chain "
                    "ORDER BY event_seq DESC LIMIT 1"
                ).fetchone()
            except sqlite3.Error:
                raise AuditUnavailableError("audit chain could not be read") from None
        return None if row is None else (int(row[0]), str(row[1]))

    def checkpoint(self) -> bool:
        """Write a checkpoint of the current chain head now (M-10).

        Returns ``False`` when there is nothing to checkpoint (unchained,
        no checkpointer, or no events). A failure to write raises.
        """
        head = self.head()
        if head is None or self._checkpointer is None:
            return False
        self._checkpointer.write(*head)
        return True

    def last_seq(self) -> int:
        """The highest committed ``seq`` (0 when empty); for export lag (M-10)."""
        with self._lock:
            if self._closed:
                raise AuditUnavailableError("audit store is closed")
            try:
                row = self._conn.execute("SELECT MAX(seq) FROM audit_events").fetchone()
            except sqlite3.Error:
                raise AuditUnavailableError("audit events could not be read") from None
        return int(row[0] or 0)

    def read_after(self, after_seq: int, limit: int) -> tuple[AuditRow, ...]:
        """Committed rows with ``seq > after_seq``, oldest first, at most ``limit``.

        For exporters (M-10): bounded, read-only, from the persisted store.
        """
        if type(after_seq) is not int or after_seq < 0:
            raise ValueError("after_seq must be a non-negative int")
        if type(limit) is not int or not 1 <= limit <= 10_000:
            raise ValueError("limit must be an int from 1 to 10000")
        with self._lock:
            if self._closed:
                raise AuditUnavailableError("audit store is closed")
            try:
                rows = self._conn.execute(
                    _SELECT + " WHERE seq > ? ORDER BY seq LIMIT ?", (after_seq, limit)
                ).fetchall()
            except sqlite3.Error:
                raise AuditUnavailableError("audit events could not be read") from None
        return tuple(AuditRow(*row) for row in rows)

    # -------------------------------------------------------------- reads

    def read(
        self, request_id: str | None = None, *, limit: int | None = None
    ) -> tuple[AuditRow, ...]:
        """Return committed rows ordered by ``seq``, optionally for one request.

        Args:
            request_id: only this request's rows, if given.
            limit: at most this many rows (the first in ``seq`` order), applied
                as an SQL ``LIMIT`` so no more rows are loaded (D-17). ``None``
                reads every matching row, as reconstruction needs.

        Raises:
            AuditUnavailableError: the store is closed or cannot be read.
        """
        if request_id is not None and type(request_id) is not str:
            raise TypeError("request_id must be a str")
        if limit is not None and (type(limit) is not int or limit < 1):
            raise ValueError("limit must be a positive int")
        sql = _SELECT
        params: tuple[object, ...] = ()
        if request_id is not None:
            sql += " WHERE request_id = ?"
            params = (request_id,)
        sql += " ORDER BY seq"
        if limit is not None:
            sql += " LIMIT ?"
            params += (limit,)
        with self._lock:
            if self._closed:
                raise AuditUnavailableError("audit store is closed")
            try:
                rows = self._conn.execute(sql, params).fetchall()
            except sqlite3.Error:
                raise AuditUnavailableError("audit events could not be read") from None
        return tuple(AuditRow(*row) for row in rows)

    # -------------------------------------------------------------- close

    def close(self) -> None:
        """Close the connection. Later inserts and reads raise. Idempotent."""
        final = None
        if self._checkpointer is not None:
            try:
                final = self.head()
            except AuditUnavailableError:
                final = None
        with self._lock:
            if self._closed:
                return
            self._closed = True
            self._conn.close()
        if final is not None and self._checkpointer is not None:
            try:
                self._checkpointer.final(*final)
            except Exception:  # noqa: BLE001 - closing never fails on it
                _LOG.warning("final audit checkpoint could not be written")

    def __enter__(self) -> AuditStore:
        """Use the store as a context manager."""
        return self

    def __exit__(self, *exc_info: object) -> None:
        """Close the store."""
        self.close()
