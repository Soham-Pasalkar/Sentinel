"""Audit export (M-10; owner direction, decision record §12 rev. 27).

Exports are **read from the persisted audit store**, never from the request
path: an ``ExportPump`` runs in its own thread, reads committed rows after a
cursor (``AuditStore.read_after``) and hands them, in bounded batches, to any
``AuditExporter`` (an object with ``export(records)``). Nothing an exporter
does can reach an enforcement decision: the pump never writes the audit store
and no request waits for it.

**Backpressure and drops.** The pump is pull-based: it holds at most one batch
in memory, reads the next batch only after the exporter accepted the last,
and so never queues unboundedly and **never drops** a record. When the
exporter is slow or down, records stay in the store and the lag grows
(``status()["behind"]``); the pump retries the same batch with exponential
backoff. **Delivery is at least once**: the cursor (persisted atomically
after each accepted batch, if ``cursor_path`` is given) can trail a batch the
exporter accepted just before a crash, so consumers deduplicate on
``event_id``.

**The backlog is a position, not a queue.** Pending records are the audit
store's own rows after the cursor, so an outage costs no extra storage or
memory; the store's own growth (and, when its disk is full, enforcement
failing closed with ``AUDIT_UNAVAILABLE``) is unchanged by export. The cursor
names the ``event_id`` at its position: if the store was restored from a
backup or replaced, the row there differs, and the pump **stops with
``cursor_mismatch``** instead of silently skipping records whose ``seq`` is
reused. ``status()`` reports the backlog size, the oldest pending record and
its age, consecutive failures and the last success; ``on_alert`` is called
when a backlog or age threshold is first crossed, or the cursor mismatches.

**Content.** A record is exactly the persisted C4.2 columns (G-3: structural
metadata only, never arguments, credentials or tool output), with ``detail``
parsed as JSON. With a ``SubjectKeyring``, ``agent_id`` and ``session_id``
are replaced by keyed pseudonyms (``ps1:``), which become unlinkable when the
agent's key is destroyed (``ps1:erased`` for records exported afterwards).
"""

from __future__ import annotations

import json
import logging
import os
import threading
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import IO, Any, Protocol

from sentinel.store import COLUMNS, AuditRow, AuditStore

__all__ = [
    "EXPORT_SCHEMA",
    "AuditExporter",
    "CursorMismatchError",
    "ExportPump",
    "JsonLinesExporter",
    "SiemExporter",
    "export_record",
]

_LOG = logging.getLogger(__name__)


class CursorMismatchError(ValueError):
    """The saved cursor does not name the same record in this store."""


EXPORT_SCHEMA = "sentinel.audit.export/1"
MAX_BATCH = 10_000


class AuditExporter(Protocol):
    """Anything that accepts a batch of export records (or raises)."""

    def export(self, records: Sequence[Mapping[str, Any]]) -> None:
        """Deliver ``records`` durably, or raise to have them retried."""


def export_record(row: AuditRow, keyring: Any = None) -> dict[str, Any]:
    """One export record: the persisted columns, optionally pseudonymised."""
    record: dict[str, Any] = {name: getattr(row, name) for name in COLUMNS}
    if record["detail"] is not None:
        try:
            record["detail"] = json.loads(record["detail"])
        except ValueError:
            record["detail"] = None  # never pass on text that is not JSON
    if keyring is not None:
        agent = record["agent_id"]
        if agent is not None:
            record["agent_id"] = keyring.pseudonym(agent, agent, label="agent")
            if record["session_id"] is not None:
                record["session_id"] = keyring.pseudonym(
                    agent, record["session_id"], label="session"
                )
        elif record["session_id"] is not None:
            record["session_id"] = None  # no subject to key it with: omitted
    record["schema"] = EXPORT_SCHEMA
    return record


def _line(record: Mapping[str, Any]) -> str:
    # ASCII-only, so control and bidi characters arrive escaped.
    return json.dumps(record, sort_keys=True, ensure_ascii=True, separators=(",", ":"))


class JsonLinesExporter:
    """Appends records as JSON lines to a file (fsynced) or a text stream."""

    def __init__(self, target: str | os.PathLike[str] | IO[str]) -> None:
        """A path (appended to) or an open text stream."""
        if isinstance(target, str | os.PathLike):
            path = Path(os.fspath(target)).absolute()
            if not path.parent.is_dir():
                raise ValueError("export directory does not exist")
            self._path: str | None = str(path)
            self._stream: IO[str] | None = None
        else:
            self._path, self._stream = None, target

    def export(self, records: Sequence[Mapping[str, Any]]) -> None:
        """Write every record, then flush (and fsync a file)."""
        text = "".join(_line(r) + "\n" for r in records)
        if self._stream is not None:
            self._stream.write(text)
            self._stream.flush()
            return
        if self._path is None:  # pragma: no cover - set in __init__
            raise RuntimeError("no export target")
        fd = os.open(self._path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        try:
            os.write(fd, text.encode("ascii"))
            os.fsync(fd)
        finally:
            os.close(fd)


class SiemExporter:
    """A generic SIEM boundary: newline-delimited JSON envelopes to ``send``.

    ``send(payload: bytes)`` is the application's transport (HTTP event
    collector, syslog over TLS, a queue producer); it must raise when the
    batch was not accepted.
    """

    def __init__(self, send: Callable[[bytes], None], *, source: str = "sentinel"):
        """Keep the transport and the source label."""
        if not callable(send):
            raise ValueError("send must be callable")
        self._send = send
        self._source = source

    def export(self, records: Sequence[Mapping[str, Any]]) -> None:
        """Send one batch as NDJSON envelopes."""
        payload = "".join(
            _line({"source": self._source, "event": record}) + "\n"
            for record in records
        )
        self._send(payload.encode("ascii"))


class ExportPump:
    """Moves committed audit rows to an exporter, off the request path."""

    def __init__(
        self,
        store: AuditStore,
        exporter: AuditExporter,
        *,
        cursor_path: str | os.PathLike[str] | None = None,
        batch_size: int = 500,
        poll_seconds: float = 0.5,
        max_backoff_seconds: float = 60.0,
        keyring: Any = None,
        alert_backlog: int | None = None,
        alert_age_seconds: float | None = None,
        on_alert: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        """Configure the pump; ``start()`` runs it in a daemon thread."""
        if not callable(getattr(exporter, "export", None)):
            raise ValueError("exporter must have an export method")
        if type(batch_size) is not int or not 1 <= batch_size <= MAX_BATCH:
            raise ValueError("batch_size must be an int from 1 to 10000")
        self._store = store
        self._exporter = exporter
        self._batch = batch_size
        self._poll = poll_seconds
        self._max_backoff = max_backoff_seconds
        self._keyring = keyring
        self._cursor_path = (
            None
            if cursor_path is None
            else str(Path(os.fspath(cursor_path)).absolute())
        )
        self._cursor, self._cursor_event = self._load_cursor()
        self._alert_backlog = alert_backlog
        self._alert_age = alert_age_seconds
        self._on_alert = on_alert
        self._alerting = False
        self._consecutive = 0
        self._last_success: str | None = None
        self._mismatch = False
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._failures = 0
        self._delivered = 0
        self._last_error: str | None = None
        self._lock = threading.Lock()

    # ------------------------------------------------------------- cursor

    def _load_cursor(self) -> tuple[int, str | None]:
        if self._cursor_path is None or not os.path.exists(self._cursor_path):
            return 0, None
        try:
            with open(self._cursor_path, encoding="ascii") as handle:
                doc = json.loads(handle.read(4096))
            seq, event_id = doc["seq"], doc["event_id"]
        except (ValueError, OSError, KeyError, TypeError):
            raise ValueError("export cursor is unreadable") from None
        if (
            set(doc) != {"v", "seq", "event_id"}
            or doc["v"] != 1
            or type(seq) is not int
            or seq < 0
            or (seq == 0) != (event_id is None)
            or (event_id is not None and type(event_id) is not str)
        ):
            raise ValueError("export cursor is unreadable")
        return seq, event_id

    def _save_cursor(self, value: int, event_id: str | None) -> None:
        if self._cursor_path is None:
            return
        temp = self._cursor_path + ".tmp"
        with open(temp, "w", encoding="ascii") as handle:
            handle.write(json.dumps({"v": 1, "seq": value, "event_id": event_id}))
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temp, self._cursor_path)

    def _check_position(self) -> None:
        """The cursor must still name the same record (restore or swap)."""
        if self._cursor == 0:
            return
        at = self._store.read_after(self._cursor - 1, 1)
        if not at or at[0].seq != self._cursor or at[0].event_id != self._cursor_event:
            self._mismatch = True
            raise CursorMismatchError("the export cursor names another record")

    # ---------------------------------------------------------------- work

    def run_once(self) -> int:
        """Export at most one batch; the number of records delivered.

        Raises whatever the store or the exporter raised (the cursor does not
        move, so the same batch is offered again).
        """
        self._check_position()
        rows = self._store.read_after(self._cursor, self._batch)
        if not rows:
            return 0
        records = [export_record(row, self._keyring) for row in rows]
        self._exporter.export(records)
        last = rows[-1].seq
        if last is None:  # pragma: no cover - committed rows have a seq
            raise RuntimeError("a committed row has no seq")
        self._save_cursor(last, rows[-1].event_id)
        with self._lock:
            self._cursor, self._cursor_event = last, rows[-1].event_id
            self._delivered += len(rows)
            self._consecutive = 0
            self._last_success = datetime.now(UTC).isoformat()
        return len(rows)

    def _loop(self) -> None:
        backoff = self._poll
        while not self._stop.is_set():
            try:
                moved = self.run_once()
                backoff = self._poll
                with self._lock:
                    self._last_error = None
            except Exception as exc:  # noqa: BLE001 - isolated from enforcement
                moved = 0
                with self._lock:
                    self._failures += 1
                    self._consecutive += 1
                    self._last_error = type(exc).__name__
                self._maybe_alert()
                backoff = min(max(backoff, self._poll) * 2, self._max_backoff)
                _LOG.warning("audit export failed (%s); will retry", type(exc).__name__)
                self._stop.wait(backoff)
                continue
            self._maybe_alert()
            if moved < self._batch:
                self._stop.wait(self._poll)

    def start(self) -> None:
        """Run in a daemon thread (idempotent)."""
        if self._thread is not None:
            return
        self._thread = threading.Thread(
            target=self._loop, name="sentinel-audit-export", daemon=True
        )
        self._thread.start()

    def stop(self, timeout: float = 5.0) -> bool:
        """Stop after the current batch; True if the thread ended in time."""
        self._stop.set()
        if self._thread is None:
            return True
        self._thread.join(timeout)
        return not self._thread.is_alive()

    def status(self) -> dict[str, Any]:
        """Operational signals (no record content).

        ``backlog``: committed records not yet delivered; ``oldest_pending_seq``
        and ``oldest_pending_age_seconds``: the next record to deliver;
        ``consecutive_failures``, ``failures``, ``last_error`` (a type name),
        ``last_success`` (UTC ISO time) and ``cursor_mismatch``.
        """
        oldest: tuple[AuditRow, ...] = ()
        backlog = None
        if not self._store_closed():
            oldest = self._store.read_after(self._cursor, 1)
            backlog = max(self._store.last_seq() - self._cursor, 0)
        age = None
        if oldest:
            try:
                then = datetime.fromisoformat(oldest[0].occurred_at)
                age = max((datetime.now(UTC) - then).total_seconds(), 0.0)
            except (ValueError, TypeError):
                age = None
        with self._lock:
            return {
                "cursor": self._cursor,
                "behind": bool(oldest),
                "backlog": backlog,
                "oldest_pending_seq": oldest[0].seq if oldest else None,
                "oldest_pending_age_seconds": age,
                "delivered": self._delivered,
                "failures": self._failures,
                "consecutive_failures": self._consecutive,
                "last_error": self._last_error,
                "last_success": self._last_success,
                "cursor_mismatch": self._mismatch,
            }

    def _maybe_alert(self) -> None:
        """Call ``on_alert`` once each time a threshold is first crossed."""
        if self._on_alert is None:
            return
        try:
            status = self.status()
            over = (
                status["cursor_mismatch"]
                or (
                    self._alert_backlog is not None
                    and (status["backlog"] or 0) > self._alert_backlog
                )
                or (
                    self._alert_age is not None
                    and (status["oldest_pending_age_seconds"] or 0.0) > self._alert_age
                )
            )
            if over and not self._alerting:
                self._on_alert(status)
            self._alerting = bool(over)
        except Exception:  # noqa: BLE001 - alerting never affects export
            _LOG.warning("audit export alert failed")

    def _store_closed(self) -> bool:
        return bool(getattr(self._store, "_closed", False))
