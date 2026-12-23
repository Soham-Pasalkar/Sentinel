"""``sentinel-audit``: a read-only command over the audit store (M-10).

Commands::

    sentinel-audit verify      --db AUDIT.db [--checkpoints FILE] [--keys-file F]
    sentinel-audit reconstruct --db AUDIT.db [--request-id ID]
                               [--after-seq N] [--since T] [--until T] [--limit N]

The database is opened **read-only** (SQLite ``mode=ro``); nothing here can
change an audit record, a chain link or enforcement state. Checkpoint keys
come from ``--keys-file`` or the ``SENTINEL_CHECKPOINT_KEYS`` environment
variable (JSON ``{"key id": "secret"}``), never from the command line.

Output is JSON lines, ASCII-escaped. ``reconstruct`` prints, per request, only
the C4.4 classification (decision, reason code, execution, basis, output
label), never ``detail``, arguments, credentials or tool output. Work is
bounded: at most ``--limit`` requests (default 1,000, maximum 100,000) built
from at most 1,000,000 rows. Exit status: 0 ok, 1 verification or integrity
failure, 2 usage or I/O error.
"""

from __future__ import annotations

import argparse
import json
import os
import sqlite3
import sys
from collections.abc import Sequence
from typing import IO, Any

from sentinel.audit import reconstruct
from sentinel.chain import open_read_only, read_checkpoints, verify_chain
from sentinel.exceptions import AuditIntegrityError
from sentinel.store import COLUMNS, AuditRow

MAX_REQUESTS = 100_000
MAX_ROWS = 1_000_000
MAX_KEYS_BYTES = 65_536


def _emit(out: IO[str], document: dict[str, Any]) -> None:
    out.write(json.dumps(document, sort_keys=True, ensure_ascii=True) + "\n")


def _keys(path: str | None) -> dict[str, bytes]:
    if path is not None:
        with open(path, "rb") as handle:
            raw = handle.read(MAX_KEYS_BYTES + 1)
    else:
        raw = os.environ.get("SENTINEL_CHECKPOINT_KEYS", "").encode()
    if not raw:
        return {}
    if len(raw) > MAX_KEYS_BYTES:
        raise ValueError("checkpoint keys exceed their bound")
    doc = json.loads(raw)
    if not isinstance(doc, dict) or not all(
        type(k) is str and type(v) is str for k, v in doc.items()
    ):
        raise ValueError("checkpoint keys must be a JSON object of strings")
    return {k: v.encode("utf-8") for k, v in doc.items()}


def _verify(args: argparse.Namespace, out: IO[str]) -> int:
    checkpoints = read_checkpoints(args.checkpoints) if args.checkpoints else ()
    keys = _keys(args.keys_file)
    conn = open_read_only(args.db)
    try:
        report = verify_chain(conn, checkpoints, keys)
    finally:
        conn.close()
    summary = report.summary()
    summary["checkpoints_given"] = len(checkpoints)
    if report.ok and not checkpoints:
        summary["warning"] = (
            "no checkpoints: only internal consistency was verified; a "
            "replaced or truncated chain cannot be detected"
        )
    _emit(out, {"command": "verify", **summary})
    return 0 if report.ok else 1


def _rows(args: argparse.Namespace) -> list[AuditRow]:
    where, params = ["seq > ?"], [args.after_seq]
    if args.request_id is not None:
        where.append("request_id = ?")
        params.append(args.request_id)
    if args.since is not None:
        where.append("occurred_at >= ?")
        params.append(args.since)
    if args.until is not None:
        where.append("occurred_at < ?")
        params.append(args.until)
    query = (
        f"SELECT {', '.join(COLUMNS)} FROM audit_events "  # noqa: S608 - constants
        f"WHERE {' AND '.join(where)} ORDER BY seq LIMIT ?"
    )
    conn = open_read_only(args.db)
    try:
        records = conn.execute(query, (*params, MAX_ROWS + 1)).fetchall()
    finally:
        conn.close()
    if len(records) > MAX_ROWS:
        raise ValueError("the selection exceeds 1,000,000 rows; narrow it")
    return [AuditRow(*record) for record in records]


def _reconstruct(args: argparse.Namespace, out: IO[str]) -> int:
    rows = _rows(args)
    by_request: dict[str, list[AuditRow]] = {}
    for row in rows:
        if row.request_id in by_request or len(by_request) < args.limit:
            by_request.setdefault(row.request_id, []).append(row)
    status, requests, lifecycle = 0, 0, 0
    for request_id, request_rows in by_request.items():
        try:
            state = reconstruct(request_rows).get(request_id)
        except AuditIntegrityError:
            # Reported per request; a window can start mid-request.
            _emit(out, {"request_id": request_id, "integrity": "failed"})
            status, requests = 1, requests + 1
            continue
        if state is None:
            # Approval and delegation lifecycle events (keyed by ticket or
            # capability id) are not requests; reconstruction skips them.
            lifecycle += 1
            continue
        requests += 1
        _emit(
            out,
            {
                "request_id": request_id,
                "decision": None if state.decision is None else state.decision.value,
                "reason": state.reason,
                "execution": state.execution.value,
                "basis": state.basis,
                "completed": state.completed,
                "output": state.output,
                "integrity": "ok",
            },
        )
    _emit(out, {"command": "reconstruct", "requests": requests, "lifecycle": lifecycle})
    return status


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sentinel-audit", description="Read-only Sentinel audit tools."
    )
    sub = parser.add_subparsers(dest="command", required=True)
    verify = sub.add_parser("verify", help="verify the hash chain")
    verify.add_argument("--db", required=True)
    verify.add_argument("--checkpoints")
    verify.add_argument("--keys-file")
    rec = sub.add_parser("reconstruct", help="classify requests (C4.4)")
    rec.add_argument("--db", required=True)
    rec.add_argument("--request-id")
    rec.add_argument("--after-seq", type=int, default=0)
    rec.add_argument("--since", help="ISO 8601 lower bound on occurred_at")
    rec.add_argument("--until", help="ISO 8601 upper bound (exclusive)")
    rec.add_argument("--limit", type=int, default=1_000)
    return parser


def main(argv: Sequence[str] | None = None, out: IO[str] | None = None) -> int:
    """Run the command; the exit status."""
    out = sys.stdout if out is None else out
    parser = _parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return 2 if exc.code else 0
    try:
        if args.command == "verify":
            return _verify(args, out)
        if not 1 <= args.limit <= MAX_REQUESTS or args.after_seq < 0:
            raise ValueError("--limit must be 1 to 100000 and --after-seq >= 0")
        return _reconstruct(args, out)
    except (OSError, ValueError, sqlite3.Error) as exc:
        # The error type only: never paths or content from the database.
        _emit(out, {"command": args.command, "error": type(exc).__name__})
        return 2


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
