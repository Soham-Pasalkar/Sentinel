"""Per-subject keys, keyed pseudonyms and cryptographic erasure (M-10).

Owner direction (decision record §12 rev. 27): append-only audit records are
kept; erasure is **cryptographic**, by destroying a per-subject key, never by
deleting or rewriting audit rows or chain links.

A ``SubjectKeyring`` holds one random 256-bit key per subject (for Sentinel,
a subject is an agent id). ``pseudonym(subject, value)`` is
``"ps1:" + HMAC-SHA256(key_subject, label + value)``: stable while the key
exists, so a subject's records can be correlated; **unlinkable once the key is
destroyed**, because the HMAC cannot be recomputed or brute-forced without it.
No pseudonym is ever reversible, so nothing protected is stored for later
decryption.

Erasure (``erase``) deletes the key with SQLite ``secure_delete`` (the freed
page is overwritten) in a rollback-journal database (no WAL copy), and records
a **tombstone**: ``HMAC(keyring salt, subject)``. A tombstoned subject is
never silently given a new key, so its later records pseudonymise to the fixed
``ps1:erased`` and cannot be re-linked through a fresh key. A tombstone shows
only, to whoever holds the salt and guesses the subject id, that the subject
was erased.

**Scope (stated, not implied).**

* Covered: data Sentinel derives through the keyring (today, exports).
* **Not covered until contract D is confirmed:** the approved C4.2 columns of
  the primary audit store keep agent and session ids as written; erasing a
  key does not change them. Pseudonymising those columns is contract D.
* Copies of the keyring file made before an erasure (backups, snapshots)
  still contain the key; the guarantee holds only if keyring backups are
  excluded or expire. Data already exported keeps its pseudonyms, which
  become unlinkable, not deleted.
* Storage below SQLite (filesystem blocks, SSD wear levelling) is out of
  scope; ``secure_delete`` overwrites the database page only.
* Key rotation (``rotate``) issues a new key; records pseudonymised with the
  old key become unlinkable, as for erasure.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import sqlite3
import threading
from pathlib import Path

ERASED = "ps1:erased"
_CREATE = (
    "CREATE TABLE IF NOT EXISTS subject_keys (subject TEXT PRIMARY KEY NOT NULL, "
    "key BLOB NOT NULL, generation INTEGER NOT NULL)",
    "CREATE TABLE IF NOT EXISTS tombstones (marker TEXT PRIMARY KEY NOT NULL)",
    "CREATE TABLE IF NOT EXISTS keyring_meta (name TEXT PRIMARY KEY NOT NULL, "
    "value BLOB NOT NULL)",
)
MAX_SUBJECT_CHARS = 256


class SubjectKeyring:
    """Per-subject keys in their own SQLite file (never the audit store)."""

    def __init__(self, path: str | os.PathLike[str]) -> None:
        """Open or create the keyring file; its directory must exist."""
        resolved = Path(os.fspath(path)).absolute()
        if not resolved.parent.is_dir():
            raise ValueError("keyring directory does not exist")
        self.path = str(resolved)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(
            self.path, isolation_level=None, check_same_thread=False
        )
        conn = self._conn
        # The rollback journal stays in memory: a key is never copied into a
        # journal file that is later unlinked without being overwritten. A
        # crash during a keyring write can damage the file (it then fails
        # towards erasure, never towards re-linking).
        conn.execute("PRAGMA journal_mode=MEMORY")
        conn.execute("PRAGMA secure_delete=ON")  # overwrite freed content
        conn.execute("PRAGMA synchronous=FULL")
        for statement in _CREATE:
            conn.execute(statement)
        row = conn.execute(
            "SELECT value FROM keyring_meta WHERE name='salt'"
        ).fetchone()
        if row is None:
            self._salt = secrets.token_bytes(32)
            conn.execute("INSERT INTO keyring_meta VALUES ('salt', ?)", (self._salt,))
        else:
            self._salt = bytes(row[0])
        try:
            os.chmod(self.path, 0o600)
        except OSError:  # pragma: no cover - best effort on odd filesystems
            pass

    @staticmethod
    def _check(subject: str) -> None:
        if type(subject) is not str or not 0 < len(subject) <= MAX_SUBJECT_CHARS:
            raise ValueError("subject must be a non-empty str of at most 256 chars")

    def _marker(self, subject: str) -> str:
        return hmac.new(self._salt, subject.encode("utf-8"), hashlib.sha256).hexdigest()

    def _key(self, subject: str, *, create: bool) -> bytes | None:
        conn = self._conn
        row = conn.execute(
            "SELECT key FROM subject_keys WHERE subject = ?", (subject,)
        ).fetchone()
        if row is not None:
            return bytes(row[0])
        if conn.execute(
            "SELECT 1 FROM tombstones WHERE marker = ?", (self._marker(subject),)
        ).fetchone():
            return None  # erased: never re-keyed
        if not create:
            return None
        key = secrets.token_bytes(32)
        conn.execute("INSERT INTO subject_keys VALUES (?, ?, 1)", (subject, key))
        return key

    def pseudonym(self, subject: str, value: str, *, label: str = "id") -> str:
        """The keyed pseudonym of ``value``; ``ps1:erased`` once erased."""
        self._check(subject)
        if type(value) is not str or type(label) is not str:
            raise ValueError("value and label must be str")
        with self._lock:
            key = self._key(subject, create=True)
        if key is None:
            return ERASED
        message = f"{label}\n{value}".encode()
        return "ps1:" + hmac.new(key, message, hashlib.sha256).hexdigest()

    def erased(self, subject: str) -> bool:
        """Whether ``subject``'s key was destroyed."""
        self._check(subject)
        with self._lock:
            return bool(
                self._conn.execute(
                    "SELECT 1 FROM tombstones WHERE marker = ?",
                    (self._marker(subject),),
                ).fetchone()
            )

    def erase(self, subject: str) -> bool:
        """Destroy ``subject``'s key (cryptographic erasure); True if one existed.

        The audit store is not touched: no row or chain link is deleted.
        """
        self._check(subject)
        with self._lock:
            conn = self._conn
            conn.execute("BEGIN IMMEDIATE")
            try:
                gone = conn.execute(
                    "DELETE FROM subject_keys WHERE subject = ?", (subject,)
                ).rowcount
                conn.execute(
                    "INSERT OR IGNORE INTO tombstones VALUES (?)",
                    (self._marker(subject),),
                )
                conn.execute("COMMIT")
            except BaseException:
                conn.execute("ROLLBACK")
                raise
        return bool(gone)

    def rotate(self, subject: str) -> None:
        """Replace ``subject``'s key; older pseudonyms become unlinkable."""
        self._check(subject)
        with self._lock:
            if self._key(subject, create=False) is None:
                raise KeyError("no live key for this subject")
            self._conn.execute(
                "UPDATE subject_keys SET key = ?, generation = generation + 1 "
                "WHERE subject = ?",
                (secrets.token_bytes(32), subject),
            )

    def close(self) -> None:
        """Close the keyring file."""
        with self._lock:
            self._conn.close()
