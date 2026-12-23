# Audit integrity, erasure, export and the audit CLI

M-10 adds four things around the audit store, without changing the approved `audit_events` table (C4.2) or the event sequences (C4.4):

| Piece | Where | What it is |
|---|---|---|
| Hash chain and checkpoints | `audit_chain` side table; `sentinel.chain` | tamper evidence, opt-in |
| Cryptographic erasure | `sentinel.erasure.SubjectKeyring` | per-subject keys and keyed pseudonyms |
| Export | `sentinel.export` | JSON Lines and SIEM export of persisted records, off the request path |
| Audit CLI | `sentinel-audit` | read-only verification and reconstruction |

The pipeline is still the only writer. The chain link is written by the store in the same transaction as each event. Exporters and the CLI only read.

## Hash chain

**Opt-in (owner decision, rev. 28).** `audit_chain` is `False` by default, so the approved v1 file layout is unchanged. A deployment that needs tamper evidence must enable it explicitly *and* configure an external checkpoint location. Without checkpoints, only internal consistency is verifiable.

**The residual truncation window.** An attacker who can write the database can delete the newest events and their links undetected, back to the last checkpoint that reached durable external storage: up to `audit_checkpoint_every - 1` events, plus events written since the last close or on-demand checkpoint. Lowering `audit_checkpoint_every` shrinks the window, at the cost of one HMAC and one fsynced append per checkpoint. Calling `store.checkpoint()` at the end of a sensitive transaction closes it for that point.

```python
SentinelConfig(
    audit_db_path="/var/lib/app/audit.db",
    audit_chain=True,
    audit_checkpoint_path="/mnt/anchors/sentinel-checkpoints.jsonl",  # elsewhere
    audit_checkpoint_key=SecretStr(os.environ["SENTINEL_CHECKPOINT_KEY"]),  # >= 32 chars
    audit_checkpoint_key_id="2026-11",
    audit_checkpoint_every=1000,
)
```

- **Link.** `hash_n = SHA-256("sentinel.chain/1", hash_{n-1}, canonical_json(row_n))`. The row includes every C4.2 column, `seq` among them, and the genesis predecessor is 64 zeros. The version string is part of every link, so a future format is a new version, never a silent reinterpretation.
- **Checkpoints.** Each records `(seq, hash, created_at, key_id)`, signed with HMAC-SHA256 and appended (fsynced) to a JSON Lines file outside the audit store. One is written every `audit_checkpoint_every` events, at close, and on demand (`store.checkpoint()`). A checkpoint failure is logged and never changes an enforcement outcome. It only leaves more of the chain unanchored.
- **Opening a chained store** checks that the last link belongs to the last event and that the tail hash is correct. Otherwise the store refuses to open (`ConfigurationError`), and every call then fails closed with `AUDIT_UNAVAILABLE`. A chained file opened without `audit_chain=True` is also refused, so no unlinked event can be added. The first chained open of an existing unchained store links its existing events from genesis. Those links attest to the history *as found at that moment*.
- **Verification** (`sentinel-audit verify --db ... --checkpoints ...`) streams every row and link in constant memory. It reports the first problem and its `seq`:

  | Problem | Meaning |
  |---|---|
  | `modified` | a row no longer hashes to its link |
  | `broken_link` | a predecessor mismatch: a deletion or reordering |
  | `unchained_event` | an event without a link: inserted outside the store |
  | `orphan_link` | a link without its event: the event was deleted |
  | `unknown_version` | a link in an unknown format |
  | `truncated` | a checkpoint beyond the head |
  | `checkpoint_mismatch` | a different chain at a checkpointed position: replaced |
  | `checkpoint_forged` | a checkpoint whose signature does not verify |
  | `checkpoint_key_unknown` | a checkpoint signed with a key that was not supplied |

### Trust assumptions (the chain is tamper-evident, not tamper-proof)

- **Why checkpoints are needed.** Anyone who can write the database can recompute every link. Without checkpoints, verification proves only internal consistency. Complete replacement and truncation pass, and the tests demonstrate both.
- **What checkpoints fix.** They make history up to each checkpoint evident, provided the attacker can neither write the checkpoint location nor obtain the checkpoint key. Put the file on separate storage (another host, a WORM bucket, or a log service) and keep the key out of the audit host's backups.
- **What remains.** Changes after the last checkpoint are detectable only when they break the chain internally. Code running in the application process holds the key and can write both stores (AT6).
- **Scope.** The chain covers the `audit_events` rows only, not approvals, delegations or exports.

### Keys, frequency and recovery

- **Rotation.** Set a new `audit_checkpoint_key_id` and key, and keep the old keys for verification (`SENTINEL_CHECKPOINT_KEYS='{"2026-10": "...", "2026-11": "..."}'` or `--keys-file`). A checkpoint whose key is lost is reported as `checkpoint_key_unknown`, never accepted.
- **Frequency.** Checkpointing more often shortens the unanchored tail. Every 1,000 events plus at close is the default; lower it for low-volume, high-value deployments.
- **On a verification failure:**
  1. Preserve the database, its `-wal` file and the checkpoint file as evidence.
  2. Do not repair them in place.
  3. Start a new store at a new path (with a new checkpoint file), and investigate the old one with the read-only CLI.

  There is no automatic repair.

## Cryptographic erasure

`SubjectKeyring(path)` keeps one random 256-bit key per subject (an agent id) in its own SQLite file.

- **Pseudonyms.** `pseudonym(subject, value)` is `ps1:` followed by HMAC-SHA256 under that key. Pseudonyms are stable while the key exists and unlinkable once it is destroyed. They are never reversible.
- **`erase(subject)`.**
  - Deletes the key with `secure_delete`; the journal is in memory, so there is no unlinked journal copy.
  - Records a tombstone, `HMAC(salt, subject)`, so the subject is never silently re-keyed: later records pseudonymise to `ps1:erased`.
  - Deletes **no** audit row and **no** chain link, so verification of the chain is unaffected (tested).
- **`rotate(subject)`.** Issues a new key; older pseudonyms become unlinkable.

**With tenants (M-11), use one keyring per tenant.** The keyring keys subjects by agent id only, so a keyring shared between tenants gives the same agent id the same pseudonym in both, and erasing it in one erases it in the other (handoff finding HO-1, open).

**What erasure covers today:** identifiers Sentinel derives through the keyring, which today means exports.

**What it does not cover:**
- **The primary audit store.** Its approved C4.2 columns keep agent and session ids as written. Pseudonymising those columns is contract **D**, which is not confirmed.
- **Backups.** Keyring backups or snapshots taken before an erasure still hold the key. Exclude the keyring from backups, or give its backups a short retention.
- **Data already exported.** It keeps its pseudonyms. They become unlinkable, not deleted.
- **Storage below SQLite.** Filesystem blocks and SSD wear levelling are out of scope.

**Cryptographic erasure is not row deletion.** Rows stay (append-only); only the ability to link them is destroyed.

## Export

```python
pump = ExportPump(store, JsonLinesExporter("/var/log/sentinel/audit.jsonl"),
                  cursor_path="/var/lib/app/export.cursor", keyring=ring)
pump.start(); ...; pump.stop()
```

- **What it exports.** Records are the persisted C4.2 columns, with `detail` parsed, plus `"schema": "sentinel.audit.export/1"`. No arguments, credentials or tool output exist in them (G-3). With a keyring, `agent_id` and `session_id` are pseudonymised.
- **Off the request path.** The pump runs in its own thread and reads committed rows (`AuditStore.read_after`), at most `batch_size` (≤ 10,000) at a time. It reads the next batch only after the exporter accepted the last.
- **Backpressure: never drop.** A slow or failing exporter makes the lag grow (`status()["behind"]`). The pump retries the same batch with backoff up to `max_backoff_seconds`. Records wait in the store, and enforcement never waits for export.
- **The backlog is a position, not a queue.**
  - Pending records are the store's own rows after the cursor, so an exporter outage of any length costs **no extra storage or memory**, and the backlog is bounded by the store itself.
  - The store's own growth is unchanged by export. There is no retention yet, so plan disk capacity. If the disk fills, inserts fail and enforcement fails closed (`AUDIT_UNAVAILABLE`), with or without an exporter (tested).
  - Records are never dropped, and requests never wait for export.
- **Signals.** `pump.status()` gives `backlog` (records not yet delivered), `oldest_pending_seq`, `oldest_pending_age_seconds`, `failures`, `consecutive_failures`, `last_error` (a type name), `last_success` and `cursor_mismatch`. `ExportPump(alert_backlog=N, alert_age_seconds=S, on_alert=callback)` calls the callback when a threshold is first crossed, or on a cursor mismatch. Alerting failures are isolated.
- **Restored or replaced stores.** The cursor file (`{"v": 1, "seq": N, "event_id": ...}`) names the record at its position. If the store was restored from an older backup or replaced, that record differs, and the pump stops with `CursorMismatchError`, raising an alert, rather than silently skipping records whose `seq` is reused. Recovery is an operator decision: re-export from 0 (consumers deduplicate on `event_id`) or set a new cursor.
- **Delivery is at least once.** The cursor is saved atomically after each accepted batch. A crash between acceptance and saving re-delivers that batch, so deduplicate on `event_id`.
- **SIEM.** `SiemExporter(send)` sends newline-delimited `{"source", "event"}` envelopes to your transport. `send` must raise when a batch was not accepted.
- **OpenTelemetry.** Not added as an extra. The exporter interface already lets an application forward records to an OpenTelemetry log exporter, or any other collector, in a few lines, without a core dependency. Telemetry receives copies of persisted records and can never write the audit.

## Audit CLI

```text
sentinel-audit verify      --db audit.db [--checkpoints cp.jsonl] [--keys-file keys.json]
sentinel-audit reconstruct --db audit.db [--request-id ID] [--after-seq N]
                           [--since 2026-11-01T00:00:00] [--until ...] [--limit 1000]
```

- **Read-only.** It opens the database with SQLite `mode=ro`.
- **Output.** JSON lines, ASCII-escaped. `reconstruct` prints only the C4.4 classification of each request (decision, reason code, execution, basis, output label) and counts approval or delegation lifecycle groups separately. It never prints `detail`, arguments, credentials or output.
- **Integrity.** A request whose events are incomplete in the selected window is reported as `"integrity": "failed"`, never guessed.
- **Bounds.** At most 100,000 requests and 1,000,000 rows.
- **Errors** print only the error type (exit code 2). Verification failures exit with 1.

## Cost (local, macOS arm64, Python 3.11)

| Operation | Measured |
|---|---|
| Per call, with the chain | median 453 → 535 µs: six events per call, each with one extra indexed read, insert and SHA-256 |
| Export | about 320,000 records/s plain; 76,000 records/s pseudonymised |
| Verification | about 27,000 events/s, constant memory (11 KiB peak) |
| Storage | about 0.5 KiB per event, link included |

## Not done (needs an owner decision)

- **Contract A (approved, implemented).** The four LangGraph guard-refusal paths are audited with the existing refusal sequence: REQUEST_RECEIVED (detail `{"refused_before_evaluation": "guard"}`), then REQUEST_COMPLETED with NULL decision, `UNPROTECTED_TOOL` and `not_started`. Nothing is evaluated or run. An audit failure still refuses. Agent and session are attributed only when every guarded tool shares one trusted binding.
- **Contract D (not approved).** Pseudonymised C4.2 columns and a keyed stored digest; see [`contract_d_proposal.md`](contract_d_proposal.md). The primary store is not covered by erasure.
