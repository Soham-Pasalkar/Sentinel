# Contract D proposal: pseudonymised primary-store identifiers and a keyed stored digest

Status: **proposal, not approved** (decision record §12 rev. 28). Nothing here is implemented in the primary audit store.

## 1. What exists today, and what does not

| Capability | Status |
|---|---|
| Per-subject keys, keyed pseudonyms (`ps1:`), tombstones, `erase`, `rotate` (`sentinel.erasure`) | Implemented (M-10) |
| Pseudonymised **exports** (`ExportPump(keyring=...)`); erasure makes exported pseudonyms unlinkable | Implemented (M-10) |
| Hash chain over stored rows, unaffected by keyring erasure | Implemented (M-10, opt-in) |
| Pseudonymised identifiers **in `audit_events`** | **Not implemented** (contract D) |
| Keyed `action_digest` in `audit_events` | **Not implemented** (contract D) |
| Erasure covering the primary store | **Not possible** without D: agent and session ids are stored as written |

## 2. Records affected

| Where | Field | Today | Proposed |
|---|---|---|---|
| `audit_events` column | `agent_id` | registered id, `[invalid]`, `[unregistered]` | `ps2:` pseudonym of a registered id; the placeholders unchanged |
| `audit_events` column | `session_id` | valid id or `[invalid]` | `ps2:` pseudonym, keyed by the **root agent's** subject key |
| `audit_events` column | `action_digest` | SHA-256 over request id, agent, tool and canonical arguments | `kd1:` + HMAC-SHA256(K_digest, digest) (§4) |
| `detail` of `DELEGATION_*` events | `issuer`, `root` | agent ids | pseudonyms |
| `detail` of `APPROVAL_*` events | `approver` | approver id | pseudonym under an approver subject key |
| `detail` of `DECISION` | `delegation.root` | agent id | pseudonym |
| Unchanged | `tool`, `policy_version`, `reason`, `decision`, `execution`, event types, `request_id`, `seq` | | |

`request_id`, ticket ids and capability ids are random and carry no subject data, so they stay as they are.

## 3. Key hierarchy and storage

```text
KEK (operator-held: KMS / HSM key, or a file outside the audit host)
 ├─ K_digest  (one, versioned: kd1-<n>)        wraps → keyring
 └─ K_subject (one per agent or approver, versioned)   wraps → keyring
```

- **Where keys live.** Subject keys and `K_digest` sit in the `SubjectKeyring` file, never in the audit store. In production they are wrapped (AES-KW or KMS envelope) by a KEK the audit host cannot export.
- **Unwrapping.** Keys are unwrapped into process memory only. That memory is inside the AT6 boundary, as today.
- **Dependencies.** Wrapping needs either a KMS client (an application dependency) or an AEAD primitive. The core has neither, so **D needs a decision on adding a crypto dependency** (for example, `cryptography` as an optional extra).

## 4. Formats

- **Identifier pseudonym:** `ps2:<key generation>:<HMAC-SHA256(K_subject, "agent\n" + id)>`. Sessions use the label `session`. The generation lets a reader pick the right key after rotation.
- **Keyed digest:** `kd1:<key version>:<HMAC-SHA256(K_digest, action_digest)>`.
  - **Why keyed:** today's unkeyed digest lets anyone holding the database test guessed arguments (a confirmation attack), and a keyed digest prevents that.
  - **What still works:** the single-use guard and approvals keep using the in-memory unkeyed digest; only the *stored* value changes.
- **Erased identifier:** stays as stored (a `ps2:` value). After its key is destroyed it is unlinkable; nothing is rewritten.

## 5. Rotation and recovery

- **Subject keys.** A new generation applies to new events only; older events keep their generation tag. Rotation is therefore a deliberate erasure of linkability for the old generation, unless the old generation is retained, which is an operator choice.
- **`K_digest`.** Rotation is versioned the same way. Verifying an old digest needs the old version. Destroying it makes old digests unverifiable, but not wrong.
- **Recovery.** Losing the keyring loses all linkability, which fails toward erasure and never exposes data. Restoring the keyring from a backup **re-creates erased keys** (§7).

## 6. Crypto-shredding and tombstones

- **`erase(subject)`** destroys every generation of the subject key and records a salted tombstone (as implemented today), so the subject is never re-keyed under the same id.
- **Afterwards:**
  - its rows remain (append-only);
  - their pseudonyms can no longer be linked to the subject or to each other across sessions;
  - no row or chain link changes.
- **New records for an erased id** must be refused or written as `ps2:erased`. This is a **decision**: the first loses audit continuity for a re-registered agent, the second conflates all erased subjects.

## 7. Backup limits (stated, not solved)

- **Keyring backups.** A backup taken before an erasure still holds the key. The guarantee needs either keyring backups excluded or given short retention, or every backup encrypted under a KEK that is rotated and destroyed on schedule.
- **Audit store backups.** These hold only pseudonyms, so they need no special handling once the key is gone.
- **Restores.** Restoring a keyring backup older than an erasure **un-erases** the subject. Restores must replay the tombstone log, kept append-only in a separate, backed-up file without keys, and re-destroy listed keys before use.

## 8. Reconstruction and the hash chain

- **Reconstruction (C4.4)** reads event types, decisions and execution states; none are pseudonymised. Per-request classification is unchanged. Cross-request queries by agent need the subject key, so `sentinel-audit reconstruct --agent X` would compute X's pseudonym and fails after erasure (intended).
- **The hash chain** hashes the row *as stored* (pseudonyms and keyed digests), so erasure never invalidates it. A store written partly before and partly after D's migration chains both forms unchanged: D never rewrites existing rows.

## 9. Migration and compatibility

- **D changes approved contracts:**
  - the C4.2 *content* of `agent_id`, `session_id` and `action_digest` (the column types stay TEXT);
  - G-3's identifier rules;
  - the D-07 "stored digest equals action digest" property;
  - `SentinelClient.audit_events` output.
- **Migration is forward-only.** Rows written before D stay in clear, because the append-only property forbids rewriting them.
- **The choice:** either a new store file for post-D events (clean separation), or a `schema_version` bump to 2 for new rows in the same file (readers must handle both). Recommendation: **a new store file at enablement**, with the chain anchored across the boundary by a final checkpoint of the old store recorded in the new store's first checkpoint.
- **Compatibility.** Opt-in config (`audit_pseudonymise=True` plus a keyring and KEK). Default off, preserving v1 behaviour and tests.

## 10. Threat model and residual risks

- **Protects against:** a reader of the audit store or its backups, or an exporter downstream, linking events to a person or agent after erasure; and confirmation attacks on stored action digests.
- **Does not protect against:**
  - code in the process (AT6), which holds unwrapped keys;
  - an operator who keeps keyring backups (§7);
  - linkage through other columns (tool and timing patterns can re-identify);
  - rows written before enablement;
  - `tool` names that themselves identify a subject (a deployment choice).

## 11. Owner decisions required

1. Approve D's contract amendments (§9): C4.2 content, G-3, D-07 and the `audit_events` API output.
2. A crypto dependency for key wrapping: an optional `cryptography` extra, or KMS only, supplied by the application.
3. Migration model: a new store file at enablement (recommended), or `schema_version` 2 in place.
4. Behaviour for an erased id that appears again: refuse, or write `ps2:erased`.
5. Rotation semantics: retain old generations (linkable) or destroy them on rotation (erasure).
6. The backup policy that is part of the guarantee (§7): accept the stated limits, or require KEK-encrypted keyring backups.
