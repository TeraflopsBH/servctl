# State, locking, audit, and recovery contract

- Status: Accepted for bootstrap scope with limits under ADR-0005 (owner decision 2026-12-24)
- Schema version: 1
- Scope: local file-based state for the operation engine

The M2 core includes a file-backed implementation of this contract, tested in temporary directories and in separate native Debian QEMU/KVM M2-06 and M2-07 CLI recovery runs. It uses versioned files rather than a database. SQLite requires a separate justified ADR. Production-path use beyond those configurations, remaining native lock coexistence, additional crash/reboot recovery cases, and the complete disposable-VM acceptance matrix remain pending; individual M2-08 two-writer and crash/reboot cases are recorded separately, and this is not complete evidence of native mutation safety.

## 1. Paths, identities, and secure file handling

The operation layout is:

```text
/var/lib/servctl/operations/<operation-uuid>/
  intent.json                 # immutable approved intent
  journal.json                # atomically replaced current state
  steps.jsonl                 # append-only step/recovery records
  recovery/
    manifest.json             # recovery manifest and content digests
    material/                 # optional local file copies; native references may be used
    watchdog.json             # optional operation-bound persistent recovery state
/var/lib/servctl/state/quarantine/<operation-uuid>.json
/var/log/servctl/audit.log
/run/lock/servctl/mutation.lock
```

Operation and correlation IDs are canonical UUIDs. IDs are never used as unchecked path fragments; only the validated UUID is used in the paths above. Fixed filenames prevent caller-selected journal paths.

State, audit, and runtime directories are root-owned. Sensitive directories default to 0700 and sensitive files to 0600. Before using a path, open it with directory/no-follow semantics (for example `openat` with `O_NOFOLLOW` and `O_DIRECTORY`), verify root ownership, and reject symlinks, unexpected file types, and group/other-writable sensitive paths. Create missing directories securely with mode 0700. Debian's standard `/run/lock` is a root-owned sticky `1777` ancestor; the validator permits that specific ancestor only, while `/run/lock/servctl` and every servctl state directory must remain root-owned `0700`. Other group/other-writable ancestors are still rejected. Do not follow arbitrary symlinks or use check-then-use path handling for mutation.

Every atomic file update uses a securely opened temporary file in the same directory with `O_CREAT|O_EXCL|O_NOFOLLOW`, mode 0600, followed by file `fsync`, atomic `rename`, and directory `fsync`. A temporary file is not a valid journal until the complete sequence succeeds. Recovery material and intent must be readable and content-verified before native mutation.

## 2. Host-wide mutation lock

The mutation lock is a kernel-backed advisory lock on `/run/lock/servctl/mutation.lock`, opened with create/no-follow/close-on-exec semantics after validating the runtime directory and file. Use an exclusive `flock` (or equivalent kernel lock); a PID file is not a lock and stale PIDs have no authority.

Hold the lock across execution-time authorization/revalidation, intent and recovery persistence, native apply, verification, reconciliation, recovery, final journal/audit persistence, and lock release. Process death releases the kernel lock but leaves unresolved journal state. Initial host-lock contention returns `lock_busy` (exit 5) without mutation. An insecure lock path returns `state_corrupt` (exit 7) and fails closed.

This lock coordinates servctl processes and future executors only. It does not replace APT/dpkg, systemd, network-manager, or other native locks, and it does not coordinate arbitrary external administrators.

## 3. Journal schemas

All timestamps are UTC RFC 3339 strings with an explicit offset. All digest fields are lowercase hexadecimal SHA-256. Error objects use the stable fields from the operation contract: `code`, redacted `message`, `retryable`, and `recovery_required`.

### `intent.json`

Written once before the first native mutation and never rewritten to hide a later outcome. Required fields are:

| Field | Content |
|---|---|
| `schema_version` | Integer `1` |
| `operation_id`, `correlation_id` | Validated UUIDs |
| `operation_type`, `module_version` | Stable operation type and owning module version |
| `request_digest`, `plan_digest` | Digests defined by the operation contract |
| `plan` | Engine-normalized, redacted structured plan; not a client-trusted serialized plan |
| `resource_keys`, `preconditions` | Stable affected resources and native-state fingerprints |
| `required_capabilities`, `required_privileges`, `risk` | Authorization and safety metadata |
| `confirmation` | Requester identity, confirmation policy, binding digest, and expiry |
| `actor` | Effective OS identity, invoking/audit identity where known, source interface, and authenticated principal where applicable; unavailable fields are `unknown` |
| `recovery_manifest` | Relative reference to `recovery/manifest.json` |
| `created_at_utc` | Intent creation time |

### `journal.json`

The current mutable journal is replaced atomically and contains:

| Field | Content |
|---|---|
| `schema_version`, `operation_id` | Integer `1` and the validated operation UUID |
| `phase` | A state from the operation-contract lifecycle |
| `outcome` | A state/outcome from the operation contract, or `null` while no outcome is established |
| `step_index` | Last contiguous durable step sequence; never skips a consequential step |
| `reconciliation` | `not_required`, `pending`, `unknown`, or `complete` |
| `original_error`, `recovery_error` | Independent nullable error objects; one must not overwrite the other |
| `quarantined` | Boolean resource/operation quarantine state |
| `updated_at_utc` | Last durable journal update |

Unknown schema versions, malformed JSON, invalid IDs, impossible transitions, or missing required fields are corruption for mutation purposes. They fail closed with `state_corrupt`; they are never silently migrated or reset.

### `steps.jsonl`

Each line is a JSON object with `schema_version`, contiguous 1-based `sequence`, `timestamp_utc`, `operation_id`, `correlation_id`, `event`, `step_id`, `native_operation`, and `audit_event_id`. Consequential events include `step_started`, `step_finished`, `verification`, `reconcile`, `recovery`, and `outcome`. A result object, when present, contains `status`, nullable `exit_code`, nullable `term_signal`, and a stable error object. Records are append-only and fsynced; corrections are new records, never edits to history. Secrets and raw sensitive command output are prohibited.

### Recovery and quarantine records

`recovery/manifest.json` has schema version 1 and identifies the operation, resource keys, recovery scope, native-state references, file paths where applicable, content digests, ownership/metadata requirements, and creation time. It contains only necessary native configuration/state metadata, not unnecessary secrets or user-data backups. The engine verifies the manifest and referenced content before intent is considered durable.

For the M4-N4 network recovery design, `recovery/watchdog.json` is optional recovery metadata with schema version 1, the original operation ID, plan digest, unit name, and armed state. It is created mode 0600 only after durable intent/recovery material exists and is bound to the original operation, not to a linked recovery ID. It does not replace the journal, recovery manifest, or exact recovery material; unresolved state and recovery evidence are preserved across package removal and purge.

A quarantine record has schema version 1, operation ID, affected resource keys, reason, creation time, and independent original/recovery errors. It blocks conflicting mutations for those resources. It is not deleted to make an error disappear; only a verified explicit recovery can clear it while preserving the historical records.

Explicit recovery uses a new operation ID with `recovery_of` referencing the original. The engine copies and verifies the original recovery material before native recovery, retains the original intent/journal and independent errors, and clears quarantine only after verified restoration. A failure to clear quarantine is uncertain and is not reported as clean success; recovery chains are not supported in schema 1.

## 4. Durable mutation sequence

The engine must use this order:

1. Securely open the state/runtime roots and acquire the host-wide mutation lock. Check quarantine and unresolved journals before accepting conflicting work.
2. Reauthorize the exact confirmed plan and revalidate current native preconditions while holding the lock. A stale plan is rejected for a new preview, never silently replanned.
3. Create the operation directory securely. Write and fsync recovery material and its manifest, verify their readability/digests, then write and atomically persist `intent.json` and fsync the directory. The intent is immutable after this point.
4. Append and fsync the pre-mutation audit record. Verify that intent, recovery material, and required audit are durable and that the journal is `intent_persisted`.
5. Immediately before each consequential native step, append and fsync `step_started`. Invoke only the approved backend operation. Append and fsync `step_finished` with the native exit status, signal, and error information. A crash between these records is reconciled from actual native state; it is not blindly replayed.
6. Verify actual native state. On failure, mismatch, interruption, or uncertain completion, enter reconciliation/recovery through the engine with the same authorization, locking, journaling, and audit controls. Recovery must detect external edits before overwriting anything.
7. Persist the final journal outcome atomically and append/fsync the final audit record. A clean success is returned only when both the verified outcome and required audit are durable. If either required write fails after mutation, preserve recovery evidence and report an uncertain/audit-failure outcome (exit 7), not clean success.
8. Release the lock after durable final handling. If final handling cannot be completed, leave the journal/recovery material for reconciliation and quarantine conflicting resources where possible; process exit still releases only the kernel lock.

If any required pre-mutation write fails, do not invoke the native mutation. If intent was already persisted before a later pre-mutation step fails, retain it for reconciliation rather than deleting it or claiming that no operation exists.

## 5. Reconciliation and quarantine

At mutation-engine startup, before a conflicting mutation, and during explicit recovery, the engine acquires the host lock and examines unresolved journals. Read-only `operations list/show` and `doctor` may report unresolved state but do not write, replay, or reconcile it.

Reconciliation uses read-only native inspection and the durable intent/step records. It may establish verified `succeeded`, `no_change`, `failed`, `partially_applied`, or `rolled_back` only when the corresponding native evidence exists. It must not automatically replay an uncertain write. If state is partial, uncertain, externally changed, or recovery is incomplete, it records `recovery_required`, `interrupted`, or `unknown` and quarantines affected resources.

An unknown journal version or corrupt state fails closed for mutation. If a quarantine record cannot be written, the engine must still refuse conflicting mutation and retain the unresolved journal/recovery material. External edits are never overwritten during recovery; the operator receives an explicit reconciliation requirement. Final audit or journal finalization failure must leave the operation unresolved and quarantined whenever the state store can record that transition; a completed native write alone must never produce a clean terminal success.

## 6. Audit contract

Audit records are JSON Lines in `/var/log/servctl/audit.log`. Each record contains:

- `schema_version`, unique `event_id`, and `timestamp_utc`;
- `event`, nullable `correlation_id`/`operation_id`, and nullable `operation_type`;
- actor attribution, source interface, redacted resource keys, and nullable plan digest;
- authorization decision, nullable outcome/error, and recovery status.

Writes are serialized with the mutation lock or a dedicated kernel-backed audit lock, use append/no-follow/close-on-exec semantics, and use mode 0600. Pre-mutation and final records must be fsynced when required by the sequence above. The log is an append-only local convention, not tamper-proof storage against a compromised root user. Secrets and unbounded raw output are never audit content.

Schema 1 disables automatic audit rotation/deletion and automatic deletion of operation or recovery material. Retain records without an automatic retention limit until a separately reviewed retention/rotation contract; unresolved recovery material is always preserved, including during package removal or purge. No silent audit disabling is permitted.

## 7. Failure behavior

| Failure | Required result |
|---|---|
| Servctl or native lock contention before intent | `lock_busy`, exit 5; no native mutation |
| Native lock contention after intent | Do not blindly retry. After a native step starts, `execution_failed`/`failed`, exit 6 only if no relevant change is verified; otherwise, including before a step, `recovery_required`/`unknown`, exit 7 |
| Insecure path, symlink, unknown schema, or corrupt state | `state_corrupt`, exit 7; fail closed and quarantine where possible |
| Recovery/intent/pre-mutation audit cannot be persisted, including an uninspectable state path such as a non-directory ancestor | No native call. If no intent is durable, `state_unavailable`/`audit_unavailable`, exit 6, `failed`; if intent is durable or its persistence is uncertain, `recovery_required`/`unknown`, exit 7; retain any intent for reconciliation |
| Native failure before a relevant write | `execution_failed`, exit 6 only when no relevant change is verified |
| Timeout, kill, disconnect, or failure after a possible write | `partial_or_uncertain` error with `partially_applied`/`recovery_required`/`unknown` outcome, exit 7; reconcile without blind retry |
| Verification mismatch or unexpected external edit | `recovery_required` or `unknown`, exit 7; do not overwrite; quarantine conflicting resources |
| Post-mutation journal/audit failure | Uncertain/audit-failure outcome, exit 7; preserve recovery evidence and do not claim clean success |
| Recovery failure | `recovery_failed`/`rollback_failed`, exit 7; retain original and recovery errors separately and quarantine |

## 8. Required verification

Integration and disposable-VM tests must cover cross-process contention, native lock coexistence, permissions, symlinks, corrupt/unknown schemas, crash boundaries before and after each write, reboot reconciliation, full-disk/unwritable audit, post-mutation audit failure, external edits, recovery failure, and quarantine clearing. Tests must prove that no required pre-mutation failure reaches a native mutation and that no uncertain outcome is reported as clean success.
