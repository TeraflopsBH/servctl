# ADR-0005: File-based journal, audit, and host-wide locking

- Status: **Accepted for bootstrap scope with limits** (owner decision 2026-12-24)
- Date: 2026-12-24
- Review: M0-06
- Owner approval: 2026-12-24 (bootstrap scope; M2 conformance required before implementation)

## Context

The blueprint initially favors versioned files and structured audit records over SQLite. The M0 review found that journal schema/versioning, secure lock/open semantics, atomic durability, reconciliation/quarantine, audit schema/permissions/retention, and failure behavior were not concrete enough. The original ADR did not assert an implementation; the current core implementation and its limits are recorded under Verification.

## Decision

Use `docs/architecture/state-contract.md` as the normative contract. It specifies schema version 1 and the following concrete policy:

- operation state under `/var/lib/servctl/operations/<operation-uuid>/`, with immutable `intent.json`, atomically replaced `journal.json`, append-only `steps.jsonl`, and verified `recovery/manifest.json`/material;
- quarantine records under `/var/lib/servctl/state/quarantine/` and structured JSON Lines audit under `/var/log/servctl/audit.log`;
- a securely opened, kernel-backed exclusive lock on `/run/lock/servctl/mutation.lock`, held across mutation/recovery/reconciliation and final durable handling; a PID file is not a lock, and native locks remain authoritative;
- root-owned sensitive directories/files with 0700/0600 defaults, no-follow secure opens, same-directory temporary files, file fsync, atomic rename, and directory fsync;
- durable recovery material and immutable intent before the first native mutation, with a durable pre-mutation audit record and a step-start record before each consequential native step;
- reconciliation under the host lock before conflicting mutation or explicit recovery, without automatic replay of uncertain writes; corrupt/unknown state fails closed and unresolved resources are quarantined;
- serialized, redacted audit records with actor, correlation/operation IDs, authorization, outcome, error, and recovery fields; schema 1 disables automatic rotation/deletion and always preserves unresolved recovery material; and
- pre-mutation state/audit failure blocks native calls, while post-mutation journal/audit failure produces an uncertain/audit-failure outcome rather than clean success.

The operation contract's states and stable error codes are used by the journal. Original and recovery errors remain separate, and terminal history is not rewritten by a later recovery operation.

SQLite is deferred until queries, concurrency, or retention demonstrate a need through a separate justified ADR. A mandatory database, stale PID-file locking, and automatic replay of uncertain writes are rejected.

## Considered alternatives

- A stale PID file as the lock was rejected.
- Automatic replay of uncertain writes was rejected.
- A mandatory database was rejected for the bootstrap.
- Silent deletion/rotation of unresolved recovery material was rejected.

## Consequences

Recovery and history commands are privileged and audited where required. Retention and package removal/purge must preserve unresolved recovery material. The file-based design accepts storage growth until a separately reviewed retention/rotation contract; it is not a tamper-proof audit system against hostile root. M2 mutation implementation requires conformance with this accepted contract and the related contracts.

## Verification

Temporary-directory core tests cover lock exclusion between handles, permissions and symlink refusal, corrupt state, durable intent/recovery material, audit redaction/failure, legal transitions, and conservative reconciliation. Additional cross-process native lock coexistence, crash/interruption boundaries, full-disk/unwritable audit and additional post-mutation failures, external edits, recovery failure, and quarantine clearing still require integration and disposable-VM tests; individual two-writer, pre-/post-mutation audit, crash/reboot reconciliation, and linked-recovery cases have separate development evidence. Those tests must prove that required pre-mutation failures do not reach native mutation and that uncertain outcomes are never reported as clean success.

## Owner approval

**Approved by owner on 2026-12-24** for bootstrap scope with limits. The state contract (`docs/architecture/state-contract.md`) is accepted as the normative contract. The file-backed core and its temporary-directory tests are implemented; native lock/journal/recovery integration and ADR-0009 VM gates remain required before any mutation or support claim.

## Supersedes

None.
