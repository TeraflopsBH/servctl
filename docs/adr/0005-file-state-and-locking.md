# ADR-0005: File-based journal, audit, and host-wide locking

- Status: Proposed for M0 review; required before mutation implementation
- Date: 2026-12-24

## Context

The blueprint initially favors versioned operation files and structured audit records over SQLite. Crash consistency, concurrent writers, and recovery require durable state.

## Decision

Draft file-based state under `/var/lib/servctl/operations/<id>/` and `/var/lib/servctl/state/`, with structured audit records under `/var/log/servctl/`. Use a securely opened, kernel-backed advisory host-wide mutation lock rather than a stale PID file. Persist intent and usable recovery material before the first native mutation, using atomic writes and appropriate directory synchronization.

Sensitive directories/files default to 0700/0600. Unknown journal versions and corrupt state fail closed for mutation. Locks coordinate servctl processes, not arbitrary external tools; native APT/dpkg locks remain authoritative. Audit writes are serialized and redacted. If required intent, recovery material, or pre-mutation audit cannot be persisted, refuse to mutate. After mutation, audit failure produces an uncertain/audit-failure outcome rather than clean success.

SQLite is deferred until queries, concurrency, or retention demonstrate a need.

## Considered alternatives

- A stale PID file as the lock was rejected.
- Automatic replay of uncertain writes was rejected.
- A mandatory database was rejected for the bootstrap.

## Consequences

Recovery and history commands are privileged and audited where required. Retention and package removal must preserve unresolved recovery material.

## Verification

Test cross-process contention, permissions, symlinks, corrupt state, crash/interruption boundaries, audit failure, and reboot reconciliation in integration and disposable-VM tests.

## Supersedes

None.
