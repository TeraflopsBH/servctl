# ADR-0004: Typed operation lifecycle and plan confirmation

- Status: Proposed for M0 review; required before mutation implementation
- Date: 2026-12-24

## Context

All interfaces must share one engine, and a failed or interrupted apply may still have changed native state. A successful return value is therefore not sufficient evidence of outcome.

## Decision

Draft a typed lifecycle of inspect/validate, plan, preview, confirm, authorize, lock/revalidate, persist intent and recovery material, apply, verify, reconcile/recover, and record the final outcome. Plans carry stable operation IDs/types, schema versions, resource preconditions, risk, required privileges, verification/recovery strategy, and a normalized digest bound to confirmation.

Use explicit outcomes including `Succeeded`, `Failed`, `PartiallyApplied`, `RolledBack`, `RollbackFailed`, `RecoveryRequired`, `Interrupted`, `Rejected`, `Cancelled`, and `NoChange`. An incomplete intent is `unknown`, never proof of no change. Dry-run stops before mutation or persistent mutation locking. Stale plans require a new preview; uncertain writes are reconciled rather than blindly replayed.

The initial public error/envelope contract will use stable machine-readable codes and documented exit codes. Secrets must be redacted from plans, JSON, logs, and audit records.

## Considered alternatives

- Client-supplied serialized plans as trusted authority were rejected.
- Assuming rollback is always possible was rejected; irreversible operations require explicit destructive policy instead.

## Consequences

The engine owns the public lifecycle. Modules expose typed planning/apply/verify/recovery hooks but cannot bypass authorization, locking, journaling, or verification.

## Verification

Add state-transition, stale-plan, redaction, and failure-boundary tests before implementing the first mutation.

## Supersedes

None.
