# ADR-0004: Typed operation lifecycle and plan confirmation

- Status: **Accepted for bootstrap scope with limits** (owner decision 2026-12-24)
- Date: 2026-12-24
- Review: M0-05
- Owner approval: 2026-12-24 (bootstrap scope; M2 conformance required before implementation)

## Context

All interfaces must share one engine, and a failed or interrupted apply may still have changed native state. The M0 review found that the existing read models and error envelopes do not yet provide the typed operation lifecycle, precise plan/error schemas, legal outcome transitions, or confirmation/idempotency/cancellation rules required before M2-01.

## Decision

Use `docs/architecture/operation-contract.md` as the normative contract. It defines the typed descriptors, requests, normalized plans, outputs, and versioned error envelope; the engine alone owns the public lifecycle.

The contract requires:

- stable operation/correlation IDs and schema versions;
- typed resource keys, preconditions/fingerprints, capabilities, privileges, risk, verification, and recovery metadata;
- a normalized plan digest using canonical JSON and SHA-256, bound to an engine-issued, single-use, expiring confirmation for the exact plan and requester;
- rejection of client-supplied serialized plans as trusted authority and rejection of stale plans without silent replanning;
- the legal lifecycle/outcome transition table in the operation contract, including explicit `unknown` evidence and no illegal transition from a possible mutation to `rejected` or safe `cancelled`;
- truthful outcomes `succeeded`, `no_change`, `failed`, `partially_applied`, `rolled_back`, `rollback_failed`, `recovery_required`, `interrupted`, `rejected`, `cancelled`, and `unknown`;
- stable machine-readable error codes and the documented exit-code mapping, with original and recovery errors preserved independently; and
- redaction of secrets from plans, JSON, logs, and audit records.

A dry-run stops after preview and performs no native mutation, persistent mutation lock, or privileged journal/recovery/audit write. At execution, the engine reauthorizes the exact plan, acquires the required lock, and revalidates state. Recovery is also an authorized, locked, journaled operation and must detect external edits before overwriting anything.

Risk classes are `reversible`, `recoverable`, and `irreversible`. `--yes` is limited to ordinary reviewed reversible/recoverable plans under the documented standard-confirmation policy; it never bypasses authorization, stale checks, locking, journaling, or destructive confirmation. Irreversible operations require exact stable target identification and separate typed destructive confirmation.

Declarative idempotency is allowed only when the backend verifies it. Duplicate operation IDs/idempotency keys must not execute a mutation twice; uncertain completion is reconciled rather than blindly retried. Non-idempotent operations require a new operation ID and confirmation. Cancellation is cooperative at safe boundaries only; in schema 1, `cancelled` is pre-intent only. Timeouts, kills, and disconnects after intent produce `interrupted`, `recovery_required`, or `unknown` until reconciliation; generic forced termination of dpkg or similarly sensitive native work is forbidden.

## Considered alternatives

- Client-supplied serialized plans as trusted authority were rejected.
- Assuming rollback is always possible was rejected; irreversible operations require explicit destructive policy instead.
- Treating a successful return value or a timeout as proof of native outcome was rejected.
- Allowing modules or frontends to bypass the engine was rejected.

## Consequences

The engine owns planning, authorization, confirmation, locking, journaling, orchestration, verification, reconciliation, recovery, and error mapping. Modules expose typed planning/apply/verify/recovery hooks but cannot bypass those controls. M2 mutation implementation requires conformance with this accepted contract and the operation/state/backend contracts; this document does not assert that the current Rust code implements the lifecycle.

## Verification

Before M2-01, add state-transition and illegal-transition tests, canonical digest/confirmation vectors, stale-plan and redaction tests, duplicate ID/idempotency tests, dry-run side-effect tests, failure-boundary tests, and error/envelope/exit-code tests. Representative failure and interruption cases must later pass in disposable Debian VMs under ADR-0009. No such implementation tests are claimed by this documentation revision.

## Owner approval

**Approved by owner on 2026-12-24** for bootstrap scope with limits. The operation contract (`docs/architecture/operation-contract.md`) is accepted as the normative target contract. M2 conformance implementation and testing are required before any mutation; this acceptance does not claim the current Rust code implements the lifecycle.

## Supersedes

None.
