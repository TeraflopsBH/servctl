# ADR-0013: Runtime-state recovery material for service and package mutations

- Status: **Approved for M3-03 service mutations and M3-04 package mutations**
- Date: 2026-12-29
- Review: M3-03/M3-04 design gate; implements ADR-0004 (operation lifecycle) and ADR-0005 (file state and locking)
- Owner approval: **approved 2026-12-29 for both M3-03 and M3-04** — service mutations use recover-by-inverse; package mutations follow the no-automatic-rollback policy below

## Context

M3-03 (service start/stop/restart/enable/disable) and M3-04 (APT refresh,
install, upgrade, and repository operations) are blocked on a recovery-material
design decision. The schema-1 `RecoveryMaterial` model is file-centric:
`RecoveryResource` values carry a `resource_key`, a `native_reference`, and a
SHA-256 `content_digest`, and the engine copies and digest-verifies native
files before mutation. Service active/enabled state and package install state
are runtime state, not native files, so they cannot be represented as verified
file recovery material without extending the engine or schema.

Writing untracked state files outside the operation journal is explicitly not
a substitute for the journal-first contract and is rejected.

## Decision (proposed)

### Schema 1 remains file-only

`RecoveryMaterial` keeps its schema-1 shape. No abstract (non-file) recovery
resource types are added. Any future abstract recovery resource requires a
schema-2 design with an explicit owner compatibility review; the plan digest
and stored-state compatibility rules are not changed by this ADR.

### Runtime-state operations use recover-by-inverse with journal-bound evidence

For service and package mutations, recovery does not restore files. Instead:

1. **Previous-state capture before mutation.** Immediately before the first
   native action, servctl reads the current runtime state (for example service
   active/enabled booleans and unit file state, or package/version and
   repository state) and records it as typed verification evidence in the
   append-only operation journal (step/verification events bound to the
   operation ID and plan digest). This evidence lives inside the journal; no
   untracked state files are created.
2. **Inverse-operation recovery.** On failure or external drift after intent
   persistence, recovery is a new linked operation that re-applies the inverse
   native action (for example restore the previous active/enabled state) using
   the same authorization, verification, and audit path as any other
   operation. The original operation preserves its `recovery_required` history;
   recovery never rewrites history.
3. **Verification and quarantine.** Recovery verifies the restored runtime
   state by readback. If the previous state cannot be determined, the inverse
   action fails, or verification is uncertain, the operation ends
   `recovery_required` with quarantine and unresolved recovery material
   preserved — exactly as for file-centric operations.
4. **No automatic package rollback.** Package mutations never promise
   rollback. Servctl guarantees intent journaling, native lock respect,
   signature trust, interactive-prompt handling, and verification only.
   Interrupted dpkg state is recovered through the native dpkg/apt repair
   path (`dpkg --configure -a` / `apt -f install` semantics) under explicit
   operator confirmation as a linked recovery operation; servctl does not
   automatically remove or downgrade packages.

### Risk classification under ADR-0004

The recover-by-inverse policy maps onto the ADR-0004 risk classes as follows:

- service `start`/`stop`/`restart` and `enable`/`disable` are `recoverable`:
  the previous active/enabled state is captured before mutation and the
  inverse operation restores it;
- package install/upgrade/repository operations are `irreversible` for
  confirmation purposes: servctl does not provide or promise package
  rollback, so they require exact stable target identification and separate
  typed destructive confirmation under ADR-0004, with recovery limited to the
  native dpkg/apt repair path described above.

### Why this fits schema 1

The previous-state evidence is journal data (step events and audit records),
not `RecoveryMaterial` resources, so stored-state schema 1 is unchanged. The
inverse mapping is deterministic from the operation type and the captured
previous state; it does not alter the plan or its digest.

## Considered alternatives

- **Extend schema 1 with abstract recovery resources.** Rejected for now: it
  changes stored-state and plan-digest compatibility and needs a separate
  schema-2 review. It remains a future option if recover-by-inverse proves
  insufficient for a specific operation.
- **Write untracked state files outside the journal.** Rejected: violates the
  journal-first contract and the no-history-rewrite rule.
- **Block M3-03/M3-04 indefinitely.** Rejected: recover-by-inverse with
  journal-bound evidence provides a truthful recovery policy without schema
  changes, while keeping package rollback explicitly out of scope.

## Consequences

M3-03 and M3-04 mutations may be designed and implemented only after owner
approval of this ADR, with per-operation risk tiers, typed confirmation, and
disposable-VM evidence per ADR-0009. Until then both remain refused or absent.
Service mutations additionally require downtime guidance and verification of
the resulting unit state; package mutations additionally require native lock,
signature-trust, and interrupted-dpkg handling tests.

## Verification

Owner approval was given on 2026-12-29 for M3-03 service mutations only. The
implementation at `cfc49f1630e70228947a6d30bf35564166b1a60c` adds the engine's
runtime recovery mode (journaled previous-state evidence plus inverse
recovery), the `SystemdMutationBackend`, and the five service mutation
operations. `make check` passed **237 Rust tests**, **37 Python VM tests**, and
**12 packaging tests**, including engine tests for evidence-before-apply
ordering, automatic inverse recovery, fail-closed missing evidence, and
file-store linked recovery with evidence copying. Disposable Debian 13.8 QEMU
run `135ad3c8-b730-4a18-a8d3-57cac0e22cf2` passed the full M3-03 matrix:
dry-run cleanliness, clean/idempotent start/stop, enable/disable readback,
masked/protected/non-service refusals, injected-failure `recovery_required`
with linked inverse recovery to the exact previous state, and automatic
inverse recovery of a partial apply with original `recovery_required` history
preserved. Two earlier test-script attempts are preserved as failed runs and
are not counted as passes. M3-04 package mutations remain blocked pending a
separate owner decision; no automatic package rollback exists.

## Owner approval

**ADR-0013 approved by the owner on 2026-12-29 for both M3-03 service
mutations and M3-04 package mutations.** Service mutations use
recover-by-inverse. Package mutations follow the no-automatic-rollback policy
above: servctl guarantees intent journaling, native lock respect, signature
trust, interactive-prompt handling, and verification; interrupted dpkg state
is recovered through the native dpkg/apt repair path under explicit operator
confirmation as a linked recovery operation. All implementation remains
subject to ADR-0004/ADR-0005 contracts and ADR-0009 disposable-VM evidence
gates, and M3-04 is implemented in separate reviewed increments (refresh
first, then install/upgrade).

## Implementation evidence (2026-12-29)

Both approved M3-04 increments are complete. Increment 1 `packages.refresh`
(`4927771`/`f93fc17`) passed VM run `55475aad-4baa-4895-a802-12631bc5c5ee`.
Increment 2 `packages.install`/`packages.upgrade` (`f0c4cbc`/`a2b1299`) passed
VM run `4b898d34-d91d-46a5-a505-5ccf739e94c1`: typed destructive dry-run,
refusal without `--destructive-yes` with no operation records, confirmed
install, no_change re-install, 1.0→1.1 upgrade, not-installed upgrade refusal,
injected partial failure ending `recovery_required` with the original record
preserved, and an operator-confirmed linked recovery performing native
dpkg/apt repair with a truthful `Unknown` outcome (never a fabricated
rollback) and verified `recovery_of` linkage. `make check` at `a2b1299`
passed **259 Rust tests**, **37 Python VM tests**, and **12 packaging
tests**. Failed earlier attempts are preserved as failed runs.

## Refinement (2026-12-29, owner-approved)

Repository *configuration files* are classified separately from package
*state*: `packages.repository.add`/`packages.repository.remove` (M3-04
increment 3) edit marker-owned files below `/etc/apt/sources.list.d/` and
use exact file recovery (the previous bytes, or the previous absence for an
added file, are restored from digest-verified recovery material) with
destructive confirmation. Package install/upgrade state mutations remain
`irreversible` with native dpkg/apt repair-only recovery as described
above. Servctl never fetches repository keys and never disables signature
verification (`trusted=yes` is refused by construction).
