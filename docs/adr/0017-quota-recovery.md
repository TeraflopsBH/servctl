# ADR-0017: quota mutation recovery policy

Status: proposed 2026-12-30; awaits owner approval together with
[m4-s5-plan.md](../development/m4-s5-plan.md).

## Context

M4-S5 adds `storage.quota.set`, which changes native quota limits on a
mounted filesystem. Quota limits are metadata: no file data is touched,
but hard limits can deny a user further writes, so a failed or incorrect
mutation must be truthfully reported and recoverable to the previous
limits.

## Decision

Quota mutations follow the file-centric recovery pattern established by
ADR-0016, refined by its implementation evidence:

1. **Previous-limits capture before mutation.** The current limits for the
   target principal are read natively and staged as recovery material
   before the first native mutation; the material is digest-verified.
2. **Engine invariant.** Following the ADR-0016 implementation correction,
   the staged material bytes hash exactly to the plan precondition digest
   (the engine requires recovery resources to match plan preconditions
   1:1 by resource key and digest). The precondition fingerprint is the
   digest of the previous-limits record text; the staged material is that
   same record text.
3. **Automatic restore on failure.** When apply fails after the native
   mutation, the engine restores the previous limits through the native
   tool and verifies the readback against the plan preconditions; a
   truthful `rolled_back` is required, never a best-effort claim.
4. **Operator-driven linked recovery.** Otherwise recovery proceeds
   through a new linked operation with the `recovery_of` reference,
   exactly like the other file-mode backends.
5. **No data-recovery promise.** Quota limits are configuration metadata;
   this policy never claims to recover file data.

## Consequences

- The native `quota` package tools (`setquota`, `repquota`) are hard
  prerequisites of the backend and are checked by the apply gate.
- The root filesystem and read-only or unknown mount targets are refused
  by the protected-target policy; the apply gate additionally hard-refuses
  any target outside the disposable VM identity.
- Btrfs/ZFS quota or subvolume operations are out of scope for this ADR.

## Verification

Owner approval of this ADR and the M4-S5 plan is required before
implementation; fixture tests for every refusal path plus disposable-VM
evidence per ADR-0009 are required before any support claim.
