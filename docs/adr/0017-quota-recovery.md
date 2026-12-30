# ADR-0017: quota mutation recovery policy

Status: **approved by the owner 2026-12-30** together with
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

Owner approval of this ADR and the M4-S5 plan was recorded on
2026-12-30; fixture tests for every refusal path plus disposable-VM
evidence per ADR-0009 are required before any support claim.

## Implementation evidence (2026-12-30)

M4-S5 increment 1 `storage.quota.set` is implemented at `49c5e82`: the
`StorageQuotaBackend` reads previous limits through `repquota` and stages
the canonical limits record as recovery material whose digest equals the
plan precondition digest (the engine invariant); apply runs `setquota`
with strict readback verification; recovery restores the previous limits
through the linked recovery operation. The core `assess_quota_target`
refuses the root filesystem, read-only mounts (via the new `read_only`
mountinfo flag), unknown targets, and non-ext4/xfs filesystems; users
without an existing quota record are refused because quota 4.09
`setquota` silently no-ops for them. Block limits use the native 1K-block
units. Disposable VM run `ac8546fb-0a81-428f-8664-9e5f7261bbce` passed
the full matrix on a dedicated per-run virtio test disk: typed dry-run
with no records, confirmation refusal, protected-target refusals (root
filesystem, unknown target, unsupported tmpfs type, unknown user, user
without a quota record, read-only remount), confirmed mutation with
exact readback, durable record, truthful `no_change` replay, injected
post-write `setquota` failure ending `recovery_required`, the linked
recovery restoring the previous limits to `rolled_back` with the
`recovery_of` linkage, an authenticated HTTP API mutation, and quota
limits plus journal persistence across a reboot. Two earlier attempts
are preserved as failed runs (post-reboot script issues only; the main
matrix passed in both). `make check` passed **353 Rust tests**, **39
Python VM tests**, and **13 packaging tests**.
