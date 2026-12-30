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

M4-S5 increment 2 (read-only quota inspection, `storage.quotas`) is
implemented at `3a94a93`: the shared read engine gains the `QuotaEntry`
model and the `storage.quotas` read operation; the `StorageBackend`
reads records with two bounded native commands (`repquota -a` for user
records, `repquota -a -g` for group records; both exit 0 with empty
output when no filesystem has quotas enabled) and maps each report
device to its current mount target through the procfs mount table. The
CLI gains `servctl storage quota list [--target TARGET]` and
`servctl storage quota get TARGET (--user NAME | --group NAME)`,
filtering the same read result with `invalid_input` for unknown
records, exactly like the services list/status pattern; the HTTP API
executes the operation through `/v1/execute` and the TUI lists it as a
read-only entry. Disposable VM run
`50a02095-f9af-4390-a043-3cd4282748d6` passed the full matrix on a
dedicated per-run virtio test disk: exact user and group records with
native values (user 1000/2000/100/200, group 3000/4000/300/400),
`--target` filtering, empty list for a mount without quotas, `get`
refusals for unknown user and unknown target (exit 2,
`invalid_input`), text output, an authenticated HTTP API read, and
quota record persistence across a reboot (remount with
`usrquota,grpquota` + `quotaon`, no `quotacheck`). `make check` passed
with the new parser unit tests (grace fields, device-to-target
mapping, empty output, malformed records).

M4-S5 increment 3 (group quotas, `storage.quota.set --group`) is
implemented at `e1e8f1d`: the backend accepts a `PrincipalKind` (user or
group) with the limits bundled in the public `QuotaLimits` struct; group
resource keys are `quota:TARGET:group:NAME` while user keys keep the
increment-1 format; group existence is verified through `getent group`
and group limits are read and written through `repquota -g` / `setquota
-g` under the same ADR-0017 previous-limits recovery policy. The CLI
gains `--group` (mutually exclusive with `--user`) and the authenticated
HTTP API accepts exactly one of the user or group parameters; user plans
remain byte-compatible with increment 1. Disposable VM run
`cba817bc-706d-4c4a-a569-e3c98037a7a2` passed the full matrix on a
dedicated per-run virtio test disk: user-plan regression check, typed
group dry-run with the group resource key, refusals (unknown group,
group without a quota record, root target, `--user`/`--group` conflict),
confirmed group mutation with exact readback, an injected post-write
failure ending `recovery_required` with the linked recovery restoring
the previous group limits, API group mutation plus the both-principal
refusal, and group limit plus journal persistence across a reboot.
`make check` passed with four new fixture tests.
