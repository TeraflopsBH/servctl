# M4-S5 execution plan — quota operations (owner-decided scope: quota only)

Status: **approved by the owner 2026-12-30** together with
[ADR-0017](../adr/0017-quota-recovery.md). Increment 1 `storage.quota.set`
is implemented at `49c5e82` and VM-verified (run `ac8546fb`); see the
implementation evidence section of [ADR-0017](../adr/0017-quota-recovery.md).

## 1. Owner-decided scope

On 2026-12-30 the owner decided the M4-S5 scope: **quota only**. Btrfs/ZFS
subvolume operations remain deferred and absent/read-only pending a separate
owner decision. This plan covers quota operations only.

## 2. Goals

Add narrowly scoped quota mutation support under the established safety
pattern (ADR-0011 protected targets, typed destructive confirmation,
default-closed apply gate, disposable-VM evidence per ADR-0009):

- `storage.quota.set`: set user quota limits (block and inode, soft and
  hard) on a mounted ext4/xfs filesystem through the native `setquota`
  tool with strict typed parameters — no free-form input.
- Previous limits are captured as digest-verified recovery material before
  the mutation; automatic restore on failure with readback verification
  (ADR-0017).

## 3. Safety policy

- Target must be a mount target present in the native storage snapshot;
  unknown targets, read-only mounts, and the root filesystem are refused
  (fail-closed when the target cannot be bound stably).
- Strict parameter validation: principal kind (user), existing local user
  name, non-negative integer limits with hard >= soft, explicit units.
- Risk class Recoverable with `ConfirmationPolicy::Destructive` (hard
  limits can lock a user out); recovery is automatic table—previous-limits
  restore on failure, operator-driven linked recovery otherwise.
- Default-closed apply gate: `quota-apply-test` Cargo feature + disposable
  VM DMI identity + loop/virtio media only; the gate hard-refuses anything
  else, exactly like the storage mutation gate.

## 4. Increment breakdown

### Increment 1 — `storage.quota.set` (user quotas)

- Strict parameters: mount target, user name, block soft/hard, inode
  soft/hard (units bound explicitly to the native tool's units).
- Previous limits read natively (`repquota`/`quota`) and staged as
  digest-verified recovery material before the first native mutation.
- CLI: `servctl storage quota set TARGET --user NAME --block-soft N
  --block-hard N --inode-soft N --inode-hard N [--dry-run]
  [--destructive-yes]`.
- VM matrix: confirmed limit set with exact readback, refusal paths
  (unknown target, read-only mount, root filesystem, invalid limits,
  unknown user), injected post-write `setquota` failure ending
  `recovery_required` with linked recovery restoring the previous limits
  to `rolled_back`, authenticated HTTP API mutation, reboot persistence of
  quota settings and the operation journal.

### Deferred

- Group quotas, quota read operations, and Btrfs/ZFS operations remain
  absent/read-only pending separate owner decisions.

## 5. Evidence requirements

Each increment follows the M4-S2/M4-S4 evidence pattern: `make check`
green (fmt, clippy -D warnings, workspace tests, release build, Python VM
and packaging tests), fixture tests for every refusal path, and disposable
VM evidence per ADR-0009 before any support claim. The native `quota`
package (`setquota`/`repquota`) must be present in the disposable VM image;
its absence is a setup task, never a reason to weaken the gate.
