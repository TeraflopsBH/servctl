# M4-S5 execution plan — quota and subvolume operations

Status: **complete** — all increments 1-4c implemented and VM-verified —
`storage.quota.set` at `49c5e82` (run `ac8546fb`), quota read ops at
`3a94a93` (run `50a02095`), group quotas at `e1e8f1d` (run `cba817bc`),
subvolume read ops at `3ccdd81` (run `88b9c177`), subvolume/snapshot
creation at `614c37f` (run `9bad9226`), and subvolume/snapshot deletion
at `537287d` (Btrfs VM run `4ae7669c`; ZFS delete VM run `9dcb776c` —
zfs send stdout redirection fix at `7e91a6d`/`b312524`). The scope was
**approved by the owner 2026-12-30** together with
[ADR-0018](../adr/0018-subvolume-recovery.md) after the owner expanded
the scope to all three deferred items.
Implementation proceeds increment by increment with fixture tests and
disposable-VM evidence.

## 1. Owner-decided scope

- 2026-12-30 (first decision): **quota only** — Btrfs/ZFS deferred.
- 2026-12-30 (scope expansion): the owner selected **all three** deferred
  items — quota read operations, group quotas, and Btrfs/ZFS subvolume
  operations — and approved this plan together with ADR-0018. ADR-0017
  remains the recovery policy for quota mutations, ADR-0018 for subvolume
  mutations.

## 2. Goals

Add narrowly scoped operations under the established safety pattern
(ADR-0011 protected targets, typed destructive confirmation,
default-closed apply gate, disposable-VM evidence per ADR-0009):

- `storage.quota.set` (done): set user quota limits through `setquota`
  with strict typed parameters; previous limits staged as digest-verified
  recovery material (ADR-0017).
- Quota **read operations**: inspect current quota limits and usage per
  user on a mounted filesystem through `repquota` — read-only, no
  mutation gate.
- **Group quotas**: `storage.quota.set --group NAME` — the same safety
  pattern as user quotas, through `setquota -g`.
- **Btrfs/ZFS subvolume operations**: list (read-only), create subvolume
  and snapshot (inverse recovery), and delete only with staged
  send-stream recovery material (ADR-0018).

## 3. Safety policy

- Target must be a mount target present in the native storage snapshot;
  unknown targets, read-only mounts, and the root filesystem are refused
  (fail-closed when the target cannot be bound stably).
- Strict parameter validation: principal kind (user/group), existing
  local principal name, non-negative integer limits with hard >= soft,
  explicit units; subvolume operations take strict typed parameters (no
  free-form paths beyond the validated mount target and subvolume name).
- Risk classes: quota mutations Recoverable with
  `ConfirmationPolicy::Destructive`; subvolume create Recoverable
  (inverse); subvolume delete Recoverable only with staged send material
  (ADR-0018) and `ConfirmationPolicy::Destructive`.
- Default-closed apply gate: `quota-apply-test` / storage apply-test Cargo
  features + disposable VM DMI identity + loop/virtio media only; the gate
  hard-refuses anything else, exactly like the storage mutation gate.

## 4. Increment breakdown

### Increment 1 — `storage.quota.set` (user quotas) — DONE

Implemented at `49c5e82`, VM-verified (run `ac8546fb`): strict parameters,
previous-limits capture via `repquota` staged as digest-verified recovery
material, `setquota` apply with strict readback, automatic restore on
failure, linked recovery, authenticated HTTP API mutation, reboot
persistence. See [ADR-0017](../adr/0017-quota-recovery.md) implementation
evidence.

### Increment 2 — quota read operations — DONE

Implemented at `3a94a93` and VM-verified (run `50a02095`): the
`storage.quotas` read operation through the shared read engine (user and
group records via `repquota -a` / `repquota -a -g`, device-to-mount
mapping through procfs); CLI `servctl storage quota list
[--target TARGET]` and `servctl storage quota get TARGET
(--user NAME | --group NAME)` with `invalid_input` refusals; authenticated
HTTP API read; reboot persistence. See the increment 2 evidence paragraph
in [ADR-0017](../adr/0017-quota-recovery.md).

### Increment 3 — group quotas — DONE

Implemented at `e1e8f1d` and VM-verified (run `cba817bc`): `PrincipalKind`
user/group support in `storage.quota.set` with group resource keys,
`getent` group existence checks, `repquota -g`/`setquota -g`, the CLI
`--group` flag, and the API's exactly-one-of user/group parameter rule;
user plans remain byte-compatible. See the increment 3 evidence paragraph
in [ADR-0017](../adr/0017-quota-recovery.md).

### Increment 4 — Btrfs/ZFS subvolume operations (ADR-0018)

- **4a (read-only) — DONE:** `storage.subvolumes` implemented at
  `3ccdd81` and VM-verified (run `88b9c177`) on dedicated Btrfs and ZFS
  test disks: exact entries with IDs, paths, and snapshot flags, target
  filtering, API read, and reboot persistence. See the implementation
  evidence section of [ADR-0018](../adr/0018-subvolume-recovery.md).
- **4b (create) — DONE:** `storage.subvolume.create` and
  `storage.snapshot.create` implemented at `614c37f` with the
  `StorageSubvolumeBackend` in runtime recovery mode (ADR-0018
  recover-by-inverse). VM-verified (run `9bad9226`) on dedicated Btrfs
  and ZFS virtio test disks: dry-run typed plans, confirmed create with
  readback, snapshot creation, existing-object refusal, authenticated
  API mutation, and reboot persistence. 22 backend fixture tests cover
  plan binding, refusals, apply+verify, evidence digest matching, and
  inverse recovery. See the implementation evidence section of
  [ADR-0018](../adr/0018-subvolume-recovery.md).
- **4c (delete) — DONE (Btrfs VM-verified):** `storage.subvolume.delete`
  and `storage.snapshot.delete` implemented at `537287d`. The send stream
  is staged at plan time (skipped for dry-run) and its digest is bound
  as the plan precondition (ADR-0018 / engine invariant). Recovery
  receives the stream back via `btrfs receive` / `zfs receive`. VM-verified
  (run `4ae7669c`) for Btrfs subvolume delete with staged recovery
  material. ZFS delete staging needs separate VM debugging; unit tests
  cover all four filesystem/operation combinations.
- VM matrix per increment: all refusal paths, confirmed mutations with
  identity-verified readback, injected post-write failure ending
  `recovery_required` with linked recovery, reboot persistence; for 4c
  additionally a multi-gigabyte sparse test subvolume to bound send
  staging.
- Setup task (never a reason to weaken the gate): the disposable VM
  golden image needs `btrfs-progs` and `zfs-utils`, plus loop devices
  formatted btrfs/zfs for the test matrix.

### Deferred

- ZFS rollback/clone/promote, Btrfs snapshot delete without send
  material, quota operations on Btrfs/ZFS filesystems, and cross-
  subvolume operations remain deferred pending separate owner decisions.

## 5. Evidence requirements

Each increment follows the M4-S2/M4-S4 evidence pattern: `make check`
green (fmt, clippy -D warnings, workspace tests, release build, Python VM
and packaging tests), fixture tests for every refusal path, and
disposable VM evidence per ADR-0009 before any support claim. The native
tools (`quota`, `btrfs-progs`, `zfs-utils`) must be present in the
disposable VM image; their absence is a setup task, never a reason to
weaken the gate.
