# M4-S4 execution plan: partitioning and formatting

- Date: 2026-12-30
- Status: **Plan proposed for owner approval — no implementation yet**
- Governing documents: [ADR-0011](../adr/0011-protected-storage-targets.md) (protected-target policy; M4-S4 separately gated), [ADR-0013](../adr/0013-runtime-state-recovery.md) (recovery policy), [ADR-0009](../adr/0009-test-isolation.md) (disposable VM isolation), [plan.md](plan.md) section 8 storage workstream

## 1. Scope

Partitioning and formatting are the highest-risk storage operations: they
destroy data and can make a system unbootable. This plan proposes three
narrow mutation operations, implemented in separate owner-approved
increments exactly like M4-S2/M3-04:

| # | Operation | Native tool | Risk class | Recovery |
|---|-----------|-------------|------------|----------|
| 1 | `storage.format.set` — format an existing partition | `mkfs.<fstype>` | **Irreversible** (no automatic rollback) | Operator-driven only: previous filesystem identity (type + UUID) captured as journal evidence; recovery is a new linked operation (re-format or native repair), never automatic |
| 2 | `storage.partition.create` — create a partition in free space | `sfdisk` | **Recoverable** | Partition-table backup as schema-1 file-centric `RecoveryMaterial` (sfdisk dump copied + digest-verified before mutation, exactly like M4-S2 file recovery); automatic restore of the previous partition table on failure |
| 3 | `storage.partition.delete` — delete a partition | `sfdisk` | **Recoverable** (table) but destructive to data | Same sfdisk-dump recovery material; data recovery is out of scope and never promised |

Explicitly **out of scope** (remain absent or read-only): resizing, moving,
LUKS encryption, RAID/LVM, quota, Btrfs/ZFS subvolume operations (M4-S5),
and any operation on physical disks.

## 2. Safety design

### 2.1 Protected-target policy extension (ADR-0011)

The shared core `servctl_core::storage_policy` module is extended with
partition/format target assessment. Always refused:

1. The VM/host root disk and its ancestors/descendants (the disk backing
   `/`, including device-mapper/LUKS members and holders) — for the
   disposable test VM this is `vda`; the apply gate refuses it explicitly.
2. Boot/EFI partitions and their source devices.
3. Active swap areas and their backing devices.
4. Any partition or disk with holders, or mounted (including bind mounts),
   or any ancestor/descendant in the same device-mapper/MD relationship.
5. Whole-disk formatting (format requires a partition, never a disk).
6. Physical disks and any device not backed by disposable virtual media
   (enforced by the default-closed apply gate, see 2.4).
7. Any target whose identity cannot be bound stably (2.2).

### 2.2 Stable target binding and revalidation

Every plan binds the target by all available stable identifiers at plan
time: device path, device size in bytes, partition number, partition start
sector and size, partition-table label (dos/gpt) and its disk identifier,
and the current filesystem UUID when present. Immediately before any native
action servctl re-reads all bound identifiers and refuses with `stale_plan`
on any drift or disappearance. Device names alone are never sufficient.

### 2.3 Ambiguous identity and in-use refusal

- If user input matches more than one candidate device or partition,
  servctl refuses with an explicit candidate list; the operator must supply
  the exact device path. Ambiguity is never resolved by guessing.
- In-use targets (mounted, swap, holders) are refused with
  `authorization_denied` before any native action or state write.

### 2.4 Default-closed apply gate

Identical to M4-S2: mutation apply requires the `storage-apply-test` Cargo
feature, the disposable VM DMI identity
(`e3eac639-1eae-43f0-bb7b-9cb2f12fcd9c`), and virtio/loop virtual media
only. Additionally, the gate must refuse the VM root disk (`vda`) and any
disk that is not a dedicated test disk created for the run. Normal builds
and packages can never apply storage mutations.

### 2.5 Confirmation contract

- `storage.format.set` uses `ConfirmationPolicy::Destructive` with
  irreversible-risk semantics per ADR-0013: typed destructive confirmation
  (`--destructive-yes`), no automatic rollback promised, previous filesystem
  identity recorded as journal evidence before the first native action.
- `storage.partition.create`/`delete` use destructive confirmation as well
  (partition table changes are disruptive), but carry recoverable
  file-centric recovery material (sfdisk dump) enabling automatic restore
  of the previous partition table on failure — the same pattern as M4-S2's
  inverse-umount recovery.

### 2.6 Recovery design

- **Format:** irreversible. Previous filesystem type + UUID captured as
  typed journal verification evidence. On failure or drift the operation
  ends truthfully (`failed`/`recovery_required`); recovery is a new linked
  operation under explicit operator confirmation (re-format with the
  recorded previous filesystem, or native repair). Servctl never
  automatically reformats.
- **Partition create/delete:** before the first native action servctl runs
  `sfdisk --dump` on the target disk, copies the dump into the operation's
  recovery material (schema-1 `RecoveryResource`: resource key, native
  reference, SHA-256 digest — the existing verified-file pattern), and
  digest-verifies the copy. On failure, automatic restore writes the
  previous dump back with `sfdisk` and verifies by readback; on
  uncertainty the operation ends `recovery_required` with the material
  preserved.

## 3. Increment breakdown

### Increment 1 — `storage.format.set`

- Descriptor + strict parameter validation (device path, filesystem type
  from a fixed allowlist: `ext4`, `xfs`, `btrfs`, `vfat`; no free-form
  mkfs arguments).
- Protected-target assessment + stable binding + in-use/ambiguity refusal
  (2.1–2.3), destructive confirmation, journal evidence of previous
  filesystem identity.
- CLI: `servctl storage format DEVICE --filesystem TYPE [--dry-run]
  [--destructive-yes]`; API mutation through the authenticated HTTP
  transport like all other mutations.
- Fixture tests for every protected-target category and refusal path;
  disposable-VM matrix: dry-run typed destructive, confirmation refusal
  with no records, root-disk/mounted/swap/holder refusals, ambiguous
  identity refusal, confirmed format, no_change re-format, injected mkfs
  failure → truthful `failed`, reboot reconciliation.

### Increment 2 — `storage.partition.create`

- Strict parameters: device path, start sector or "first free", size in
  bytes or sectors, optional partition type. No free-form sfdisk input.
- sfdisk-dump recovery material captured and digest-verified before
  mutation; automatic partition-table restore on failure with readback
  verification.
- CLI: `servctl storage partition create DEVICE [--start S] --size BYTES
  [--dry-run] [--destructive-yes]`.
- VM matrix: confirmed create on a dedicated test disk, no_change
  re-create, overlap/out-of-space refusal, partial failure → automatic
  table restore to the previous dump, reboot reconciliation.

### Increment 3 — `storage.partition.delete`

- Same binding/confirmation/recovery design as increment 2, applied to
  partition deletion; in-use and protected partitions refused.
- CLI: `servctl storage partition delete DEVICE --partition N
  [--dry-run] [--destructive-yes]`.
- VM matrix: confirmed delete, protected/in-use refusal, partial failure →
  automatic table restore, linked operator-driven recovery.

Each increment follows the M4-S2 evidence pattern: `make check` green
(fmt, clippy -D warnings, workspace tests, release build, Python VM and
packaging suites), fixture tests, and a disposable Debian 13 QEMU run with
fresh dedicated virtio test disks (`vdb`/`vdc` created per run by the
runner, never the root disk) passing the full assertion matrix. Failed
attempts remain preserved as evidence.

## 4. Test environment

- Disposable VM `servctl-m2-08` (Debian 13, QEMU/KVM) with additional
  qemu-img-created virtio disks attached per run; the runner wipes and
  recreates them so every run starts from a known blank disk.
- SSH control channel on 127.0.0.1:2223; VM identity verified by DMI UUID
  before every run (existing runner rules apply).
- No partitioning/formatting command is ever executed on the development
  host; all mutation evidence comes from disposable VMs (ADR-0009).

## 5. Gates and owner decisions requested

1. **Approve this plan and the operation set** (format / partition
   create / partition delete, narrow increments).
2. **Confirm the recovery policy**: formatting is irreversible with
   operator-driven recovery only; partition-table operations are recoverable
   via sfdisk-dump material. If accepted, this is recorded as ADR-0016
   (storage partitioning/formatting recovery policy) before increment 1.
3. **Confirm the test-disk policy**: dedicated per-run virtio disks only;
   the apply gate refuses the VM root disk and any non-test media.
4. After approval: ADR-0016, then increment 1 implementation with fixture
   tests and the disposable-VM evidence matrix above.

## 6. Non-goals

- No resizing, moving, encryption, RAID/LVM, or filesystem conversion.
- No promise of data recovery after formatting or partition deletion.
- No support claim before the VM evidence matrix passes; an untested
  backend is not advertised (Gate M4).
