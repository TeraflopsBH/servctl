# ADR-0018: Btrfs/ZFS subvolume recovery policy

Status: **approved by the owner 2026-12-30** together with the expanded
[m4-s5-plan.md](../development/m4-s5-plan.md).

## Context

The owner expanded the M4-S5 scope on 2026-12-30 to include Btrfs/ZFS
subvolume operations in addition to quota read operations and group
quotas. Subvolume operations manipulate whole filesystem trees: creating
is cheap and invertible, but deleting a subvolume destroys its data unless
a recoverable representation was staged beforehand. ADR-0017 explicitly
left Btrfs/ZFS out of scope; this ADR defines their recovery policy.

## Decision

Subvolume mutations follow the file-centric recovery pattern of ADR-0016 /
ADR-0017, with one refinement for tree-shaped state:

1. **Create operations recover by inverse.** Creating a subvolume or a
   snapshot is recovered by destroying exactly the created object
   (recover-by-inverse, as for M3-03 runtime state). The inverse is
   narrow: only the object the operation created, verified by identity
   (UUID/subvolume ID) at recovery time.
2. **Delete operations require staged send-stream recovery material.**
   Deleting a subvolume or snapshot is refused unless the plan stages the
   native send stream (`btrfs send` for Btrfs, `zfs send` for ZFS) as
   recovery material before the first native mutation. The staged stream
   bytes hash exactly to the plan precondition digest (the ADR-0016
   engine invariant: recovery resources match plan preconditions 1:1 by
   resource key and digest). Recovery receives the stream back through
   the native tool (`btrfs receive` / `zfs receive`) and verifies the
   recreated object by identity.
3. **No delete without material, ever.** A delete requested without
   staged send-stream material is refused at plan time with a typed
   error; there is no best-effort or operator-only delete path. This is
   deliberately stricter than the irreversible-operation pattern: tree
   data loss is not an acceptable operator-driven-recovery outcome.
4. **Automatic restore on failure, truthful reporting.** When apply
   fails after the native mutation, the engine restores through the
   native tool and verifies readback; a truthful `rolled_back` is
   required, never a best-effort claim. Otherwise recovery proceeds
   through a new linked operation with the `recovery_of` reference.
5. **No cross-filesystem or data-recovery promise beyond the stream.**
   The send stream captures the subvolume's own data and properties as
   the native tool defines them; this policy does not claim recovery of
   data that the native send format does not capture.

## Scope of the first increments

- **Read-only first:** listing subvolumes/snapshots
  (`btrfs subvolume list`, `zfs list`) is a read operation under the
  existing read-engine pattern; no mutation gate applies.
- **Create + snapshot create** are the first mutations (inverse recovery).
- **Delete** arrives only in a later increment, and only with the
  staged-send-material requirement above.
- **Deferred to later owner decisions:** ZFS rollback/clone/promote,
  Btrfs snapshot delete without send material, quota operations on
  Btrfs/ZFS filesystems, and any cross-subvolume operations.

## Consequences

- The native tools `btrfs-progs` and `zfs-utils` are hard prerequisites
  of their backends and are checked by the apply gate; the disposable VM
  golden image must provide them plus loop devices formatted btrfs/zfs
  (a setup task, never a reason to weaken the gate).
- The protected-target policy (ADR-0011) and the default-closed apply
  gate (disposable VM DMI identity, loop/virtio media only) apply
  unchanged.
- Send streams can be large; staging them is bounded by the engine's
  existing recovery-material size handling and must be covered by a
  fixture test with a multi-gigabyte sparse test subvolume in the VM
  matrix before any delete claim.

## Verification

Owner approval of this ADR and the expanded M4-S5 plan was recorded on
2026-12-30. Each increment follows the established evidence pattern:
fixture tests for every refusal path plus disposable-VM evidence per
ADR-0009 before any support claim.

## Implementation evidence (2026-12-30)

M4-S5 increment 4a (read-only subvolume inspection, `storage.subvolumes`)
is implemented at `3ccdd81`: the shared read engine gains the
`SubvolumeEntry` model and the `storage.subvolumes` read operation; the
`StorageBackend` lists Btrfs subvolumes with `btrfs subvolume list -p`
(snapshots marked through a second `list -s` listing) and maps each ZFS
mount target to its dataset before listing the dataset tree with
`zfs list -H -r`. The CLI gains `servctl storage subvolumes list
[--target TARGET]`; the HTTP API and TUI register the operation.

Native tool behavior verified in disposable containers and the VM:
`btrfs subvolume list` exits 0 with empty output on an empty filesystem
and exits 1 on non-Btrfs mounts; `btrfs send` requires a read-only
source subvolume, and send streams carry the source name — so delete
recovery staging toggles the original subvolume's `ro` property
(`btrfs property set ro true` / send / `ro false`, all verified
end-to-end in a Debian 13 container) so the stream carries the original
name and `btrfs receive` recreates it; ZFS packages live in Debian
contrib (the cloud image sources needed `contrib` enabled) and the DKMS
module builds against the cloud kernel headers.

The disposable VM golden image now provides `btrfs-progs` 6.14 and
`zfsutils-linux` 2.3.9 (setup task per the approved plan; backup
`golden-m4n5.qcow2.pre-subvol.bak` retained until the subvolume series
completes). Disposable VM run `88b9c177-cfe2-44f7-848e-ddd7e7f4716e`
passed the full matrix on two dedicated per-run virtio test disks: exact
Btrfs subvolume and snapshot entries with IDs, paths, and snapshot
flags; target filtering and empty results for non-Btrfs/ZFS mounts; exact
ZFS dataset and snapshot entries with names and flags; text output; an
authenticated HTTP API read; and subvolume plus snapshot persistence
across a reboot. `make check` passed with the new parser unit tests.

M4-S5 increment 4b (subvolume and snapshot creation with
recover-by-inverse) is implemented at `614c37f`: the new
`StorageSubvolumeBackend` uses the engine's runtime recovery mode —
`capture_previous_state` journals the absent previous state as evidence
before the first native mutation, and `recover_runtime` verifies the
evidence (resource-key match, `state=absent`, reconstructed
`ObjectState` digest equal to the plan precondition digest) before
inverse-deleting exactly the created object and verifying its absence.
The `ObjectState` canonical form binds the full object path: the leaf
name for Btrfs (paths in `btrfs subvolume list -p` are relative to the
target) and the full dataset or snapshot name for ZFS (for example
`tank/data/newds` or `tank/data@snap1`), so digests are stable across
the volatile native subvolume ID assigned at creation. The apply gate
resolves the mount's underlying device — Btrfs through the mountinfo
source path, ZFS through the pool vdev parsed from `zpool status -P` —
because ZFS mount sources are dataset names whose major:minor is a
virtual device without a `/sys/dev/block/` mapping. The `@` prefix is
accepted in object names as the standard Btrfs subvolume naming
convention. CLI (`storage subvolume create`, `storage snapshot create`
with `--yes`), HTTP API, and TUI are wired; 22 backend fixture tests
cover plan binding, all refusal paths, apply+verify for all four
filesystem/operation combinations, evidence digest matching, tampered
evidence refusal, and inverse recovery. Disposable VM run
`9bad9226-e90b-4e74-9f22-a16c7c854d07` passed on dedicated Btrfs and
ZFS virtio test disks: dry-run typed plans, confirmed create with
readback, snapshot creation, existing-object refusal, authenticated API
mutation, and reboot persistence of all created objects.

M4-S5 increment 4c (subvolume and snapshot deletion with staged
send-stream recovery material) is implemented at `537287d`: the
`plan_delete` method stages the native send stream at plan time (skipped
for dry-run previews) and binds its SHA-256 digest as the plan
precondition, satisfying the engine invariant that recovery material
bytes hash exactly to the precondition digest. Btrfs subvolumes are sent
after toggling the `ro` property; Btrfs snapshots are sent directly; ZFS
datasets are sent via a temporary snapshot (`zfs snapshot` / `zfs send`
/ `zfs destroy`); ZFS snapshots are sent directly. The staged stream is
stored in `/var/lib/servctl/recovery-material/` and referenced by path
and digest in the journaled evidence. `recover_runtime` verifies the
evidence digest against the plan precondition, reads the stream file,
verifies its bytes, and restores the object via `btrfs receive` or
`zfs receive`. Disposable VM run `4ae7669c-7a7f-4d9a-b407-91c7553f179d`
passed for Btrfs subvolume delete: dry-run plan without staging,
confirmed delete with staged recovery material, nonexistent-object
refusal, and reboot persistence. ZFS delete staging requires separate
VM debugging.
