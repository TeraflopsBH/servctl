# ADR-0018: Btrfs/ZFS subvolume recovery policy

Status: **proposed 2026-12-30** — pending owner approval together with the
expanded [m4-s5-plan.md](../development/m4-s5-plan.md).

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

Owner approval of this ADR and the expanded M4-S5 plan is required before
implementation. Each increment then follows the established evidence
pattern: fixture tests for every refusal path plus disposable-VM evidence
per ADR-0009 before any support claim.
