# ADR-0016: Storage partitioning and formatting recovery policy

- Status: **Approved by the owner 2026-12-30 for M4-S4 implementation**
- Date: 2026-12-30
- Review: M4-S4 execution plan ([docs/development/m4-s4-plan.md](../development/m4-s4-plan.md)); extends ADR-0011 (protected storage targets) and follows the ADR-0013 recovery-policy pattern
- Owner approval: **approved 2026-12-30** — the recovery policy below and the M4-S4 plan (operation set, protected-target extension, apply gate, test-disk policy) are approved for implementation in separate reviewed increments

## Context

M4-S4 adds partitioning and formatting — the highest-risk storage
operations. Unlike file or runtime-state mutations, formatting destroys
filesystem data irrecoverably, while partition-table changes can be exactly
restored from a dump. The recovery policy must therefore differ per
operation class, and neither class may promise data recovery.

## Decision

### Formatting is irreversible: operator-driven recovery only

`storage.format.set` follows the ADR-0013 no-automatic-rollback pattern:

1. **Previous-state evidence before mutation.** Immediately before the
   first native action, servctl records the current filesystem identity
   (type and UUID when present) as typed verification evidence in the
   append-only operation journal, bound to the operation ID and plan
   digest. No untracked state files are created.
2. **Typed destructive confirmation.** The plan carries
   `ConfirmationPolicy::Destructive` with irreversible risk semantics;
   non-interactive use requires an explicit `--destructive-yes`.
3. **Truthful failure.** On failure or external drift the operation ends
   truthfully (`failed` / `recovery_required`); servctl never
   automatically reformats.
4. **Operator-driven recovery.** Recovery is a new linked operation under
   explicit operator confirmation: re-format with the recorded previous
   filesystem, or native repair. Servctl guarantees journaling,
   identification, confirmation, and verification only — never data
   recovery.

### Partition-table operations are recoverable via dump material

`storage.partition.create` and `storage.partition.delete` use schema-1
file-centric recovery material, exactly like the M4-S2 file recovery
pattern:

1. **Dump before mutation.** Immediately before the first native action,
   servctl runs `sfdisk --dump` on the target disk, copies the dump into
   the operation's recovery material (resource key, native reference,
   SHA-256 content digest), and digest-verifies the copy.
2. **Automatic restore on failure.** On failure after intent persistence,
   the previous dump is written back with `sfdisk` and verified by
   readback; the operation ends `rolled_back` only when readback confirms
   the exact previous partition table.
3. **Uncertainty is explicit.** If the dump cannot be captured, the restore
   fails, or verification is uncertain, the operation ends
   `recovery_required` with the material preserved.
4. **No data-recovery promise.** Partition-table restore does not recover
   data on deleted or reformatted partitions; that is out of scope and
   never advertised.

### Risk classification

- `storage.format.set`: **irreversible** for confirmation purposes
  (ADR-0013 pattern).
- `storage.partition.create` / `storage.partition.delete`: destructive
  confirmation required (partition-table changes are disruptive), but
  **recoverable** for the partition table via the dump material above.

## Considered alternatives

- **Automatic rollback for formatting.** Rejected: reformatting cannot
  restore destroyed data; promising it would be untruthful.
- **Abstract (non-file) recovery resource types.** Rejected per ADR-0013:
  schema 1 stays file-only; the sfdisk dump is an ordinary file and fits
  the existing verified-file pattern without a schema change.
- **Deferring partition operations until after formatting.** Rejected:
  both classes share the same protected-target and binding policy and can
  be implemented as separate increments in any order.

## Consequences

- M4-S4 increment 1 (`storage.format.set`) may be implemented under this
  policy with fixture tests and the disposable-VM evidence matrix from the
  M4-S4 plan.
- No partitioning or formatting code existed before this ADR; every
  mutation remains default-closed behind the apply gate (test feature +
  disposable VM DMI identity + virtio/loop media + explicit VM root-disk
  refusal) and may only be evidenced in disposable VMs with dedicated
  per-run test disks (ADR-0009).

## Verification

Owner approval of this ADR and the M4-S4 plan on 2026-12-30; fixture tests
for every protected-target category and refusal path, plus disposable-VM
evidence per ADR-0009 before any support claim.

## Implementation evidence (2026-12-30)

M4-S4 increment 1 `storage.format.set` is implemented at `e7c06bc` with the
strict verification correction `693eebc`: verification requires both the
requested filesystem type and a UUID change since plan time (every
successful mkfs assigns a fresh UUID), so a failed mkfs on a device that
already has the requested type truthfully verifies as Mismatch with
unchanged preconditions — engine outcome `failed`, never a misleading
`Matches`. The previous filesystem identity is journaled as ADR-0016
evidence before the mutation; runtime recovery is refused and recovery is
operator-driven only through a new linked operation. Disposable VM run
`4e897b46-3df0-4dee-8c6f-0cdd590c4a11` passed on dedicated per-run virtio
test disks: typed dry-run with no records, confirmation refusal with no
records, protected-target refusals (root backing device, whole disk,
unknown device, unsupported filesystem type, active swap, mounted
target), confirmed format with a fresh UUID, truthful read-only mkfs
failure ending `failed`, authenticated HTTP API format mutation, and
operation journal + formatted filesystem persistence across a reboot
(post-reboot run verified boot ID change, filesystem UUID, and journal
records). Two earlier attempts are preserved as failed runs. `make check`
passed **320 Rust tests**, **39 Python VM tests**, and **13 packaging
tests**. Partition-table operations (increments 2 and 3) remain to be
implemented under the sfdisk-dump recovery material policy above.

M4-S4 increment 2 `storage.partition.create` is implemented at `f996715`
with the script corrections `9cd2f33` (sector count derived from the bound
device size — `sfdisk --json` carries no per-partition sector count) and
`c7a4379` (full `/dev/` node paths in sfdisk scripts), the recovery-journal
correction `030c686` (file-mode backends read recovery material from the
original operation's directory through `recovery_of`), and the recovery
material binding correction `e55deb2`: the engine requires recovery
resources to match plan preconditions 1:1 by resource key and digest, so
the backend stages the **canonical partition-table binding bytes** as the
recovery material (its digest equals the precondition digest) instead of
the raw `sfdisk --dump` text; recovery parses the canonical bytes back
into the original partition set and rebuilds the restore script, carrying
the current label and disk ID so sfdisk does not generate a fresh disk
identifier (verified against real sfdisk in a Debian 13 container). The
bound `dump_digest` parameter still covers full-text drift including the
label ID during revalidation. Operation records and schema-1 journals now
carry the optional `recovery_of` linkage (`806db5b`). Disposable VM run
`d56d219b-ce3d-462d-abd5-96e2ba6f7454` passed the full matrix on dedicated
per-run virtio test disks: typed dry-run with no records, confirmation
refusal, protected-target and invalid-request refusals (root disk,
partition target, unknown device, overlap, invalid size, unsafe type),
confirmed creation with exact geometry readback, durable record, identical
replay as a truthful `no_change`, injected post-write failure ending
`recovery_required`, the linked recovery restoring the previous partition
table to `rolled_back` with the `recovery_of` linkage visible in
`operations list`, blank-disk creation, an authenticated HTTP API
mutation, and partition-table plus journal persistence across a reboot.
Four earlier attempts are preserved as failed runs. `make check` passed
**335 Rust tests**, **39 Python VM tests**, and **13 packaging tests**.
Increment 3 `storage.partition.delete` follows under the same policy.

M4-S4 increment 3 `storage.partition.delete` is implemented at `248db22`
with the recovery-dispatch correction `89e49ae` (the CLI recovery
registry now routes both partition operation types to the partition
backend). The backend validates both partition operation types through a
shared validated-plan enum and binds five typed parameters (device,
partition number, disk size, table digest, dump digest) with
`stale_plan` revalidation; deletion uses a full sfdisk script that
preserves every other partition and the disk label ID, and the new core
`assess_partition_delete_target` reuses the disk-level creation
protections (root disk, holders, mounted or active-swap partitions) and
additionally refuses missing partitions and holder-carrying targets
(LVM/LUKS members). Recovery reuses the canonical table material: the
restore script re-inserts the deleted partition. Disposable VM run
`1db528ff-5f1d-4afc-8c62-f2665115b395` passed the full matrix on
dedicated per-run virtio test disks: typed dry-run with no records,
confirmation refusal, protected-target and invalid-request refusals
(root disk, partition target, unknown device, missing partition, blank
disk), in-use refusal (mounted partition), confirmed deletion with exact
geometry readback, durable record, truthful replay refusal, injected
post-write failure ending `recovery_required`, the linked recovery
restoring the deleted partition to `rolled_back` with the `recovery_of`
linkage visible in `operations list`, an authenticated HTTP API deletion
(unconfirmed refused, confirmed succeeded), and partition-table plus
journal persistence across a reboot. Two earlier attempts are preserved
as failed runs. `make check` passed **342 Rust tests**, **39 Python VM
tests**, and **13 packaging tests**. M4-S4 is complete: all three
increments are implemented and VM-verified.
