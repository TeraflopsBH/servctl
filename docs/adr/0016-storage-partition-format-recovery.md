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
