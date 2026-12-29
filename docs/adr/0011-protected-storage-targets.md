# ADR-0011: Protected storage target policy

- Status: **Approved with limits for implementation; partitioning/formatting (M4-S4) remains separately gated**
- Date: 2026-12-29
- Review: M4-S3; implements the M4 high-risk gate and ADR-0009 test-isolation policy
- Owner approval: **approved 2026-12-29** — storage mutation implementation may proceed under this policy; all mutation testing remains confined to disposable VMs and isolated virtual disks per ADR-0009

## Context

M4-S1 delivered read-only storage discovery: block devices with stable filesystem UUIDs, mounts, filesystems, holders, and root/boot/swap relationships. Before any mount, unmount, or persistent mount configuration mutation (M4-S2), the plan requires an explicit protected-target policy, stable target binding, and typed destructive confirmation, revalidated immediately before action. Partitioning and formatting (M4-S4) are separately gated on isolated disposable virtual disk tests.

## Decision (proposed)

### Protected targets — always refused for mutation

Servctl must refuse to mutate, unmount, remount, format, or reconfigure any target that is:

1. the root filesystem or its source device (the mount entry with target `/` and its backing device, including device-mapper/LUKS members and holders);
2. a boot or EFI system partition (targets `/boot`, `/boot/efi`, or their source devices);
3. an active swap area (any entry in `/proc/swaps` and its backing device);
4. any block device with holders (in-use device-mapper or loop relationships) or any ancestor/descendant device in the same device-mapper or MD relationship;
5. a physical disk or any device not backed by disposable virtual media during testing (ADR-0009);
6. any target whose identity cannot be bound stably (see below).

### Stable target binding

Every storage mutation plan must bind its target by all available stable identifiers at plan time: device path, filesystem UUID when present, device size in bytes, and the current mount table entry. Immediately before any native action, servctl must re-read the target and refuse with `stale_plan` if any bound identifier changed. Device names alone are never sufficient identity.

### Typed destructive confirmation

Storage mutations use `ConfirmationPolicy::Destructive`: the plan explicitly lists every protected or potentially disruptive effect (unmount, remount, fstab edit, swap change), and execution requires an explicit destructive confirmation distinct from ordinary reversible `--yes` handling. Non-interactive destructive confirmation without an explicit flag is refused with `authorization_denied`.

### Revalidation and drift

Immediately before action, servctl re-reads mounts, holders, and swap state. External drift since plan time is refused; after intent persistence, drift is handled only through reconciliation and linked recovery — never by overwriting unexpected state.

## Considered alternatives

- Treating device paths as sufficient identity was rejected: names change across reboot and device-mapper events.
- Allowing unmount of active swap or boot filesystems was rejected: data loss and unbootable systems.
- Deferring the protected-target policy until after M4-S2 implementation was rejected: mutations must not precede their safety gates.

## Consequences

No storage mutation code is written by this ADR. Read-only discovery remains available and unchanged. M4-S2 implementation may start only after owner approval; until then every storage write operation remains absent or explicitly refused. The policy is implemented as shared core validation so network and future storage backends reuse the same protected-target and stable-binding checks.

## Verification

Owner review of this ADR; then fixture tests for every protected-target category and refusal path, plus disposable-VM evidence per ADR-0009 before any support claim (M4-S4 isolated virtual disk matrices for partitioning/formatting).

## Owner approval

**Approved by the owner on 2026-12-29.** This policy is accepted for storage
mutation implementation (M4-S2). Partitioning and formatting (M4-S4) remain
separately gated on isolated disposable virtual disk tests. No storage
mutation has been performed on the development host; all mutation evidence
must come from disposable VMs.

## Implementation evidence (2026-12-29)

M4-S2 increment 1 `storage.mount.set` is implemented at `f0bb6d9` with the
policy as shared core validation in `servctl_core::storage_policy`
(`assess_mount_target`, `binding_drift`, `binding_device_missing`). Every
plan binds device path + filesystem UUID + device size + mount table entry
and revalidates them immediately before the native action (`stale_plan` on
drift or disappearance). Storage mutations use
`ConfirmationPolicy::Destructive`; non-interactive use requires
`--destructive-yes`. Apply is default-closed behind the `storage-apply-test`
Cargo feature, the disposable M4-N5 VM DMI identity, and virtio/loop
virtual media only, which enforces the physical-disk prohibition for normal
builds and packages. Disposable VM run `67b3bc0e-e4f2-4331-9568-6eeaca90b47a`
passed fixture coverage of every protected-target category (root device,
root/boot targets, active swap, unknown identity) plus confirmed mount,
no_change re-mount, automatic inverse-umount recovery of a wrong-source
partial failure to `rolled_back`, and truthful reconciliation of a
desired-state error to `succeeded`. `make check` passed **274 Rust tests**,
**37 Python VM tests**, and **12 packaging tests**. Unmount and persistent
mount configuration remain separate increments; M4-S4 stays gated.

## Implementation status (2026-12-29)

M4-S2 is fully implemented under this policy: `storage.mount.set` (`f0bb6d9`), `storage.unmount.set` (`717da3a`), and `storage.fstab.add`/`storage.fstab.remove` (`65c64f9`) all enforce the protected-target assessment, stable binding revalidation (`stale_plan` on drift), destructive confirmation, and the default-closed apply gate (test-only feature + disposable VM DMI identity + virtio/loop media). Validated by disposable Debian 13.8 QEMU runs `67b3bc0e-e4f2-4331-9568-6eeaca90b47a`, `c8b974ce-0bda-454f-af64-a4fb2cec93b5`, and `78a26b57-bdf6-4bc4-87a3-35b5b4da75f0`. Partitioning and formatting (M4-S4) remain separately gated.
