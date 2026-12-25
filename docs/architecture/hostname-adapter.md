# Hostname adapter (M2-06/M2-07 development slices)

- Status: implemented with fixture/engine tests, native M2-06 VM evidence, and M2-07 CLI/linked-recovery VM evidence; the complete M2-08 matrix remains pending
- Operation: `system.hostname.set`
- Scope: static and kernel hostname only; no development-host mutation is authorized by this document

## Native boundary

The adapter manages exactly these resources, in this order:

1. `etc/hostname` — the static hostname file;
2. `proc/sys/kernel/hostname` — the kernel hostname;
3. `etc/hosts` — preserved, not modified.

The static file is updated with a same-directory, no-follow temporary file, file and directory `fsync`, and atomic rename while preserving its mode. The kernel hostname is set through the fixed absolute command `/usr/bin/hostname NAME`. Native commands have bounded output and a 30-second timeout. `/etc/hosts`, DNS, cloud-init templates, and network configuration are never rewritten by this adapter. The hosts resource is included in plan preconditions and verification so an external edit is detected rather than silently overwritten.

The initial supported input subset is deliberately narrow: 1–63 bytes of lowercase ASCII letters, digits, hyphens, and dots, with non-empty labels that start and end with a letter or digit. Static and kernel files must contain exactly one canonical newline-terminated hostname. Planning refuses symlinks, non-regular files, oversized files, invalid or ambiguous values, and static/kernel disagreement. These are explicit refusals, not fallback behavior.

## Plan and recovery

A plan carries the typed, non-secret parameter `{"hostname": "NAME"}`. The parameter map is covered by the schema-1 plan digest; an empty map is omitted for compatibility with existing plans. The plan also fingerprints the exact bytes of all three resources. A request for the current hostname produces a verified no-change outcome without a native write.

Before apply, `FileOperationStore` copies the exact pre-change bytes to:

```text
/var/lib/servctl/operations/OPERATION_ID/recovery/material/0000.bin
/var/lib/servctl/operations/OPERATION_ID/recovery/material/0001.bin
/var/lib/servctl/operations/OPERATION_ID/recovery/material/0002.bin
```

The backend verifies those digests before recovery, refuses external or ambiguous state, restores the previous static bytes and kernel hostname as needed, and returns `Restored` only after an exact readback. Recovery never uses values retained only in process memory.

## Verification boundary

Fixture tests exercise the real mutation engine with a temporary root and fake native command runner: successful apply, no-change, stale-state refusal, unprivileged denial, partial-apply recovery, external hosts-edit protection, and symlink refusal. A separate native Debian 13.8 amd64 QEMU/KVM run at source revision `45d902e2cfe04f7c10fab6e97a9e07a34464bc32` passed plan/apply/readback, saved-plan match and mismatch, verified no-change, stale-plan refusal, unprivileged denial, partial-apply rollback, external `/etc/hosts` edit recovery refusal, reboot persistence, and guest/host restoration. The run used a temporary ignored harness and a disposable disk copy restored from `clean-pre-lifecycle`; the original disk, snapshot, and Zorin host were unchanged. Evidence is retained in `target/vm-evidence/qemu-debian-13/runs/775dd204-fa5f-4e0b-ac9c-889a4e1ac91b/`. A separate M2-07 CLI run at source revision `37aaf89943e82ac0c09972c633dd8e69889b6258` passed confirmed apply/readback/history, no-change, unprivileged denial, injected partial failure with recovery refusal, no-write linked recovery preview, verified linked recovery with copied-material verification and original-history preservation, restoration, clean poweroff, and host isolation. Its validated manifest and evidence are in `target/vm-evidence/qemu-debian-13/runs/b19f7e4e-71e7-4b10-aedf-a9821895f4b2/`. Crash/power-interruption reconciliation, the complete M2-08 fault-injection matrix, and a generic provider adapter remain open. These are one configuration's development evidence, not release acceptance.
