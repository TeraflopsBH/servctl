# Hostname adapter (M2-06 development slice)

- Status: implemented with fixture and engine-driven tests; native Debian VM acceptance and mutation CLI integration remain pending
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

Fixture tests exercise the real mutation engine with a temporary root and fake native command runner: successful apply, no-change, stale-state refusal, unprivileged denial, partial-apply recovery, external hosts-edit protection, and symlink refusal. Real hostname mutation, reboot persistence, cloud-init interaction, crash/reboot reconciliation, and the complete M2-08 fault-injection matrix remain VM-gated. Mutation CLI commands are M2-07 and are not exposed by this slice.
