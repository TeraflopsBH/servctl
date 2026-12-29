# Hostname adapter (M2-06/M2-07 development slices)

- Status: implemented with fixture/engine tests, native M2-06 VM evidence, M2-07 CLI/linked-recovery VM evidence, and individual M2-08 crash/reboot development cases; the complete M2-08 matrix remains pending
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

Fixture tests exercise the real mutation engine with a temporary root and fake native command runner: successful apply, no-change, stale-state refusal, unprivileged denial, partial-apply recovery, external hosts-edit protection, and symlink refusal. A separate native Debian 13.8 amd64 QEMU/KVM run at source revision `45d902e2cfe04f7c10fab6e97a9e07a34464bc32` passed plan/apply/readback, saved-plan match and mismatch, verified no-change, stale-plan refusal, unprivileged denial, partial-apply rollback, external `/etc/hosts` edit recovery refusal, reboot persistence, and guest/host restoration. The run used a temporary ignored harness and a disposable disk copy restored from `clean-pre-lifecycle`; the original disk, snapshot, and Zorin host were unchanged. Evidence is retained in `target/vm-evidence/qemu-debian-13/runs/775dd204-fa5f-4e0b-ac9c-889a4e1ac91b/`. A separate M2-07 CLI run at source revision `37aaf89943e82ac0c09972c633dd8e69889b6258` passed confirmed apply/readback/history, no-change, unprivileged denial, injected partial failure with recovery refusal, no-write linked recovery preview, verified linked recovery with copied-material verification and original-history preservation, restoration, clean poweroff, and host isolation. Its validated manifest and evidence are in `target/vm-evidence/qemu-debian-13/runs/b19f7e4e-71e7-4b10-aedf-a9821895f4b2/`. Additional crash/power-interruption cases, the complete M2-08 fault-injection matrix, and broader provider orchestration remain open; individual M2-08 evidence is recorded below. These are one configuration's development evidence, not release acceptance.

## M2-08 development evidence

The shared engine's root-only `operations reconcile` command and the trusted QEMU adapter were exercised in disposable Debian 13.8 guests. Crash-after-intent run `a2fab828-81eb-4b21-ba35-afb52549b2e4` preserved an `applying` journal with no native write, returned `recovery_required` from reconciliation, and restored exact original hashes through linked recovery. Crash-after-native-write run `5293b20a-434a-4086-baeb-2433f9de948a` preserved the known static-only partial state during reconciliation and restored exact original hashes through linked recovery. Both runs used source revision `a40bebafd3012fa49c33d4f89391a37e7a4d719f`; their validated manifests and evidence are under `target/vm-evidence/qemu-debian-13/runs/`. Verification-mismatch run `95230cdb-5128-43a5-82de-cedebc7bfbb4` at source revision `0a715b578b0dcbacb2191973f84822e3b53d94ee` injected a false-success kernel hostname command; readback detected the mismatch and automatic recovery restored exact original hashes. The original apply remained a non-clean `rolled_back` error with exit `7`, while the durable record was terminal and not quarantined. External-edit run `811e3a0e-099a-4696-85b4-6048b06b54ab` at source revision `9db845d87a0f932073010d53d1f5cda3ed0dcd19` preserved an intentional `/etc/hosts` edit through reconciliation and a refused linked recovery (`recovery_failed`, exit `7`), retained quarantine, and restored original hashes only through separately recorded manual test cleanup. Two-writer run `0b30b4a1-23bd-44ad-b332-af13884bb54e` at source revision `20b27b7364a87a50db8fba0a36a2ec8840b5702b` paused the real engine after intent while holding its lock; the second writer received `lock_busy`/exit `5` with no new intent or native write, and the first writer, retry, and separate restoration succeeded with exact final hashes. Audit-before-apply run `6c372e22-627b-4f2b-bfbc-0cbadf34c0c0` at source revision `4dd9677669642e4c784620ceea1c4b73a333e88f` made the audit path a directory; durable intent was retained, no apply step or native write occurred, and reconciliation plus linked recovery restored exact original hashes after audit repair. Post-mutation run `bf1a2b80-4c53-45de-aa96-0e33500cc1dd` at safety-fix commit `6d7125e354d6d5b4a26ab576e113e791b6f9bd6d` completed the native hostname write before injecting final audit failure; the journal remained `unknown` and quarantined with `audit_unavailable`, and reconciliation plus linked recovery restored exact original hashes and preserved audit history. The shared finalization fix writes audit before the terminal transition and best-effort marks failed finalization unresolved rather than leaving a clean terminal record.

The QEMU adapter's bounded host-controlled reboot phase was added in commit `01282353dd16ef2b4b22f78318c4e16a24a46afc` (short form `0128235`). Reboot run `0d5a02bf-037c-4b79-83cc-ab157c94e370` observed a new stable boot ID, re-uploaded `/tmp/servctl`, reconciled the desired state without native writes, and used a separate restoration operation to return exact original hashes. The earlier attempt `8cfc5ea6-d57f-4c5e-9482-faaa985daf42` is retained as a failed test run: its assertion incorrectly expected the kernel hostname to remain old after Debian boot had applied the static hostname. The corrected run's assertions accept only explicitly classified desired or partial state. These are individual development cases, not the complete M2-08 matrix or release acceptance.
