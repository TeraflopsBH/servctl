# Change history

This document records documentation and decision changes to the servctl repository. Source code changes are tracked in Git commits.

## 2026-12-24 — M2-08 reconciliation and QEMU fault/recovery development cases

Added root-only `operations reconcile` through the shared mutation engine in commit `2538f48`, with correlation-aware auditing and truthful JSON/exit outcomes. Added the trusted QEMU adapter in `124b77d`, trusted guest-file upload support in `a40beba`, and a bounded host-controlled reboot phase in `0128235` with stable boot-ID/uptime checks and post-reboot `/tmp` re-upload.

Individual disposable Debian 13.8 QEMU/KVM cases passed: crash-after-intent run `a2fab828-81eb-4b21-ba35-afb52549b2e4` preserved an unresolved journal and recovered through a linked operation; crash-after-native-write run `5293b20a-434a-4086-baeb-2433f9de948a` preserved the known partial state during reconciliation and restored exact original hashes through linked recovery; reboot run `0d5a02bf-037c-4b79-83cc-ab157c94e370` observed a new stable boot, reconciled without native replay, and restored through a separate operation. The earlier reboot attempt `8cfc5ea6-d57f-4c5e-9482-faaa985daf42` is retained as a failed test run because its assertion incorrectly expected a static-only partial state after Debian boot had applied the static hostname to the kernel. The corrected run rejects ambiguous state and records the actual reconciliation path. Verification-mismatch run `95230cdb-5128-43a5-82de-cedebc7bfbb4` also passed: a false-success kernel hostname command was caught by readback, automatic recovery restored exact original hashes, and the original apply retained a non-clean `rolled_back` error with exit `7` while the durable record was terminal and not quarantined. External-edit run `811e3a0e-099a-4696-85b4-6048b06b54ab` preserved the unexpected `/etc/hosts` change through reconciliation and refused linked recovery (`recovery_failed`, exit `7`), retained quarantine, and used separately identified manual cleanup rather than claiming servctl recovery. Two-writer run `0b30b4a1-23bd-44ad-b332-af13884bb54e` paused the real engine after intent while holding its lock; the second writer received `lock_busy`/exit `5` with no new intent or native write, and the first writer, retry, and separate restoration succeeded with exact final hashes. Audit-before-apply run `6c372e22-627b-4f2b-bfbc-0cbadf34c0c0` retained durable intent but blocked the native apply step when the audit path was a directory; after audit repair, reconciliation and linked recovery restored exact original hashes. Commit `6d7125e` fixed finalization ordering after a regression test exposed a clean terminal record on final audit failure: audit is attempted before the terminal transition, and failure best-effort leaves `unknown` with quarantine. Post-mutation run `bf1a2b80-4c53-45de-aa96-0e33500cc1dd` verified the native write, unresolved audit error, reconciliation, linked recovery, exact hash restoration, and preserved audit history. Validation run `8b59d171-1db5-4ed7-91c7-f420218bad60` covered six invalid hostname forms and unprivileged apply/read behavior with no native, operation, audit, or lock state changes; earlier attempt `b8394141-0091-4144-a2c7-4db9c4a3b964` is preserved as an invocation-only failure caused by `-bad` being parsed as a CLI option. Recovery-material persistence run `6a836294-7e46-4506-9239-890bda764ffa` replaced the operations root with a regular file; the apply was refused with `state_unavailable`/exit `6` (`recovery_required`) before intent or native mutation, with unchanged native hashes, no held lock, no audit log, and no extra state entries. After fault removal, a valid apply and separate restoration succeeded with exact original hashes and two succeeded, unquarantined operation records. Earlier attempts `d1cc40dd-0ff4-450f-831f-06cf7b919e61` and `87a291a2-c496-4eea-93e9-016ec5ab4c4d` are preserved as failed test expectations (a wrong error-code expectation and an overly strict lock-file absence check; flock release leaves the lock file on disk). ENOSPC audit run `94a66058-918f-44b7-a39a-b095bfe8df52` filled a 32k tmpfs on the audit path with confirmed `No space left on device` errors; the apply returned `partial_or_uncertain`/exit `7` after durable intent but before any native step (original operation `c20d6b5d-bd32-4a78-b01e-b6835b8520a5`, no `step_started`, native hashes unchanged). After unmount repair, reconciliation returned `recovery_required`/exit `7` without native changes, and linked recovery `ba092cfa-ea5a-400f-acc5-ae28a533b161` returned `rolled_back` with exact original hashes, preserved original plan/error, and cleared quarantine. Native pre-write failure run `d147e642-932b-4b55-8d4d-69ce2cda91bb` made `/etc/hostname` immutable so the atomic publish rename failed before any native byte changed; the apply returned `state_unavailable`/exit `6` and finalized terminal failed record `55471c81-190d-42a8-be39-f34c9fa571b9` with the original error preserved, no recovery, and no quarantine. After `chattr -i` repair, a valid apply and separate restoration succeeded with exact original hashes. Native post-write command failure run `8c15056d-7763-457a-8c56-222d76a32570` used a selective `hostname` wrapper that failed only the injected target after the static write; the apply returned `execution_failed`/exit `7` with outcome `rolled_back`, automatic recovery restored exact original state, and terminal record `5666e6f7-c7b0-47ca-a4e2-7687afd1e629` preserved the original error with no recovery error and no quarantine. Recovery-material tamper run `84c8381d-86cc-45c5-b41e-02c376a7c092` at fix commit `48093b0` crashed after durable intent, reconciled to quarantined `recovery_required`, and tampered the durable recovery material: linked recovery was refused with `state_corrupt`/exit `7` (digest mismatch) before any state transition, `operations list` kept working with only the original record, and restoring exact original material allowed linked recovery `1e21aa28-db1b-4d79-8dc9-ee3d331493c4` to return `rolled_back` with exact original hashes and quarantine cleared. The earlier attempts exposed a real bug fixed in `48093b0`: `persist_recovery_intent` created the recovery operation directory before verifying material digests, so a refused recovery left a journal-less directory that broke operation listing; the fix verifies all source material first and removes partial directories on write failure, with a regression test. Insecure lock path run `a3f8d8b1-0fbb-41b7-a2f3-3762bc924a6c` made `/run/lock/servctl` group/other-writable (0777 root); the apply was refused with `state_corrupt`/exit `7` before lock, intent, or native mutation, with no lock file, no operations directory, and unchanged native hashes. After `chmod 700`, a valid apply and separate restoration succeeded with exact original hashes. Evidence and validated manifests are under `target/vm-evidence/qemu-debian-13/runs/`.

Added the operator recovery procedure to `docs/architecture/operation-contract.md`: preserve the original ID/history, inspect read-only state, reconcile under the engine lock without replay, preview and explicitly perform linked recovery when required, and stop on external/ambiguous state or failed quarantine clearing. The latest `make check` passed **115 Rust tests** (23 backend, 5 CLI, 84 core, 3 module), **27 Python VM tests**, and **11 packaging tests**, plus formatting, Clippy with warnings denied, and the locked release build. The complete M2-08 fault matrix, broader provider orchestration, thin installer, production signing/publication/CI, and release acceptance remain open.

## 2026-12-24 — M2-07 mutation CLI and linked recovery VM acceptance

Added the M2-07 CLI slice in commit `37aaf89943e82ac0c09972c633dd8e69889b6258`: `system hostname set` preview/apply, `operations list/show/recover`, JSON envelopes, confirmation, and consistent exit-code handling through the shared mutation engine, with no direct CLI native writes. The linked recovery APIs and quarantine handling are in commits `a5b336a` and `45e95ea`.

Ran the M2-07 mutation CLI in disposable Debian 13.8 amd64 QEMU/KVM run `b19f7e4e-71e7-4b10-aedf-a9821895f4b2` at source revision `37aaf89943e82ac0c09972c633dd8e69889b6258`. The 10-step run passed confirmed apply/readback/history, verified no-change, unprivileged denial, injected partial failure with `recovery_required`/`recovery_failed`, a no-write linked recovery dry-run, explicit linked recovery with 3/3 copied recovery-material digest verification, original phase/error preservation and quarantine clearing, guest restoration, clean QEMU poweroff, host isolation, and read-only host smoke checks. The guest was restored to `servctl-debian-13`; the original disk, `clean-pre-lifecycle` snapshot, and Zorin host baseline were unchanged. Evidence and the validated manifest are retained in `target/vm-evidence/qemu-debian-13/runs/b19f7e4e-71e7-4b10-aedf-a9821895f4b2/`.

`make check` passed **110 Rust tests** (23 backend, 4 CLI, 80 core, 3 module), **15 Python VM tests**, and **11 packaging tests**, plus formatting, Clippy with warnings denied, and the locked release build. Hostname dry-run on the unsupported uppercase Zorin hostname correctly returned `state_corrupt` without writes. This is one configuration's development evidence; the complete M2-08 crash/power/fault matrix, generic provider adapter, thin installer, signing/publication/CI, and release acceptance remain open.

## 2026-12-24 — Native hostname VM acceptance and Debian lock-path fix

Ran the M2-06 hostname adapter in a disposable Debian 13.8 amd64 QEMU/KVM guest at source revision `45d902e2cfe04f7c10fab6e97a9e07a34464bc32`. The run passed plan/apply/readback, saved-plan verification, verified no-change, stale-plan and unprivileged refusal, partial-apply rollback, external `/etc/hosts` edit recovery refusal, reboot persistence, and restoration. A temporary ignored Rust harness used the real mutation engine and file-backed store; no production mutation CLI was added. The guest was restored to `servctl-debian-13`, QEMU exited cleanly, the original disk and `clean-pre-lifecycle` snapshot were unchanged, and the Zorin host baseline matched afterward. Evidence and the validated manifest are retained in `target/vm-evidence/qemu-debian-13/runs/775dd204-fa5f-4e0b-ac9c-889a4e1ac91b/`.

The native run exposed that Debian's `/run/lock` is root-owned sticky `1777`, which the recursive state-path check rejected. Added a narrow exception for that specific root-owned sticky ancestor while retaining root-owned `0700` requirements for servctl's own directories, plus a regression test and contract clarification. `make check` passed **102 Rust tests** (23 backend, 76 core, 3 module), **15 Python VM tests**, and **11 packaging tests**. This is one configuration's development evidence; mutation CLI commands, the generic provider adapter, crash/power-interruption reconciliation, and the complete M2-08 matrix remain open.

## 2026-12-24 — M2-06 hostname adapter fixture slice implemented

Added `HostnameBackend` and the `system.hostname.set` descriptor with a narrow static/kernel hostname scope, secure native file handling, typed digest-bound plan parameters, exact-byte recovery material, and preserved `/etc/hosts` state. Added schema-1-compatible optional plan parameters and engine-driven tests for successful apply, no-change, stale-state refusal, unprivileged denial, partial-apply recovery, external hosts-edit protection, and symlink refusal. The workspace tests pass with **23 backend tests, 75 core tests, and 3 module tests**. Mutation CLI commands, real hostname mutation, reboot/cloud-init behavior, and the complete M2-08 VM fault-injection matrix remain pending; no development-host hostname mutation was performed. See [hostname-adapter.md](../architecture/hostname-adapter.md).

## 2026-12-24 — QEMU/KVM Debian VM lifecycle matrix passed

Added an explicitly opted-in VM mode to `packaging/lifecycle_test.py` with hostname, DMI UUID, virtualization, and container-refusal checks, plus focused safety tests. Provisioned a disposable Debian 13.8 amd64 QEMU/KVM guest using the official cloud image, a NoCloud seed, a virtual IDE disk, and a `virtio-net-pci` NIC. The cloud kernel does not include the e1000 driver; the earlier VMware/e1000 attempts were not used as evidence. Test-only `dpkg-dev` and `gnupg` dependencies were installed during a separate setup boot. A clean `clean-pre-lifecycle` snapshot was then created, and the final test boot used QEMU user networking with `restrict=on`, a localhost-only SSH forward, and a verified SSH host key. The externally timed run passed all 13 lifecycle steps at source revision `ff1d3e8b397baf713c3e379bcd12cd4a3c6f339e`. Evidence and the validated manifest are retained under `target/vm-evidence/qemu-debian-13/runs/fd726061-8738-4fe6-bcd2-dd1514afab18/`. The Docker matrix was rerun and also passed all 13 steps with container-only flags intact. `make check` passed 90 Rust tests, 15 VM harness tests, and 11 packaging tests. This is development evidence for one VM configuration, not full ADR-0009 release acceptance; the generic provider adapter and broader native fault/recovery matrix remain open.

## 2026-12-24 — Docker-based M1-11 lifecycle matrix passed

Added `packaging/lifecycle_test.py`, `packaging/Dockerfile.lifecycle`, and the optional `make lifecycle-test` target. The harness runs only inside an explicitly opted-in Debian Docker container with networking disabled and read-only script/artifact mounts. It passed all 13 steps covering fresh install, upgrade, downgrade refusal and explicit downgrade, reinstall, removal, purge, modified conffiles, native-file preservation, signed-repository acceptance/download, and tampered-signature rejection. Results are retained in `target/lifecycle-evidence/results-9f281611-f6a2-45d2-8622-49b4726101a0.json`. Ephemeral keys/repositories were container-local and were not committed. These are container-only development results; native systemd behavior and the complete disposable-VM lifecycle matrix remain open ADR-0009 gates.

## 2026-12-24 — Debian 13 container package build completed

Built an unsigned `servctl_0.1.0_amd64.deb`, debug-symbol package, native source archive, buildinfo, and changes file in a disposable Docker `debian:13-slim` environment (Debian 13.8, Cargo/Rust 1.85.1, debhelper 13.24.2). The final build used no container network and offline locked Cargo dependencies. Artifact inspection confirmed the binary, README/LICENSE/copyright documentation, one conffile entry, and no service or maintainer scripts; the extracted binary passed Debian read-only JSON smoke checks. Adjusted two digest-formatting helpers for Rust 1.85 Clippy compatibility and removed the duplicate legacy conffile declaration while adding an explicit docs manifest. Final artifacts are retained under the ignored `target/packaging/artifacts/` directory. Non-fatal `dwz` and `dpkg-shlibdeps` diversion warnings remain recorded. No servctl installation, Debian VM lifecycle test, or release acceptance is claimed.

## 2026-12-24 — Local Debian packaging scaffolding added

Added the owner-approved debhelper metadata, default conffile, isolated unsigned package build driver, packaging documentation, and six packaging contract tests under `packaging/` and `tests/packaging/`. Added `make package` and `make package-test`; the driver stages source below `target/` and keeps Cargo output outside the native source archive. No package was installed and no service or native configuration was changed. At the scaffolding stage, the host-only build was blocked by missing `dh`; the subsequent Debian container build is recorded above. Installation and lifecycle acceptance remain VM-gated. The latest host `make check` passed **90 Rust tests**, **15 Python VM tests**, and **6 packaging contract tests**.

## 2026-12-24 — Provider-neutral VM harness prepared

Added `tests/vm/vm_runner.py` and `tests/vm/test_vm_runner.py`, and updated the VM harness documentation and bootstrap status. The harness validates target identity and safety properties before adapter execution, isolates adapters in spawned process sessions, enforces an external process-group timeout, bounds results, validates evidence paths, and refuses to overwrite evidence. Fake-adapter tests cover success, identity refusal, timeout, failure, and unsafe evidence handling. The CLI still refuses execution because no real adapter is configured; no VM, hypervisor, network, or host mutation was run.

The latest `make check` passed formatting, Clippy with warnings denied, **90 Rust tests**, the locked release build, and **15 Python VM tests** (6 manifest and 9 runner tests). Provider-specific adapters, snapshot orchestration, independent control-channel integration, and real disposable Debian VM acceptance tests remain open ADR-0009 gates.

## 2026-12-24 — Owner decisions recorded and documentation updated

Owner-approved decisions recorded on 2026-12-24. Documentation and LICENSE files only; no source code changes.

### Decisions recorded

1. **v0.2 blueprint adopted** as bootstrap baseline with remediation ADRs; v0.1 blueprint and initial review preserved under `docs/architecture/history/`.
2. **MIT license selected**; `LICENSE` file added with `Copyright (c) 2026 nedim`.
3. **Local owner-controlled repository** established; owner review required for changes; publication blocked until ownership is specified.
4. **Platform/toolchain approved for bootstrap**: Debian 13 amd64/arm64 initial development/validation targets, Debian 12 amd64 compatibility candidate, Rust 1.85 bootstrap MSRV, Rust 1.101.0 pinned for development. Debian VM evidence required before support claims.
5. **Local debhelper development package and ephemeral test repository/key workflow approved**; production signing/publication/CI infrastructure deferred.
6. **ADR-0001 through ADR-0006 and ADR-0009 accepted** for bootstrap scope with limits; M2 conformance and VM gates required before mutation/support claims.

### Files changed

| File | Change |
|---|---|
| `LICENSE` | **Created** — MIT license, Copyright (c) 2026 nedim |
| `README.md` | Updated license, repository ownership, platform/toolchain, and ADR acceptance status |
| `docs/adr/0001-debian-native-terminal-first.md` | Status changed to Accepted for bootstrap scope; owner approval recorded |
| `docs/adr/0002-support-and-toolchain.md` | Status changed to Accepted for bootstrap scope with limits; platform matrix and MSRV decisions recorded |
| `docs/adr/0003-local-privileges.md` | Status changed to Accepted for bootstrap scope with limits; owner approval section added |
| `docs/adr/0004-operation-lifecycle.md` | Status changed to Accepted for bootstrap scope with limits; owner approval recorded |
| `docs/adr/0005-file-state-and-locking.md` | Status changed to Accepted for bootstrap scope with limits; owner approval recorded |
| `docs/adr/0006-backend-adapters.md` | Status changed to Accepted for bootstrap scope with limits; owner approval recorded |
| `docs/adr/0007-packaging-deferred.md` | Updated: local debhelper development package and ephemeral test repository/key workflow approved; production infrastructure deferred |
| `docs/adr/0008-license-deferred.md` | Updated: superseded — MIT license selected by owner |
| `docs/adr/0009-test-isolation.md` | Status changed to Accepted for bootstrap scope with limits; owner approval recorded |
| `docs/architecture/architecture.blueprint.v0.2.md` | Status changed to Adopted as bootstrap baseline; adoption record added |
| `docs/development/owner-decisions.md` | Rewritten as decision record with approved decisions and deferred items |
| `docs/development/bootstrap-status.md` | Updated owner decisions and open gates sections |
| `docs/development/m0-remediation.md` | Updated status, owner decisions row, and remaining actions |
| `docs/development/m0-review.md` | Added non-destructive owner decision addendum; original review preserved intact |
| `docs/development/change-history.md` | **Created** — this file |

### Deferred items (remain open)

- Final release MSRV and toolchain policy
- Per-operation/per-backend support matrix (requires Debian VM evidence)
- Repository ownership specification for publication
- Production signing, publication, and CI infrastructure
- Production package identity and key provenance
- Dependency-license compatibility review (release gate)

### Boundary statement

Bootstrap acceptance does not authorize unsafe host mutation and does not claim Debian/VM support. M2 native conformance and ADR-0009 VM gates remain required before native mutation or support claims.

## 2026-12-24 — M2 safety-kernel core and contract alignment

Source changes are recorded in Git commits `94f365b`, `8fb7069`, `13017d6`, `0403f0b`, `3bc319f`, and `9d427e4`.

- Added typed operation plans/outcomes, exact confirmation and root/capability authorization, legal lifecycle transitions, duplicate/stale handling, and fake-backend mutation/recovery orchestration.
- Added temporary-directory file-state tests for secure no-follow/permission handling, atomic journals, immutable intent and verified recovery material, redacted audit, kernel-backed locking, and conservative reconciliation.
- Aligned the implementation with the accepted schema-1 stable error names and versioned envelopes, including operation/correlation/plan context and retry/recovery flags.
- Recorded the owner-approved MIT license in workspace and crate Cargo metadata.
- Hardened recovery-policy enforcement, destructive confirmation, and confirmation issuance-time validation.
- Added real file-store engine tests and cross-process kernel-lock contention coverage.
- Added read-only reconciliation for unresolved operations, legal multi-step journal transitions, and no-intent fail-closed guards; no apply or recovery replay is performed.
- Updated the operation, state, backend, and test-isolation contracts and ADR verification sections to distinguish implemented core evidence from pending native/VM gates.

The latest `make check` passed **90 Rust tests** and **6 Python VM-manifest safety tests**, formatting, Clippy with warnings denied, and the locked release build. No native hostname adapter, mutation CLI command, privileged mutation, Debian VM, package lifecycle, or destructive test was implemented or run by this documentation update.