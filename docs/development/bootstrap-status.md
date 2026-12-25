# Bootstrap status

- Date: 2026-12-24
- Branch: `feat/bootstrap`
- Scope: M0/M1 read-only foundation and the M2 safety-kernel core

## M0 contract review

- [M0 contract review](m0-review.md) completed on 2026-12-24: **gate not passed** (original finding preserved). Owner decisions on 2026-12-24 subsequently accepted the v0.2 blueprint and ADR-0001 through ADR-0006/ADR-0009 for bootstrap scope with limits; see the [review addendum](m0-review.md#owner-decision-addendum-2026-12-24) and [owner decisions](owner-decisions.md).
- [M0 remediation record](m0-remediation.md) documents the completed read-side fixes and the remaining owner/M2 boundaries.

## Completed in this slice

- [x] BOOT-01: organize the v0.2 specifications and retain v0.1/review documents as history.
- [x] BOOT-03 (local portion): initialize Git, create the four-crate Rust workspace, and install a user-local Rust 1.101.0 toolchain with rustfmt and Clippy.
- [x] BOOT-04 (draft portion): record ADR-0001 through ADR-0009 and focused operation/state/backend/test-isolation contracts.
- [x] BOOT-05: implement `servctl --help`, `--version`, `system info`, minimal `doctor`, and read-only `packages status` through capability-checked core engine dispatch and registered backends.
- [x] M1-03: add schema-versioned TOML configuration loading/validation, safe missing-file defaults, `--config PATH`, and redacted stderr diagnostic logging through `LocalReadContext`.
- [x] M0-09/M1-07 (provider-neutral portion): add a VM run-manifest validator, safety tests, an example manifest, and `make check`/`vm-test`/`vm-validate` targets.
- [x] M0-09/M1-07 (harness portion): add a provider-neutral VM runner library with fail-closed target/snapshot preflight, isolated adapter execution, external process-group timeout, bounded evidence, and fake-adapter tests. The harness CLI still has no real adapter; a separate QEMU lifecycle run is recorded below.
- [x] M1-08 (local development build): add debhelper metadata, an isolated unsigned package build driver, a default conffile, packaging contract tests, and `make package`/`package-test`; build and inspect the `.deb` in a disposable Debian 13 container. Broader VM acceptance remains open below.
- [x] M1-11 (container-only portion): add and run the Docker-based lifecycle matrix for fresh install, upgrade, downgrade refusal/explicit downgrade, reinstall, removal, purge, modified conffiles, native-file preservation, and ephemeral repository signature acceptance/rejection.
- [x] M1-11 (QEMU/KVM VM portion): add fail-closed VM lifecycle mode and pass the same 13-step matrix in a verified disposable Debian 13.8 QEMU/KVM guest with a clean snapshot, restricted networking, independent SSH control, and an external timeout. Broader native-service and fault/recovery acceptance remains open below.
- [x] M2-01/M2-02 (core portion): add typed plans, outcomes, canonical IDs/digests, exact confirmation binding, root/capability authorization, legal lifecycle transitions, and stable schema-1 error/envelope models.
- [x] M2-03/M2-04 (core portion): add a file-backed state adapter with secure no-follow/ownership/permission checks, atomic journals, immutable intent and verified recovery material, redacted audit records, and a kernel-backed `flock` mutation lock. Temporary-directory tests include real cross-process lock contention and file-store engine success/audit-failure cases.
- [x] M2-05 (fake-backend portion): add engine orchestration with precondition revalidation, mandatory readback, one verified recovery path, duplicate/unresolved-operation handling, deterministic failure-injection tests, and read-only reconciliation that never replays writes.
- [x] M2-06 (adapter portion): add a fixture-tested hostname inspect/plan/apply/verify/recover backend with typed digest-bound parameters, exact-byte recovery material, static/kernel updates, preserved hosts state, and engine-driven safety tests.
- [x] M2-06 (native VM development evidence): pass a separate native Debian 13.8 QEMU/KVM hostname run covering plan/apply/readback, no-change, stale and unprivileged refusal, partial rollback, external-edit recovery refusal, reboot persistence, and restoration. The separate M2-07 CLI run and the complete M2-08 matrix are recorded below.
- [x] M2-07 (CLI and VM development evidence): wire hostname preview/apply/JSON/history/recovery through the shared engine and pass a separate disposable Debian VM run covering confirmed apply, no-change, unprivileged denial, injected partial failure, no-write linked recovery preview, verified linked recovery, restoration, and host isolation. The complete M2-08 matrix remains open below.
- [x] Add unit/fixture tests for error envelopes, redaction, registry behavior, OS-release parsing, package-status parsing, native failures, output limits, process timeouts, interrupted/uncertain outcomes, configuration/logging, and the M2 safety kernel.

## Open gates and explicit non-claims

- [ ] BOOT-06: the unsigned local `.deb` build and artifact inspection are complete in a Debian 13 container. The thin installer, generic provider-specific disposable Debian VM adapter/runner, and broader VM acceptance remain open. Local debhelper development workflow is approved; production signing/repository infrastructure is deferred (ADR-0007).
- [ ] BOOT-07: CI provider selection and broader Debian VM smoke/fault/recovery acceptance remain pending. The Docker-only M1-11 matrix and one QEMU/KVM VM lifecycle matrix passed, but neither is complete release evidence. Local Rust checks are not release evidence.
- [ ] M2-08: the complete crash/power/fault/recovery acceptance matrix and operator recovery guidance remain open. The M2-06 native hostname run and M2-07 mutation CLI run passed, but each is one configuration's development evidence. No privileged hostname, network, storage, package-lifecycle, or other mutation has been run on the development host.
- [ ] Native lock coexistence, crash/power interruption, reboot reconciliation, full-disk/unwritable audit, and the complete M2 acceptance matrix still require integration and disposable-VM evidence under ADR-0009. The hostname run covered external-edit refusal and reboot persistence, but not these remaining cases.
- [ ] **Deferred:** final release MSRV/toolchain policy, per-operation/per-backend support matrix, repository ownership for publication, production signing/publication/CI infrastructure, production package identity and key provenance, and dependency-license compatibility review.

Owner decisions recorded on 2026-12-24; see [owner decisions](owner-decisions.md) for the full register. The v0.2 blueprint and ADR-0001 through ADR-0006/ADR-0009 are accepted for bootstrap scope with limits. This does not authorize unsafe host mutation or claim Debian/VM support.

## Verification actually run

From `/home/nedim/Development/servctl`, with `$HOME/.cargo/env` sourced:

```sh
make check
target/release/servctl --version
target/release/servctl system info --json
target/release/servctl packages status --json
target/release/servctl doctor --json
```

`make check` passed formatting, Clippy with warnings denied, **110 Rust tests** (23 backend, 4 CLI, 80 core, 3 module), the locked release build, **15 Python VM tests** (6 manifest and 9 fake-adapter runner tests), and **11 packaging tests**. Read-only CLI smoke checks returned valid versioned JSON success envelopes; hostname dry-run on the unsupported uppercase Zorin hostname returned the expected `state_corrupt` refusal without writes. `make vm-validate MANIFEST=tests/vm/example-manifest.json` accepted the example manifest. The runner tests use fake adapters only; the separate QEMU/KVM lifecycle run is recorded below. `dpkg-parsechangelog` accepted the package changelog, and the isolated native source-archive check passed with generated Cargo output excluded.

The initial host-only `make package` preflight correctly refused with status 2 because `dh` was unavailable. A subsequent build in a disposable Docker `debian:13-slim` environment (Debian 13.8 amd64, Cargo/Rust 1.85.1, debhelper 13.24.2) completed successfully with networking disabled and offline Cargo dependencies. The unsigned main package, debug-symbol package, native source archive, buildinfo, and changes files are in `target/packaging/artifacts/`. Artifact inspection confirmed the binary, README/LICENSE/copyright documentation, exactly one `/etc/servctl/servctl.toml` conffile entry, and no service or maintainer scripts. The extracted packaged binary reported `servctl 0.1.0` and passed read-only JSON smoke checks inside Debian. The build emitted non-fatal `dwz` and `dpkg-shlibdeps` diversion warnings; these are recorded rather than treated as warning-free or VM/release evidence.

The Docker-only M1-11 lifecycle matrix also passed all 13 recorded steps in a disposable Debian 13 container with networking disabled. Evidence is recorded in `target/lifecycle-evidence/results-9f281611-f6a2-45d2-8622-49b4726101a0.json`: fresh install, upgrade with modified-conffile preservation, downgrade refusal and explicit downgrade, reinstall, removal, purge, clean reinstall, native-file preservation, signed-repository acceptance/download, and tampered-signature rejection. The ephemeral key and repository existed only inside the container. This is container-only evidence.

A separate QEMU/KVM Debian 13.8 amd64 VM lifecycle matrix passed all 13 steps at source revision `ff1d3e8b397baf713c3e379bcd12cd4a3c6f339e`. The guest was verified as `servctl-debian-13`, UUID `0353cbef-bbf0-4c9c-8e4d-9a14483e1cb1`, with KVM virtualization, a clean `clean-pre-lifecycle` snapshot, restricted QEMU user networking, and an independently verified localhost SSH control channel. The final run used an external timeout; outbound connectivity was verified blocked. Evidence and the validated manifest are retained in `target/vm-evidence/qemu-debian-13/runs/fd726061-8738-4fe6-bcd2-dd1514afab18/`. Test dependencies were installed during a separate setup boot; the lifecycle run itself used the restricted network. This is development evidence for one VM configuration, not full ADR-0009 release acceptance. The generic provider adapter and broader native fault/recovery matrix remain open.

A separate native hostname VM run at source revision `45d902e2cfe04f7c10fab6e97a9e07a34464bc32` passed plan/apply/readback, saved-plan verification, verified no-change, stale-plan and unprivileged refusal, partial-apply rollback, external `/etc/hosts` edit recovery refusal, reboot persistence, and restoration. It used a temporary ignored Rust harness and a disposable disk copy restored from `clean-pre-lifecycle`; the original disk and snapshot were unchanged, QEMU exited cleanly, and the development host baseline matched afterward. The validated manifest and evidence are in `target/vm-evidence/qemu-debian-13/runs/775dd204-fa5f-4e0b-ac9c-889a4e1ac91b/`. This is one configuration's development evidence, not complete M2-08 or release acceptance. At that checkpoint mutation CLI commands remained open; the separate M2-07 run is recorded below. A generic provider adapter remains open.

A separate M2-07 mutation CLI run at source revision `37aaf89943e82ac0c09972c633dd8e69889b6258` passed confirmed apply/readback/history, verified no-change, unprivileged denial, injected partial failure with `recovery_required`/`recovery_failed`, a no-write linked recovery dry-run, explicit linked recovery with 3/3 copied recovery-material digest verification, original phase/error preservation and quarantine clearing, guest restoration, clean QEMU poweroff, host isolation, and read-only host smoke checks. Run `b19f7e4e-71e7-4b10-aedf-a9821895f4b2` used a disposable disk copy and restricted QEMU networking; the guest was restored to `servctl-debian-13`, QEMU exited with code 0, and the original disk, `clean-pre-lifecycle` snapshot, and Zorin host baseline were unchanged. The validated manifest and evidence are in `target/vm-evidence/qemu-debian-13/runs/b19f7e4e-71e7-4b10-aedf-a9821895f4b2/`. This is one configuration's development evidence, not complete M2-08 or release acceptance; the generic provider adapter and broader native fault/recovery matrix remain open.

The development host is Zorin OS, so `doctor` correctly reports a platform warning. No host package installation, privileged host mutation, native network/storage mutation, or destructive host test was run. The authorized Docker and QEMU setups downloaded the Debian image and build dependencies inside disposable environments; the final VM lifecycle run had outbound connectivity blocked. Package installation/removal/purge operations occurred only inside disposable containers or the disposable QEMU guest. Local checks and container/VM development results are not complete release evidence under ADR-0009.
