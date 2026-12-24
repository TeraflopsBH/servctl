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
- [x] M0-09/M1-07 (harness portion): add a provider-neutral VM runner library with fail-closed target/snapshot preflight, isolated adapter execution, external process-group timeout, bounded evidence, and fake-adapter tests. No real adapter or VM execution is configured.
- [x] M1-08 (packaging scaffolding): add debhelper metadata, an isolated unsigned local package build driver, a default conffile, packaging contract tests, and `make package`/`package-test`. Full `.deb` artifact and installation acceptance remain open below.
- [x] M2-01/M2-02 (core portion): add typed plans, outcomes, canonical IDs/digests, exact confirmation binding, root/capability authorization, legal lifecycle transitions, and stable schema-1 error/envelope models.
- [x] M2-03/M2-04 (core portion): add a file-backed state adapter with secure no-follow/ownership/permission checks, atomic journals, immutable intent and verified recovery material, redacted audit records, and a kernel-backed `flock` mutation lock. Temporary-directory tests include real cross-process lock contention and file-store engine success/audit-failure cases.
- [x] M2-05 (fake-backend portion): add engine orchestration with precondition revalidation, mandatory readback, one verified recovery path, duplicate/unresolved-operation handling, deterministic failure-injection tests, and read-only reconciliation that never replays writes.
- [x] Add unit/fixture tests for error envelopes, redaction, registry behavior, OS-release parsing, package-status parsing, native failures, output limits, process timeouts, interrupted/uncertain outcomes, configuration/logging, and the M2 safety kernel.

## Open gates and explicit non-claims

- [ ] BOOT-06: Debian packaging metadata and the isolated build driver are implemented, but a full `.deb` build is blocked on this host by missing debhelper (`dh`). Signed test APT repository, thin installer, and a provider-specific disposable Debian VM adapter/runner remain unimplemented. Local debhelper development workflow is approved; production infrastructure is deferred (ADR-0007).
- [ ] BOOT-07: CI provider, package lifecycle tests, and VM smoke tests remain pending. Local Rust checks are not release evidence.
- [ ] M2-06/M2-07: no native hostname adapter or mutation CLI commands are implemented. No privileged hostname, network, storage, package-lifecycle, or other host mutation has been run.
- [ ] Native lock coexistence, crash/power interruption, reboot reconciliation, external-edit recovery, full-disk/unwritable audit, and the complete M2 acceptance matrix still require integration and disposable-VM evidence under ADR-0009.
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

`make check` passed formatting, Clippy with warnings denied, **90 Rust tests** (14 backend, 74 core, 2 module), the locked release build, **15 Python VM tests** (6 manifest and 9 fake-adapter runner tests), and **6 packaging contract tests**. CLI smoke checks returned valid versioned JSON success envelopes; `make vm-validate MANIFEST=tests/vm/example-manifest.json` accepted the example manifest. The runner tests use fake adapters only; no real VM or hypervisor execution occurred. `dpkg-parsechangelog` accepted the package changelog, and the isolated native source-archive check passed with generated Cargo output excluded. `make package` was invoked and correctly refused with status 2 because `dh` is unavailable; no `.deb` artifact was produced.

The development host is Zorin OS, so `doctor` correctly reports a platform warning. No Debian VM, package installation, privileged mutation, network/storage operation, or destructive test was run. Local checks are not release evidence under ADR-0009.
