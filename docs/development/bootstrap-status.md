# Bootstrap status

- Date: 2026-12-24
- Branch: `feat/bootstrap`
- Scope: M0 remediation and the M1 read-only foundation

## M0 contract review

- [M0 contract review](m0-review.md) completed on 2026-12-24: **gate not passed** (original finding preserved). Owner decisions on 2026-12-24 subsequently accepted the v0.2 blueprint and ADR-0001 through ADR-0006/ADR-0009 for bootstrap scope with limits; see the [review addendum](m0-review.md#owner-decision-addendum-2026-12-24) and [owner decisions](owner-decisions.md).
- [M0 remediation record](m0-remediation.md) documents the completed read-side fixes and the remaining owner/M2 boundaries.

## Completed in this slice

- [x] BOOT-01: organize the v0.2 specifications and retain v0.1/review documents as history.
- [x] BOOT-03 (local portion): initialize Git, create the four-crate Rust workspace, and install a user-local Rust 1.101.0 toolchain with rustfmt and Clippy.
- [x] BOOT-04 (draft portion): record ADR-0001 through ADR-0009 and focused operation/state/backend/test-isolation contracts. Safety ADRs remain proposed and are not approval for mutations.
- [x] BOOT-05: implement `servctl --help`, `--version`, `system info`, minimal `doctor`, and read-only `packages status` through capability-checked core engine dispatch and registered backends.
- [x] M1-03: add schema-versioned TOML configuration loading/validation, safe missing-file defaults, `--config PATH`, and redacted stderr diagnostic logging through `LocalReadContext`.
- [x] M0-09/M1-07 (provider-neutral portion): add a VM run-manifest validator, safety tests, an example manifest, and `make check`/`vm-test`/`vm-validate` targets. Actual VM/CI execution remains pending.
- [x] Add unit/fixture tests for error envelopes, redaction, registry behavior, OS-release parsing, package-status parsing, native failures, output limits, process timeouts, interrupted/unknown outcomes, and configuration/logging.

## Owner decisions and open gates

Owner decisions recorded on 2026-12-24; see [owner decisions](owner-decisions.md) for the full register.

- [x] BOOT-02: **License resolved** — MIT license selected by owner; `LICENSE` file added with `Copyright (c) 2026 nedim` (ADR-0008 superseded).
- [x] BOOT-02: **Platform/toolchain approved for bootstrap** — Debian 13 amd64/arm64 initial development/validation targets, Debian 12 amd64 compatibility candidate, Rust 1.85 bootstrap MSRV, Rust 1.101.0 pinned for development (ADR-0002). Debian VM evidence still required before support claims.
- [x] **ADR-0001 through ADR-0006 and ADR-0009 accepted** for bootstrap scope with limits (owner decision 2026-12-24). M2 conformance and ADR-0009 VM gates remain required before mutation implementation or support claims.
- [x] **v0.2 blueprint adopted** as bootstrap baseline with remediation ADRs; v0.1/review history preserved.
- [ ] BOOT-06: Debian packaging, signed test APT repository, thin installer, and disposable Debian VM runner are not implemented. Local debhelper development package workflow approved; production infrastructure deferred (ADR-0007).
- [ ] BOOT-07: CI provider, package lifecycle tests, and VM smoke tests remain pending. Local Rust checks are not release evidence.
- [ ] **Deferred:** final release MSRV/toolchain policy, per-operation/per-backend support matrix, repository ownership for publication, production signing/publication/CI infrastructure, production package identity and key provenance.

## Verification actually run

From `/home/nedim/Development/servctl`, with `$HOME/.cargo/env` sourced:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo build --workspace --release --locked
target/release/servctl --version
target/release/servctl system info --json
target/release/servctl packages status --json
target/release/servctl doctor --json
```

All commands passed with the pinned Rust 1.101.0 toolchain. The workspace contains 35 passing unit/fixture tests, including descendant process-group cleanup and configuration/logging. Additional CLI checks passed for a custom debug configuration with stderr diagnostics and valid JSON stdout, and for an invalid schema returning a valid `invalid_input` JSON envelope with exit code 2. The release binary also returned a valid `invalid_input` JSON envelope with exit code 2 when invoked with `--json` and no subcommand. `make vm-test` passed six Python safety tests, and `make vm-validate MANIFEST=tests/vm/example-manifest.json` accepted the example manifest.

The development host is Zorin OS, so `doctor` correctly reports a platform warning. No Debian VM, package installation, privileged mutation, network/storage operation, or destructive test was run.
