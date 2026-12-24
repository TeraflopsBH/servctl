# Bootstrap status

- Date: 2026-12-24
- Branch: `feat/bootstrap`
- Scope: M0 remediation and the M1 read-only foundation

## M0 contract review

- [M0 contract review](m0-review.md) completed on 2026-12-24: **gate not passed**. The review identifies owner approvals and contract revisions required before M2 mutation work; it grants no approval.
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

- [ ] BOOT-02: license remains deferred by the owner (ADR-0008). Do not add license metadata or a LICENSE file until decided.
- [ ] BOOT-02: Debian 13 stable Rust with amd64/arm64 development targets was selected. Release MSRV and per-operation support still require review and VM evidence (ADR-0002).
- [ ] ADR-0003 through ADR-0006 and ADR-0009 remain proposed; owner acceptance is required before treating the contracts as accepted or implementing privileged mutations (see [M0 remediation](m0-remediation.md)).
- [ ] BOOT-06: Debian packaging, signed test APT repository, thin installer, and disposable Debian VM runner are not implemented.
- [ ] BOOT-07: CI provider, package lifecycle tests, and VM smoke tests remain pending. Local Rust checks are not release evidence.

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
