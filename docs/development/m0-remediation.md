# M0 remediation record

- Date: 2026-12-24
- Branch: `feat/bootstrap`
- Scope: repository-controlled findings from the [M0 contract review](m0-review.md)
- Status: read-side remediation implemented and verified; **owner decisions recorded 2026-12-24; M2/VM gates remain before mutation/support claims**

## Addressed findings

| Review area | Remediation | Evidence |
|---|---|---|
| Toolchain and platform wording | Pinned the development toolchain to Rust 1.101.0, retained `rust-version = "1.85"` as a provisional lower bound, documented the distinction in ADR-0002, and aligned the development-plan target wording. | `rust-toolchain.toml`, `Cargo.toml`, [ADR-0002](../adr/0002-support-and-toolchain.md), [development plan](../development/plan.md) |
| Trust and identity contract | Expanded ADR-0003 with execution modes, identity attribution, a capability/authorization matrix, and explicit read-versus-mutation boundaries. | [ADR-0003](../adr/0003-local-privileges.md) |
| Operation contract | Added a proposed typed descriptor/plan/lifecycle contract with confirmation binding, legal transitions, risk, idempotency, cancellation, unknown outcomes, and error requirements. The current read-only implementation boundary is explicitly distinguished from the proposed M2 mutation schema. | [ADR-0004](../adr/0004-operation-lifecycle.md), [operation contract](../architecture/operation-contract.md) |
| State, locking, audit, and recovery contract | Added proposed schema-versioned journal, secure lock, atomic durability, recovery/quarantine, audit, retention, and failure contracts. No host state or mutation implementation is claimed. | [ADR-0005](../adr/0005-file-state-and-locking.md), [state contract](../architecture/state-contract.md) |
| Module/backend contracts | Added capability-aware contexts, a core read engine, module and backend descriptors/registries, duplicate-ID checks, and backend-support validation. The CLI and `doctor` now dispatch through the engine. | `crates/servctl-core/src/engine.rs`, `crates/servctl-core/src/backend.rs`, `crates/servctl-cli/src/main.rs` |
| Generic command API | Removed public command-type exports, made command types crate-private, and limited the current native operation to fixed `/usr/bin/dpkg-query` read arguments. | `crates/servctl-backends/src/lib.rs`, `crates/servctl-backends/src/command.rs`, `crates/servctl-backends/src/packages.rs` |
| Subprocess lifecycle | Added fixed cwd/stdin/environment handling, bounded output, process-group cleanup, native exit/signal preservation, and explicit interrupted/unknown outcomes. Sensitive mutation cancellation remains a separate M2 contract. | [backend contract](../architecture/backend-contract.md), backend unit tests |
| Test isolation and release gates | Added a proposed disposable-VM, fixture, fault-injection, evidence-manifest, and release-gate policy. The VM/CI harness itself remains later implementation work. | [ADR-0009](../adr/0009-test-isolation.md) |
| Owner-only decisions | Owner decisions recorded on 2026-12-24: v0.2 blueprint adopted, MIT license selected, local owner-controlled repository with owner review, platform/toolchain approved for bootstrap, local packaging workflow approved, ADR-0001 through ADR-0006 and ADR-0009 accepted for bootstrap scope with limits. Deferred items remain explicit. | [owner decisions](../development/owner-decisions.md) |

## Implementation boundary

At the original M0 remediation checkpoint, the code implemented the **read-only CLI** subset and the **M2 safety-kernel core**: registered read descriptors, capability-checked read dispatch, fixed read adapters, hardened read command execution, typed plans/outcomes, exact confirmation and authorization, legal lifecycle transitions, stable schema-1 error envelopes, fake-backend mutation orchestration, and file-backed journal/lock/audit/recovery primitives. The file-store tests used temporary directories only.

At that checkpoint, native hostname mutation adapters, mutation CLI commands, full native reconciliation, and provider-specific VM execution were not implemented. The provider-neutral VM harness and local packaging scaffolding were implemented separately. Owner acceptance of ADR-0003 through ADR-0006 and ADR-0009 was recorded on 2026-12-24 for bootstrap scope with limits; native M2 conformance and ADR-0009 VM gates remain required before native mutation or support claims. The subsequent M2-06/M2-07 hostname and CLI slices are recorded below.

## Verification actually run

With the pinned Rust 1.101.0 toolchain, from the repository root:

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

All commands passed at that revision. The workspace then had **29 passing unit/fixture tests**, including descendant process-group cleanup. Release JSON smoke assertions passed for system information, package status, and doctor. The missing-subcommand JSON error path returned a valid `invalid_input` envelope with exit code `2`.

No Debian VM, package installation, privileged mutation, network/storage operation, or destructive test was run. Local checks are not release evidence under ADR-0009.

## Subsequent M1 configuration slice

- Added schema-versioned TOML configuration loading/validation, safe missing-file defaults, `--config PATH`, redacted stderr diagnostics, and validated configuration in `LocalReadContext`. See the [configuration contract](../architecture/configuration-contract.md).
- The follow-up M1 workspace had **35 passing tests** at that revision; custom debug-config and invalid-config CLI checks also passed.

## Provider-neutral VM test foundation

- Added a read-only VM run-manifest validator, six manifest safety tests, nine fake-adapter runner tests, an example manifest, and `make check`/`vm-test`/`vm-validate` commands. See the [VM test foundation](../../tests/vm/README.md).
- The validator checks disposable-target flags, identity/snapshot/revision metadata, isolated networking, independent control, timeouts, paths, and evidence metadata. It does not execute a VM or select CI infrastructure; actual VM/CI execution remains pending under ADR-0009.

## Subsequent M2-06/M2-07 hostname and CLI slices

- The M2-06 hostname adapter and its native Debian VM development run are implemented; the M2-07 CLI preview/apply/history/recovery commands and linked recovery path are implemented and passed a separate disposable Debian VM run. Current evidence and validated manifests are recorded in [bootstrap status](bootstrap-status.md) and [change history](change-history.md).
- These runs are one configuration's development evidence, not complete M2-08 crash/power/fault acceptance, a generic provider adapter, or release approval. No privileged mutation was performed on the Zorin development host.

## Remaining owner and milestone actions

- **Completed 2026-12-24:** Owner decisions recorded — v0.2 blueprint adopted, MIT license selected, local owner-controlled repository with owner review, platform/toolchain approved for bootstrap, local packaging workflow approved, ADR-0001 through ADR-0006 and ADR-0009 accepted for bootstrap scope with limits. See [owner decisions](owner-decisions.md).
- **Deferred:** final release MSRV/toolchain policy, per-operation/per-backend support matrix (requires VM evidence), repository ownership for publication, production signing/publication/CI infrastructure, production package identity and key provenance.
- **M2 safety-kernel core completed locally:** typed contracts, authorization, fake-backend failure tests, and temporary-directory file-state/lock/journal/audit/recovery primitives. The latest `make check` passed **90 Rust tests**, **15 Python VM tests**, and **6 packaging contract tests**, plus the locked release build.
- **M2-06/M2-07 development slices completed:** the hostname adapter and mutation CLI commands now have separate native VM development evidence. **Still required:** the complete native integration and disposable-VM fault/recovery/reboot matrix (M2-08), the generic provider-specific VM/CI harness, and the other owner/deferred release gates. Do not run privileged mutation tests on the development host or claim Debian support from local tests.

## Local Debian packaging scaffolding — 2026-12-24

- Added the owner-approved debhelper metadata, default conffile, isolated unsigned build driver, packaging documentation, and six packaging contract tests. See [the packaging workflow](../../packaging/README.md).
- The native source-archive staging check passed with generated Cargo output excluded. A subsequent Debian 13.8 container build produced the unsigned `.deb` and associated artifacts; payload checks and extracted-binary read-only smoke tests passed. Non-fatal `dwz` and `dpkg-shlibdeps` diversion warnings remain recorded.
- Added the optional Docker-based M1-11 lifecycle harness and `make lifecycle-test`; all 13 container-only lifecycle/signature steps passed. Evidence is in `target/lifecycle-evidence/results-9f281611-f6a2-45d2-8622-49b4726101a0.json`. Native systemd behavior and the complete VM lifecycle matrix remain unverified. No host or VM servctl installation, VM acceptance, or release claim is made.
