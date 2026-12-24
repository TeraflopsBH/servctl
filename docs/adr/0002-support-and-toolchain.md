# ADR-0002: Debian and Rust development targets

- Status: Proposed for release; development target selected, final approval pending
- Date: 2026-12-24
- Review: M0-03; required before support claims

## Context

The v0.2 blueprint contains proposed support defaults, not established support promises. The owner selected Debian 13 with stable Rust and amd64/arm64 development targets. The development toolchain is now pinned to Rust 1.101.0 in `rust-toolchain.toml`; the workspace retains `rust-version = "1.85"` as a provisional build lower bound. Final release MSRV/toolchain/support approval and Debian VM evidence remain open.

This ADR separates development defaults from release support. It does not approve the v0.2 blueprint, select a final MSRV, or declare any operation supported.

## Proposed decision

### Platform and runtime matrix

| Target | Proposed status | Required evidence before a support claim |
|---|---|---|
| Debian 13, amd64 (`x86_64`), conventional systemd host/VM | Initial implementation and CI target | Native read and mutation tests for each advertised operation/backend, including failure and recovery cases |
| Debian 13, arm64 (`aarch64`), conventional systemd host/VM | Next architecture candidate | The same operation/backend matrix on arm64; an amd64 result is not sufficient |
| Debian 12, amd64 | Compatibility candidate only | A separately approved matrix and passing VM evidence; no mutation support by inheritance |
| Other Debian releases, Ubuntu/derivatives, containers, chroots, non-systemd hosts, and unusual filesystems | Not supported for mutation | A future reviewed ADR and operation-specific validation; safe diagnostics are permitted |

Support is per Debian release, architecture, operation, and backend. Runtime detection must identify the distribution, release, architecture, init system, and required native prerequisites. An unsupported or ambiguous host may produce safe read-only diagnostics, but must not execute an unsupported mutation. `doctor` must disable only affected operations with actionable explanations.

Runtime prerequisites are conventional Debian userspace, systemd for systemd-dependent backends, the native tools required by each backend (for example APT/dpkg or systemd APIs), and an existing root session or explicit `sudo servctl` invocation for mutations. Read-only commands remain subject to OS permissions and operation policy. The Zorin OS development host is not a supported mutation target and cannot provide Debian support evidence.

### Development toolchain and MSRV

- Use Rust edition 2024 and Cargo resolver 3 for the bootstrap workspace as a proposed development contract.
- Rust 1.85+ is the provisional build lower bound for that edition/resolver combination. The existing `rust-version = "1.85"` metadata is not an approved release MSRV.
- `rust-toolchain.toml` pins Rust 1.101.0 for reproducible development builds. This is a development choice, not an approved release MSRV or release reproducibility policy.
- `rust-version = "1.85"` remains a provisional workspace lower bound, not an approved release MSRV. The owner must approve the final MSRV and toolchain policy before publication; the approved MSRV and current toolchain must then be tested in the supported Debian VM matrix.

## Considered alternatives

- Debian 12 first was not selected as the initial proposed target; it remains a compatibility candidate requiring its own evidence.
- An amd64-only target was expanded to include arm64 as a development/validation target, not as an approved support promise.
- An older Rust edition was not selected for the current workspace. Final edition/MSRV compatibility remains subject to the owner decision.
- Treating Rust 1.85, Rust 1.101.0, or floating `stable` as the approved release MSRV was rejected; development metadata and release policy are distinct.

## Consequences

No platform, architecture, operation, or backend support claim is made until the owner approves the matrix and the required VM evidence exists. The development toolchain pin is aligned, but final MSRV/release metadata and support claims still require owner decision and VM evidence. Support claims and release packaging remain blocked on that approval and on ADR-0007/ADR-0008 where applicable.

## Verification

The pinned development toolchain was verified with rustc/cargo 1.101.0. Required later evidence is a recorded Debian 13 amd64 and arm64 VM matrix for every advertised operation/backend, runtime prerequisite diagnostics, and builds/tests on the owner-approved MSRV and toolchain. Each result must record Debian release, architecture, backend, Rust/Cargo versions, and observed outcome.

## Owner approval

Pending: final MSRV, toolchain policy, release support matrix, and per-operation/per-backend support approval. The proposed development targets above are not owner approval.

## Supersedes

The v0.1 support-matrix proposal for drafting purposes only. This ADR does not adopt the v0.2 blueprint or approve release support.
