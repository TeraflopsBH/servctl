# ADR-0002: Debian and Rust development targets

- Status: **Accepted for bootstrap scope with limits** (owner decision 2026-12-24)
- Date: 2026-12-24
- Review: M0-03; required before support claims
- Owner approval: 2026-12-24 (development targets and bootstrap MSRV only)

## Context

The v0.2 blueprint contains proposed support defaults. On 2026-12-24 the owner approved the following bootstrap-scope decisions:

- **Debian 13 amd64 and arm64** as initial development/validation targets
- **Debian 12 amd64** as a compatibility candidate
- **Rust 1.85** as the bootstrap MSRV (`rust-version = "1.85"`)
- **Rust 1.101.0** pinned for development in `rust-toolchain.toml`

Debian VM evidence is still required before any support claim. This ADR separates development defaults from release support. It does not declare any operation supported or approve a final release MSRV/toolchain policy.

## Decision

### Platform and runtime matrix

| Target | Status (owner-approved 2026-12-24) | Required evidence before a support claim |
|---|---|---|
| Debian 13, amd64 (`x86_64`), conventional systemd host/VM | Initial development/validation target | Native read and mutation tests for each advertised operation/backend, including failure and recovery cases |
| Debian 13, arm64 (`aarch64`), conventional systemd host/VM | Initial development/validation target | The same operation/backend matrix on arm64; an amd64 result is not sufficient |
| Debian 12, amd64 | Compatibility candidate | A separately approved matrix and passing VM evidence; no mutation support by inheritance |
| Other Debian releases, Ubuntu/derivatives, containers, chroots, non-systemd hosts, and unusual filesystems | Not supported for mutation | A future reviewed ADR and operation-specific validation; safe diagnostics are permitted |

Support is per Debian release, architecture, operation, and backend. Runtime detection must identify the distribution, release, architecture, init system, and required native prerequisites. An unsupported or ambiguous host may produce safe read-only diagnostics, but must not execute an unsupported mutation. `doctor` must disable only affected operations with actionable explanations.

Runtime prerequisites are conventional Debian userspace, systemd for systemd-dependent backends, the native tools required by each backend (for example APT/dpkg or systemd APIs), and an existing root session or explicit `sudo servctl` invocation for mutations. Read-only commands remain subject to OS permissions and operation policy. The Zorin OS development host is not a supported mutation target and cannot provide Debian support evidence.

### Development toolchain and MSRV

- Use Rust edition 2024 and Cargo resolver 3 for the bootstrap workspace.
- **Rust 1.85 is the approved bootstrap MSRV.** The `rust-version = "1.85"` metadata reflects this owner decision.
- `rust-toolchain.toml` pins **Rust 1.101.0** for reproducible development builds (owner-approved 2026-12-24). This is a development choice, not an approved release MSRV or release reproducibility policy.
- The owner must approve the final release MSRV and toolchain policy before publication; the approved MSRV and current toolchain must then be tested in the supported Debian VM matrix.

## Considered alternatives

- Debian 12 first was not selected as the initial target; it remains a compatibility candidate requiring its own evidence.
- An amd64-only target was expanded to include arm64 as a development/validation target.
- An older Rust edition was not selected for the current workspace.
- Treating Rust 1.85, Rust 1.101.0, or floating `stable` as the approved **release** MSRV was rejected; development metadata and release policy are distinct. Rust 1.85 is approved as the **bootstrap** MSRV only.

## Consequences

The owner-approved development targets and bootstrap MSRV are now recorded. No platform, architecture, operation, or backend **support claim** is made until the required Debian VM evidence exists. The development toolchain pin (Rust 1.101.0) and bootstrap MSRV (Rust 1.85) are aligned. Final release MSRV/toolchain policy and release support claims remain owner decisions requiring VM evidence.

## Verification

The pinned development toolchain was verified with rustc/cargo 1.101.0. Required later evidence is a recorded Debian 13 amd64 and arm64 VM matrix for every advertised operation/backend, runtime prerequisite diagnostics, and builds/tests on the owner-approved MSRV and toolchain. Each result must record Debian release, architecture, backend, Rust/Cargo versions, and observed outcome.

## Owner approval

**Approved by owner on 2026-12-24** for bootstrap scope: Debian 13 amd64/arm64 as initial development/validation targets, Debian 12 amd64 as compatibility candidate, Rust 1.85 as bootstrap MSRV, and Rust 1.101.0 pinned for development. **Limits:** Debian VM evidence is still required before any support claim; final release MSRV/toolchain policy and per-operation/per-backend support remain pending owner decision.

## Supersedes

The v0.1 support-matrix proposal for drafting purposes only. The v0.2 blueprint is adopted as the bootstrap baseline (owner decision 2026-12-24).
