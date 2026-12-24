# ADR-0002: Debian 13 and stable Rust development targets

- Status: Accepted for bootstrap development; release support remains conditional
- Date: 2026-12-24

## Context

The owner selected Debian 13 with stable Rust and requested amd64 and arm64 development targets. The development host is Zorin OS, not a supported mutation target, so host execution cannot establish Debian support.

## Decision

Use Debian 13 as the initial target family, with amd64 (`x86_64`) and arm64 (`aarch64`) VM validation required for advertised operations. Use the installed stable Rust 1.101.0 toolchain and Rust edition 2024 with Cargo resolver 3 for the workspace. Propose Rust 1.85 as the edition-2024 minimum until a release MSRV is approved.

Debian 12 and other releases/architectures remain compatibility candidates, not supported mutation targets, until their own matrices pass.

## Considered alternatives

- Debian 12 first was not selected for the initial bootstrap.
- An amd64-only target was expanded to include arm64 at the owner's request.
- An older Rust edition was rejected in favor of the proposed edition-2024 workspace, subject to MSRV review.

## Consequences

Both architectures need native/VM tests before support claims. The `rust-version` and release support matrix must be revisited before publication.

## Verification

Build and test on the available toolchain; run Debian 13 amd64 and arm64 VM smoke tests before declaring either target supported.

## Supersedes

The v0.1 support-matrix proposal for new development.
