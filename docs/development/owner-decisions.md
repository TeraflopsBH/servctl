# Owner decisions

- Date: 2026-12-24
- Status: **Recorded** — owner decisions approved on 2026-12-24

This register records the owner-approved decisions from 2026-12-24 and the remaining deferred items. Each decision is scoped as stated; bootstrap acceptance does not authorize unsafe host mutation or claim Debian/VM support.

## Approved decisions (2026-12-24)

| # | Decision | Status | Scope and limits |
|---|---|---|---|
| 1 | **v0.2 blueprint adoption** | **Approved** | Adopt the [v0.2 blueprint](../architecture/architecture.blueprint.v0.2.md) with the remediation ADRs as the bootstrap baseline. v0.1 blueprint and initial review are preserved under `docs/architecture/history/`. Bootstrap scope only: does not authorize privileged mutation or claim Debian/VM support. |
| 2 | **License** | **Approved** | MIT license. A `LICENSE` file has been added with `Copyright (c) 2026 nedim`. See [ADR-0008](../adr/0008-license-deferred.md) (superseded). |
| 3 | **Repository ownership and contribution policy** | **Approved** | Local owner-controlled repository. Owner review is required for changes. Publication is blocked until repository ownership is specified. |
| 4 | **Platform and toolchain (bootstrap scope)** | **Approved with limits** | Debian 13 amd64/arm64 as initial development/validation targets; Debian 12 amd64 as compatibility candidate; Rust 1.85 as bootstrap MSRV; Rust 1.101.0 pinned for development. **Debian VM evidence is still required before any support claim.** See [ADR-0002](../adr/0002-support-and-toolchain.md). |
| 5 | **Packaging (local development)** | **Partially approved** | Local debhelper development package and ephemeral test repository/key workflow approved. Production signing, publication, and CI infrastructure remain deferred. See [ADR-0007](../adr/0007-packaging-deferred.md). |
| 6 | **ADR acceptance (bootstrap scope)** | **Approved with limits** | ADR-0001 through ADR-0006 and ADR-0009 accepted for bootstrap scope with limits. M2 conformance and ADR-0009 VM gates are required before mutation implementation or support claims. |

## Deferred items (remain open)

| Item | Status | Required action |
|---|---|---|
| **Final release MSRV and toolchain policy** | Deferred | Owner must approve final release MSRV/toolchain before publication. Bootstrap MSRV (Rust 1.85) and development pin (Rust 1.101.0) are approved for bootstrap only. |
| **Per-operation/per-backend support matrix** | Deferred | Requires Debian 13 amd64/arm64 VM evidence under ADR-0009 gates before any support claim. |
| **Repository ownership for publication** | Deferred | Publication remains blocked until the owner specifies repository ownership, endpoints, and contribution policy for public distribution. |
| **Production signing and publication infrastructure** | Deferred | Production signing keys, package repository, CI provider, and release endpoints remain deferred under ADR-0007. |
| **Production package identity and key provenance** | Deferred | Package name, production key provenance, and release policy remain owner decisions under ADR-0007. |
| **Dependency-license compatibility review** | Deferred | Required as a release gate; not yet performed. |

## Boundary statement

Bootstrap acceptance of the v0.2 blueprint and ADRs does **not** authorize unsafe host mutation, does **not** claim Debian or VM support, and does **not** constitute release approval. M2 conformance implementation and ADR-0009 VM gates remain required before any mutation or support claim.
