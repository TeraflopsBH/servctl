# Owner decisions

- Date: 2026-12-24
- Status: **Pending owner**; this register records no owner choice

Only the following owner-only items are listed. Proposed contracts and ADRs do not make these decisions, and no item below is silently resolved by this documentation pass.

| Owner-only item | Status | Required action and current boundary |
|---|---|---|
| **v0.2 blueprint adoption** | **Pending** | The owner must explicitly adopt or revise [the v0.2 blueprint](../architecture/architecture.blueprint.v0.2.md), including formal supersession and detailed change history. Current record: v0.2 (12 December 2026) proposes superseding v0.1 for new development; v0.1 and the initial review remain under `docs/architecture/history/`. The blueprint remains marked “Proposed implementation baseline”; this pass does not adopt or revise it. |
| **License, source-repository ownership, and contribution policy** | **Pending** | The owner must decide the license, source-repository ownership, contribution policy, and dependency-license compatibility policy. [ADR-0008](../adr/0008-license-deferred.md) remains **Deferred by project owner**: no license, `LICENSE` file, license metadata, repository ownership choice, or contribution policy is selected here. Publication and release packaging remain blocked until resolved. |
| **Final MSRV, toolchain, and release support approval** | **Pending** | The owner must approve the final MSRV/toolchain policy and the release support matrix, including per-operation/per-backend support. [ADR-0002](../adr/0002-support-and-toolchain.md) remains proposed for release. The development toolchain is pinned to Rust 1.101.0 and `rust-version = "1.85"` remains provisional; final release metadata and Debian VM evidence are still required. |
| **M0 safety and test-contract approval** | **Pending** | The owner must approve or revise ADR-0003 through ADR-0006 and ADR-0009. These documents are proposed contracts, not authorization for privileged mutation or a claim that the VM harness exists. |
| **Packaging and trust infrastructure** | **Pending** | The owner must decide local-development versus production packaging/trust scope, build/package workflow, package identity, key provenance, package-repository/publication workflow, CI/release infrastructure, endpoints, and credentials. [ADR-0007](../adr/0007-packaging-deferred.md) remains **Deferred pending owner infrastructure decisions**. No workflow, endpoint, key, provider, or release policy is chosen here; production packaging and publication remain blocked. |

The ADR-0007 and ADR-0008 deferrals remain explicit and unchanged by this register.
