# Owner decisions

- Date: 2026-12-30
- Status: **Recorded** — owner decisions approved on 2026-12-24, 2026-12-29, and 2026-12-30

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
| **Final release dependency-license compatibility review** | Deferred | The bootstrap dependency/license audit is complete; a final release-scope review remains required before publication. |
| **Live network apply/support scope** | **Approved with limits in ADR-0012** | Implementation is approved after the listed release gates; normal apply remains closed until those prerequisites are complete. |
| **Protected storage target policy (ADR-0011)** | **Approved 2026-12-29** | Refuses mutation of root/boot/swap/held devices, requires stable target binding and destructive confirmation; storage mutation implementation (M4-S2) may proceed; M4-S4 partitioning/formatting remains separately gated. |
| **Runtime-state recovery material for M3-03/M3-04 (ADR-0013)** | **Approved 2026-12-29 for M3-03 and M3-04** | Schema 1 stays file-only; service mutations use recover-by-inverse; package mutations follow the no-automatic-rollback policy with native dpkg/apt repair under operator confirmation, implemented in separate reviewed increments (refresh first). |
| **Optional HTTP API transport and threat model (ADR-0014)** | **Approved with limits 2026-12-29 for implementation** | Unix socket first, authenticated loopback HTTP, explicit remote TLS opt-in; no root network listener; remote mutation still requires independent security review and adversarial tests. |
| **Release gates direction** | **Approved in principle 2026-12-29** | Final release version/package revision, release MSRV/toolchain policy, published support matrix, production signing/repository/artifact authentication, CI/provider selection, and publication are approved as work items; concrete values (version number, MSRV, matrix scope, CI provider, repository endpoints) still require owner specification before artifacts are produced or published. |

## Owner decision (2026-12-29)

| Decision | Status | Scope and limits |
|---|---|---|
| **ADR-0010 network write backend** | **Approved with limits for M4-N3 planning/implementation; M4-N4 mechanism selected** | The revised systemd-networkd proposal is approved only for persistent exact-match `/etc/systemd/network` configuration with active-manager/binding proof, conservative wildcard/generated-config refusal, narrow apply/verification, and independent M4-N4 recovery armed before any apply. The owner selected an operation-bound persistent systemd template timer/service for M4-N4. M4-N4 implementation and M4-N5 disposable-VM development evidence are recorded at `ac2b823`. **No production network apply, production use, or support claim is authorized.** Separate live-apply, support, and release approval remains required; see [ADR-0012](../adr/0012-network-apply-support.md). See [ADR-0010](../adr/0010-network-write-backend.md). |

## Owner decision (2026-12-30)

| Decision | Status | Scope and limits |
|---|---|---|
| **ADR-0015 remote TLS API exposure** | **Approved (design) 2026-12-30** | The remote/TLS design is accepted; enablement remains gated on independent security review, the full adversarial integration matrix, and updated deployment/OpenAPI documentation. Remote mutation requires explicit owner confirmation per ADR-0014. No remote listener code has been written. |
| **API hardening increment** | **Approved and implemented 2026-12-30** (`55a6f7b`) | All 13 findings from the remote/TLS security review remediated (execution wait timeout, consistent attribution, auth logging, per-client pre-auth rate limiting, body/response caps, constant-time token comparison, token file hardening with rotation, socket permissions, journal access policy, fail-closed clock). See the remediation table in [the security review](../security/remote-api-review.md). |
| **M4-S4 partitioning/formatting execution plan** | **Approved 2026-12-30; ADR-0016 recovery policy approved** | [m4-s4-plan.md](m4-s4-plan.md) approved with all three requested confirmations: the operation set (narrow increments `storage.format.set` irreversible with operator-driven recovery; `storage.partition.create`/`delete` recoverable via sfdisk-dump recovery material), the recovery policy (recorded as [ADR-0016](../adr/0016-storage-partition-format-recovery.md)), and the test-disk policy (dedicated per-run virtio test disks; the apply gate hard-refuses the VM root disk). Implementation proceeds in separate reviewed increments with fixture tests and disposable-VM evidence; no physical developer disks may be touched. |
| **M4-S5 quota scope** | **Decided 2026-12-30: quota only; plan and ADR-0017 approved 2026-12-30** | Quota operations are in scope as a narrow M4-S5 increment with fixture tests and disposable-VM evidence under the default-closed apply gate; Btrfs/ZFS subvolume operations remain deferred and absent/read-only pending a separate owner decision. The owner approved the execution plan [m4-s5-plan.md](m4-s5-plan.md) and recovery policy [ADR-0017](../adr/0017-quota-recovery.md) on 2026-12-30; implementation proceeds increment by increment with fixture tests and disposable-VM evidence; no physical developer disks may be touched. |
| **Remote mutation scope (ADR-0014 confirmation)** | **Confirmed 2026-12-30: read + mutation** | The owner explicitly confirmed remote **mutation** exposure as part of the ADR-0015 remote/TLS scope, satisfying the ADR-0014 explicit-confirmation requirement for remote mutation. Enablement of any remote listener remains gated on the independent security review (owner-arranged reviewer, pending), the full adversarial integration matrix, and updated deployment/OpenAPI documentation per [ADR-0015](../adr/0015-remote-tls-api.md) and [remote-tls-plan.md](remote-tls-plan.md). |
| **M4-S5 scope expansion** | **Approved 2026-12-30: all three deferred items; plan and ADR-0018 approved** | The owner selected quota read operations, group quotas, **and** Btrfs/ZFS subvolume operations for M4-S5, and approved the expanded [m4-s5-plan.md](m4-s5-plan.md) (increments 2-4) together with [ADR-0018](../adr/0018-subvolume-recovery.md) (subvolume recovery policy: inverse recovery for create, staged send-stream material required for delete). Implementation proceeds increment by increment with fixture tests and disposable-VM evidence; no physical developer disks may be touched. |

## Boundary statement

Bootstrap acceptance of the v0.2 blueprint and ADRs does **not** authorize unsafe host mutation, does **not** claim Debian or VM support, and does **not** constitute release approval. M2 conformance implementation and ADR-0009 VM gates remain required before any mutation or support claim.
