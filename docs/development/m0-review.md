# M0 contract review

- Date: 2026-12-24
- Scope: M0-01 through M0-09, ADR-0001 through ADR-0008, the v0.2 blueprint, and the current read-only workspace
- Method: static document/source review with an independent read-only exploration pass
- Gate result: **NOT PASSED**

This review grants no architectural approval. In particular, it does not authorize privileged mutation implementation, and it does not mark any proposed ADR as accepted.

> **Remediation addendum:** see the [M0 remediation record](m0-remediation.md) for the implemented read-side fixes and the remaining owner/M2 boundaries. This document preserves the original review findings.

## Task assessment

| ID | Assessment | Evidence and gap | Required action |
|---|---|---|---|
| M0-01 | Partial | The v0.2 blueprint and development plan are versioned in Git, and v0.1/review material is retained under `docs/architecture/history/`. The v0.2 blueprint still says “Proposed implementation baseline”; no explicit owner adoption and detailed change-history record was found. | Record explicit v0.2 adoption or revision, supersession, and change history. |
| M0-02 | Deferred; release blocker | ADR-0008 records the owner’s license deferral. No `LICENSE` or license metadata exists. Repository ownership, contribution policy, and dependency-license compatibility are not recorded. | The owner must decide or formally retain the deferral with publication blocked; repository and contribution policy remain required. |
| M0-03 | Partial | ADR-0002 accepts Debian 13/stable Rust for development only. The workspace declares edition 2024, resolver 3, and `rust-version = "1.85"`, while the ADR calls 1.85 proposed and `rust-toolchain.toml` tracks floating `stable`. Runtime prerequisites and Debian VM evidence are absent. The plan’s Debian 12 candidate wording and the selected Debian 13 amd64/arm64 target also need one reconciled matrix. | Approve one platform/MSRV/toolchain policy, document runtime prerequisites, align Cargo/toolchain metadata, and require Debian 13 amd64/arm64 VM evidence before support claims. |
| M0-04 | Not met: approval missing | ADR-0003 is explicitly proposed. The blueprint contains a useful local root/sudo model, but the owner has not approved it. Identity attribution and the concrete capability/authorization matrix still need to be specified. | Review, accept, or revise ADR-0003 before any privileged mutation. |
| M0-05 | Partial | ADR-0004 and blueprint §6 draft the lifecycle, risk, plan, confirmation, and outcome concepts. There is no legal outcome-transition table or precise operation/plan/error schema. Current Rust code has read models and error envelopes, not the typed operation lifecycle. | Finalize and approve typed plans, preconditions, plan digest/confirmation binding, risk/confirmation policy, stable errors, unknown outcomes, idempotency, cancellation, and legal transitions before M2-01. |
| M0-06 | Partial | ADR-0005 and blueprint §9 contain high-level locking/journal/audit requirements. Blueprint §18 still lists journal format and retention as unresolved. No lock, journal, recovery, or audit implementation exists yet; that implementation belongs to M2, but the contract must be concrete first. | Finalize the journal schema/version, secure lock/open semantics, atomic durability sequence, reconciliation/quarantine rules, audit schema/permissions/retention, and failure behavior; then approve ADR-0005. |
| M0-07 | Partial | Crate dependency direction matches the blueprint. The backend contract is proposed, and current registration/context/execution APIs do not satisfy it. See the implementation findings below. | Review and accept or revise ADR-0006; specify descriptors, capabilities, read/execution contexts, typed backend ports, resource ownership, and closed native operations before mutation adapters. |
| M0-08 | Deferred; M1 packaging blocker | ADR-0007 defers packaging/trust infrastructure. `packaging/debian/` is empty. Build tooling, package identity, key provenance, repository workflow, and release policy are undecided. | Decide local-development versus production packaging/trust scope and classify each item as blocking or deferred. |
| M0-09 | Policy defined; execution deferred | Blueprint §15 and plan §12 define disposable VM isolation, fixture restrictions, fault injection, and release gates. `tests/fixtures`, `tests/integration`, and `tests/vm` are empty; no VM/CI implementation or Debian evidence exists. | Confirm the policy and implement the VM/CI/fixture/fault-injection harness in the appropriate later milestone. Local tests are not release evidence. |

## Implementation-contract findings

### Positive evidence

- `servctl-backends` and `servctl-modules` depend on `servctl-core`; the CLI composes the crates. No reverse dependency was found in the manifests.
- The current package-status adapter uses fixed `/usr/bin/dpkg-query` arguments. The reviewed CLI does not expose an arbitrary user-selected command.
- Production read paths do not write managed native configuration. Filesystem writes in the current tests are confined to temporary fixture directories.
- The existing error/envelope and read-port tests provide a useful base for the later contracts.

### Gaps to resolve before mutation work

1. **Read/write contexts and engine ownership.** `crates/servctl-core/src/port.rs` defines only `SystemInfoReader` and `PackageStatusReader`. There is no `ReadContext`, `ExecutionContext`, configuration/capability bundle, engine-created execution boundary, or mutation port. Read-side traits are a partial match; write-side separation is absent.
2. **Generic command API.** `CommandRequest`, `CommandRunner`, and `NativeCommandRunner` are publicly re-exported. The runner accepts caller-supplied absolute programs and arbitrary argument vectors and checks only that the program is not relative. It does not enforce an executable/argument allowlist or trusted executable ownership. This conflicts with “never expose arbitrary command execution” if reused beyond the current fixed package-status adapter.
3. **Subprocess lifecycle.** Environment clearing, fixed locale/PATH, separate arguments, output limits, and timeouts are present. However, timeout/error paths kill only the direct child and then join pipe readers. Descendant/process-group handling, explicit cwd/stdin policy, native signal/status representation, and operation-specific cancellation are absent. A timeout currently becomes `ExecutionFailed`, not an explicit interrupted/unknown outcome. This runner must not be reused for sensitive mutations without revision.
4. **Registration and descriptors.** `ModuleDescriptor` contains only ID/name/version. There are no operation descriptors, required capabilities, resource keys, plan/apply/verify hooks, or operation registration. The CLI directly invokes module methods rather than demonstrating core engine dispatch. The final Rust ABI may remain open, but these capabilities must be specified and accepted.
5. **Toolchain metadata.** The workspace’s declared Rust 1.85 minimum and floating stable toolchain are not reconciled with ADR-0002’s proposed/unapproved MSRV and tested 1.101.0 toolchain.

## Gate classification

- **Blocking M2 mutation implementation:** M0-04, M0-05, M0-06, and M0-07 are not accepted; the execution-boundary gaps above must be resolved before any mutating adapter uses the runner.
- **Blocking support claims:** M0-03 needs an approved, reconciled platform/MSRV/toolchain policy and target VM evidence.
- **Blocking M1 packaging:** M0-08 needs packaging/trust decisions or an explicit milestone-specific deferral.
- **Blocking publication/release:** M0-02 licensing/repository/contribution decisions remain open.
- **Later execution work:** M0-09 has a policy baseline, but its VM/CI/fault-injection harness is not implemented.

## Required owner and follow-up actions

1. The owner must explicitly adopt or revise the v0.2 baseline and approve, revise, or formally defer each ADR with the affected milestone identified.
2. Revise ADR-0003 through ADR-0006 to make the trust, operation, state/recovery, and backend contracts concrete and testable.
3. Reconcile the support matrix, MSRV, and toolchain metadata; add a test-isolation ADR or equivalent concrete VM/fixture/fault-injection plan.
4. Keep M2 mutation implementation blocked until M0-04 through M0-07 are accepted. Keep packaging and publication blocked on their respective decisions.

No repository files were changed by the independent exploration pass; this report is the review deliverable.

---

## Owner decision addendum (2026-12-24)

The original review findings above are preserved intact. The following owner decisions were recorded on 2026-12-24 and are documented in [owner decisions](owner-decisions.md):

1. **v0.2 blueprint adopted** with the remediation ADRs as the bootstrap baseline; v0.1/review history preserved.
2. **MIT license selected**; `LICENSE` file added with `Copyright (c) 2026 nedim` (ADR-0008 superseded).
3. **Local owner-controlled repository** established; owner review required for changes; publication blocked until ownership is specified.
4. **Platform/toolchain approved for bootstrap**: Debian 13 amd64/arm64 initial development/validation targets, Debian 12 amd64 compatibility candidate, Rust 1.85 bootstrap MSRV, Rust 1.101.0 pinned for development. Debian VM evidence remains required before support claims (ADR-0002).
5. **Local debhelper development package and ephemeral test repository/key workflow approved**; production signing/publication/CI infrastructure remains deferred (ADR-0007).
6. **ADR-0001 through ADR-0006 and ADR-0009 accepted** for bootstrap scope with limits. M2 conformance and ADR-0009 VM gates are required before mutation implementation or support claims.

**Boundary:** Bootstrap acceptance does not authorize unsafe host mutation and does not claim Debian/VM support. The original gate classification above (blocking M2 mutation, blocking support claims, blocking M1 packaging, blocking publication) remains in effect for the items not explicitly resolved by the owner decisions above. Deferred items: final release MSRV/toolchain policy, per-operation/per-backend support matrix, repository ownership for publication, production signing/publication/CI infrastructure, production package identity and key provenance.
