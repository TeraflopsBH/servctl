# ADR-0006: Backend adapters and native configuration ownership

- Status: **Accepted for bootstrap scope with limits** (owner decision 2026-12-24)
- Date: 2026-12-24
- Review: M0-07 and implementation-contract findings 1–4
- Owner approval: 2026-12-24 (bootstrap scope; M2 conformance and VM gates required before mutation)

## Context

Modules must expose typed domain operations, while native Debian integrations have different APIs and failure modes. The M0 review found missing read/execution contexts, engine-owned execution boundaries, operation descriptors, typed mutation ports, and closed native operations. It also found that the original generic command runner accepted caller-selected programs/arguments and lacked complete descendant, cancellation, cwd/stdin, and native-status handling. The remediation has since closed the generic types to the backend crate, added fixed read descriptors and backend registration, and added read-side process controls; mutation-specific execution remains a proposed M2 boundary.

## Decision

Use `docs/architecture/backend-contract.md` as the normative contract. The dependency direction is core contracts ← domain modules/adapters, with the CLI composition root wiring closed built-ins; core does not depend on frontends or concrete backends.

### Implemented read-only baseline

The current bootstrap now has capability-checked `ReadContext`/`ReadEngine` dispatch, module and backend descriptors with duplicate-registration checks, crate-private command types, a fixed dpkg read operation, safe cwd/stdin/environment settings, bounded output, process-group cleanup, and separate exit/signal and interrupted/unknown outcomes. These are read-side controls only; they do not implement a mutation `ExecutionContext` or authorize a mutation adapter.

The contract requires:

- module and backend descriptors with stable IDs/versions, typed operation schemas, required capabilities, resource keys/ownership, support requirements, risk, verification/recovery, idempotency, and interrupt policy;
- registration validation for duplicate/unknown IDs and missing enforcement metadata, using a closed built-in enum or internal type erasure rather than a stable external Rust ABI;
- a read-only `ReadContext` and an engine-created `ExecutionContext` containing only the approved plan/resource/capability scope and mutation ports after confirmation, authorization, revalidation, locking, and durable setup;
- typed read and mutation ports, with verification through native readback even after an apply error and recovery only through the engine;
- closed native operation IDs and fixed internal command specifications—never arbitrary user/module-selected executables or argument vectors; and
- centralized subprocess controls for trusted absolute programs, fixed arguments, no shell, minimal fixed environment, safe cwd, closed stdin, bounded output, operation-specific timeouts, tracked process groups/descendants, and preserved native exit/signal status.

The existing generic command API is not approved for sensitive mutation use. Interruptible bounded commands may use tracked process-group termination under the declared policy; dpkg, APT, storage, network, and other sensitive/non-interruptible operations must not be generically killed on timeout or cancellation. Their uncertain outcomes require native reconciliation.

Native configuration is observed by default. Only servctl-owned or explicitly supported native directives/snippets may be edited, with preview, fresh drift checks, secure no-follow atomic file handling, metadata preservation or refusal, and verification. Unknown/ambiguous configuration is read-only. Network manager selection, independent remote recovery, storage identity/protected-target safeguards, APT native locking/recovery, and user/sharing secret handling remain separately gated as specified in the backend contract.

## Considered alternatives

- Arbitrary shell commands from modules were rejected.
- A generic configuration-management ownership model was rejected.
- A stable external Rust module ABI or general plug-in loader was deferred.
- Treating an in-process context or capability check as a sandbox for untrusted code was rejected.

## Consequences

Independent crates are introduced only when justified. Every advertised backend needs fixture/contract tests and relevant disposable-VM evidence. The read-only baseline and M2 core execution/mutation ports are implemented with local tests; native mutation adapters and full lifecycle conformance still require M2 completion, revision, testing, and ADR-0009 VM gates.

## Verification

Dependency direction and registration allowlists have local tests, along with read command controls, authorization/plan binding, fake mutation orchestration, locking/journaling, symlinks, atomic file handling, and recovery contracts. Native adapter argument/parsing, drift, process, external-edit, and recovery tests still require the relevant ADR-0009 VM evidence before any backend is advertised as supported.

## Owner approval

**Approved by owner on 2026-12-24** for bootstrap scope with limits. The backend contract (`docs/architecture/backend-contract.md`) is accepted as the normative contract. The M2 core ports and fake tests are implemented; native mutation adapters and ADR-0009 VM gates remain required before any native mutation or support claim.

## Supersedes

None.
