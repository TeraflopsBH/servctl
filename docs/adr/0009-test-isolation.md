# ADR-0009: Disposable VM, fixture, fault-injection, and release gates

- Status: **Accepted for bootstrap scope with limits** (owner decision 2026-12-24)
- Date: 2026-12-24
- Review: M0-09; implements the policy baseline in blueprint §15
- Owner approval: 2026-12-24 (bootstrap scope; VM gates required before support claims)

## Context

The blueprint and plan require disposable Debian VM isolation, restricted fixtures, fault injection, and release gates. A provider-neutral manifest validator, run harness, and safety tests exist, but no generic provider-specific VM/CI execution adapter is integrated. A one-off QEMU/KVM Debian lifecycle run is recorded in the bootstrap status; it is development evidence for one configuration, not complete release evidence. Local tests are not release evidence. This ADR defines the required policy; it does not select a CI provider or declare a platform supported.

## Decision

### Disposable VM isolation

Destructive, privileged, network, storage, package-lifecycle, and recovery tests must never run on a developer host, physical disk, production system, or production signing/repository infrastructure. They require a disposable Debian VM with:

- a clean snapshot before each test or an explicitly isolated, versioned test group;
- disposable virtual disks only, with no physical-device access;
- isolated networking and no unintended route to production systems;
- a separate test control channel independent of the operation being tested, including for disconnect/reboot/recovery cases;
- an external timeout controlled by the test runner, not solely by the code under test; and
- a verified target identity immediately before execution.

Each VM run manifest must record the VM name/UUID, hypervisor, snapshot ID, Debian release and architecture, backend, source revision and dirty state, build version, test case, expected result, observed result, and evidence locations. The runner must verify the VM identity and snapshot before every test and refuse if they do not match. VM images, credentials, signing keys, and production endpoints are not committed or required for ordinary Rust CI. No CI provider or VM product is selected by this ADR.

### Fixture and fake-backend policy

Fixtures under `tests/fixtures/` are versioned, synthetic or explicitly redacted data with a manifest identifying the fixture, Debian release/architecture/backend where relevant, input, and expected parsed result or exact native argv/environment/cwd/stdin behavior. Fixtures must not contain credentials, private host data, or unbounded sensitive output. Fixture input is never an instruction to execute an arbitrary command.

Fake backends provide deterministic failpoints for every operation state transition and native failure boundary. Fixture and fake-backend tests prove parser, contract, and orchestration behavior only; they do not establish native Debian support or recovery safety.

### Fault-injection matrix

The fake-backend suite must cover every applicable transition and failure point. Representative cases must also run in disposable VMs where native behavior is involved.

| Injection point | Required assertion |
|---|---|
| Invalid input, denied authorization, wrong requester/confirmation, stale plan, or servctl/native lock contention before intent | Refuse before native mutation with the stable error and exit code |
| Native lock contention after intent | Do not blindly retry; use `failed` only after a native step with verified no relevant change, otherwise `recovery_required`/`unknown` |
| Recovery material, intent, or pre-mutation audit cannot be persisted | No native call; retain any intent for reconciliation; never claim a clean operation |
| Native command fails before a relevant write after a step starts | `execution_failed` only when no relevant change is verified |
| Native command partially changes state and then fails | Reconcile actual state; report partial/uncertain/recovery outcome, never blind retry |
| Verification mismatch or external edit after preview/before recovery | Before intent, reject stale work for a new preview; after intent, require reconciliation and never overwrite unexpected edits |
| Timeout, SIGTERM/SIGKILL, descendant process, or terminal disconnect | Track process lifecycle and report `interrupted`/`recovery_required`/`unknown` until native reconciliation; no unsafe generic kill |
| Process crash, VM reboot/power-like interruption, or lost control channel | Preserve intent; reconcile under lock before conflicting mutation; test independent recovery where required |
| Full disk or unwritable audit before and after mutation | Block pre-mutation work; after mutation report uncertain/audit failure and preserve recovery evidence |
| Recovery failure or external edit during rollback | Preserve original and recovery errors separately; quarantine conflicting resources |
| Symlink, path traversal, corrupt journal, or unknown schema version | Refuse unsafe access and fail closed for mutation |

A test manifest records the command or failpoint, expected result, observed result, and evidence; a checklist without observed evidence is not a pass.

### Release gates

| Gate | Required evidence |
|---|---|
| Local development | Format, lint, unit, fixture, and locked build checks may pass locally, but are not release evidence |
| Operation/backend support | For every advertised Debian release, architecture, operation, and backend, the applicable native read/write, failure, recovery, and reboot matrix passes in the named disposable VM configuration, or the unsupported case is explicitly refused and tested |
| M2 first vertical slice | The complete hostname operation matrix in the development plan passes, including fault injection, recovery, reboot, and truthful unknown outcomes |
| Packaging | Install, upgrade, downgrade handling, reinstall, removal, purge, modified conffiles, and signature rejection pass in disposable VMs; ADR-0007 remains deferred and no production workflow is invented |
| M5 release/publication | Full approved support matrix, security and dependency/license review, artifact provenance/signature checks, and owner approval pass; ADR-0002 final release support approval and ADR-0007 production infrastructure remain pending |

No module is declared supported until its VM acceptance tests pass for the named backend/release. A container test does not establish real storage/network recovery. Release evidence must include the VM manifest and observed results, not merely a statement that tests exist.

## Considered alternatives

- Running destructive tests on the development host was rejected.
- Treating fixtures, containers, or local Rust tests as Debian release evidence was rejected.
- Automatic retry after uncertain native writes was rejected.
- Assuming a CI provider, VM tool, repository endpoint, or signing key already exists was rejected.

## Consequences

The provider-neutral manifest validator, run harness, example manifest, fake-adapter safety tests, and deterministic fake-backend fault-injection tests are implemented. A one-off QEMU/KVM Debian package lifecycle run is recorded in the bootstrap status. Generic provider-specific VM/CI execution, reusable snapshot orchestration, independent control-channel integration, native fault injection, and the complete VM fault-injection harness remain later implementation work. ADR-0007 packaging/trust deferral remains explicit; ADR-0008 was superseded by the owner-approved MIT decision. No privileged or mutating test is run by this documentation revision.

## Verification

When implemented, CI must retain the VM manifests and evidence for each advertised configuration and exercise the complete fault-injection matrix. Release claims require the gates above plus the owner decisions recorded in `docs/development/owner-decisions.md`.

## Owner approval

**Approved by owner on 2026-12-24** for bootstrap scope with limits. The test-isolation policy is accepted as the bootstrap baseline. VM gates remain required before any support claim; the provider-neutral harness is implemented, while provider-specific VM/CI execution remains pending. This acceptance does not select a CI provider or declare any platform supported.

## Supersedes

None.
