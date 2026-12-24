# ADR-0003: Local privilege and trusted computing base

- Status: **Accepted for bootstrap scope with limits** (owner decision 2026-12-24)
- Date: 2026-12-24
- Review: M0-04
- Owner approval: 2026-12-24 (bootstrap scope; M2 conformance and VM gates required before mutation)

## Context

The blueprint requires explicit privilege separation and forbids silent escalation. API and untrusted extension boundaries are deferred. The M0 review requires an identity model and a concrete capability/authorization matrix before any privileged mutation.

## Decision

### Execution modes and identity

| Mode | Read operations | Mutation operations |
|---|---|---|
| Ordinary local user | Only reads permitted by OS access and operation policy; no silent escalation | Denied unless the invocation has an existing root session or explicit `sudo servctl` authorization |
| `sudo servctl` | Subject to the same read policy | Permitted only after the operation engine authorizes the exact confirmed plan and required capabilities |
| Existing root session | Subject to the same read policy | Same administrative authority, but no repeated authentication is required within that invocation; plan, state, and destructive checks still apply |
| Future API | Unprivileged network-facing process; separate authorization design required | A separately authorized privileged executor is required; no root network listener or unrestricted proxy |
| Future untrusted extension | Isolated process/runtime with narrowly granted capabilities | Never ambient root; requires a separate reviewed trust and isolation boundary |

The engine must distinguish effective OS identity, invoking/audit identity, authenticated API principal (when applicable), role, application capability, and actual OS privileges. The audit actor records effective and invoking identity when reliably attributable, including a validated sudo context; otherwise the unavailable field is `unknown`. Authorization must not be inferred from module manifests, TUI visibility, client input, or environment variables alone. A mutation requires an engine-established requester identity; an unattributable future remote principal cannot be authorized implicitly.

### Capability and authorization matrix

Capabilities are declared by each operation descriptor and checked both at dispatch and at the engine-created execution boundary. A capability does not grant OS privilege, and OS root does not bypass operation safety policy. The following are contract examples, not claims that the operations are implemented or supported.

| Operation class | Required application capability | Additional requirement |
|---|---|---|
| Read-only system/package/service/network/storage/user queries | The corresponding `<module>.read` capability (for example `system.read` or `packages.read`) | OS read permission; no privileged state, journal, recovery, or mutation-lock write |
| Hostname change | `system.hostname.set` | Root/sudo, exact plan confirmation, state revalidation, locking, journal, verification, and recovery |
| Package index refresh | `packages.refresh` | Root/sudo and native APT/dpkg locking and recovery policy |
| Package install | `packages.install` | Root/sudo, exact package/target plan, and native APT/dpkg recovery policy |
| Package upgrade | `packages.upgrade` | Root/sudo, downtime/partial-failure disclosure, and native APT/dpkg recovery policy |
| Repository mutation | `packages.repository` | Root/sudo; no silent repository replacement or signature-verification disable |
| Service lifecycle mutation | `services.restart` or the specific declared service capability | Root/sudo, downtime/risk disclosure, and native verification |
| Network configuration/firewall mutation | `network.configure` or `network.firewall` | Root/sudo plus the separately gated network ownership and recovery contract |
| Storage mount/format | `storage.mount` or `storage.format` | Root/sudo; formatting remains deferred behind stable-target, protected-target, destructive, and VM gates |
| Account deletion | `users.delete` | Root/sudo and separate explicit data-loss authorization |

Do not install a setuid binary, modify sudoers, require polkit, or change SSH authentication by default. Explain when sudo is needed instead of escalating implicitly. The local executable, compiled built-in modules, and adapters form the local privileged trusted computing base; in-process capability checks are policy controls, not OS isolation or a sandbox for hostile code.

Read-only queries must not create privileged journals, recovery material, mutation locks, or privileged audit/state writes. The bootstrap audit contract covers mutation and mutation-authorization events; any future read-audit policy must not make unprivileged reads depend on root-owned writes.

Future API and plugin execution remain deferred and require separate threat models, enforceable process/runtime boundaries, and explicit authorization contracts.

## Considered alternatives

- Running every command as root was rejected because it unnecessarily exposes read paths and obscures identity.
- A setuid helper, polkit broker, or automatic sudoers/SSH change is not part of the bootstrap.
- Treating an in-process capability check as a security sandbox was rejected; the local trusted computing base remains trusted root code.

## Consequences

Mutation implementation remains blocked until M2 conformance with the operation, state, and backend contracts is implemented and tested, and ADR-0009 VM gates pass. Read-only development may proceed only within the existing read-only scope and without privileged state writes. Future API/plugin work cannot inherit ambient root authority.

## Verification

Add tests for the identity/capability matrix, unprivileged reads, denied mutations before any native call, validated versus unknown sudo attribution, and confirmation/requester binding. Inspect later package installation for unintended setuid, sudoers, polkit, SSH, or service changes. These are required future checks, not results claimed by this documentation revision.

## Owner approval

**Approved by owner on 2026-12-24** for bootstrap scope with limits. This acceptance does not authorize privileged mutation implementation. M2 conformance (typed operation lifecycle, state/journal contract, backend contract) and ADR-0009 VM gates remain required before any mutation. Future API and plugin boundaries remain deferred.

## Supersedes

None.
