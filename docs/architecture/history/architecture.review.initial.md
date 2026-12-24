# Architecture Blueprint Review

## Assessment

The blueprint has a clear product vision, a sensible Debian-native philosophy, and a pragmatic preference for a thin Rust core over a permanently running platform. It is strongest on scope and long-term extensibility; it is weakest on the core operation model, privilege boundaries, state ownership, and failure/recovery semantics.

## Recommended Improvements

1. Make privilege separation concrete before module implementation.
   - Define whether normal operations run unprivileged and which operations use a privileged helper.
   - Prefer an explicit sudo/polkit broker or narrowly scoped helper over starting the whole application as root.
   - Define process identity, API identity, module capabilities, authorization roles, and audit identity separately.
   - Do not expose plugin permissions as an implicit root boundary.

2. Define a first-class operation/plan model.
   - Separate `inspect`, `validate`, `plan`, `apply`, `verify`, and `rollback`.
   - Use typed operation IDs and plan previews; support dry-run and idempotency.
   - Add operation state, lock ownership, cancellation, concurrency, timeouts, and result/error types.
   - Classify operations as reversible, recoverable, or irreversible and require stronger confirmation for the last category.

3. Replace generic shell-oriented module assumptions with backend adapters.
   - Modules should expose typed domain operations, while integration crates translate them into Debian APIs, D-Bus/systemd calls, or argument-allowlisted commands.
   - Never provide arbitrary command execution.
   - Centralize command execution, environment sanitization, timeouts, parsing, and error preservation.

4. Specify native configuration ownership and drift handling.
   - State which configuration servctl owns versus merely observes.
   - Preserve comments, formatting, and unknown directives where native parsers permit it.
   - Detect external changes and avoid overwriting native configuration without an explicit rebase/merge plan.
   - Define backup format, rotation, restore, and package upgrade behavior.

5. Strengthen the API lifecycle.
   - Clarify whether API mode is launched manually, socket-activated, or runs as an authenticated local service.
   - Use Unix sockets and local peer credentials where possible; make remote TLS opt-in.
   - Specify authentication, authorization, rate/concurrency limits, operation status, and stable JSON errors.
   - Define whether operation requests are accepted through CLI/TUI/API and how competing changes are serialized.

6. Simplify and reduce the initial implementation scope.
   - Build the core and one complete vertical slice, such as system information + package status, before all P1 modules.
   - Define a module crate template and a conformance test suite.
   - Make the module interface asynchronous only if the operation abstraction genuinely requires it.

7. Add state and observability requirements.
   - Decide whether SQLite is needed for operation history, or whether append-only structured audit logs and operation files suffice.
   - Define audit log integrity, permissions, retention, rotation, sensitive-value handling, and correlation IDs.
   - Log one operation from request through verification and rollback with stable fields.

8. Make plugin security a later, reviewed contract.
   - Start with built-ins and official separately packaged modules.
   - Before WASM support, specify ABI/versioning, signed packages/manifests, capability grants, resource limits, updates, and decommissioning.
   - Do not imply WASM alone solves supply-chain trust or privileged host-adapter safety.

9. Expand test and compatibility commitments.
   - Name supported Debian releases, architectures, cgroup/systemd assumptions, and terminal requirements.
   - Add backend matrix tests and packaging upgrade/removal tests.
   - Make VM recovery tests mandatory for network and storage operations.
   - Test interruption, partial application, reboot/reconnect, and stale state.

10. Clarify package and configuration behavior.
    - Document .deb upgrade/removal semantics and conffile ownership.
    - Define migrations and backward compatibility for `/etc/servctl/`.
    - Specify how optional systemd units are installed and socket-activated.

11. Establish installation and deployment as first-class foundation work.
    - Package servctl as a Debian `.deb` with signed repository metadata.
    - Publish standalone signed `.deb` files for direct installation.
    - Provide a thin bootstrap installer for fresh systems that validates Debian support, architecture and package signatures.
    - For existing systems, prefer apt installation and upgrades.
    - Keep installation from changing SSH, networking, firewall or native service configuration.
    - Test fresh install, upgrade, downgrade, reinstall and removal in disposable Debian VMs.
    - Do not require a daemon, SQLite, Docker or the optional API for installation.

## Proposed Sequencing

1. Debian support matrix, threat model and privilege architecture.
2. Signed Debian packaging, apt repository and bootstrap installer.
3. Stable operation, plan, audit, error, and capability contracts.
4. One end-to-end module with CLI/TUI/API parity and VM tests.
5. Rollback, locking, and state model.
6. Remaining foundational modules.
7. Optional API hardening and remote deployment.
8. Official modules and plugin runtime.

## Bottom Line

The direction is good and the constraints are well aligned with a credible Debian-native tool. The immediate next step should be more concrete: a threat model plus a typed, transaction-aware core contract is more important than implementing the full module list or choosing plugins/API technologies now.
