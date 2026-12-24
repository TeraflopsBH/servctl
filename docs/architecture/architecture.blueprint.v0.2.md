# servctl — Architecture Blueprint

| | |
|---|---|
| Version | 0.2 |
| Date | 12 December 2026 |
| Status | **Adopted as bootstrap baseline by owner on 2026-12-24**, incorporating the agreed architecture review and M0 remediation ADRs |
| Platform | Debian GNU/Linux |
| Primary language | Rust |
| Companion | `plan.md` (v0.2 implementation plan) |

**Adoption record (2026-12-24):** The project owner adopted this v0.2 blueprint together with the remediation ADRs (ADR-0001 through ADR-0006 and ADR-0009) as the bootstrap baseline. The original v0.1 blueprint and the initial architecture review are preserved as historical records under `docs/architecture/history/`. This adoption is scoped to bootstrap: it does not authorize privileged mutation implementation, does not claim Debian/VM support, and does not constitute release approval. M2 conformance and ADR-0009 VM gates remain required before any mutation or support claim.

This revision supersedes the initial v0.1 blueprint for new development. Keep the original and the initial review in version control as historical records. This is an architectural specification, not a claim that the described components are already implemented.

## 1. Project overview

servctl is a modular, lightweight, terminal-first server administration tool for conventional Debian installations. Inspired by DietPi's approachable administration experience, it provides a consistent CLI and TUI, with an optional HTTP API and an independent web interface envisaged later.

**Guiding principle:** servctl should make Debian easier to administer without making Debian dependent on servctl.

The objectives are to simplify administration; preserve native Debian configuration and interoperability; provide safe, inspectable, auditable and recoverable operations; minimize resource consumption; and permit future extension without compromising the local administration experience.

An administrator must be able to install servctl on an existing system, use it for years, remove it, and continue administering that system using native tools.

## 2. Architecture principles and scope

- **Debian-native:** native configuration and actual system state are authoritative. Prefer existing tools, service APIs and supported configuration interfaces.
- **Terminal-first:** CLI and TUI share a single operation engine; both must work over ordinary SSH sessions.
- **Lightweight:** no mandatory daemon, database, container runtime, API, web UI or polkit dependency.
- **Transparent:** no hidden changes; show the intended changes and affected resources before mutation.
- **Recoverable:** distinguish reversible, recoverable and irreversible operations; do not advertise a rollback guarantee that the backend cannot meet.
- **Security-conscious:** privilege and destructive actions are explicit. Fail closed on unsupported or ambiguous state.
- **Modular:** typed operations, testable domain modules and well-defined backend boundaries; independent crates only when justified.
- **Interface-independent:** no management logic duplicated in CLI, TUI or API.
- **Reliability over breadth:** a few excellent modules are preferable to many unsafe ones.

### Non-goals

servctl is not a Debian derivative, an operating system replacement, an unrestricted remote shell, a general configuration-management/orchestration platform, a container platform or a replacement for APT/systemd. It will not take ownership of all native configuration, impose a network manager, enable password-based root SSH login, or require ongoing servctl services for existing native workloads.

### Initial support envelope (proposed defaults)

| Target | Initial status |
|---|---|
| Debian 13, amd64, systemd on a conventional host/VM | First implementation and CI target |
| Debian 12, amd64 | Compatibility candidate; support only after passing its own matrix |
| Debian 13, arm64 | Next architecture candidate; native/VM validation required |
| Other Debian releases, Ubuntu and derivatives | Not initially supported for mutation |
| Containers, chroots, non-systemd hosts, unusual filesystems | Out of scope for mutation until explicitly validated |

These release choices are implementation defaults, not established support promises. Confirm the matrix in ADR-0002 before distributing packages. Detect distribution, architecture and host prerequisites at runtime; an unsupported host may provide explicitly safe diagnostics but must not execute unsupported mutations. Support must be declared per operation/backend as well as per release.

## 3. Logical architecture

```mermaid
flowchart TD
    CLI[CLI] --> CORE[Operation engine]
    TUI[TUI] --> CORE
    API[Optional future API] --> CORE
    CORE --> MOD[Built-in domain modules]
    CORE --> EXEC[Controlled execution boundary]
    MOD -->|Typed requests and plans| EXEC
    EXEC --> ADAPTERS[Native backend adapters]
    ADAPTERS --> DEBIAN[Debian: systemd, APT, configuration, kernel]
    CORE --> STATE[Operation journal, audit, recovery state]
    EXEC --> STATE
```

These are logical layers, not mandatory separate processes. Local trusted code may initially run in one executable. Remote execution and untrusted extensions require enforceable process or sandbox boundaries.

| Layer | Responsibility |
|---|---|
| Interfaces | Parse requests; render plans, progress and results; collect confirmation. No direct native mutation. |
| Operation engine | Registry, validation, planning, authorization, confirmation, locking, journaling, orchestration, verification, recovery and error mapping. |
| Domain modules | Define typed resource queries and operations, state preconditions, plan semantics, affected resources and verification/recovery policies. |
| Controlled executor | Enforce authorization and plan binding at the mutation boundary; maintain locks; invoke approved backend methods; capture execution and recovery outcomes. |
| Backend adapters | Implement native integrations, safe file changes, command execution, discovery and error translation. |
| Debian | Source of truth; remains independently administrable. |

Dependencies flow toward the shared contracts: interfaces and modules depend on `servctl-core`; adapters implement ports defined by the core or domain contracts. The core must not depend on a particular frontend or concrete backend. A composition root wires the built-ins to their adapters. Do not introduce crate dependency cycles or generic plug-in loaders in the bootstrap.

## 4. Technology stack

| Component | Selection |
|---|---|
| Language / build | Rust, Cargo workspace, committed Cargo.lock |
| CLI | clap |
| TUI | ratatui with a compatible terminal backend |
| Prompts | dialoguer where useful in CLI; TUI uses its own widgets |
| Execution | Synchronous by default; Tokio when concurrency or future API genuinely requires it |
| Serialization | Serde; JSON for machine output and journals |
| Application configuration | TOML |
| Diagnostics | tracing; structured audit records separate from diagnostic verbosity |
| Errors | thiserror for typed library errors; anyhow where appropriate at binary boundaries |
| Optional API | Axum, OpenAPI (deferred) |
| Persistent state | Versioned operation files and structured append-only audit records initially; SQLite only after a justified ADR |
| Tests | Rust tests, fixture-based adapter tests, disposable Debian VMs |
| Distribution | Debian packages, signed APT repository, authenticated standalone artifacts |

Choose compatible dependency versions and a minimum supported Rust version in the bootstrap; lock them, review supply-chain risks, and avoid speculative dependencies.

## 5. Core and domain module contracts

The core manages registration, execution, configuration, capabilities, diagnostics, durable state, resource locking and recovery. Modules register typed read queries and state-changing operations. They do not run arbitrary commands or implement alternative authorization paths.

A module descriptor contains a stable module ID, version, description, supported operations and required capabilities. An operation descriptor adds stable operation ID/type, input and output schema, affected resource keys, support requirements and risk classification. Use explicit dependency injection; distinguish read context from execution context. Initialization should discover availability, not mutate the host.

Illustrative contracts (not final Rust ABI):

```rust
pub trait Module {
    fn descriptor(&self) -> ModuleDescriptor;
    fn register(&self, registry: &mut Registry) -> Result<(), RegistryError>;
}

pub trait Operation {
    type Request;
    type Plan;
    type Output;

    fn plan(&self, request: &Self::Request, ctx: &ReadContext)
        -> Result<Self::Plan, OperationError>;
    fn apply(&self, plan: &Self::Plan, ctx: &mut ExecutionContext)
        -> Result<Self::Output, OperationError>;
    fn verify(&self, plan: &Self::Plan, ctx: &ReadContext)
        -> Result<Verification, OperationError>;
}
```

The final design must also represent validation, authorization, recovery preparation, reconciliation and recovery hooks. A failed `apply` can still have changed the system; verification and recovery must not depend on a successful output. The engine owns the public operation lifecycle; module methods are not alternative entry points for applying changes. Typed operations may be registered via a closed built-in enum or type-erased internal adapters; do not design a stable external ABI yet.

`ReadContext` supplies authorized read-only ports and configuration; `ExecutionContext` is created only after confirmation, authorization, revalidation and locking, and exposes the approved mutation ports. These contracts reduce accidental misuse by trusted code, but are not a sandbox for in-process Rust.

### Module ownership

P1 and P2 describe product priority, not permission to implement all modules immediately.

| Module | Authoritative responsibility | Priority |
|---|---|---|
| system | OS information, hostname, timezone | P1 |
| services | systemd service inspection and lifecycle | P1 |
| packages | APT status, refresh, installs, updates, upgrades, repositories | P1 |
| users | Local users, groups and account permissions | P1 |
| network | Interfaces, addresses, DNS, routes, bridges/VLANs/bonds where supported, firewall | P1 |
| storage | Disks, partitions, filesystems, mounts and storage quotas where supported | P1 |
| sharing | Samba and NFS configuration and exports | P2 |
| backup | Backup policy, scheduling, retention and restoration | P2 |
| monitoring | CPU, memory, temperatures, disk health | P2 |
| security | SSH configuration, security assessment and hardening recommendations | P2 |

Cross-module workflows invoke the owning module's operations through the engine (with an explicit composite plan and consistent lock scope if required). Security may inspect firewall rules and recommend changes, but network owns firewall mutation. Sharing delegates service operations to services. System does not implement APT updates. No circular operation orchestration; defer general multi-operation workflows until semantics are proven.

## 6. Operation lifecycle and safety contract

Read-only queries run without mutation or a privileged execution context. Every mutation follows this lifecycle:

1. Resolve the operation and validate request shape, prerequisites and authorization to inspect.
2. Inspect current state; produce a typed plan containing intended changes, resource scope, state fingerprint/preconditions, risk, required capabilities, verification and recovery strategy.
3. Preview the plan and obtain appropriate explicit confirmation. Dry-run stops here; it must not refresh APT indexes, write native configuration, acquire a persistent mutation lock or otherwise change managed resources.
4. At execution, reauthorize the exact confirmed plan, acquire resource locks and revalidate current state. Reject stale plans; require a new preview and confirmation rather than silently replanning.
5. Create and persist recovery material and journal intent before the first native mutation; verify that required recovery material is usable.
6. Apply bounded steps through approved adapters. Record intent and outcomes for each consequential step; reconcile ambiguous outcomes rather than blindly retrying.
7. Verify actual native state. If verification fails or execution was interrupted, reconcile and attempt only the documented safe recovery path.
8. Persist the final outcome, emit audit records, and release locks. If recovery is incomplete, quarantine affected resources from further conflicting servctl mutation until reconciled.

```mermaid
flowchart TD
    I[Inspect and validate] --> P[Plan and preview]
    P --> C[Confirm exact plan]
    C --> L[Authorize, lock, revalidate]
    L --> J[Persist intent and recovery material]
    J --> A[Apply approved changes]
    A --> V[Verify actual state]
    V -->|Verified| S[Record success]
    A -->|Failure or interruption| R[Reconcile actual state]
    V -->|Mismatch| R
    R --> B[Recover or require intervention]
    B --> F[Persist outcome and recovery status]
    S --> U[Release execution locks]
    F --> U
```

### Plan and result model

- Use unique operation IDs, schema versions, stable operation types and correlation IDs. Bind confirmation to the exact normalized plan, resource preconditions and requester; do not accept a client-supplied serialized plan as trusted authority.
- A plan includes a redacted human-readable summary and structured changes, target identity, required privileges, risk classification, known side effects, recovery limits and required confirmation policy. Secrets are never part of public plan output.
- Track pending, planned, applying, verifying, recovering and terminal states. An intent without completion is **unknown**, not proof that no change occurred.
- Represent `Succeeded` (verified), `Failed` (verified no relevant change), `PartiallyApplied`, `RolledBack` (verified restoration), `RollbackFailed`, `RecoveryRequired`, `Interrupted` (reconciliation pending), `Rejected`, `Cancelled` and `NoChange`. Define legal transitions; preserve original error and recovery error independently.
- Make declarative operations idempotent where the backend permits; document non-idempotent operations such as service restarts. Duplicate operation IDs must not execute a mutation twice; recheck native state after uncertain completion.
- Cancellation is cooperative and permitted only at safe boundaries. A timeout, killed process or disconnected terminal does not prove that a child operation stopped. Do not forcibly terminate dpkg or similarly sensitive native work as a generic cancellation policy.

### Risk and confirmation

| Class | Example | Requirement |
|---|---|---|
| Reversible | A supported hostname change | Verified prior state and tested restoration procedure |
| Recoverable | Package upgrade or service restart | Explain partial failure, operational effects and documented repair path; do not promise undo |
| Irreversible | Filesystem formatting or account data deletion | Explicit destructive authorization, exact stable target identification, typed confirmation and clear data-loss warning; fail closed if uncertain |

Risk also accounts for downtime, connectivity loss, sensitivity and blast radius. `--yes` may acknowledge ordinary reviewed plans under a documented policy; it must never bypass stale-state checks, authorization, or additional destructive confirmation. Avoid full-system ACID claims. Recovery itself is a privileged, locked and audited operation and must detect third-party changes before overwriting anything.

## 7. Privilege and threat model

### Local execution

| Mode | Policy |
|---|---|
| Ordinary user | Read operations permitted by OS access and operation policy; no silent escalation |
| `sudo servctl` | Full local administrative authority subject to operation safety policy |
| Existing root session | Same administrative authority; no repeated authentication required within that invocation |
| Future API | Unprivileged network-facing process; separately authorized privileged executor |
| Future untrusted extensions | Isolated process/runtime with narrowly granted, mediated host capabilities; never ambient root |

Do not install a setuid binary, require polkit, alter sudoers or change SSH authentication by default. Explain the need to use sudo when a mutation is unavailable. Root-oriented administration means supporting an existing root session, not configuring password-based root SSH access. The trusted local executable, compiled modules and adapters form the local privileged trusted computing base. Capability checks in the same root process are policy controls, not OS isolation.

### Identity and authorization

Distinguish effective OS identity, invoking/audit identity, authenticated API principal, role, application capability and actual OS privileges. Examples: `storage.read`, `storage.mount`, `storage.format`, `network.configure`, `network.firewall`, `users.delete`, `services.restart`, `packages.upgrade`. Check capabilities at operation dispatch and at the execution boundary. Never infer authorization from module manifests, TUI visibility, client input or environment variables alone. Record invoking identity when reliably attributable (including sudo context where validated); otherwise mark it unknown. No audit promise against a hostile root user.

### Threats and required controls

| Threat | Required control |
|---|---|
| Untrusted request, shell or argument injection | Typed requests; validated native arguments; no shell interpolation or arbitrary command endpoints |
| Malicious environment, executable or configuration | Trusted executable paths, minimal environment, trusted root-owned config, safe working directories and explicit file handling |
| Symlink, path traversal and filesystem races | Validate resource ownership and paths; use descriptor-relative/no-follow operations where applicable; avoid check-then-use races |
| Stale plans or concurrent administrators | Cross-process locks, native locking, state fingerprints and final precondition checks |
| Unauthorized disclosure | Least access for reads; restrictive state permissions; redact secrets and avoid unbounded command output |
| Crash, reboot, SSH loss | Durable intent, independent recovery where needed, reconciliation before conflicting writes |
| Compromised remote client/plugin | Defer remote and plugin trust boundaries until separately implemented, reviewed and tested |
| Package or dependency tampering | Signed repository, authenticated artifacts, pinned dependency graph, release provenance and review |

Threat model covers untrusted local users, hostile inputs, misconfiguration, supply-chain compromise and future remote callers. A compromised root/kernel is outside the protection boundary; root can alter local state and audit records. Maintain a dedicated security ADR and revisit it before introducing a new execution boundary.

## 8. Debian backend integration and configuration ownership

Use native APIs (e.g. systemd D-Bus) where practical and typed, argument-allowlisted native utilities where appropriate. Centralize subprocess execution: trusted executable paths, separate arguments, `--` where supported, locale/environment control, bounded stdout/stderr capture, timeouts and native exit status preservation. Do not allow a user to supply arbitrary executable names, shell fragments, environment variables or unsafe native options. Model long-running and non-interruptible native operations explicitly. Preserve useful native diagnostics without leaking secrets.

### Ownership and drift

| Resource category | Policy |
|---|---|
| servctl-owned config/state | Versioned schema; documented migrations and permissions |
| Native config managed through servctl | Native source remains authoritative; edit only supported directives or explicitly owned snippets |
| Administrator-owned or externally managed config | Observe by default; edit only with explicit support, preview and ownership awareness |
| Unknown/ambiguous config | Read-only diagnostics; refuse unsafe modification |

Prefer native drop-ins or documented configuration APIs when semantically appropriate. Preserve comments, unrelated directives, permissions, ownership and other required metadata. For ordinary file edits use secure same-directory temporary files, validation, appropriate fsync and atomic replacement; refuse unsupported symlinks or file types instead of following arbitrary paths. Preserve ACLs/xattrs/labels when relevant or refuse the operation. File replacement is not a transaction across several files. Recheck state at the point of mutation; native administrators outside servctl may still race and must be detected where possible. Never overwrite unexpected external edits during recovery.

### High-risk backend rules

- **Network:** discover ownership per interface (NetworkManager, systemd-networkd, ifupdown, or unsupported/ambiguous). Implement one supported write backend at a time, including its DNS and persistence behavior. Never switch managers implicitly. Firewall operations must share the same resource ownership/locking policy and preserve unrelated rules. Use native validation and atomic ruleset facilities where available.
- **Remote connectivity:** persist recovery data and arm a rollback mechanism independent of the initiating terminal before disruptive writes. Prefer backend-native checkpoints when suitable, otherwise a carefully tested systemd transient service/timer. Confirm connectivity through an independent administrator action; commit/cancel must race safely against rollback. Transient timers do not survive reboot by themselves; provide explicit reboot recovery or refuse changes whose failure mode cannot be covered. Never report success merely because an interface is up.
- **Storage:** identify targets with stable identifiers and recheck identity, mounts, holders, root/boot/swap and other in-use relationships. Refuse ambiguous or protected targets. Do not assume device names remain stable. Formatting and partition changes are deferred until explicit safeguards and isolated VM tests pass. Btrfs/ZFS-specific management is deferred pending scope decisions.
- **APT:** respect APT/dpkg locking and native package manager recovery; never remove native lock files or invent a rollback guarantee. Distinguish status inspection, index refresh, install and upgrade operations. Never silently replace repositories or disable signature verification.
- **Users/sharing:** use supported local account and native service mechanisms; do not expose passwords in arguments, logs or plans. Deletion of account data is separately authorized. Do not overwrite existing Samba/NFS configuration indiscriminately.

## 9. State, locking, auditing and recovery

Initial implementation uses versioned files, not a database. Use a conservative host-wide mutation lock first (e.g. kernel-backed advisory lock on a securely opened root-owned file); introduce ordered resource locks only after concurrency semantics justify them. Locks coordinate all local servctl processes and future executors, not arbitrary external tools. Never rely on a stale PID file as the lock itself. Native tool locks still apply.

Persist operation intent and recovery material under `/var/lib/servctl/operations/<id>/` before mutation; include schema version, actor, resource keys, preconditions, approved plan digest, step state, verified result and recovery references. Use durable atomic writes and directory sync where crash consistency requires them. Protect against symlink attacks and untrusted IDs. An interrupted process releases kernel locks but leaves an unresolved journal; on startup or explicit recovery, reconcile it under the same lock before accepting conflicting operations. Do not automatically replay uncertain writes. Unknown journal versions and corrupted state fail closed for mutation, with diagnostics.

Recovery data includes necessary native state and metadata only; restrict access, avoid unnecessary secret copies and provide explicit retention. Do not delete unresolved recovery material. Separate configuration backups from user-data backups; the former cannot recover deleted user data or formatted volumes. Define restoration scope and validate restored state.

Audit records include UTC timestamps, correlation/operation IDs, actor attribution, source interface, operation type, redacted target and plan summary, authorization decision, outcome, error codes and recovery status. Use structured append-only records with restricted permissions and serialized writes; distinguish local append-only convention from tamper-proof storage. If required audit/journal intent cannot be written, do not mutate. If recording fails after mutation, preserve recoverability and report an uncertain/audit-failure outcome rather than claiming clean success. Retention and rotation must not compromise unfinished recovery; no silent disabling of mutation audit.

Provide `servctl operations list/show` and a controlled recovery command once the minimal journal exists. Read access to history follows sensitivity and OS policy. SQLite can be considered if queries, concurrency or retention demonstrably exceed the file-based design.

## 10. CLI and TUI

`servctl` with no arguments launches the TUI when attached to a suitable terminal; otherwise display help or a clear non-interactive error. Examples of intended commands (availability grows by milestone):

```sh
servctl system info
servctl packages status
servctl system hostname set example --dry-run
sudo servctl system hostname set example
servctl services list
sudo servctl services restart smbd
servctl network status
servctl storage list
servctl users list
servctl operations list
servctl doctor
```

The CLI supports stable machine-readable `--json`, `--dry-run` on supported mutations, documented confirmation flags, predictable exit codes and clear diagnostics on stderr. JSON stdout is not mixed with prompts or progress. Mutations without a TTY require explicit documented confirmation; destructive operations use a separate policy. Proposed exit codes: 0 verified success/no change; 2 usage/validation; 3 authorization; 4 unsupported backend; 5 stale plan or busy lock; 6 execution failed; 7 partial/uncertain/recovery required; 8 cancelled. Freeze a versioned mapping before releasing automation contracts.

The TUI offers main navigation, module menus, context help, plan preview, confirmation, progress, results and recovery guidance. Use the same plan and operation types as CLI. Restore terminal mode on normal exit, errors and unwind where possible; document recovery for uncatchable termination. Never rely on color alone. Provide safe behavior for narrow terminals, SSH disconnects and terminal resizing.

`servctl doctor` checks support prerequisites, backend availability, permissions, state-directory health, unresolved operations and package/configuration compatibility without modifying the host. Missing dependencies should disable only affected operations with clear explanations.

## 11. Configuration and filesystem layout

```text
/usr/bin/servctl
/usr/share/doc/servctl/
/etc/servctl/servctl.toml
/etc/servctl/modules/                  # when required
/var/lib/servctl/operations/           # durable journals/recovery material
/var/lib/servctl/state/                # servctl-owned state only
/var/log/servctl/audit.log             # structured mutation audit
/var/log/servctl/servctl.log           # optional diagnostics
/run/lock/servctl/                     # secure runtime lock directory
```

Root-owned state, audit and configuration use restrictive permissions (initial defaults: sensitive directories 0700, sensitive files 0600; public defaults may be readable where appropriate). Create runtime directories securely on demand, without a daemon. Unprivileged reads do not need to write privileged directories. Avoid forcing an application data directory on managed services.

Illustrative initial TOML (schema to be implemented and validated):

```toml
schema_version = 1
[core]
log_level = "info"
[interface]
color = true
```

Future API/plugin settings are introduced only when those components exist. Reject unsafe or unsupported config for mutation with actionable errors. Keep configuration focused on servctl behavior; do not duplicate all Debian configuration. Support explicit schema migration; package downgrade must either understand existing schema or refuse incompatible operation safely, never silently destroy state.

## 12. Packaging and deployment

Establish `.deb` packaging in the foundation milestone. Package the binary, documentation, required default config and only necessary dependencies. Manage conffiles through Debian packaging conventions. Installation, upgrade, removal and purge must not alter native SSH, network, firewall, users or managed services; native services continue after removal. Do not start an API or daemon by default. Package-owned files are distinct from generated runtime files, audit history and native configuration.

- APT is the normal distribution/update channel. Sign repository Release/InRelease metadata and use repository-specific `Signed-By` trust configuration. Generate package indexes from final published `.deb` artifacts and verify the checksum chain.
- Never publish different bytes under an already released package version/architecture. Increment the Debian package revision/version on rebuilds that change artifacts. Publish atomically enough to prevent inconsistent metadata and files.
- Provide standalone `.deb` artifacts with a documented detached signature or signed checksum manifest and independently authenticated key fingerprint. APT's repository signature chain is not an individual `.deb` signature. Document key rotation and revocation; do not bypass signature checks.
- Provide a thin, inspectable bootstrap installer for supported fresh systems: validate platform, architecture and prerequisites; establish repository trust; add narrowly scoped source/keyring; install with APT; verify installed version and `servctl doctor`. Existing systems use the normal APT path. Do not pipe arbitrary remote scripts into a privileged shell, fetch arbitrary keys without trust establishment, or request privileges outside the explicit installation step.
- Test install, upgrade, downgrade, reinstall, removal and purge, including modified conffiles and existing native services. Downgrades may be blocked safely by incompatible state. Document explicit, separate cleanup of audit/recovery data; removal preserves them and native config, and purge must not silently discard unresolved recovery material or administrator data.
- Release engineering includes versioned artifacts, locked builds, dependency/license review, provenance, reproducibility goals, signed publication and VM smoke tests. Development packages may use a local test repository; production credentials are never needed in ordinary development.

## 13. Optional API (deferred)

The API is disabled/absent by default and is not a dependency of local execution. When justified, use Axum as a transport over the same operation contracts, JSON responses, versioned errors and OpenAPI. Prefer local Unix socket with protected permissions and verified peer credentials. Loopback HTTP, if offered, still requires authentication; remote access is opt-in with TLS, strong authentication and role-based authorization. A socket-activated local service is a candidate, not a requirement.

The network-facing process must be unprivileged. A separate privileged executor validates authorization, request/plan binding, freshness, capability grants, allowed targets and confirmation at the trust boundary. No arbitrary command execution, unsafe file reads or unrestricted root proxy. Design rate/concurrency limits, secret management, session/CSRF protections where applicable, operation polling, cancellation and durable status before enabling remote mutations. Jobs must survive client disconnect where semantics require it.

Potential endpoints: `/api/v1/system`, `/api/v1/network`, `/api/v1/storage`, `/api/v1/users`, `/api/v1/services`, `/api/v1/sharing`, `/api/v1/backups`, `/api/v1/monitoring`, `/api/v1/operations/{id}`. Long-running actions return operation IDs. The independent web frontend consumes this API; neither is required in the first usable release.

## 14. Extension architecture (deferred)

Start exclusively with trusted built-ins compiled into the application. Split module crates when size, dependencies or maintainership justify it. Separately installable official modules require a compatibility/execution contract, not just different Debian packages. Do not commit to a native dynamic Rust ABI.

Evaluate WASM/WASI or isolated subprocess protocols only after multiple built-in modules establish stable requirements. Require identity, version, compatible interface version, configuration schema, declared operations/capabilities, signed distribution, explicit grants, resource limits, mediated host APIs, update/revocation and removal semantics. Treat plugin code as untrusted; sandboxing alone cannot make an unsafe privileged host adapter safe. No third-party code in the root process. A reviewed threat model and isolation tests gate availability.

## 15. Testing and quality gates

| Level | Coverage |
|---|---|
| Unit | Validation, risk policy, plans, state machine, errors, redaction, configuration migrations |
| Fixture/contract | Native output parsing, backend discovery, unsupported cases, argument construction, module conformance |
| Integration | Cross-process locking, atomic file edits, stale state, symlink defenses, audit failures, interrupted steps |
| Debian VM | Native read/write semantics, package lifecycle, service behavior, recovery and reboot/reconnect |
| Interface | CLI JSON and exit codes, TUI parity/terminal restoration, future API authorization and status |
| Security/release | Threat-model regression, dependency/license checks, signed artifacts, supported platform matrix |

Never run destructive tests on the developer host. VM tests use snapshots, disposable disks, isolated networking, a separate test control channel and an external timeout. Explicitly test failed and interrupted operations, power/reboot-like interruption, full disk/unwritable audit, stale plans, external modification, lock contention and recovery failure. A test passing in a container does not establish real storage/network recovery. No module is declared supported until its VM acceptance tests pass for the named backend/release.

## 16. Repository structure

```text
servctl/
├── Cargo.toml
├── Cargo.lock
├── README.md
├── LICENSE                         # after license decision
├── crates/
│   ├── servctl-core/               # contracts and operation engine
│   ├── servctl-backends/           # Debian adapters
│   ├── servctl-modules/            # built-in domains
│   ├── servctl-cli/                # binary/composition root
│   └── servctl-tui/                # introduce with TUI milestone
├── docs/
│   ├── architecture/
│   │   ├── architecture.blueprint.v0.2.md
│   │   └── ...                    # focused contracts as needed
│   ├── development/plan.md
│   └── adr/
├── packaging/debian/
└── tests/
    ├── fixtures/
    ├── integration/
    └── vm/
```

Start with the minimum compiling workspace and add crates as work begins. Keep the public binary named `servctl`. Root workspace owns dependency versions and lint policy. Record significant decisions in ADRs (context, decision, alternatives, consequences, status).

## 17. Development sequence and release boundary

1. Architecture contracts, support matrix, threat model and license decision.
2. Minimal workspace, read-only CLI, packaging/VM foundation.
3. Operation safety kernel and first complete vertical slice (system info, package status, hostname change).
4. TUI and foundational administration: services, packages, users, diagnostics.
5. Network and storage discovery, followed by one supported write backend at a time.
6. Usable standalone server administration release, expanding sharing, backups, monitoring and security as their gates pass.
7. Optional remote API after separate security review.
8. Extensions and independent web UI after their respective contracts are stable.

See the companion implementation plan for task order and acceptance criteria. The first technical proof is not a production release; no storage formatting, firewall mutation, remote API or plugin loader is needed to prove the core.

## 18. Decisions and unresolved subjects

Established baseline: Rust, Debian-native behavior, local root/sudo support, CLI/TUI-first, no mandatory daemon/database, signed Debian distribution, shared typed operations, durable recovery, audit, built-ins first, optional future API and web UI.

Still to resolve through ADRs or implementation evidence: final support matrix; MSRV; license; precise Rust operation/registry types; file journal format and retention; native backend ordering; firewall ownership strategy; storage filesystem scope; bootstrap trust distribution and release infrastructure; future API authentication/broker protocol; SQLite justification; extension runtime and web technology. Defaults in this document are proposals unless confirmed in the project ADRs. No external repository URLs, signing keys, CI provider or release credentials are assumed.

**Immediate next step:** implement the minimal operation contracts and packaging foundation; prove a read-only query and one safe, verified hostname mutation in a disposable Debian VM before expanding functionality.

---

**Powerful administration. Native Debian. No unnecessary complexity.**
