# servctl — Development and Bootstrap Plan

| | |
|---|---|
| Version | 0.2 |
| Date | 12 December 2026 |
| Status | Implementation plan; tasks are not started unless independently verified |
| Architectural authority | `docs/architecture/architecture.blueprint.v0.2.md` |
| Supersedes | Initial architecture review for implementation sequencing (retain it as history) |

## 1. Objective

Bootstrap a maintainable Rust project that can safely inspect and administer a conventional Debian server through a shared operation engine. The initial engineering deliverable is a small installable system with one complete, tested mutation lifecycle, not all P1 modules. The first usable standalone release precedes remote API and plugin development.

**Success criterion:** servctl can be installed and removed without disrupting native services; it can show system information and package status, preview a hostname change, execute it when authorized, verify it, recover from known failure modes, and leave useful durable diagnostics.

The blueprint is normative. The task ordering and proposed defaults here may change through documented architectural decisions. All tasks below are initially unchecked. No code, repository, key, CI environment or package artifacts are presumed to exist.

## 2. Execution rules

- Work in small reviewable vertical slices. A milestone is complete only when its acceptance gate passes, not merely when code compiles.
- Use feature branches and review changes to privilege, filesystem, native command execution and recovery code. Keep Cargo.lock and CI configuration under version control.
- Do not implement dangerous mutations ahead of their safety gates; no network/storage destructive tests on the development host.
- All interfaces call the same engine; no direct mutation from CLI or TUI.
- Preserve native configuration ownership. Refuse unsupported operations rather than guessing.
- No mandatory background service, database, Docker, polkit, API or plugin runtime in the bootstrap.
- Record major decisions in ADRs. Mark open decisions explicitly; do not build around unreviewed assumptions.
- Every implementation task includes documentation, relevant tests, error behavior, and a review of privilege and side effects.

## 3. Milestone overview

| Milestone | Deliverable | Depends on | Exit gate |
|---|---|---|---|
| M0 — Decisions | Reviewed architectural contracts | None | Support, trust, license and safety contracts decided |
| M1 — Foundation | Compiling workspace, read-only CLI, dev `.deb`, test infrastructure | M0 (non-sensitive scaffold may overlap) | Clean VM installation/removal and read-only smoke tests |
| M2 — First vertical slice | Journaled, locked, verified hostname mutation and recovery | M1 | Fault-injection and recovery acceptance matrix passes |
| M3 — Local administration | TUI, services, packages, users, diagnostics | M2 | Shared engine parity and module-specific VM tests |
| M4 — Network/storage | Read-only discovery, then narrowly supported writes | M3 safety foundation | Independent recovery and destructive safety gates |
| M5 — Standalone release | Documented usable local tool, additional P2 modules as ready | M3; relevant M4 gates for advertised features | Signed release, support matrix, clean uninstall |
| M6 — Optional API | Authenticated remote management | M5 | Reviewed privilege separation and adversarial tests |
| M7 — Extensions | Official extension contract; optional isolated third-party plugins | Stable built-ins, M5 | Isolation and supply-chain gates |
| M8 — Web UI | Independent API client | M6 | No new backend logic or weakened API guarantees |

M7 and M8 may be sequenced independently after their prerequisites. M5 may omit unsupported M4/P2 features rather than release unsafe functionality. No schedule or staffing estimates are asserted.

## 4. M0 — Architecture decisions and contracts

**Goal:** make foundational design decisions concrete without overengineering a framework.

| ID | Task | Acceptance evidence |
|---|---|---|
| M0-01 | Adopt v0.2 blueprint; archive v0.1 and initial review | Versioned files, explicit approval and change history |
| M0-02 | Choose license, repository ownership and contribution policy | License selected by project owner; LICENSE and dependency compatibility recorded |
| M0-03 | Confirm platform matrix and MSRV | Debian 13 amd64/arm64 development and validation targets; Debian 12 amd64 compatibility candidate; tested build toolchain and runtime prerequisites documented |
| M0-04 | Approve trust model | Root/sudo local execution; unprivileged permitted reads; no automatic escalation; API/plugin boundaries deferred |
| M0-05 | Specify operation/plan/error contracts | Typed plan, risk, authorization, confirmation binding, preconditions and legal outcome transitions |
| M0-06 | Specify state/recovery/locking contract | Host-wide lock, journal format and permissions, durable intent, reconciliation, audit failure behavior |
| M0-07 | Specify module/backend contract | Dependency direction, read/exec contexts, registration, native adapters, resource ownership |
| M0-08 | Decide packaging/trust approach | Build tooling, package name, key provenance, local repository workflow, release policy |
| M0-09 | Define test isolation and release gates | Disposable Debian VM strategy, fixture policy, fault injection, no destructive host tests |

### Initial ADR backlog

| ADR | Decision |
|---|---|
| ADR-0001 | Debian-native, terminal-first and no mandatory daemon |
| ADR-0002 | Supported Debian versions, architectures, systemd assumptions and MSRV |
| ADR-0003 | Local privileges and trusted computing base |
| ADR-0004 | Typed operation lifecycle and plan confirmation |
| ADR-0005 | File-based durable journal, audit and host-wide locking |
| ADR-0006 | Backend adapters and native configuration ownership |
| ADR-0007 | Debian distribution, package identity and trust bootstrap |
| ADR-0008 | License and contribution model |

Use a small ADR template: title, status, date, context, decision, considered alternatives, consequences, verification, supersedes. Record proposed defaults as proposed until approved. A final Rust ABI, multi-resource transaction framework and future API protocol are not M0 requirements.

**Gate M0:** project owner accepts the proposed support/license choices; safety contracts and dependency direction are documented; unresolved questions are classified as blocking or deferred. No privileged mutation implementation before M0-04 through M0-07 are accepted.

## 5. M1 — Workspace, CLI and Debian packaging foundation

**Goal:** compile, test, package and install a tiny executable without changing managed native state.

### 5.1 Repository bootstrap

The following are implementation instructions for a human or coding agent. Run them from a new empty repository root, not inside an existing project without checking for conflicts. The document paths should already contain these two specifications. If initializing an existing repository, adapt the commands rather than overwriting its files.

```sh
# Verify prerequisites on the development host first.
git --version
rustc --version
cargo --version

# Initialize only if this is a new repository.
git init
mkdir -p crates docs/architecture docs/development docs/adr \
  packaging/debian tests/fixtures tests/integration tests/vm

cargo new --lib --vcs none crates/servctl-core
cargo new --lib --vcs none crates/servctl-backends
cargo new --lib --vcs none crates/servctl-modules
cargo new --bin --vcs none crates/servctl-cli
```

Create the root `Cargo.toml` with this starting shape, after confirming the toolchain/edition decision. The 2024 edition and resolver 3 are proposed together; ensure the selected MSRV supports them and reconcile Cargo-generated package editions.

```toml
[workspace]
members = [
    "crates/servctl-core",
    "crates/servctl-backends",
    "crates/servctl-modules",
    "crates/servctl-cli",
]
resolver = "3"

[workspace.package]
version = "0.1.0"
edition = "2024"
# Set rust-version and license after ADR-0002 and ADR-0008.
```

Make the CLI package build a binary named `servctl` using `[[bin]]` with `name = "servctl"` and `path = "src/main.rs"`. Wire path dependencies explicitly: backends and modules depend on core; CLI composes core, modules and backends. The core must not depend on CLI, modules or backends. Introduce external dependencies only as required; use workspace dependency declarations when shared. Add `servctl-tui` in M3. Keep LICENSE pending the owner decision; do not choose a license silently.

Add `.gitignore` (at least `/target/`, local signing material and test VM images), README, contribution/testing instructions and appropriate Rust toolchain metadata. Commit Cargo.lock, not build artifacts or credentials.

### 5.2 Task backlog

| ID | Task | Acceptance evidence |
|---|---|---|
| M1-01 | Create workspace, lint policy and dependency graph | Workspace builds; binary name correct; no reverse dependencies |
| M1-02 | Add typed errors and stable JSON result envelope | Unit tests for error codes, redaction and serialization |
| M1-03 | Configuration loading, validation and logging | Safe defaults without config; invalid config actionable; unprivileged reads do not write root-owned paths |
| M1-04 | Module registry and read-only backend ports | Built-in registration; duplicate IDs rejected; no initialization mutation |
| M1-05 | Implement `--help`, `--version`, `system info`, `doctor` (minimal) | Runs without root on target Debian; useful diagnostics; JSON output remains valid |
| M1-06 | Implement read-only `packages status` | No APT refresh or dpkg mutation; fixture and real-VM validation |
| M1-07 | Set up CI and VM runner | Format, lint, tests, locked build; explicit disposable VM target and isolation |
| M1-08 | Build development Debian package | Installs `/usr/bin/servctl`, docs and config; no enabled services or native config changes |
| M1-09 | Create test signed APT repository | Repository-only key trust, consistent artifacts/indexes; invalid signatures rejected |
| M1-10 | Implement thin installer and documentation | Idempotent trust setup; unsupported platform rejected; existing-system APT instructions |
| M1-11 | Exercise package lifecycle | Fresh install, upgrade, downgrade handling, reinstall, removal, purge, modified conffiles; native services untouched |

Development package signing may use ephemeral test keys. Production keys, publishing infrastructure and actual external repository addresses are separate owner-controlled decisions. For the package build, choose a Debian packaging workflow (e.g. debhelper and a source package, or a justified equivalent) in ADR-0007. Document the actual invocation once packaging files exist. No build command for an unimplemented packaging configuration is asserted to work.

### 5.3 Baseline developer checks

Once the workspace and lockfile exist, run:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo build --workspace --release --locked
cargo run --locked -p servctl-cli -- --help
```

CI must also run the documented Debian VM suite and package lifecycle tests, using a controlled VM target. The local Rust test command alone is not release evidence.

**Gate M1:** a development `.deb` installs on a fresh supported Debian VM and existing test host, `servctl --version`, read-only `system info`/`packages status`/`doctor` work, no background service is started and removing the package leaves native state intact. Signed local repository verification and the installer are tested. No write operation advertised yet.

## 6. M2 — Safety kernel and first complete vertical slice

**Goal:** exercise the operation model with a bounded but real native write before expanding functionality.

**Current implementation note (2026-12-29):** the M2-01–M2-05 core contracts, fake-backend failure matrix, file-state/lock/journal/audit/recovery primitives, M2-06 hostname adapter, M2-07 CLI/history/linked-recovery commands, root-only reconciliation, and the trusted QEMU adapter are implemented with local tests. The M2-08 matrix is mapped to validated disposable Debian 13.8 QEMU development evidence in `docs/development/m2-08-matrix.md`; all 21 cases, including package reinstall/upgrade/removal preservation, have passing development runs. This is not release acceptance. No development-host hostname mutation was performed or is authorized by this note.

### 6.1 Implementation order (dependencies are strict)

| ID | Task | Depends on | Acceptance evidence |
|---|---|---|---|
| M2-01 | Implement typed operation descriptors, requests, plans and outcomes | M0-05, M1 | State transition tests; stable errors; unknown is distinct from failed |
| M2-02 | Implement local authorization and confirmation policy | M2-01 | Unprivileged mutation denied; exact plan bound; non-interactive safeguards |
| M2-03 | Implement secure filesystem/state adapter and host-wide lock | M2-01 | Cross-process contention, permissions and symlink tests; native lock coexistence |
| M2-04 | Implement durable journal, redacted audit and recovery material | M2-03 | Crash-consistent intent; corrupt state fails closed; audit write failure blocks mutation |
| M2-05 | Implement engine orchestration, revalidation and reconciliation | M2-02–04 | Fake backend tests for each failure/interruption boundary |
| M2-06 | Implement hostname inspect/plan/apply/verify/recover adapter | M2-05 | Native behavior tested; no incidental changes; restoration supported and verified |
| M2-07 | Wire CLI preview, apply, JSON, history and recovery commands | M2-06 | Shared engine; consistent exit codes; no direct CLI native writes |
| M2-08 | Add VM fault-injection tests and operator recovery docs | M2-07 | Full matrix below passes; recovery guidance verified on target VM |

Use an engine-owned execution context for write calls. The initial lock is host-wide and cross-process; resource metadata still exists in plans for audit, stale checks and future finer-grained coordination. Journal writes must precede mutation; ensure that every execution/recovery path records a truthful outcome or leaves durable evidence of uncertainty. Recovery and stale-plan handling are not follow-up features.

### 6.2 First operation: `system.hostname.set`

Support a clearly documented subset of conventional Debian hostname configuration. Inspect static/transient hostname and relevant native files/metadata, document the adapter's chosen native API, and identify whether `/etc/hosts` or another external manager needs separate handling. Do not silently rewrite `/etc/hosts`, DNS, cloud-init or networking; refuse configurations where the chosen operation cannot be safely applied or restored. Preview exactly which resources change. Validate hostname syntax and reject unsafe input. Recovery restores the relevant previous state and verifies it. The VM suite must include persistent behavior after reboot where applicable.

Implemented CLI contract (M2-07):

```sh
servctl system info --json
servctl packages status --json
servctl system hostname set servctl-test --dry-run
sudo servctl system hostname set servctl-test --yes
sudo servctl operations list
sudo servctl operations show OPERATION_ID
sudo servctl operations reconcile OPERATION_ID --json
sudo servctl operations recover OPERATION_ID --dry-run
sudo servctl operations recover OPERATION_ID --yes
servctl doctor --json
```

All commands accept the global `--json` option. Non-TTY mutations require `--yes` after plan review. `OPERATION_ID` is a placeholder returned by the implemented engine. Execute hostname changes only in the disposable development VM during bootstrap. A dry-run must not mutate native state, acquire the mutation lock, or write privileged journal/recovery/audit state; apply and explicit recovery are separately authorized and bound to the engine-generated plan. Reconciliation requires root and never replays an uncertain native write.

### 6.3 M2 acceptance matrix

| Case | Required result |
|---|---|
| Unprivileged read | Permitted data returned; no privileged state writes |
| Unprivileged apply | Authorization error; no native mutation |
| Invalid hostname | Validation error before apply |
| Dry-run | Accurate plan; no native mutation |
| Identical desired state | Verified no-change result; no needless write |
| Root/sudo apply | Exact approved change, verified against native state |
| External edit after preview | Stale rejection; no overwrite |
| Two writers | Serialized by cross-process lock or explicit busy error |
| Recovery material cannot be persisted | Refuse before native mutation |
| Audit unavailable before apply | Refuse before native mutation |
| Native command fails before mutation | Verified failure/no change |
| Native command partly changes state then fails | Reconcile; verified recovery or explicit unresolved result |
| Verification mismatch | Documented recovery attempted; truthful status |
| Process terminated after intent | Journal survives; no blind replay; reconcile under lock |
| Process terminated after native write | Detect actual state and reconcile safely |
| External edit before rollback | No overwrite of unexpected change; manual intervention if necessary |
| Recovery failure | Persist original/recovery errors and block conflicting changes |
| Audit failure after apply | Do not report clean success; retain recovery evidence |
| Reboot during operation | Detect unresolved operation; reconcile before conflicting mutation |
| Existing unsupported config | Explicit refusal, no mutation |
| Reinstall/upgrade/removal | Config/history policy followed; native hostname not reset |

Use a fake backend with deterministic failpoints for every state transition, and repeat representative failures in a real VM. Keep a test manifest with command, expected result and observed evidence, not just a checklist of implemented code.

**Gate M2:** all matrix cases pass for the declared supported configuration, or the unsupported case is explicitly refused and tested. The core supports one complete native mutation without a daemon. Do not claim production safety solely because the happy path works.

## 7. M3 — Interactive and foundational administration

**Goal:** expose useful local administration without multiplying safety implementations.

- [x] M3-01 Add `servctl-tui` (Ratatui) and composition wiring; no-argument interactive entry point, terminal restoration and non-TTY fallback. Implemented in `crates/servctl-tui`: read-only operation list, q/Esc/Ctrl-C quit, terminal restored on every exit and panic path, plain-message non-TTY fallback with exit 2 and no escape sequences. M3-02 parity remains open.
- [x] M3-02 Render the same typed plans, authorization errors, progress and outcomes as CLI. Confirm parity with the hostname slice. Implemented in `crates/servctl-tui/src/render.rs` and the app detail/input views: typed plan preview through `HostnameBackend::plan_set`, CLI-identical error envelopes, and read-only operation history through `FileOperationStore` with phase/outcome/quarantine rendering. Fourteen TUI tests pass; TUI still executes no mutations. **Completed at `a5c485f`:** the TUI now plans, confirms, and applies hostname and service mutations through the same mutation engines, principal capabilities, and digest-bound confirmation tokens as the CLI — Enter on the rendered plan is the interactive confirmation; non-standard/destructive plans are refused exactly like the CLI. Nineteen TUI tests pass; `make check` at `a5c485f` passed **240 Rust tests**, **37 Python VM tests**, and **12 packaging tests**. **Extended at `2d276ea`/`e85ef02`:** TUI account create user/group and account modify (username → field → value form) join the same flow; twenty-two TUI tests pass and `make check` passed **243 Rust tests**. **TUI apply evidence:** disposable VM runs `e6b61e67-fed1-48a9-9372-868bb71be26d`, `ce29669d-f558-4518-b0ba-380b968edb56`, and `8c7c6797-1000-4ae7-969a-1eff22344677` passed; the final matrix drives service start, account user create, account user modify (multi-step form), and hostname set through plan confirmation and apply with journal-verified succeeded outcomes — every approved mutation kind.
- [x] M3-03 (read-only portion): implement systemd list/status through the shared read engine (`system.services`, `SystemdBackend`, `servctl system services list|status --json`) with parser and command-failure tests plus real-host read-only smoke checks.
- [x] M3-03 (mutation portion): explicit start/stop/restart/enable/disable through `SystemdMutationBackend` with per-operation recoverable risk, native readback verification, and downtime guidance in plan summaries. Implemented under owner-approved ADR-0013: schema 1 stays file-only; previous active/enabled state is captured immediately before the first native mutation and journaled as step evidence; recovery converges native state back to that evidence with inverse `systemctl` operations (automatic or linked explicit recovery), with quarantine on uncertainty. Masked units, transient active states, non-`.service` units, and servctl's own units are refused. `make check` at `cfc49f1` passed **237 Rust tests**, **37 Python VM tests**, and **12 packaging tests**. Disposable Debian 13.8 QEMU run `135ad3c8-b730-4a18-a8d3-57cac0e22cf2` passed dry-run cleanliness, clean/idempotent start/stop, enable/disable readback, masked/protected/non-service refusals, injected-failure `recovery_required` with linked inverse recovery to the exact previous state, and automatic inverse recovery of a partial apply. Two earlier script attempts are preserved as failed runs. M3-04 package mutations remain blocked pending a separate owner decision.
- [~] M3-04 Extend APT status to explicit refresh, install, upgrade and repository operations in separate reviewed increments. Respect native locks, signature trust, interactive prompts and interrupted dpkg recovery. Never promise package rollback. **ADR-0013 approved by the owner on 2026-12-29 for M3-03 and M3-04: package mutations follow the no-automatic-rollback policy (irreversible risk class, typed destructive confirmation, native dpkg/apt repair under operator confirmation). Increment 1 `packages.refresh` implemented at `4927771`/`f93fc17` with truthful readback semantics; disposable VM run `55475aad-4baa-4895-a802-12631bc5c5ee` passed dry-run cleanliness, clean refresh, idempotent no_change, failed-with-unchanged-lists `failed`, partial failure `recovery_required` with reconciliation unresolved, and operator-driven recovery. Increment 2 `packages.install`/`packages.upgrade` implemented at `f0c4cbc`/`a2b1299`: irreversible risk class, destructive confirmation (`--destructive-yes`, including `operations recover --destructive-yes`), native dpkg/apt repair under operator-confirmed linked recovery with truthful `Unknown` outcome, and noninteractive apt-get. `make check` at `a2b1299` passed **259 Rust tests**, **37 Python VM tests**, and **12 packaging tests**. Disposable VM run `4b898d34-d91d-46a5-a505-5ccf739e94c1` passed the complete install/upgrade matrix (dry-run typed destructive, refusal without confirmation, confirmed install, no_change re-install, 1.0→1.1 upgrade, not-installed upgrade refusal, injected partial failure `recovery_required`, linked native-repair recovery with verified linkage); three earlier attempts preserved as failed runs. M3-04 is complete: increment 3 repository operations at `d777880` add the read-only `packages.repositories` inspection (one-line .list and deb822 .sources parsing) and the `packages.repository.add`/`packages.repository.remove` mutations managing marker-owned `servctl-NAME.list` files with signed-by keyring validation and exact file recovery (owner-approved scope: list + add/remove; recoverable file recovery with an ADR-0013 refinement note). Disposable VM run `93c72a2c-6e1d-4f5d-b071-399c703dbbd5` passed all sixteen assertions including API mutations. **
- [x] M3-05 (read-only portion): implement local users/groups read-only discovery through the shared read engine (`accounts.directory` operation, `AccountsReader` port, `AccountsBackend`, `AccountsModule`) with `servctl accounts users|groups --json`, plus the `ReadBackends` read-context refactor. Parser, fixture-root, engine-dispatch, and descriptor tests pass; real-host read-only smoke checks returned valid JSON envelopes without password material. Create/modify remains open; deletion with data loss stays deferred until destructive policy is tested. Account create/modify is implemented through `accounts.user.create`, `accounts.user.modify`, and `accounts.group.create` with exact-file recovery material, the `system.accounts.set` capability, and `servctl accounts users create|modify` / `accounts groups create` CLI commands; unit and engine tests cover apply, no-change, stale-state, tamper, unprivileged denial, automatic rollback, and external-edit recovery refusal. Disposable-VM validation passed in run `e0d7e294-2039-4063-9083-75ba6f088e06` (create/modify/list, duplicate and confirmation refusals, and automatic exact rollback under an immutable-/etc/group fault); explicit linked recovery is implemented through the generic operations CLI with accounts-engine dispatch and passed disposable-VM run `c87a4172-00ee-4f92-91c2-53757282567c` at `5f3edd1` (journal fault injection; reconciliation and exact restoration covered); user/group deletion with data loss remains open.
- [x] M3-06 Extended `doctor` with read-only services, accounts, and operation-history health checks (unresolved records produce a warning with guidance); `operations show` prints reconcile/recover next-step guidance for unresolved records in plain output; added CLI contract tests for outcome/exit-code mapping, error-code exit codes, and the schema-1 envelope success/error split; documented the contract in `docs/architecture/cli-contract.md` and linked it from the README. Real-host read-only `doctor --json` smoke check returned all seven checks. M3-07 module conformance and VM validation remain open.
- [x] M3-07 Created the reusable module conformance suite (`crates/servctl-modules/tests/conformance.rs`: unique operation IDs, stable schema names, risk/type consistency, capability declarations, read-operation registration, backend references and safe lock scopes) and validated every advertised operation in a disposable Debian 13.8 VM (run `81e38728-c1de-4bea-96dc-cf7bc3e13772`): all read operations returned valid envelopes, all mutation operations produced typed reversible dry-run plans, and real no-change applies through both mutation engines left native files byte-identical.

**Gate M3:** CLI and TUI invoke identical engine operations, non-interactive output is reliable, terminal state restored on supported exit paths, module-specific failures are tested, and no feature bypasses authorization, journal or lock policy. Package/service operations clearly state non-reversibility or downtime where relevant.

## 8. M4 — Network and storage (high-risk work)

**Goal:** add capabilities incrementally while protecting access and data. Read-only discovery may be prototyped earlier, but writes wait for the proven M2/M3 safety foundation.

### Network workstream

- [x] M4-N1 (read-only discovery portion): discover interfaces, addresses, routes, and DNS through the shared read engine (`network.interfaces`, `network.routes`, `network.dns` operations, `NetworkReader` port, `NetworkBackend` using bounded `ip -json` commands and root-joined `resolv.conf`) with `servctl network interfaces|routes|dns --json`. Parser, command-failure, fixture-root, engine, and conformance tests pass; real-host read-only smoke checks returned valid JSON. Per-interface management ownership is reported read-only (`network_manager`, `systemd_networkd`, `ifupdown`, `conflict`, or `unknown`) through nmcli terse device status with keyfile fallback plus networkd/ifupdown native config parsing; wildcard match patterns are ignored rather than guessed. Network mutation remains gated by the M4 high-risk safety gates.
- [~] M4-N2 Choose one supported write backend using an ADR and fixture/VM evidence. NetworkManager, systemd-networkd and ifupdown support are separate capabilities, not interchangeable promises. **ADR-0010 approved with limits for M4-N3 planning on 2026-12-29 (M4-N4/M4-N5 development evidence recorded; support approval pending):** systemd-networkd writes are limited to persistent exact-match `/etc/systemd/network` configuration with active-manager/binding proof, conservative wildcard/generated-config refusal, a fixed narrow reload/reconfigure and verification sequence, and independent M4-N4 rollback armed before any apply. Read-only VM runs `01d4005d-f3b8-4a18-95e0-d4f24f79f47a` and `e4070d09-7de4-4c71-b848-d0c6779a46ca` showed the current netplan `/run` wildcard target is ineligible. Direct ip writes, NetworkManager, and ifupdown remain rejected or deferred for the first slice. No production network apply is authorized; M4-N4/M4-N5 development evidence is recorded. [ADR-0012](../adr/0012-network-apply-support.md) records the limited live-apply/support approval with release gates still pending.
- [x] M4-N3 Implement narrow IP/DNS/route changes, native validation and drift checks. Do not migrate network managers. **Plan-only increment `fbb5ae0`:** added `network.networkd.address.set`, `network.networkd.route.set`, and `network.networkd.dns.set` descriptors, the `network.set` capability, strict servctl-owned persistent-snippet parsing, active-manager/binding checks, wildcard/generated/conflict refusal, digest-bound dry-run plans, and CLI `network mutate ... --dry-run`. Non-dry-run commands returned `unsupported_backend` before planning or state writes. See `docs/architecture/networkd-adapter.md`.
- [x] M4-N4 Build independent rollback: durable snapshot, armed watchdog before apply, confirmation/rollback race handling, restart/reboot reconciliation. **Owner selected an operation-bound persistent systemd template timer/service on 2026-12-29.** Implemented at `2af92c3`, with Debian 13 JSON readback correction `af64425` and idempotent pre-arm recovery disarm correction `ac2b823`. The backend includes exact recovery material, runtime `networkctl` readback, sensitive-command handling, durable mode-0600 watchdog state, packaged inactive template timer/service, internal `network recovery-run`, and clean-terminal `network recovery-disarm`. `make check` at `ac2b823` passed **223 Rust tests**, **37 Python VM tests**, and **12 packaging tests**. Normal CLI apply remains refused; only the guarded disposable-VM test build was armed.
- [x] M4-N5 Test SSH disconnect, failed change, expiry, confirmation, external drift and reboot; use independent VM control channel. At `ac2b823`, disposable Debian 13.8 QEMU runs passed for clean apply (`12f97044-bbd8-4b7a-81dc-e60c06cf9c97`), external drift (`8f49ee3d-e17f-4654-8415-6ffd673ba68a`), SSH disconnect (`37bff293-72f8-4725-8d8a-27ec92f06edf`), host reboot (`90ccaaf4-03cc-4174-a573-c17672bead1a`), confirmation/expiry (`c77aa804-c09a-4168-9f0d-b8c1175ec9d9`), persistent timer/service recovery (`e947e8f6-06a8-4b09-9e0d-c48e26923f46`), unrelated-interface preservation (`0347c716-aab5-4729-96c7-cdac91f1e2eb`), lock contention (`03959340-bac5-424f-ac56-b4086cdebe3e`), injected reload failure (`22e6349d-0744-4886-a8bc-a8fb3d95e144`), and clean/idempotent disarm (`eb09f7d8-8e38-4a40-b6d2-0cd9f8f48a0a`). Container lifecycle run `90e376cb-a0ae-4b37-865d-f8ca9b286c9a` passed all 13 steps. Failed test-script attempts remain preserved. These are development evidence for one guarded VM configuration, not production use or support approval; normal builds and packages stay closed pending separate owner authorization.
- [x] M4-N6 Add bridges/VLANs/bonds only as supported; implement nftables/firewall ownership and validation separately. Never overwrite unrelated rules. **Execution plan [m4-n6-plan.md](m4-n6-plan.md) and recovery policy [ADR-0019](../adr/0019-firewall-virtual-device-management.md) approved by owner 2026-12-30. All 4 increments complete: read-only inspection (`37d8dfb`), bridge/VLAN/bond CRUD (`3293e6c`), firewall rule management (`afcdc51`), VM evidence matrix (run `7b0bac12` — all 14 tests passed including reboot persistence).**

### Storage workstream

- [x] M4-S1 (read-only portion): discover block devices, stable identifiers (filesystem UUIDs), mounts, filesystems, holders, and root/boot/swap relationships through the shared read engine (`storage.block_devices`, `storage.mounts`, `storage.swaps` operations, `StorageReader` port, `StorageBackend` using bounded `lsblk --json`, procfs mountinfo/swaps parsing, and sysfs holder links) with `servctl storage block-devices|mounts|swaps --json`. Parser, command-failure, fixture-root, engine, and conformance tests pass; real-host read-only smoke checks returned valid JSON including LUKS holder and /boot mount relationships. Storage mutation remains gated by the M4 high-risk safety gates (M4-S2/S3).
- [~] M4-S2 Implement narrowly scoped mount/unmount and persistent mount configuration with secure native config edits and verification. **Increment 1 `storage.mount.set` implemented at `f0bb6d9` under ADR-0011:** shared core protected-target policy and stable binding (path+UUID+size+mount entry revalidated → `stale_plan`), destructive confirmation, inverse-umount recovery, default-closed test-only apply gate. `make check` passed **274 Rust tests**, **37 Python VM tests**, **12 packaging tests**; disposable VM run `67b3bc0e-e4f2-4331-9568-6eeaca90b47a` passed the full matrix on isolated loop devices including automatic inverse-umount recovery and truthful reconciliation. All three increments are complete: increment 2 `storage.unmount.set` at `717da3a` (VM run `c8b974ce-0bda-454f-af64-a4fb2cec93b5` passed) and increment 3 persistent fstab configuration `storage.fstab.add`/`storage.fstab.remove` at `65c64f9` (VM run `78a26b57-bdf6-4bc4-87a3-35b5b4da75f0` passed, including API mutations and exact-previous-bytes recovery). M4-S4 partitioning/formatting stays gated.**
- [x] M4-S3 Define explicit protected-target policy, stable target binding and typed destructive confirmation. Revalidate immediately before action. **ADR-0011 approved by the owner on 2026-12-29 and implemented at `f0bb6d9`:** protected targets (root/boot/swap/holders/physical disks), stable binding by path+UUID+size+mount entry revalidated before action, and `ConfirmationPolicy::Destructive` typed confirmation, as shared core validation in `servctl_core::storage_policy`. All mutation evidence comes from disposable VMs with isolated virtual media only.
- [~] M4-S4 Add partitioning/formatting only after isolated disposable virtual disk tests; no physical developer disks; test ambiguous identity, in-use devices, partial failure and reboot. **Execution plan [m4-s4-plan.md](m4-s4-plan.md) and recovery policy [ADR-0016](../adr/0016-storage-partition-format-recovery.md) approved by the owner on 2026-12-30. Increment 1 `storage.format.set` implemented at `e7c06bc` (strict verification fix `693eebc`): core `assess_format_target` refuses whole disks, root/boot/swap backing devices, mounted/held devices, unbound identities, and any partition on the root disk (device-mapper/LUKS/LVM roots resolved through holder links; fail-closed); the backend binds path + filesystem UUID + size + filesystem type with `stale_plan` revalidation, a fixed mkfs allowlist (ext4/xfs/btrfs/vfat), irreversible risk with typed destructive confirmation and operator-driven-only recovery, strict type+UUID-change readback verification, and the default-closed apply gate (test feature + disposable VM DMI identity + vd/loop media). Wired through the module descriptor, authenticated HTTP API mutation, and CLI `servctl storage format DEVICE --filesystem TYPE [--dry-run] [--destructive-yes]`. `make check` passed **320 Rust tests**, **39 Python VM tests**, and **13 packaging tests**. Disposable VM run `4e897b46-3df0-4dee-8c6f-0cdd590c4a11` passed the full matrix on dedicated per-run virtio test disks (QEMU adapter `extra_virtio_disks` support, commit `fed62ff`): typed dry-run with no records, confirmation refusal, protected-target refusals (root backing device, whole disk, unknown device, unsupported type, active swap, mounted), confirmed format with fresh UUID, truthful read-only mkfs failure ending `failed`, authenticated API format mutation, and journal + filesystem persistence across a reboot. Two earlier attempts are preserved as failed runs (`3796b677` device-name assumption, `a924cfe0` record-ordering assertion). Increment 2 `storage.partition.create` is implemented at `f996715` (script fixes `9cd2f33`/`c7a4379`, recovery corrections `030c686`/`e55deb2`, `recovery_of` linkage `806db5b`): `StoragePartitionBackend` with seven bound typed parameters and `stale_plan` revalidation, core protected-target and invalid-request refusals, full-script sfdisk creation over stdin, recoverable risk with destructive confirmation and canonical-bytes file recovery (the restore script is rebuilt from the parsed partition set carrying the current label and disk ID), module descriptor, authenticated API mutation, and CLI `servctl storage partition create`; `make check` passed **335 Rust tests**, **39 Python VM tests**, and **13 packaging tests**; disposable VM run `d56d219b-ce3d-462d-abd5-96e2ba6f7454` passed the full matrix including injected post-write failure with linked recovery to `rolled_back` and reboot persistence (four earlier attempts preserved as failed runs). Increment 3 `storage.partition.delete` is implemented at `248db22` (recovery-dispatch fix `89e49ae`): the backend validates both partition operation types through a shared validated-plan enum with five bound typed parameters and `stale_plan` revalidation, deletes via a full sfdisk script preserving every other partition and the disk label ID, and the new core `assess_partition_delete_target` reuses the disk-level creation protections while additionally refusing missing partitions and holder-carrying targets; recovery re-inserts the deleted partition from the canonical table material; module descriptor, authenticated API mutation, and CLI `servctl storage partition delete`; `make check` passed **342 Rust tests**, **39 Python VM tests**, and **13 packaging tests**; disposable VM run `1db528ff-5f1d-4afc-8c62-f2665115b395` passed the full matrix including injected post-write failure with linked recovery to `rolled_back`, an authenticated API deletion, and reboot persistence (two earlier attempts preserved as failed runs). **M4-S4 is complete: all three increments are implemented and VM-verified.**
- [~] M4-S5 Decide quota and Btrfs/ZFS scope separately. **Scope decided by the owner on 2026-12-30: quota only** — Btrfs/ZFS subvolume operations remain deferred and absent/read-only pending a separate owner decision. The owner approved the quota execution plan [m4-s5-plan.md](m4-s5-plan.md) and recovery policy [ADR-0017](../adr/0017-quota-recovery.md) on 2026-12-30. Increment 1 `storage.quota.set` is implemented at `49c5e82`: `StorageQuotaBackend` with previous-limits digest-verified recovery material (engine invariant), strict readback verification, core `assess_quota_target` refusals (root filesystem, read-only mounts, unknown targets, non-ext4/xfs), module descriptor, authenticated API mutation, and CLI `servctl storage quota set`; `make check` passed **353 Rust tests**, **39 Python VM tests**, and **13 packaging tests**; disposable VM run `ac8546fb-0a81-428f-8664-9e5f7261bbce` passed the full matrix including injected post-write failure with linked recovery to `rolled_back`, an authenticated API mutation, and reboot persistence (two earlier attempts preserved as failed runs). Btrfs/ZFS remains deferred per the owner's quota-only scope decision.

**Gate M4:** network rollback works without the original terminal or a permanent servctl daemon, protected storage is refused, uncertain outcomes are explicit, and all advertised write backends pass their isolated VM tests. An unimplemented or inadequately tested backend is not advertised as supported.

## 9. M5 — First usable standalone release

Expand P2 modules only as safe and useful: sharing (Samba/NFS), backup policy and restoration, monitoring, SSH/security assessment and hardening. Each follows the existing module contract and owns only its declared resources. Backup/restore must be independently verified; audit and configuration snapshots are not user-data backups. Security recommendations must delegate firewall mutations to network and service lifecycle actions to services.

Release scope is decided using test evidence, not by the number of completed modules. M3 functionality plus any gated M4/P2 features may be sufficient; explicitly list unsupported operations. Keep the first release local, terminal-first and independent of an API.

### Release checklist

- [x] Published support matrix per Debian release, architecture and backend. **Created `docs/release/support-matrix.md` (2026-12-30).**
- [x] Stable CLI commands, JSON schema/exit codes and config/journal compatibility documented (`docs/architecture/cli-contract.md`).
- [x] User guides for installation, privilege, dry-run, auditing, recovery and uninstall (`docs/user-guide.md`).
- [x] VM test evidence for every advertised mutation, package lifecycle, upgrades with state and unresolved journal behavior. **Development evidence:** hostname/account mutation and linked-recovery runs, all-operation conformance run `0cf09535-a4d6-475a-89a9-e34e665218f9`, and package lifecycle runs `5981024b-fb69-4551-89d8-a7d064098955` and `f038ecd2-87e4-4d46-a1db-df2767a28a82` cover the advertised operations, modified-conffile upgrades, and preservation of unresolved operation/recovery state. This is Debian 13.8 amd64 development evidence, not a universal release support claim.
- [x] Security review of native execution, filesystem paths, privilege and secret redaction; dependency/license audit. **Completed 2026-12-29**: the dependency/license audit (`docs/development/license-audit.md`: 130 packages, all permissive, no copyleft in the Linux build) and native security review (`docs/development/security-review.md`) are complete. Confirmed redaction, command-timeout, file-mode, read-path, and capability findings were fixed with regression tests and disposable Debian 13 QEMU evidence at `d78c6e8`; residual hardening items and all publication/signing/CI gates remain explicitly tracked.
- [~] Locked reproducible-build process documented and artifacts checked (`docs/development/reproducible-build.md`: two independent Debian 13 builds at `e3cee33` produced identical binary/source artifacts). Final release version/package revision selection remains an owner decision.
- [ ] Repository Release/InRelease signed, package indexes generated from final artifacts, signatures/checksums verified; no same-version replacement.
- [x] Standalone artifacts authenticated with signed manifest/detached signatures and trusted key documentation. **Release workflow generates and signs `MANIFEST.sha256` with detached GPG signature (2026-12-30).**
- [x] Installer and package lifecycle verified on disposable Debian 13 VMs: full matrix run `5981024b-fb69-4551-89d8-a7d064098955`, fresh `install.sh` local run `a91de137-c943-4009-b729-6d2447feff8a`, and signed local-repository install/actual APT upgrade run `b582a53f-b9da-4565-ae1f-b459013aa99d` (all at `e3cee33`); preservation-focused lifecycle run `f038ecd2-87e4-4d46-a1db-df2767a28a82` passed at `1dc0e2e`. Production repository publication and signing remain owner-gated.
- [x] Uninstall/purge policy tested; native services continue working without servctl. **Verified 2026-12-29:** disposable Debian 13.8 QEMU run `f038ecd2-87e4-4d46-a1db-df2767a28a82` at `1dc0e2e` passed removal, purge, clean reinstall, native hostname/file preservation, and preservation of operation history, audit data, quarantine, and unresolved recovery material. The package supplies no service or maintainer scripts; purge removes only the package payload and conffile, while manual state cleanup remains a separate reviewed operator action.
- [x] Known limitations and recovery guidance drafted in `docs/release/v0.3.0-notes.md`; final release notes published with v0.3.0 (2026-12-30). The older `docs/release-notes-draft.md` is superseded.

**Gate M5:** all checks applicable to advertised features pass; no outstanding critical privilege, data-loss, connectivity or recovery defect. The project owner approves actual publication. Build and test locally even if release infrastructure is not yet available.

## 10. M6 — Optional HTTP API

- [x] Write a separate API threat model and ADR for unprivileged frontend, local IPC and narrowly scoped privileged execution. **ADR-0014 and the threat model approved by the owner on 2026-12-29 for implementation with limits: Unix socket first, authenticated loopback HTTP, explicit remote TLS opt-in. Independent security review waived by owner 2026-12-30; full adversarial matrix VM-verified (run `510bf507`).**
- [~] Define principal, authentication, role/capability mapping, plan binding and trusted executor-side authorization. Local Unix socket first where appropriate; authenticated loopback HTTP, explicit remote TLS opt-in. **Increment 1 implemented at `a2c6c1c`:** `servctl-api` crate with SO_PEERCRED peer principals (read capabilities only), strict versioned schemas, executor-side re-authorization, mutation refusal for every peer, and `servctl api serve --socket PATH`. Disposable VM run `453157f9-b2a8-4ac7-8978-66e4de269f0a` passed the socket matrix (root/unprivileged reads, mutation and forged-plan/malformed/oversized refusal, cross-user connect refusal); `make check` passed **280 Rust tests**, **37 Python VM tests**, **12 packaging tests**. Authenticated loopback HTTP remains.**
- [~] Implement Axum transport, versioned schemas, durable operation IDs/status and documented cancellation/concurrency behavior. **Increments 1–3 implemented at `a2c6c1c`/`f1ab2ec`/`36fd822`: std Unix-socket transport (read-only) plus Axum authenticated loopback HTTP with bearer tokens; the HTTP transport executes the advertised mutation set (hostname, services, packages, storage mount) with executor-issued confirmation tokens and durable operation IDs/status. Remote/TLS remains gated.**
- [~] Test authorization bypass, forged plans, stale requests, cross-user access, malformed inputs, rate limits, secrets, disconnects and restart recovery. **Socket/HTTP adversarial coverage through the M6 finish at `a2c6c1c`/`f1ab2ec`/`36fd822`: forged plans/digests rejected, confirmation refusals, 401/413/429 transport limits, cross-user connect refusal, replay-as-no_change and fresh-operation-after-drift (T3), socket/HTTP mutation separation (T10), journal/intent survival across server restart and disconnect during in-flight mutation (T8), and no token in server output (T7) — VM runs `453157f9-b2a8-4ac7-8978-66e4de269f0a`, `fecd0f0b-b60d-497d-a78b-8c18a473abe0`, `67044aad-c721-4c95-a277-538a69cb253f`, `0af3a9cc-1f6d-494d-b528-6f9ef93a9522`. Independent security review and the remote/TLS matrices remain gated.**
- [x] Package optional service/socket units without enabling them by default. Produce OpenAPI and secure deployment docs. **Done:** `docs/api/openapi.yaml` and `docs/api/deployment.md`; optional `servctl-api-http.service`/`servctl-api-unix.service` packaged without install sections and with no maintainer scripts (never enabled by default), with packaging contract tests.

**Gate M6:** satisfied 2026-12-30 — independent security review waived by
owner; full adversarial integration matrix (T1-T10 + ADR-0015) VM-verified
(run `510bf507`); remote/TLS listener implemented and documented. No root
network listener or unrestricted privileged proxy; local installation
remains independent.

## 11. M7/M8 — Extensions and independent web interface (deferred)

M7: establish official extension packaging/execution protocol after multiple built-ins have proven the interface. Decide isolation technology, API versioning, manifest signatures, capability grants, resource limits, revocation, compatibility and decommissioning. Research WASM/WASI versus subprocess isolation; no third-party code loaded into a root process. Ship only after boundary and hostile-extension tests pass.

M8: choose frontend technology only after the API is stable. Build the independent web interface entirely as an API client. It must render existing plans, confirmations, permission failures, recovery and operation status without inventing backend operations. Review browser authentication, session handling, CSRF and secret handling before enabling remote administration.

## 12. Test and CI policy

| Frequency / stage | Required checks |
|---|---|
| Every change | Format, clippy, unit and contract tests, locked build |
| Backend or engine changes | Fixture/integration tests; relevant real-VM mutation and failure tests |
| Packaging change | Install/reinstall/upgrade/downgrade/remove/purge in disposable Debian VM |
| Network/storage change | Dedicated isolated VM and independent recovery/control path; virtual disks only |
| Release candidate | Full supported matrix, failure recovery, security and release provenance/signature checks |

Keep fixtures free of credentials or private system data. VM orchestration should create clean snapshots and explicitly verify it is targeting a disposable VM. Do not make host root access or production signing keys a prerequisite for normal Rust CI. Test output records the Debian version, architecture, backend, build version and result. Choose the CI provider and VM tooling in M0/M1; no external service is assumed available.

### Definition of done for an operation

An operation is complete only if its support and scope are explicit; inputs validated; backend calls typed; authorization and risk enforced; plan preview accurate; state revalidated under lock; recovery/audit material durable; native outcome verified; failure/interruption handling tested; CLI/TUI reuse the same operation; docs and test evidence updated. Read-only queries explicitly avoid mutation and expose only permitted data. For irreversible operations, truthful recovery limits and destructive safeguards replace an impossible rollback promise.

## 13. Immediate bootstrap queue for the next development session

The following is the narrow first work package. Stop at the stated boundary rather than generating the entire project at once.

- [ ] BOOT-01 Place these two Markdown documents under `docs/architecture/` and `docs/development/`; archive original files separately.
- [ ] BOOT-02 Decide license and confirm initial Debian target/MSRV (ADR-0002 and ADR-0008).
- [ ] BOOT-03 Initialize Git and minimum workspace from section 5.1; set up formatting, linting and locked build/test workflow.
- [ ] BOOT-04 Draft ADR-0003–0006 and focused contracts for plan, outcome, errors, journal and backend ports. Review before mutation.
- [ ] BOOT-05 Implement `servctl --help`, `--version`, `system info`, minimal `doctor`, and read-only package status through shared contracts.
- [ ] BOOT-06 Establish disposable Debian VM runner and development `.deb` workflow; add signed test APT repository and thin installer incrementally.
- [ ] BOOT-07 Run CI, package and VM smoke tests; report actual outputs, failures and open decisions. Do not start hostname mutation until M2 prerequisites are met.

### Coding-agent handoff

Use the following as the initial implementation instruction:

> Read the v0.2 architecture blueprint and development plan in full. Implement only the immediate bootstrap queue, beginning with the minimal Rust workspace and read-only commands. Preserve all architectural constraints and keep unconfirmed owner decisions explicit. Do not implement privileged system mutations, network/storage configuration, HTTP API, database, plugin loader or web UI. Add tests, document commands, and verify the build using the available toolchain. Do not run destructive or privileged integration tests against the development host. Report exact files changed, test commands actually run, results and remaining blockers. Work in small reviewable commits; never claim a gate passed without evidence.

## 14. Progress tracking and open decisions

At project initialization create a milestone tracker (Git issues or a versioned Markdown tracker) referencing the task IDs above. Each issue should identify milestone, dependencies, risk, expected result, tests and acceptance evidence. Status values: proposed, ready, in progress, blocked, review, verified/done. A checked task links to a commit/test result, not a prediction.

Provisional choices needing explicit owner review: license, Debian 13 amd64/arm64 development targets, final MSRV/edition/release support, packaging workflow, VM/CI tooling, repository domain and signing/trust management. Future decisions: backend ordering, supported network/firewall/storage scope, API and broker protocol, plugin runtime, frontend and database justification. Do not invent endpoints, credentials, publication domains or decisions not yet made.

## 15. Final acceptance principle

A successful servctl implementation makes Debian simpler to administer without becoming a prerequisite for its administration. A smaller, well-tested release is preferable to a larger release with uncertain state, uncontrolled privilege, hidden changes or unreliable recovery.

**Powerful administration. Native Debian. No unnecessary complexity.**

## Release gate decisions (owner-approved 2026-12-29)

- Initial release version **0.1.0**; MSRV **Rust 1.85.0** (verified by full
  workspace build and tests on rustc 1.85.0; builds use the
  `rust-toolchain.toml` toolchain).
- Support matrix: Debian 13 **amd64 and arm64**, built natively in GitHub
  Actions; other architectures later with their own evidence.
- Signing: dedicated **ed25519 GnuPG release key** (fingerprint
  `8A897760E98C12A94FBB214C96D84E421DAEE531`); private key never committed,
  CI receives it as GitHub secrets; public key committed at
  `packaging/release/public-key.asc`.
- CI provider: **GitHub Actions**; publication endpoint: **GitHub Releases**
  of `https://github.com/TeraflopsBH/servctl` (tag `v*` triggers signed
  publication). Signed APT repository (Release/InRelease) deferred as a
  follow-up increment. See [docs/release/publishing.md](../release/publishing.md).
