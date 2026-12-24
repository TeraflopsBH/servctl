# Backend and native execution contract

- Status: Accepted for bootstrap scope with limits under ADR-0006 (owner decision 2026-12-24)
- Scope: built-in domain modules and concrete Debian backend adapters

This document specifies proposed ports and safety rules. It does not approve an adapter, advertise support, or authorize a mutation.

**Implementation status:** the read-only slice implements closed read adapters, module/backend registration, capability-checked read dispatch with validated TOML configuration, fixed dpkg arguments, safe cwd/stdin/environment settings, bounded output, process-group cleanup, and separate exit/signal and interrupted/uncertain outcomes. The M2 core now has an engine-owned `ExecutionContext`, typed mutation ports, fake-backend orchestration, and file-backed journal/lock/audit/recovery primitives. Native mutation adapters, sensitive-operation cancellation, full native reconciliation, and VM evidence remain pending; no native mutation is claimed.

## 1. Dependency direction and registration

The dependency direction is fixed:

```text
servctl-core <- servctl-modules
servctl-core <- servctl-backends
servctl-cli composes core, modules, and backends
```

Core defines contracts and ports and must not depend on a frontend, domain module, or concrete backend. Modules depend on core contracts. Adapters implement core/native ports. The CLI composition root wires the closed built-in set; independent crates are introduced only when justified. There is no stable external Rust module ABI or general plug-in loader in the bootstrap.

A module descriptor contains a stable module ID/version, description, supported operation descriptors, and required capabilities. Each operation descriptor additionally contains the fields required by `operation-contract.md`, including typed schemas, resource keys, capabilities, support requirements, risk, verification/recovery, idempotency, and interrupt policy. A backend descriptor contains a stable backend ID/version, supported operation types, resource ownership, native prerequisites, lock scope, and recovery/interruption semantics.

Registration rejects duplicate IDs, unknown operation types, missing capabilities/resource keys, and unsupported descriptor combinations. Typed operations may use a closed built-in enum or internal type-erased adapters, but modules cannot register an arbitrary native command or bypass engine dispatch.

## 2. Read and execution contexts

`ReadContext` contains validated configuration, actor/read-authorization information, and read-only ports only. It can inspect native state and discover availability; it cannot mutate configuration, acquire a persistent mutation lock, or write privileged state. The bootstrap implements the configuration and read-capability portions; the M2 core now has an engine-owned mutation `ExecutionContext`, while native actor attribution and adapters remain gated. See the [configuration contract](configuration-contract.md).

`ExecutionContext` is created only by the operation engine after exact plan confirmation, authorization, revalidation, locking, and durable intent/recovery/audit setup. It contains the approved plan digest, operation/resource scope, required capabilities, lock/journal/audit handles, and only the mutation ports approved for that plan. Modules receive it through the engine; they cannot construct an unrestricted execution context or invoke an alternative authorization path.

The conceptual port split is:

- read ports: typed queries and native-state fingerprints;
- mutation ports: typed, operation-specific apply/recovery methods bound to an approved plan;
- verification: native readback through a read context after apply, even when apply returned an error;
- recovery: an engine-authorized, locked, journaled execution path, never a module-side unilateral write.

A failed `apply` does not imply that no change occurred. Verification and reconciliation must use actual native state rather than a successful output value.

## 3. Closed native operations and subprocess policy

Adapters expose typed native operations, not a general command endpoint. Each operation maps to a closed native operation ID and a fixed internal command specification. Unknown IDs and caller-supplied executable names or argument vectors are rejected. The bootstrap keeps generic command types crate-private and exposes only fixed adapters; no public generic `CommandRequest`/`CommandRunner` API is available. Any future generic runner remains prohibited for sensitive mutations.

Every subprocess specification must declare and enforce:

| Property | Contract |
|---|---|
| Program | Absolute trusted path selected by the adapter's fixed allowlist; root-owned and not group/other-writable; never supplied by a user or module request |
| Arguments | Fixed typed argument vector for the native operation; separate arguments, with `--` where supported; no shell interpolation or arbitrary native options |
| Environment | Clear the inherited environment and provide only the fixed minimal values, including `PATH=/usr/sbin:/usr/bin:/sbin:/bin` and `LC_ALL=C`/`LANG=C`; never pass caller environment variables |
| Working directory | Fixed safe directory `/` unless the operation descriptor explicitly requires another trusted directory |
| Standard input | Closed/null; interactive native input is not attached to a user terminal. Operations requiring interaction must use supported noninteractive options or be refused |
| Output | Bounded stdout and stderr capture, defaulting to 1 MiB per stream; any different limit must be explicit and reviewed, and truncation is marked rather than silently accepted |
| Timeout | Required per operation descriptor for bounded operations; no implicit timeout is treated as permission to kill a non-interruptible native operation |
| Process lifecycle | Interruptible commands run in a separate process group/session so descendants are tracked; timeout/cancellation uses the operation's declared policy and records an `interrupted`/`recovery_required`/`unknown` outcome |
| Native status | Preserve exit code and termination signal separately from timeout/cancellation; retain redacted native diagnostics |

For an interruptible bounded command, timeout may send `SIGTERM` to the tracked process group followed by a bounded `SIGKILL` grace period. For dpkg, APT, storage, network, or other sensitive/non-interruptible work, generic forced termination is forbidden. A timeout or external kill in those cases leaves an `interrupted`/`recovery_required`/`unknown` outcome for native reconciliation; it is not mapped to a clean `execution_failed` or safe `cancelled` result.

## 4. Native configuration ownership and drift

Native configuration remains authoritative. Each resource must have an explicit ownership category:

| Category | Edit policy |
|---|---|
| servctl-owned configuration/state | Versioned schema, documented migration, restrictive permissions, and compatibility checks |
| Native configuration managed through servctl | Edit only supported directives or explicitly owned snippets after preview and drift detection |
| Administrator-owned/externally managed configuration | Observe by default; edit only with explicit backend support, ownership awareness, preview, and fresh preconditions |
| Unknown or ambiguous configuration | Read-only diagnostics; refuse mutation |

For ordinary file edits, use secure same-directory temporary files with no-follow semantics, validation, appropriate fsync, and atomic replacement. Refuse unsupported symlinks/file types. Preserve comments, unrelated directives, permissions, ownership, and other required metadata where the native parser permits; preserve ACLs/xattrs/labels or refuse the operation. Recheck state at the point of mutation. A multi-file replacement is not a transaction, and recovery must never overwrite unexpected external edits.

## 5. High-risk backend rules

- **Network:** discover ownership per interface (NetworkManager, systemd-networkd, ifupdown, or unsupported/ambiguous). Implement one supported write backend at a time; never switch managers implicitly. Firewall operations share the same ownership/locking policy and preserve unrelated rules. Disruptive remote changes require recovery data and a rollback mechanism independent of the initiating terminal, armed before the write, with safe commit/cancel races and reboot recovery or refusal.
- **Storage:** bind targets to stable identifiers and recheck identity, mounts, holders, and root/boot/swap/in-use relationships. Refuse ambiguous or protected targets. Partitioning/formatting remains deferred until explicit safeguards and isolated VM tests pass; Btrfs/ZFS-specific management remains deferred.
- **APT:** respect APT/dpkg locking and native package-manager recovery. Never remove native lock files, disable signature verification, silently replace repositories, or invent a rollback guarantee. Status inspection, index refresh, install, and upgrade are distinct operations.
- **Users and sharing:** use supported local-account and native service mechanisms. Never expose passwords in arguments, logs, plans, or audit records. Account-data deletion requires separate authorization, and existing Samba/NFS configuration must not be overwritten indiscriminately.

## 6. Required verification

Review the dependency graph and registration allowlists. Fixture/contract tests must cover native output parsing, discovery, unsupported/ambiguous cases, exact argument construction, environment/cwd/stdin policy, output limits, process-group/descendant handling, timeout/signals, and native status preservation. Integration tests must cover authorization/plan binding, locking/journaling, drift, symlinks, atomic file handling, and recovery. Every advertised backend requires the relevant disposable-VM evidence defined by ADR-0009; fixture tests alone are not support evidence.
