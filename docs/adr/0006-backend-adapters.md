# ADR-0006: Backend adapters and native configuration ownership

- Status: Proposed for M0 review; required before mutation implementation
- Date: 2026-12-24

## Context

Modules must expose typed domain operations, while native Debian integrations have different APIs and failure modes. Native configuration remains authoritative and may be changed externally.

## Decision

Draft a dependency direction in which core defines contracts and ports, domain modules define typed queries/operations, and concrete adapters implement native system/package/file/command integrations. The CLI composition root wires implementations together; core does not depend on frontends or concrete backends.

Use separate read and execution contexts. Centralize subprocess execution with trusted executable paths, argument allowlists, no shell interpolation, sanitized environment, bounded output, timeouts, and preserved native diagnostics. Never expose arbitrary command execution.

Native configuration is observed by default. Edit only explicitly owned or supported directives with preview, drift detection, secure atomic file handling, and verification. Refuse unknown or ambiguous state rather than guessing. Network manager selection, APT recovery, storage identity, and other high-risk backends remain separately gated.

## Considered alternatives

- Arbitrary shell commands from modules were rejected.
- A generic configuration-management ownership model was rejected.
- A stable external Rust module ABI was deferred.

## Consequences

Independent crates are introduced only when justified. Every advertised backend needs fixture/contract tests and relevant disposable-VM evidence.

## Verification

Review dependency direction, test argument construction and parsing with fixtures, and inspect all mutation paths for authorization, locking, journaling, and drift checks.

## Supersedes

None.
