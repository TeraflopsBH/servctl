# ADR-0001: Debian-native, terminal-first, no mandatory daemon

- Status: **Accepted for bootstrap scope** (owner decision 2026-12-24)
- Date: 2026-12-24
- Owner approval: 2026-12-24

## Context

servctl must simplify Debian administration without making Debian dependent on servctl. The v0.2 blueprint establishes a local, terminal-first tool with CLI and TUI interfaces sharing one operation engine.

## Decision

Use native Debian state and tools as the source of truth. Provide CLI-first local operation, introduce a TUI through the same engine, and do not require a daemon, database, container runtime, API, polkit, or web UI for the bootstrap.

## Considered alternatives

- A permanently running management service was rejected as unnecessary bootstrap complexity.
- A servctl-owned replacement for native configuration was rejected because it would undermine Debian interoperability.

## Consequences

The initial executable is standalone. Optional transports and persistent stores require separate justification and architecture decisions.

## Verification

Review the workspace dependency graph and CLI smoke tests; confirm that no service or database is introduced in M1.

## Owner approval

**Approved by owner on 2026-12-24** as part of adopting the v0.2 blueprint with remediation ADRs as the bootstrap baseline. This acceptance is scoped to bootstrap principles only: it does not authorize privileged mutation implementation, does not claim Debian/VM support, and does not constitute release approval. M2 conformance and ADR-0009 VM gates remain required before any mutation or support claim.

## Supersedes

None. The v0.1 blueprint remains historical context under `docs/architecture/history/`.
