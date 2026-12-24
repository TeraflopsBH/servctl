# ADR-0001: Debian-native, terminal-first, no mandatory daemon

- Status: Proposed for owner adoption; bootstrap principles documented
- Date: 2026-12-24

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

Pending: explicit adoption or revision of the v0.2 baseline and this ADR. See `docs/development/owner-decisions.md`; this document does not record owner approval.

## Supersedes

None. The v0.1 blueprint remains historical context.
