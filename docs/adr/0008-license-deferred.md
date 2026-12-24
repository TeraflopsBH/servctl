# ADR-0008: License decision

- Status: **Superseded — resolved by owner decision 2026-12-24**
- Date: 2026-12-24
- Superseded by: Owner decision to adopt MIT license (see `LICENSE` file)

## Context

The owner previously deferred license selection during bootstrap. On 2026-12-24 the owner selected the **MIT license** with a `LICENSE` file using `Copyright (c) 2026 nedim`.

## Decision

**Resolved 2026-12-24:** The project uses the MIT license. A `LICENSE` file has been added at the repository root with `Copyright (c) 2026 nedim`. Dependency/license compatibility review remains a release gate.

## Considered alternatives

MIT was selected over Apache-2.0, GPL-3.0, and other licenses by the owner on 2026-12-24.

## Consequences

The workspace has a clear license. Publication and release packaging are no longer blocked on licensing, but remain blocked on repository ownership specification (see owner decisions) and ADR-0007 production infrastructure deferral.

## Verification

The `LICENSE` file exists at the repository root with the correct copyright holder and MIT license text. Cargo.toml license metadata may be updated in a separate source-change pass (not part of this documentation-only revision).

## Supersedes

The prior deferral recorded in this ADR's original version (2026-12-24, status: "Deferred by project owner").