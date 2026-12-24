# ADR-0008: License decision deferred

- Status: Deferred by project owner
- Date: 2026-12-24

## Context

The owner explicitly chose not to select a license during bootstrap and will decide later.

## Decision

Do not choose a license silently. Do not add a `LICENSE` file or license metadata to package manifests until the owner makes that decision. Record dependency/license compatibility review as a release gate.

## Considered alternatives

MIT, Apache-2.0, GPL-3.0, and other licenses remain open.

## Consequences

The workspace can be developed and tested locally, but publication and release packaging remain blocked until licensing is resolved.

## Verification

Check that no license file or license field is introduced prematurely; revisit this ADR when the owner decides.

## Supersedes

None.
