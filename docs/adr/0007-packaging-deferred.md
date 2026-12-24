# ADR-0007: Debian packaging and trust bootstrap

- Status: Deferred pending owner infrastructure decisions
- Date: 2026-12-24

## Context

The target distribution is Debian packages, with an APT repository and authenticated standalone artifacts eventually required. No repository domain, signing keys, CI provider, or publication infrastructure is assumed.

## Decision

Defer the concrete packaging workflow, package repository workflow, key provenance, release policy, and external service choices. M1 may prepare a local development `.deb` workflow and disposable VM tests, but must not invent production endpoints, credentials, or signing trust.

## Considered alternatives

- debhelper/source-package workflow versus another justified workflow remains open.
- Production signing and publication are separate from ephemeral development test keys.

## Consequences

Packaging and installer tasks remain blocked on explicit owner decisions and local evidence. No external publication is authorized by this ADR.

## Verification

Record the selected workflow and test install, upgrade, downgrade handling, reinstall, removal, purge, modified conffiles, and signature rejection in disposable Debian VMs.

## Supersedes

None.
