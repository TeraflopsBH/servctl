# ADR-0007: Debian packaging and trust bootstrap

- Status: **Partially approved by owner 2026-12-24** — local development approved; production infrastructure deferred
- Date: 2026-12-24
- Owner approval: 2026-12-24 (local debhelper development package and ephemeral test repository/key workflow only)

## Context

The target distribution is Debian packages, with an APT repository and authenticated standalone artifacts eventually required. No repository domain, signing keys, CI provider, or publication infrastructure is assumed.

On 2026-12-24 the owner approved a **local debhelper development package** workflow and an **ephemeral test repository/key workflow** for development and validation. Production signing, publication, and CI infrastructure remain deferred pending separate owner decisions.

## Decision

**Approved for local development (2026-12-24):** Use a debhelper-based Debian source package workflow for local development `.deb` builds, with an ephemeral test APT repository and ephemeral test signing keys for development/validation only. These test keys and repositories are local, owner-controlled, and never used for production.

**Deferred pending owner infrastructure decisions:** Production signing key provenance, production package repository workflow, external publication endpoints, CI provider selection, release policy, and package identity for public distribution. No production endpoint, credential, or signing trust is authorized by this ADR.

## Considered alternatives

- debhelper/source-package workflow selected for local development; another justified workflow may be selected later through a reviewed ADR.
- Production signing and publication remain separate from ephemeral development test keys and are deferred.

## Consequences

Local development packaging metadata and an isolated unsigned build driver are implemented under `packaging/`; the full `.deb` build still requires debhelper in the build environment. Ephemeral test repository workflows may proceed as a separate increment. Production packaging, publication, and CI infrastructure remain blocked on explicit owner decisions. No external publication is authorized by this ADR.

## Verification

The debhelper metadata, default conffile, isolated source staging, native source-archive check, and packaging contract tests are implemented. A full `.deb` build has not been run on the development host because `dh` is unavailable; no package installation or VM lifecycle evidence is claimed. Record the selected local workflow and test install, upgrade, downgrade handling, reinstall, removal, purge, modified conffiles, and signature rejection in disposable Debian VMs under ADR-0009 gates when a build environment is available. Production infrastructure verification remains deferred.

## Supersedes

None.