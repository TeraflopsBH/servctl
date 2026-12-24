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

Local development packaging metadata and an isolated unsigned build driver are implemented under `packaging/`. An unsigned `.deb` and associated source/build artifacts were successfully built in a disposable Debian 13 container. Ephemeral test repository workflows may proceed as a separate increment. Production packaging, publication, and CI infrastructure remain blocked on explicit owner decisions. No external publication is authorized by this ADR.

## Verification

The debhelper metadata, default conffile, isolated source staging, native source-archive check, and packaging contract tests are implemented. A Debian 13.8 amd64 container build using Cargo/Rust 1.85.1 and debhelper 13.24.2 completed successfully; artifact payload/conffile checks and extracted-binary read-only smoke tests passed. This is build-only evidence, not servctl installation or VM lifecycle evidence. The build emitted non-fatal `dwz` and `dpkg-shlibdeps` diversion warnings. A separate Docker-only M1-11 matrix passed all 13 lifecycle/signature steps in a disposable Debian container; its results are in `target/lifecycle-evidence/results-9f281611-f6a2-45d2-8622-49b4726101a0.json`. That matrix is container-only evidence and does not satisfy the VM gate. Record the selected local workflow and test install, upgrade, downgrade handling, reinstall, removal, purge, modified conffiles, and signature rejection in disposable Debian VMs under ADR-0009 gates. Production infrastructure verification remains deferred.

## Supersedes

None.