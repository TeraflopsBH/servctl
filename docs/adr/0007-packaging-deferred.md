# ADR-0007: Debian packaging and trust bootstrap

- Status: **Approved and implemented** — local development and GitHub Releases publication in use since 2026-12-29
- Date: 2026-12-24
- Owner approval: 2026-12-24 (local debhelper development package and ephemeral test repository/key workflow); 2026-12-29 (GitHub Actions CI + GitHub Releases publication with dedicated ed25519 signing key)

## Context

The target distribution is Debian packages, with an APT repository and authenticated standalone artifacts. On 2026-12-24 the owner approved a **local debhelper development package** workflow and an **ephemeral test repository/key workflow** for development and validation. On 2026-12-29 the owner approved **GitHub Actions CI** and **GitHub Releases** as the publication endpoint with a dedicated ed25519 signing key.

## Decision

**Approved for local development (2026-12-24):** Use a debhelper-based Debian source package workflow for local development `.deb` builds, with an ephemeral test APT repository and ephemeral test signing keys for development/validation only. These test keys and repositories are local, owner-controlled, and never used for production.

**Approved for production publication (2026-12-29):** GitHub Actions CI with native amd64/arm64 builds; dedicated ed25519 GnuPG release key (fingerprint `8A897760E98C12A94FBB214C96D84E421DAEE531`); GitHub Releases as the publication endpoint (tag `v*` triggers signed publication). See `docs/release/publishing.md`.

**Deferred:** A served/signed APT repository (Release/InRelease over HTTP) remains a follow-up increment. The release workflow publishes a signed repo tarball (`servctl-repo-vX.Y.Z.tar.gz`) that operators can extract and serve.

## Considered alternatives

- debhelper/source-package workflow selected for local development; another justified workflow may be selected later through a reviewed ADR.
- Production signing and publication remain separate from ephemeral development test keys and are deferred.

## Consequences

Local development packaging metadata and an isolated build driver are implemented under `packaging/`. The release workflow (`.github/workflows/release.yml`) builds signed `.deb` packages for amd64 and arm64, static musl portable binaries, and a signed APT repository tarball, publishing them to GitHub Releases on tag push. A served/signed APT repository over HTTP remains a deferred follow-up increment.

## Verification

The debhelper metadata, default conffile, isolated source staging, native source-archive check, and packaging contract tests are implemented. A Debian 13.8 amd64 container build using Cargo/Rust 1.85.1 and debhelper 13.24.2 completed successfully; artifact payload/conffile checks and extracted-binary read-only smoke tests passed. This is build-only evidence, not servctl installation or VM lifecycle evidence. The build emitted non-fatal `dwz` and `dpkg-shlibdeps` diversion warnings. A separate Docker-only M1-11 matrix passed all 13 lifecycle/signature steps in a disposable Debian container; its results are in `target/lifecycle-evidence/results-9f281611-f6a2-45d2-8622-49b4726101a0.json`. That matrix is container-only evidence and does not satisfy the VM gate. Record the selected local workflow and test install, upgrade, downgrade handling, reinstall, removal, purge, modified conffiles, and signature rejection in disposable Debian VMs under ADR-0009 gates. Production release publication is verified through GitHub Actions release runs (e.g. run `52761354785` for v0.3.0).

## Supersedes

None.