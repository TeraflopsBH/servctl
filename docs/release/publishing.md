# Release publishing (0.1.0)

Owner-approved release decisions (2026-12-29):

- **Version:** `0.1.0` initial release (Debian package version `0.1.0`).
- **MSRV:** Rust **1.85.0** (the workspace declares `edition = "2024"` /
  `rust-version = "1.85"`). Verified by a full workspace build and test run on
  rustc 1.85.0 in a disposable Debian 13 container. Release builds use the
  toolchain pinned in `rust-toolchain.toml` (currently 1.101.0).
- **Support matrix:** Debian 13 on **amd64 and arm64**, built natively in
  GitHub Actions (arm64 runner). Other architectures and Debian releases are
  published later with their own evidence.
- **CI:** GitHub Actions (`.github/workflows/ci.yml` on every push/PR,
  `.github/workflows/release.yml` on `v*` tags).
- **Publication endpoint:** GitHub Releases of
  `https://github.com/TeraflopsBH/servctl`.

## Signing

Release artifacts are signed with a dedicated **ed25519 GnuPG key**:

- Fingerprint: `8A897760E98C12A94FBB214C96D84E421DAEE531`
- Key ID: `96D84E421DAEE531`
- Public key: committed at `packaging/release/public-key.asc`.

The **private key never enters the repository**. Custody:

- The owner keeps the private key in an owner-only GnuPG home directory
  (0700) plus an armored export, and a revocation certificate.
- CI receives the armored secret key and its passphrase as GitHub Actions
  secrets `SERCTL_RELEASE_SECRET_ASC` and `SERCTL_RELEASE_PASSPHRASE`.
- The passphrase is stored owner-only next to the key material.

Tooling (Debian 13 `gnupg`, fully non-interactive in batch mode):

```sh
# Sign one artifact (CI: secrets in environment; local: passphrase file):
packaging/release/sign_artifact.sh path/to/servctl_0.1.0_amd64.deb

# Verify against the committed public key:
packaging/release/verify_artifact.sh path/to/servctl_0.1.0_amd64.deb
```

Users verify a downloaded artifact with:

```sh
gpg --import packaging/release/public-key.asc   # or fetch it from the repo
gpg --verify servctl_0.1.0_amd64.deb.sig servctl_0.1.0_amd64.deb
```

## APT repository

Signed APT repository tooling (build/sign/verify), using the same release key
custody as artifact signing:

```sh
# 1. Build the repository layout from built packages (dpkg-scanpackages
#    per-architecture indexes + apt-ftparchive Release hash manifest).
#    SERCTL_REPO_ARCH is a space-separated architecture list (default amd64):
SERCTL_REPO_ARCH="amd64 arm64" \
    packaging/release/build_repo.sh REPO_DIR stable servctl_0.1.0_amd64.deb servctl_0.1.0_arm64.deb

# 2. Sign dists/stable/Release -> Release.gpg (detached) + InRelease
#    (clearsigned). CI: SERCTL_RELEASE_SECRET_ASC / SERCTL_RELEASE_PASSPHRASE
#    secrets; local: GNUPGHOME with the key + SERCTL_RELEASE_PASSPHRASE_FILE:
packaging/release/sign_repo.sh REPO_DIR stable

# 3. Verify both signatures against the committed public key
#    (default) or a given armored public key:
packaging/release/verify_repo.sh REPO_DIR stable [PUBLIC_KEY_ASC]
```

Layout: `pool/main/` holds the packages;
`dists/stable/main/binary-ARCH/Packages{,.gz}` one index per architecture
(each contains that architecture's packages plus `Architecture: all`);
`dists/stable/Release` the hash manifest (no self-entries; stale
`Release.gpg`/`InRelease` are removed on rebuild so they are never hashed
into a new Release).

`release.yml` builds and signs the multi-arch repository from the release
packages and publishes it as the `servctl-repo-<tag>.tar.gz` GitHub Release
asset (containing `pool/` and `dists/`). Consumers extract the tarball and
either serve it over HTTP or point apt at it directly:

```sh
cp packaging/release/public-key.asc /etc/apt/keyrings/servctl.asc
echo "deb [signed-by=/etc/apt/keyrings/servctl.asc] https://example.invalid/servctl stable main" \
    > /etc/apt/sources.list.d/servctl.list
apt-get update
```

Production repository signing uses the same `SERCTL_RELEASE_*` CI secrets as
artifact signing; the private key never enters the repository. End-to-end
proof (Debian 13 container, real apt client): a multi-arch signed repo
installs packages; apt rejects a tampered `Packages.gz` (hash mismatch) and
a broken `InRelease` signature. Covered by `RepoSigningTests` in
`tests/packaging/test_packaging.py`.

## Release flow

1. Tag `v0.1.0` on the release commit.
2. `release.yml` builds the Debian package natively on amd64 and arm64
   runners, signs every `.deb`, builds and signs the multi-arch APT
   repository, and publishes a GitHub Release containing the packages, their
   `.sig` files, the `servctl-repo-<tag>.tar.gz` repository asset, and the
   public key.
3. Confirm the release assets and signatures before announcing.

## Deferred

Hosting the signed APT repository at a stable HTTPS endpoint (the
`servctl-repo-<tag>.tar.gz` GitHub Release asset is the current
distribution mechanism). The current release also distributes signed
standalone `.deb` artifacts through GitHub Releases.
