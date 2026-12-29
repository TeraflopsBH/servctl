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

## Release flow

1. Tag `v0.1.0` on the release commit.
2. `release.yml` builds the Debian package natively on amd64 and arm64
   runners, signs every `.deb`, and publishes a GitHub Release containing the
   packages, their `.sig` files, and the public key.
3. Confirm the release assets and signatures before announcing.

## Deferred

A signed APT repository (Release/InRelease metadata signed with this key) is
a documented follow-up increment; the current release distributes signed
standalone `.deb` artifacts through GitHub Releases.
