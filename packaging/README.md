# Local Debian development package

This directory contains the owner-approved **local debhelper development package
workflow** from ADR-0007. It is intentionally unsigned and is not a production
package, repository, installer, or support claim.

## Prerequisites

Use a Debian build environment with the dependencies declared in
`debian/control`: debhelper compatibility 13, Cargo, Rust, and dpkg-dev. The
repository does not install build dependencies. The default Cargo selection is
`$(HOME)/.cargo/bin/cargo`, with `CARGO` available as an override.

## Build

From the repository root:

```sh
make package
```

The driver copies the upstream workspace and `packaging/debian/` into an
isolated temporary source directory below `target/packaging/work/`, then runs:

```sh
dpkg-buildpackage --no-sign --build=full
```

Cargo output is directed to a sibling `cargo-target/` directory outside the
staged source, preventing generated files from entering the native source
archive. Artifacts are copied to `target/packaging/artifacts/` without overwriting an
existing artifact. The source format is `3.0 (native)` for this unsigned local
`0.1.0` development package; release versioning and production package identity
remain deferred. To use a verified user-local Rust toolchain without dpkg
build-dependency checks, invoke the driver directly with `--skip-builddeps`;
the default is to perform those checks.

The package payload is limited to:

- `/usr/bin/servctl`
- `/usr/share/doc/servctl/` documentation and copyright material
- `/etc/servctl/servctl.toml` as a declared conffile

There are no service units, init scripts, daemon setup, APT repository changes,
or native hostname/network/storage operations. No maintainer script is supplied.

## Verification boundary

`make package` builds artifacts only; it does **not** install them. Installation,
upgrade, downgrade, reinstall, removal, purge, modified-conffile, signature, and
read-only smoke tests require a disposable Debian VM under ADR-0009. The current
development host is not a supported Debian mutation target.

Run the packaging contract tests and the complete local checks with:

```sh
make package-test
make check
```
