# Debian packaging and installer

This directory contains the local debhelper package workflow, the thin POSIX
installer, and disposable container test harnesses. The package version is
taken from `Cargo.toml`; no release version is hardcoded here.

## Build

Use a Debian build environment with the dependencies declared in
`debian/control`: debhelper compatibility 13, Cargo, Rust, and dpkg-dev. The
repository does not install build dependencies. The default Cargo selection is
`$(HOME)/.cargo/bin/cargo`; set `CARGO` to override it.

From the repository root:

```sh
make package
```

The driver copies the workspace and `packaging/debian/` into an isolated
temporary source directory below `target/packaging/work/`, synchronizes the
Debian changelog version with the workspace version, and runs:

```sh
dpkg-buildpackage --no-sign --build=full
```

Cargo output is directed to a sibling `cargo-target/` directory outside the
staged source. Artifacts are copied to `target/packaging/artifacts/` without
overwriting an existing artifact. To use a verified user-local Rust toolchain
without dpkg build-dependency checks, invoke the driver directly with
`--skip-builddeps`.

The package payload is limited to:

- `/usr/bin/servctl`
- `/usr/share/doc/servctl/README.md`, `LICENSE`, and copyright/changelog material
- `/etc/servctl/servctl.toml` as a conffile
- Inactive systemd recovery template units under `/usr/lib/systemd/system/`
- Optional API frontend/executor units and sysusers identities; none is enabled
  by package installation

There is no mandatory service, init script, daemon setup, APT repository
change, or maintainer script. Removal and purge leave `/var/lib/servctl` and
`/var/log/servctl` untouched, preserving operation history, audit records, and
unresolved recovery material. Purge removes only the package payload and
configuration conffile; manual state cleanup is a separate operator action.

## Thin installer

`install.sh` is a POSIX-shell installer for Debian-family systems. It does not
change hostname, network, storage, or service state and starts no services.

```sh
sh install.sh                          # print APT instructions; no changes
sudo sh install.sh --install-local /path/to/package.deb
sudo sh install.sh --install-repo REPOSITORY_URL KEY_URL
```

Behavior:

- Unsupported platforms are rejected with exit 2 before any write.
- Install modes require root (exit 3 otherwise).
- Repository mode installs the signing key to
  `/usr/share/keyrings/servctl-archive-keyring.gpg` and the source entry to
  `/etc/apt/sources.list.d/servctl.list` only when their content changes, runs
  `apt-get update`, and installs `servctl`.
- Repeating a mode is idempotent: an already-installed matching version is
  reported and skipped, and unchanged key/source files are not rewritten.
- A wrong repository signing key fails closed during `apt-get update` and does
  not install the package.

The release workflow publishes the installer as `servctl-install.sh` and signs
it together with the other artifacts. It can be downloaded without piping a
remote script into a shell:

```sh
curl -fsSL https://github.com/TeraflopsBH/servctl/releases/latest/download/servctl-install.sh -o servctl-install.sh
sh ./servctl-install.sh
```

## Container tests

Build exactly one amd64 package first, then run the optional Docker-based
matrices:

```sh
make package-test
make installer-test
make lifecycle-test
```

Both test targets discover the single `servctl_*_amd64.deb` artifact and derive
expected versions from it. They reuse `packaging/Dockerfile.lifecycle`, run with
`--network none`, and mount the test inputs read-only. Only the corresponding
`target/installer-evidence/` or `target/lifecycle-evidence/` directory is
writable on the host. Test keys and repositories are created only inside the
disposable container and are not committed.

The installer matrix covers instruction output, unsupported-platform refusal,
local and repository installation idempotency, and wrong-key rejection. The
lifecycle matrix covers fresh install, upgrade, downgrade refusal and explicit
downgrade, reinstall, removal, purge, modified conffiles, native state
preservation, operation/audit/recovery-material preservation, and a signed APT
repository with tampered-signature rejection.

These are container-only development results, not ADR-0009 VM evidence or
release acceptance.

## Disposable VM lifecycle mode

`packaging/lifecycle_test.py` also provides an explicit `--environment vm` mode.
It requires `SERVCTL_ALLOW_VM_LIFECYCLE=1` and the expected `--vm-name`,
`--vm-uuid`, and `--virtualization`; it refuses containers and verifies the
hostname, DMI UUID, and virtualization before any package mutation. VM results
set `vm_evidence: true` and `container_only: false` only after that preflight
succeeds. A trusted host runner must still provide the disposable-VM snapshot,
isolated-network, independent-control-channel, identity, and external-timeout
checks required by ADR-0009.

## Release and verification boundary

`make package` builds artifacts only; it does not install them. The release
workflow builds and signs Debian packages, portable binaries, the installer,
an artifact manifest, and a multi-architecture APT repository. Production
repository addresses, signing-key provenance, publication, and support claims
remain owner-controlled decisions.

Run the complete local checks with:

```sh
make check
```
