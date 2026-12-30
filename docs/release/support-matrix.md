# servctl Support Matrix

This document defines the supported platforms and configurations for
servctl releases. Support claims are backed by CI build evidence and
disposable-VM test evidence per ADR-0009.

## Supported Platforms

| Debian Release | Architecture | Status | Evidence |
|---------------|-------------|--------|----------|
| Debian 13 (trixie) | amd64 | Supported | CI native build + VM tests |
| Debian 13 (trixie) | arm64 | Supported | CI native build + VM tests |

## Supported Backends

| Area | Operation | Status | Recovery |
|------|-----------|--------|----------|
| System | `system.info` | Read-only | N/A |
| System | `system.hostname.set` | Mutation | File restore |
| System | `system.services.*` | Mutation | Runtime inverse |
| Packages | `packages.status` | Read-only | N/A |
| Packages | `packages.refresh` | Mutation | Native repair |
| Packages | `packages.install/upgrade` | Mutation (destructive) | Native repair only |
| Packages | `packages.repository.add/remove` | Mutation | File restore |
| Accounts | `accounts.directory` | Read-only | N/A |
| Accounts | `accounts.user.create/modify` | Mutation | File restore |
| Accounts | `accounts.user.delete` | Mutation (irreversible) | File restore |
| Accounts | `accounts.group.create` | Mutation | File restore |
| Accounts | `accounts.group.delete` | Mutation (irreversible) | File restore |
| Network | `network.interfaces/routes/dns` | Read-only | N/A |
| Network | `network.firewall` | Read-only | N/A |
| Network | `network.virtual_devices` | Read-only | N/A |
| Network | `network.bridge/vlan/bond create/delete` | Mutation | File restore / inverse-delete |
| Network | `network.firewall.rule.add/remove` | Mutation (destructive) | File restore |
| Network | `network.networkd.address/route/dns.set` | Mutation (Debian 13 amd64 only) | File restore + watchdog |
| Storage | `storage.block_devices/mounts/swaps` | Read-only | N/A |
| Storage | `storage.quotas` | Read-only | N/A |
| Storage | `storage.subvolumes` | Read-only | N/A |
| Storage | `storage.quota.set` | Mutation | File restore |
| Storage | `storage.mount.set/unmount.set` | Mutation | Inverse-umount |
| Storage | `storage.fstab.add/remove` | Mutation | File restore |
| Storage | `storage.format.set` | Mutation (irreversible) | Operator-driven only |
| Storage | `storage.partition.create/delete` | Mutation | Script restore |
| Storage | `storage.subvolume/snapshot create/delete` | Mutation | Send-stream / inverse |
| API | Unix socket | Transport | Read-only |
| API | Loopback HTTP | Transport | Bearer token |
| API | Remote TLS | Transport (opt-in) | mTLS + TLS 1.3 |

## Not Yet Supported

| Area | Feature | Status |
|------|---------|--------|
| Network | Bridges/VLANs/bonds via NetworkManager | Not implemented |
| Storage | Physical disk operations | Refused by policy |
| Extensions | Plugin runtime (M7) | Deferred |
| Web UI | Web interface (M8) | Deferred |

## Release Artifacts

| Artifact | Description | Signature |
|----------|-------------|-----------|
| `servctl_<version>_amd64.deb` | Debian package (amd64) | GPG detached `.sig` |
| `servctl_<version>_arm64.deb` | Debian package (arm64) | GPG detached `.sig` |
| `servctl-amd64` | Static musl binary (amd64) | GPG detached `.sig` |
| `servctl-arm64` | Static musl binary (arm64) | GPG detached `.sig` |
| `servctl-repo-v<version>.tar.gz` | Signed APT repository | InRelease + Release.gpg |
| `public-key.asc` | Release public key | N/A |

Verify signatures with `packaging/release/verify_artifact.sh` and the
committed public key (fingerprint `8A897760E98C12A94FBB214C96D84E421DAEE531`).

## MSRV and Toolchain

- **MSRV:** Rust 1.85.0
- **Build toolchain:** Rust 1.101.0 (CI)
- **Edition:** 2024
