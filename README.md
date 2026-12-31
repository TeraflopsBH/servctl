# servctl

**servctl** is a Debian-native server administration tool — a terminal-first CLI and TUI for managing servers through a single, consistent interface. Every operation goes through a durable engine with typed plans, authorization, journaling, verification, and recovery.

## What it does

servctl manages the core aspects of a Linux server:

| Area | Commands |
|------|----------|
| **System** | Info, hostname, services (start/stop/restart/enable/disable) |
| **Network** | Interfaces, addresses, routes, DNS, firewall rules, bridges/VLANs/bonds |
| **Storage** | Block devices, mounts, fstab, quotas, partitions, formatting, Btrfs/ZFS subvolumes & snapshots |
| **Packages** | Status, refresh, install, upgrade, repository management |
| **Accounts** | Users and groups (create, modify, delete) |
| **API** | Unix socket, authenticated HTTP, remote TLS (mTLS) |

## Safety by design

- **Dry-run first**: every mutation supports `--dry-run` to preview the full plan before applying
- **Typed plans**: operation type, parameters, before/after digests, preconditions, risk class, and recovery policy
- **Confirmation gates**: standard mutations require `--yes`; destructive/irreversible operations require `--destructive-yes`
- **Durable journal**: all operations are recorded under `/var/lib/servctl/` with immutable intent
- **Recovery**: watchdog timers, linked recovery, and exact state restoration for interrupted operations
- **No automatic rollback** for package operations — native dpkg/apt repair under operator confirmation

## Quick start

### Install

Download from the [latest GitHub release](https://github.com/TeraflopsBH/servctl/releases/tag/v0.7.0) (`v0.7.0`). The commands derive the package version from the release tag:

```sh
TAG=v0.7.0
VERSION="${TAG#v}"

# Download and install the .deb package (amd64)
wget "https://github.com/TeraflopsBH/servctl/releases/download/${TAG}/servctl_${VERSION}_amd64.deb"
sudo apt install "./servctl_${VERSION}_amd64.deb"

# Or for arm64
wget "https://github.com/TeraflopsBH/servctl/releases/download/${TAG}/servctl_${VERSION}_arm64.deb"
sudo apt install "./servctl_${VERSION}_arm64.deb"
```

**Portable static binary** (no installation, no dependencies):

```sh
TAG=v0.7.0
# Download the static binary for your architecture
wget "https://github.com/TeraflopsBH/servctl/releases/download/${TAG}/servctl-amd64"
# or: servctl-arm64
chmod +x servctl-amd64
./servctl-amd64 system info
```

Verify signatures with `packaging/release/verify_artifact.sh` and the committed public key.

### Basic usage

```sh
# Read-only inspection (no root needed)
servctl system info
servctl network interfaces
servctl storage block-devices
servctl packages status
servctl accounts users list

# Mutations (require root/sudo)
servctl system hostname set my-server --yes
servctl accounts users create alice --yes
servctl network address set ens3 192.0.2.10/24 --yes

# Preview before applying
servctl storage quota set /home 10G --dry-run
```

### Interactive TUI

```sh
servctl --tui
```

The TUI provides a plan → confirm → apply flow for all operations. Use arrow keys to navigate, Enter to confirm, Esc to cancel.

## Documentation

- **[User Guide](docs/user-guide.md)** — comprehensive installation, usage, and recovery guide
- **[API Documentation](docs/api/)** — OpenAPI spec and deployment guide
- **[Architecture](docs/architecture/)** — design contracts and adapter documentation
- **[ADRs](docs/adr/)** — architecture decision records
- **[Development](docs/development/)** — plans, change history, and contributor info
- **[Release Notes](docs/release/)** — support matrix and release notes

## Supported platforms

- **Debian 13 (trixie)**: amd64, arm64
- **MSRV**: Rust 1.85.0

See the [support matrix](docs/release/support-matrix.md) for detailed backend and operation support.

## License

MIT License — see [LICENSE](LICENSE).

## Security

servctl is designed with safety as a first-class concern. See the [security documentation](docs/security/) for the API threat model and security review records.
