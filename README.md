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

Download from the [latest GitHub release](https://github.com/TeraflopsBH/servctl/releases/latest) using `wget` and standard Debian tools. No GitHub CLI or manual version edit is needed:

```sh
# Resolve the latest amd64 package URL and install it
URL=$(wget -qO- https://api.github.com/repos/TeraflopsBH/servctl/releases/latest | grep -o 'https://[^" ]*servctl_[^" ]*_amd64\.deb' | head -1)
wget -q "$URL" -O servctl-amd64.deb
sudo apt install ./servctl-amd64.deb

# Or for arm64
URL=$(wget -qO- https://api.github.com/repos/TeraflopsBH/servctl/releases/latest | grep -o 'https://[^" ]*servctl_[^" ]*_arm64\.deb' | head -1)
wget -q "$URL" -O servctl-arm64.deb
sudo apt install ./servctl-arm64.deb
```

**Portable static binary** (no installation, no dependencies):

```sh
# Download the static binary for your architecture
wget -q https://github.com/TeraflopsBH/servctl/releases/latest/download/servctl-amd64 -O servctl-amd64
# or: https://github.com/TeraflopsBH/servctl/releases/latest/download/servctl-arm64 -O servctl-arm64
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

The TUI provides an interactive operation browser and a plan → confirm → apply flow for supported operations. Some CLI-only operations remain CLI hints or fallback output; use the CLI for those. Press `/` in a detail view to filter its lines.

## Documentation

- **[User Guide](docs/user-guide.md)** — installation, command reference, usage, and recovery guide
- **[API Documentation](docs/api/)** — OpenAPI specification and deployment guide
- **[Release Notes](docs/release/)** — current features, platforms, and release assets

## Supported platforms

- **Debian 13 (trixie)**: amd64, arm64
- **MSRV**: Rust 1.85.0

See the [release notes](docs/release/) for current platform and artifact details.

## License

MIT License — see [LICENSE](LICENSE).

## Security

servctl is designed with safety as a first-class concern. See the [API deployment guide](docs/api/deployment.md) for transport authentication and remote-access controls.
