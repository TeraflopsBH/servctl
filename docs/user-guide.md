# servctl User Guide

servctl is a Debian-native server administration tool. Every operation goes through a durable engine with typed plans, authorization, journaling, verification, and recovery.

This guide covers installation, command reference, privileges, dry-runs, auditing, recovery, and uninstall.

## Table of contents

- [Installation](#installation)
- [Command reference](#command-reference)
- [Privileges and confirmation](#privileges-and-confirmation)
- [Dry-run plans](#dry-run-plans)
- [Auditing and history](#auditing-and-history)
- [Recovery](#recovery)
- [API](#api)
- [Uninstall](#uninstall)

## Installation

### From GitHub releases (recommended)

Download and install the `.deb` package from the latest release tag, `v0.7.0`. The commands derive the package version from the tag:

```sh
TAG=v0.7.0
VERSION="${TAG#v}"

# amd64
wget "https://github.com/TeraflopsBH/servctl/releases/download/${TAG}/servctl_${VERSION}_amd64.deb"
sudo apt install "./servctl_${VERSION}_amd64.deb"

# arm64
wget "https://github.com/TeraflopsBH/servctl/releases/download/${TAG}/servctl_${VERSION}_arm64.deb"
sudo apt install "./servctl_${VERSION}_arm64.deb"
```

Verify the signature with `packaging/release/verify_artifact.sh` and the committed public key.

### Portable static binary (no installation)

Download `servctl-amd64` or `servctl-arm64` from the [GitHub release](https://github.com/TeraflopsBH/servctl/releases/tag/v0.7.0). These are musl-linked static binaries that require no installation or dependencies.

```sh
TAG=v0.7.0
wget "https://github.com/TeraflopsBH/servctl/releases/download/${TAG}/servctl-amd64"
chmod +x servctl-amd64
./servctl-amd64 system info
```

### From source

```sh
git clone https://github.com/TeraflopsBH/servctl.git
cd servctl
export PATH="$HOME/.cargo/bin:$PATH"
cargo build --release --locked
# Binary: target/release/servctl
# TUI:    target/release/servctl-tui
```

## Command reference

### System

```sh
# System information (read-only)
servctl system info --json

# Hostname
servctl system hostname set NEW_HOSTNAME --yes
servctl system hostname --json

# Services (systemd)
servctl system services list --json
servctl system services status UNIT --json
servctl system services start UNIT --yes
servctl system services stop UNIT --yes
servctl system services restart UNIT --yes
servctl system services enable UNIT --yes
servctl system services disable UNIT --yes
```

### Network

```sh
# Read-only inspection
servctl network interfaces --json
servctl network routes --json
servctl network dns --json
servctl network firewall --json
servctl network virtual-devices --json

# Address, route, DNS configuration (systemd-networkd, Debian 13 amd64)
servctl network address set INTERFACE ADDRESS --yes
servctl network route set INTERFACE DESTINATION GATEWAY --yes
servctl network dns set INTERFACE NAMESERVER --yes

# Firewall rules (nftables)
servctl network firewall rule add CHAIN RULE --destructive-yes
servctl network firewall rule remove CHAIN RULE --destructive-yes

# Virtual devices (bridges, VLANs, bonds)
servctl network bridge create NAME --yes
servctl network bridge delete NAME --yes
servctl network vlan create NAME --yes
servctl network vlan delete NAME --yes
servctl network bond create NAME --yes
servctl network bond delete NAME --yes
```

### Storage

```sh
# Read-only inspection
servctl storage block-devices --json
servctl storage mounts --json
servctl storage swaps --json
servctl storage quotas --json
servctl storage subvolumes --json

# Mounts
servctl storage mount DEVICE MOUNTPOINT --destructive-yes
servctl storage unmount MOUNTPOINT --destructive-yes

# fstab (persistent mount configuration)
servctl storage fstab add DEVICE MOUNTPOINT --destructive-yes
servctl storage fstab remove MOUNTPOINT --destructive-yes

# Quotas (ext4/xfs)
servctl storage quota set TARGET LIMIT --destructive-yes

# Partitions
servctl storage partition create DEVICE --destructive-yes
servctl storage partition delete DEVICE PARTITION --destructive-yes

# Formatting (irreversible — operator-driven recovery only)
servctl storage format DEVICE --filesystem TYPE --destructive-yes

# Btrfs/ZFS subvolumes and snapshots
servctl storage subvolume create PATH --yes
servctl storage subvolume delete PATH --yes
servctl storage snapshot create SOURCE NAME --yes
servctl storage snapshot delete NAME --yes
```

### Packages

```sh
# Read-only inspection
servctl packages status --json
servctl packages repositories --json

# Package operations
servctl packages refresh --yes
servctl packages install PACKAGE --destructive-yes
servctl packages upgrade PACKAGE --destructive-yes

# Repository management
servctl packages repository add NAME URL SUITE COMPONENTS --keyring PATH --destructive-yes
servctl packages repository remove NAME --destructive-yes
```

### Accounts

```sh
# Read-only inspection
servctl accounts users list --json
servctl accounts groups list --json
servctl accounts directory --json

# User management
servctl accounts users create NAME --yes
servctl accounts users modify NAME --gecos "Full Name" --yes
servctl accounts users delete NAME --destructive-yes
servctl accounts users delete NAME --remove-home --destructive-yes

# Group management
servctl accounts groups create NAME --yes
servctl accounts groups delete NAME --destructive-yes
```

### Operations

```sh
# Operation history and recovery
servctl operations list --json
servctl operations show OPERATION_ID
servctl operations reconcile OPERATION_ID --json
servctl operations recover OPERATION_ID --dry-run
servctl operations recover OPERATION_ID --yes
servctl operations recover OPERATION_ID --destructive-yes

# Health check
servctl doctor --json
```

### API

```sh
# Unix socket (read-only)
servctl api serve --socket /run/servctl/api.sock

# Authenticated loopback HTTP (with mutations)
head -c 48 /dev/urandom | base64 > /run/servctl/api.token
chmod 600 /run/servctl/api.token
servctl api serve-http --listen 127.0.0.1:8089 --token-file /run/servctl/api.token

# Remote TLS (mTLS)
servctl api serve-tls --listen 0.0.0.0:8443 --cert CERT.pem --key KEY.pem --ca CA.pem
```

### TUI

```sh
servctl --tui
```

Interactive terminal UI with plan → confirm → apply flow covering all CLI operations. Use arrow keys to navigate, Enter to confirm, Esc to cancel.

### Shell completions

```sh
servctl completions bash   # or zsh, fish, elvish, powershell
```

## Privileges and confirmation

### Read-only commands

Commands that only inspect state (system info, lists, status, etc.) need no root and never change native state.

### Mutations

Mutations require root or sudo and the matching capability. On non-interactive stdin, they additionally require `--yes` after reviewing the plan.

### Destructive operations

Destructive or irreversible operations (package install/upgrade, formatting, partition delete, firewall rule changes, user/group delete) require `--destructive-yes` instead of `--yes`. These operations have no automatic rollback — recovery uses native repair under operator confirmation.

## Dry-run plans

Every mutation supports `--dry-run` to preview the full plan without writing state:

```sh
servctl system hostname set new-host --dry-run --json
servctl accounts users create alice --dry-run
servctl storage quota set /home 10G --dry-run
servctl network address set ens3 192.0.2.20/24 --dry-run
```

The plan includes: operation type, typed parameters, per-resource before/after digests, preconditions, risk class, verification method, recovery policy, and confirmation requirements.

Review the plan, then apply with `--yes` (standard) or `--destructive-yes` (destructive).

## Auditing and history

- `servctl operations list --json` — durable operation records
- `servctl operations show ID` — one record with immutable intent and next-step guidance
- `servctl doctor --json` — read-only health checks including unresolved operation warnings
- Audit log: `/var/log/servctl/audit.log`
- Operation state: `/var/lib/servctl/`

All JSON output follows the envelope and exit-code contract documented in [cli-contract.md](architecture/cli-contract.md).

## Recovery

If an operation is interrupted or its outcome is uncertain:

1. **Inspect** read-only: `servctl operations list`, `servctl operations show ID`
2. **Reconcile** without replaying native writes: `servctl operations reconcile ID --json`
3. **Preview** linked recovery: `servctl operations recover ID --dry-run`
4. **Perform** linked recovery: `servctl operations recover ID --yes`

Recovery restores exact previous bytes verified by digest and never overwrites external or ambiguous edits.

For networkd operations, a packaged systemd timer invokes `network recovery-run ID` as a watchdog. `network recovery-disarm ID` is available after a clean terminal readback.

For service mutations, recovery converges the unit back to its journaled previous state with inverse `systemctl` operations.

For package operations, recovery uses native dpkg/apt repair under operator confirmation — servctl never restores or fabricates a previous package state.

## API

### Unix socket (read-only)

```sh
servctl api serve --socket /run/servctl/api.sock
```

Local file only, no network listener. Clients exchange length-prefixed JSON. Principal identity comes from Unix peer credentials. Every request is re-authorized by the engine. Mutations are refused on this transport.

### Loopback HTTP (with mutations)

```sh
# Create a root-only bearer token
head -c 48 /dev/urandom | base64 > /run/servctl/api.token
chmod 600 /run/servctl/api.token

# Start the server
servctl api serve-http --listen 127.0.0.1:8089 --token-file /run/servctl/api.token
```

Clients send `Authorization: Bearer <token>` with JSON requests to:
- `POST /v1/execute` — execute operations
- `GET /v1/operations` — list operations
- `GET /v1/operations/{id}` — get operation status

Rate limiting: 60 requests/minute. Body limit: 64 KiB. Strict schemas apply.

Mutation requests must include a confirmation word: `"yes"` for standard plans or `"destructive-yes"` for destructive plans. The engine builds and binds the plan and confirmation token itself — clients never send plans, digests, or tokens.

### Remote TLS (mTLS)

```sh
servctl api serve-tls --listen 0.0.0.0:8443 \
  --cert server.pem --key server-key.pem \
  --ca client-ca.pem
```

Mutual TLS with TLS 1.3 only. See [API deployment guide](api/deployment.md) for details.

See [OpenAPI description](api/openapi.yaml) for endpoints and schemas.

## Uninstall

```sh
sudo apt remove servctl        # keep configuration and logs
sudo apt purge servctl         # also remove servctl configuration
```

Removal does not stop or modify native system services. servctl has no mandatory background service.

**Note:** Package removal and purge do **not** delete operation history, audit records, or recovery material under `/var/lib/servctl` and `/var/log/servctl`. This preserves unresolved recovery evidence. Manual cleanup requires separate operator review.

## Supported platforms

| Debian Release | Architecture | Status |
|----------------|-------------|--------|
| Debian 13 (trixie) | amd64 | Supported |
| Debian 13 (trixie) | arm64 | Supported |

See the [support matrix](release/support-matrix.md) for detailed backend and operation support.

## Known limitations

- Networkd live apply is supported on **Debian 13 amd64 only**. Other platforms refuse non-dry-run network mutations.
- Package operations have no automatic rollback — recovery uses native dpkg/apt repair under operator confirmation.
- Storage format operations are irreversible — recovery is operator-driven only.
- VM evidence covers the declared Debian 13 QEMU configuration; this is development evidence, not a universal support claim.

## Further documentation

- [Architecture contracts](architecture/) — design decisions and adapter documentation
- [ADRs](adr/) — architecture decision records
- [API documentation](api/) — OpenAPI spec and deployment guide
- [Security](security/) — threat model and security reviews
- [Development](development/) — plans and contributor information
