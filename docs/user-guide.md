# servctl User Guide

servctl is a Debian-native server administration tool with a terminal-first CLI and interactive TUI. Operations use typed plans, authorization, journaling, verification, and recovery.

This guide covers installation, command reference, privileges, dry-runs, auditing, recovery, the API, and the TUI for the current servctl release.

## Table of contents

- [Installation](#installation)
- [Command conventions](#command-conventions)
- [Command reference](#command-reference)
- [Privileges and confirmation](#privileges-and-confirmation)
- [Dry-run plans](#dry-run-plans)
- [Auditing and recovery](#auditing-and-recovery)
- [API](#api)
- [Interactive TUI](#interactive-tui)
- [Supported platforms and limitations](#supported-platforms-and-limitations)

## Installation

### From GitHub releases

Download from the [latest GitHub release](https://github.com/TeraflopsBH/servctl/releases/latest) with `curl`:

```sh
# amd64 Debian package
curl -fsSL https://github.com/TeraflopsBH/servctl/releases/latest/download/servctl-amd64.deb -o servctl-amd64.deb
sudo apt install ./servctl-amd64.deb

# arm64 Debian package
curl -fsSL https://github.com/TeraflopsBH/servctl/releases/latest/download/servctl-arm64.deb -o servctl-arm64.deb
sudo apt install ./servctl-arm64.deb
```

Verify downloaded artifacts with `packaging/release/verify_artifact.sh` and the committed public key.

### Portable static binaries

Download `servctl-amd64` or `servctl-arm64` from the [latest GitHub release](https://github.com/TeraflopsBH/servctl/releases/latest). These musl-linked binaries require no installation or dependencies.

```sh
curl -fsSL https://github.com/TeraflopsBH/servctl/releases/latest/download/servctl-amd64 -o servctl-amd64
# or: https://github.com/TeraflopsBH/servctl/releases/latest/download/servctl-arm64 -o servctl-arm64
chmod +x servctl-amd64
./servctl-amd64 system info
```

Use `servctl-arm64` instead of `servctl-amd64` on arm64.

### From source

```sh
git clone https://github.com/TeraflopsBH/servctl.git
cd servctl
export PATH="$HOME/.cargo/bin:$PATH"
cargo build --release --locked
# Binary: target/release/servctl
```

## Command conventions

Global options are available on commands:

```sh
servctl --json COMMAND       # machine-readable JSON result envelope
servctl --config PATH COMMAND
servctl --tui                # launch the interactive TUI
```

Read-only commands inspect native state and do not require root. Mutations require root or sudo and an explicit confirmation flag after reviewing the plan:

- `--dry-run` prints the plan without writing state or acquiring the mutation lock.
- `--yes` confirms an ordinary reversible or recoverable plan.
- `--destructive-yes` confirms a destructive or irreversible plan.
- On an interactive terminal, confirmation can also be entered at the `[y/N]` prompt.

Use `servctl describe OPERATION_ID` to inspect an operation's risk, capabilities, resources, recovery policy, and dry-run plan before executing it.

## Command reference

### System

```sh
# Information and hostname
servctl system info
servctl system hostname
servctl system hostname set HOSTNAME [--dry-run] [--yes]

# systemd services
servctl system services list [--unit NAME]
servctl system services status UNIT
servctl system services start UNIT [--dry-run] [--yes]
servctl system services stop UNIT [--dry-run] [--yes]
servctl system services restart UNIT [--dry-run] [--yes]
servctl system services enable UNIT [--dry-run] [--yes]
servctl system services disable UNIT [--dry-run] [--yes]
```

`system services list --unit NAME` narrows the list to one unit.

### Network

Read-only inspection:

```sh
servctl network interfaces [--ifname NAME]
servctl network routes [--destination DESTINATION]
servctl network dns
servctl network dns --stub
servctl network dns --upstream
servctl network firewall
servctl network virtual-devices
```

`network dns` shows resolver configuration. On systemd-resolved systems, `--stub` shows only the local stub and `--upstream` shows upstream servers, using `/run/systemd/resolve/resolv.conf` when available.

Persistent networkd changes:

```sh
servctl network address set INTERFACE ADDRESS [--dry-run] [--yes]
servctl network route set INTERFACE DESTINATION GATEWAY [--dry-run] [--yes]
servctl network dns set INTERFACE NAMESERVER [--dry-run] [--yes]
```

Live networkd apply is available only in supported release builds on Debian 13 amd64. Other configurations can plan but refuse non-dry-run apply.

Firewall rules use explicit table and chain names:

```sh
servctl network firewall rule add --table TABLE --chain CHAIN RULE [--dry-run] [--destructive-yes]
servctl network firewall rule remove --table TABLE --chain CHAIN RULE [--dry-run] [--destructive-yes]
```

Virtual devices:

```sh
servctl network bridge create NAME [-P key=value]... [--dry-run] [--yes]
servctl network bridge delete NAME [--dry-run] [--yes]
servctl network vlan create NAME [-P key=value]... [--dry-run] [--yes]
servctl network vlan delete NAME [--dry-run] [--yes]
servctl network bond create NAME [-P key=value]... [--dry-run] [--yes]
servctl network bond delete NAME [--dry-run] [--yes]
```

Properties are kind-specific, for example VLAN `id=10 parent=eth0` or a bridge parent interface.

Recovery control after a clean terminal readback:

```sh
servctl network recovery-disarm OPERATION_ID
```

### Storage

Read-only inspection:

```sh
servctl storage block-devices [--device DEVICE]
servctl storage mounts [--target PATH]
servctl storage swaps
servctl storage quota list [--target PATH]
servctl storage quota get TARGET --user USER
servctl storage quota get TARGET --group GROUP
servctl storage subvolumes list [--target PATH]
```

Mount and filesystem changes:

```sh
servctl storage mount DEVICE MOUNTPOINT [--dry-run] [--destructive-yes]
servctl storage unmount MOUNTPOINT [--dry-run] [--destructive-yes]
servctl storage format DEVICE --filesystem TYPE [--dry-run] [--destructive-yes]
```

Partition changes require an explicit size or partition number:

```sh
servctl storage partition create DEVICE --size-bytes BYTES [--start-sector SECTOR] [--partition-type ID] [--dry-run] [--destructive-yes]
servctl storage partition delete DEVICE --partition NUMBER [--dry-run] [--destructive-yes]
```

Quota limits use 1K-block and inode limits; zero means unlimited:

```sh
servctl storage quota set TARGET --user USER \
  --block-soft N --block-hard N --inode-soft N --inode-hard N \
  --dry-run --destructive-yes
# Use --group GROUP instead of --user USER for a group quota.
```

Btrfs and ZFS subvolumes and snapshots:

```sh
servctl storage subvolume create TARGET --name NAME [--dry-run] [--yes]
servctl storage subvolume delete TARGET --name NAME [--dry-run] [--yes]
servctl storage snapshot create TARGET --source SOURCE --name NAME [--dry-run] [--yes]
servctl storage snapshot delete TARGET --source SOURCE --name NAME [--dry-run] [--yes]
```

Persistent mount configuration:

```sh
servctl storage fstab add DEVICE MOUNTPOINT [--dry-run] [--destructive-yes]
servctl storage fstab remove MOUNTPOINT [--dry-run] [--destructive-yes]
```

Physical disk operations are refused by policy; use disposable disks for partition or formatting tests.

### Packages

```sh
# Read-only inspection
servctl packages status
servctl packages repositories

# Package operations
servctl packages refresh [--dry-run] [--yes]
servctl packages install PACKAGE [--dry-run] [--destructive-yes]
servctl packages upgrade PACKAGE [--dry-run] [--destructive-yes]

# Servctl-managed repository sources
servctl packages repository add NAME URI SUITE [COMPONENTS]... --keyring PATH [--dry-run] [--destructive-yes]
servctl packages repository remove NAME [--dry-run] [--destructive-yes]
```

The repository keyring must be an existing root-owned keyring. Package operations use native dpkg/apt repair for recovery; servctl does not automatically roll back package state.

### Accounts

```sh
# Read-only inspection
servctl accounts users list [--name NAME]
servctl accounts groups list

# Users
servctl accounts users create NAME [--uid UID] [--gid GID] [--gecos TEXT] [--home PATH] [--shell PATH] [--dry-run] [--yes]
servctl accounts users modify NAME [--gecos TEXT] [--home PATH] [--shell PATH] [--dry-run] [--yes]
servctl accounts users delete NAME [--remove-home] [--dry-run] [--destructive-yes]

# Groups
servctl accounts groups create NAME [--gid GID] [--dry-run] [--yes]
servctl accounts groups delete NAME [--dry-run] [--destructive-yes]
```

Creating a user can also create its primary group. `--home` records a path; it does not create the directory.

### Operations and diagnostics

```sh
servctl operations list
servctl operations show OPERATION_ID
servctl operations reconcile OPERATION_ID [--json]
servctl operations recover OPERATION_ID [--dry-run]
servctl operations recover OPERATION_ID --yes
servctl operations recover OPERATION_ID --destructive-yes

servctl doctor
servctl describe OPERATION_ID
```

Operation records and recovery material are stored under `/var/lib/servctl/`; audit records are under `/var/log/servctl/`.

### API

The API is optional and is not enabled by default.

```sh
# Start the separate root-only executor (once, as root):
sudo servctl api executor

# Read-only Unix socket frontend
servctl api serve --socket /run/servctl/api.sock \
  --executor-socket /run/servctl-executor/executor.sock

# Authenticated loopback HTTP frontend
install -m 0600 /dev/null /etc/servctl/api.token
head -c 48 /dev/urandom | base64 > /etc/servctl/api.token
servctl api serve-http --listen 127.0.0.1:8089 \
  --token-file /etc/servctl/api.token \
  --executor-socket /run/servctl-executor/executor.sock

# Remote TLS frontend; requires [remote_tls] configuration.
# The executor's remote UID policy is read-only.
servctl --config /etc/servctl/servctl.toml api serve-https \
  --token-file /etc/servctl/api.token \
  --executor-socket /run/servctl-executor/executor.sock
```

Socket activation is managed with:

```sh
servctl api socket enable http
servctl api socket enable unix
servctl api socket status
servctl api socket disable http
servctl api socket disable unix
```

HTTP endpoints are `POST /v1/execute`, `GET /v1/operations`, `GET /v1/operations/{id}`, and the local mutation-capable `POST /v1/operations/{id}/cancel`. The API frontends are unprivileged; the root executor is started separately. See the [API deployment guide](api/deployment.md) and [OpenAPI specification](api/openapi.yaml) for authentication, IPC policy, transports, operation IDs, and schemas.

### Shell completions

```sh
servctl completions bash
servctl completions zsh
servctl completions fish
servctl completions elvish
servctl completions powershell
```

## Privileges and confirmation

Read-only inspection needs no root and never intentionally changes native state. Mutations require root or sudo and the matching capability. Review the plan before confirming it.

Destructive or irreversible operations include package installation or upgrade, formatting, partition deletion, firewall changes, quota changes, repository changes, and user or group deletion. These require `--destructive-yes` rather than `--yes`.

## Dry-run plans

Every mutation supports `--dry-run` to preview the plan without writing state:

```sh
servctl system hostname set new-host --dry-run
servctl accounts users create alice --dry-run
servctl storage quota set /home --user alice --block-soft 1000 --block-hard 2000 --inode-soft 1000 --inode-hard 2000 --dry-run
servctl network address set ens3 192.0.2.20/24 --dry-run
```

The plan includes the operation type, typed parameters, resource digests, preconditions, risk class, verification method, recovery policy, and confirmation requirements.

## Auditing and recovery

If an operation is interrupted or its outcome is uncertain:

1. Inspect with `servctl operations list` and `servctl operations show ID`.
2. Reconcile without replaying native writes with `servctl operations reconcile ID`.
3. Preview linked recovery with `servctl operations recover ID --dry-run`.
4. Perform recovery with the appropriate confirmation flag.

Recovery restores exact previous bytes verified by digest and does not overwrite external or ambiguous edits. Networkd operations can use the packaged recovery watchdog. Package operations use native dpkg/apt repair under operator confirmation.

## Interactive TUI

```sh
servctl --tui
```

The TUI provides an interactive operation browser, human-readable output where a renderer is available, and a plan → confirm → apply flow for supported operations. Press `/` in a detail view to filter its lines, Enter to apply the filter, and Esc to clear it.

The TUI also provides a read-only operations history viewer. It does not expose every CLI operation as a complete interactive workflow in the current release: some entries are CLI hints or fallback output, and destructive plans are not applied from the TUI. Use the CLI for those operations.

## Supported platforms and limitations

| Debian release | Architectures | Status |
| --- | --- | --- |
| Debian 13 (trixie) | amd64, arm64 | Supported |

- Networkd live apply is supported only on Debian 13 amd64 release builds.
- Package operations have no automatic rollback.
- Storage formatting is irreversible; recovery is operator-driven.
- Physical disk operations are refused by policy.
- The API is optional; remote TLS requires explicit configuration.
- The TUI is not a complete 1:1 replacement for every CLI operation in the current release.

## Further documentation

- [API deployment guide](api/deployment.md)
- [OpenAPI specification](api/openapi.yaml)
- [Release notes](release/)
