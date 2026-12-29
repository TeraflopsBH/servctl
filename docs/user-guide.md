# servctl user guide

servctl is a Debian-native server administration tool. All operations go
through one durable operation engine with typed plans, authorization,
journaling, verification, and recovery. This guide covers installation,
privileges, dry-runs, auditing, recovery, and uninstall.

## Installation

### Thin installer (Debian family)

```sh
# Show what would be done on this system without changing anything
sh packaging/install.sh

# Install from a local package file (root required)
sudo sh packaging/install.sh --install-local /path/to/servctl_0.1.0_amd64.deb

# Install from a signed APT repository (root required)
sudo sh packaging/install.sh --install-repo REPOSITORY_URL KEY_URL
```

The installer prints existing-system APT instructions in instruction mode,
refuses unsupported platforms before writing, and is idempotent: unchanged
key and source files are not rewritten. A repository with the wrong signing
key is rejected.

### Development build

```sh
cargo build --release --locked
# binary: target/release/servctl, TUI: target/release/servctl-tui
```

The TUI (`servctl-tui`) lists read operations and provides plan → confirm →
apply for hostname, service, and account mutations (create user/group and
modify gecos/home/shell through a username → field → value form): select the
operation, enter the values, review the typed plan, then press Enter to apply
or Esc to cancel. Applies require root/sudo and use the same digest-bound
confirmation as the CLI.

A debhelper development package workflow is available through `make package`
(unsigned artifacts under `target/packaging/artifacts/`).

Configuration is read from `/etc/servctl/servctl.toml` when present; missing
files use safe defaults without writes. Use `--config PATH` to select another
read-only file.

## Privileges

- **Read-only commands** (system info, packages, services, accounts, network,
  storage, doctor, operations list/show) need no root. They never change
  native state.
- **Mutations** (hostname set, account create/modify, service
  start/stop/restart/enable/disable, package refresh, operations reconcile/recover) require root
  or sudo and the matching capability. On
  non-interactive stdin, mutations additionally require `--yes` after
  reviewing the plan; otherwise they are refused with
  `authorization_denied` (exit 3).
- Destructive operations use a separate typed confirmation policy; see
  ADR-0011 for the storage protected-target policy (proposed).

## Dry-run plans

Every mutation supports `--dry-run`: it prints the full schema-1 plan
(operation type, typed parameters, per-resource before/after digests,
preconditions, risk, verification, and recovery policy) **without writing
state or acquiring the mutation lock**:

```sh
servctl system hostname set new-host --dry-run --json
servctl accounts users create alice --dry-run
servctl system services restart demo.service --dry-run
servctl packages refresh --dry-run
servctl packages install some-package --dry-run
```

Review the plan, then apply with `--yes`. Package install and upgrade are
destructive operations: they have no automatic rollback and require the
explicit `--destructive-yes` flag (or an interactive destructive confirmation)
instead of `--yes`:

```sh
servctl packages install some-package --destructive-yes
servctl packages upgrade some-package --destructive-yes
```

If such an operation ends `recovery_required`, inspect native state read-only,
then use `servctl operations recover OPERATION_ID --destructive-yes` for native
dpkg/apt repair. Recovery never restores or fabricates a previous package
state.

Repository source inspection and configuration (M3-04) list the configured
APT sources and manage servctl-owned source files below
`/etc/apt/sources.list.d/`:

```sh
servctl packages repositories
servctl packages repository add myrepo https://example.com/debian stable main contrib \
    --keyring /etc/apt/keyrings/myrepo.gpg --dry-run
servctl packages repository add myrepo https://example.com/debian stable main contrib \
    --keyring /etc/apt/keyrings/myrepo.gpg --destructive-yes
servctl packages repository remove myrepo --destructive-yes
```

servctl only manages files it created (`servctl-NAME.list` with a marker
line) and never overwrites hand-written configuration. New entries always
reference an existing root-owned keyring through `signed-by=`; servctl never
fetches keys and never writes `trusted=yes`. Recovery restores the exact
previous file bytes (or the previous absence for an added file).

Storage mount mutations (M4-S2, ADR-0011) follow the same destructive
confirmation model and additionally refuse protected targets (root, boot/EFI,
active swap, devices with holders, unbound identities). Apply is
default-closed to disposable test environments and refuses on normal builds:

```sh
servctl storage mount /dev/vdb1 /mnt/data --dry-run
servctl storage mount /dev/vdb1 /mnt/data --destructive-yes
servctl storage unmount /mnt/data --dry-run
servctl storage unmount /mnt/data --destructive-yes
```

Every plan binds the device path, filesystem UUID, size, and mount table
entry and revalidates them immediately before mounting; drift is refused with
`stale_plan`. Recovery restores the previous mount state by inverse unmount
(mount) or remount (unmount).

Persistent mount configuration (M4-S2) edits `/etc/fstab` atomically under
the same protected-target policy and destructive confirmation:

```sh
servctl storage fstab add /dev/vdb1 /mnt/data --dry-run
servctl storage fstab add /dev/vdb1 /mnt/data --destructive-yes
servctl storage fstab remove /mnt/data --destructive-yes
```

The add plan requires a source device with a stable filesystem UUID and
refuses protected targets, active swap sources, and targets that already
have an entry. Recovery restores the exact previous fstab bytes from
digest-verified recovery material.

### Local API socket (M6, optional)

An optional local Unix-socket API is available with ADR-0014 limits:

```sh
servctl api serve --socket /run/servctl/api.sock
```

The socket is a local file only (no network listener). Clients exchange
length-prefixed JSON requests; principal identity comes from Unix peer
credentials and every request is re-authorized by the engine. This increment
exposes read-only operations and operation-journal status only — every
mutation is refused. Authenticated loopback HTTP and remote transports are
not yet implemented.

### Loopback HTTP API (M6, optional)

Authenticated loopback HTTP is available with ADR-0014 limits:

```sh
# Create a root-only bearer token (at least 32 characters):
head -c 48 /dev/urandom | base64 > /run/servctl/api.token
chmod 600 /run/servctl/api.token
servctl api serve-http --listen 127.0.0.1:8089 --token-file /run/servctl/api.token
```

Only loopback listen addresses are accepted. Clients send
`Authorization: Bearer <token>` with JSON requests to `POST /v1/execute`,
`GET /v1/operations`, and `GET /v1/operations/{id}`. Rate limiting (60
requests/minute), a 64 KiB body limit, and strict schemas apply.

The HTTP transport also executes the advertised mutation set (hostname set,
service start/stop/restart/enable/disable, package refresh/install/upgrade,
and storage mount). Every mutation request must include an explicit
confirmation word: `"yes"` for standard plans or `"destructive-yes"` for
destructive plans. The engine builds and binds the plan and confirmation
token itself — clients never send plans, digests, or tokens. Mutation
responses include durable operation IDs and outcomes; re-running an
identical request is a truthful `no_change`, and operation status survives
server restarts. The Unix-socket transport remains read-only.
Remote/TLS transports are not implemented and remain gated. See
[the API deployment guide](../api/deployment.md) and
[OpenAPI description](../api/openapi.yaml) for endpoints, schemas, token
handling, and the optional systemd units (packaged but never enabled by
default).

### Recovery-gated networkd plans

Networkd address, route, and DNS operations support dry-run plans for persistent,
servctl-owned snippets and include the M4-N4 recovery backend. Normal builds and
packages do not enable live network apply:

```sh
servctl network mutate address ens3 192.0.2.20/24 --dry-run --json
servctl network mutate route ens3 default 192.0.2.2 --dry-run
servctl network mutate dns ens3 192.0.2.54 --dry-run
```

The target must be an existing strict `/etc/systemd/network/50-servctl-INTERFACE.network`
snippet with exact interface ownership and active networkd binding. Wildcard,
generated, conflicting, or unknown ownership is refused. Non-dry-run network
mutation commands are refused in normal builds. A separate test-only build passed
the M4-N5 disposable-VM matrices at `ac2b823`; this does not authorize live apply
or a support claim. See [the networkd adapter contract](architecture/networkd-adapter.md).

## Service mutations (M3-03)

`servctl system services start|stop|restart|enable|disable UNIT --yes` changes
systemd service state with ADR-0013 recover-by-inverse: immediately before the
first native mutation, servctl journals the unit's previous active/enabled
state as operation evidence, and recovery converges the unit back to that
state with inverse `systemctl` operations. Stop and restart plans carry
downtime guidance. Masked units, transient active states, non-`.service`
units, and servctl's own units are refused. If an operation ends
`recovery_required`, use the standard linked recovery workflow below; the
original history is preserved.

## Auditing and history

- `servctl operations list --json` — durable operation records, no changes.
- `servctl operations show ID` — one record and its immutable intent; plain
  output includes next-step guidance for unresolved operations.
- `servctl doctor --json` — read-only health checks, including a warning when
  unresolved operation records exist.
- The audit log is written to `/var/log/servctl/audit.log`; operation state,
  intents, and recovery material live under `/var/lib/servctl/`.

All JSON output follows the envelope and exit-code contract in
[cli-contract.md](../architecture/cli-contract.md).

## Recovery

If an operation is interrupted or its outcome is uncertain:

1. Inspect read-only: `servctl operations list`, `servctl operations show ID`.
2. Reconcile without replaying native writes:
   `servctl operations reconcile ID --json`.
3. If recovery is still required, preview the linked recovery plan:
   `servctl operations recover ID --dry-run`.
4. Perform linked recovery: `servctl operations recover ID --yes`.

Recovery restores exact previous bytes verified by digest and never
overwrites external or ambiguous edits; such states are refused with
`recovery_failed` and preserved for operator review. For service mutations
(ADR-0013), recovery instead converges the unit back to its journaled previous
active/enabled state with inverse `systemctl` operations. Linked recovery uses a new
operation ID and does not rewrite the original history. For networkd operations,
the packaged timer invokes `network recovery-run ID`; `network recovery-disarm ID`
is available only after a clean terminal readback and is an idempotent no-op when
the watchdog is already absent. The full operator procedure is in
[operation-contract.md](../architecture/operation-contract.md).

## Uninstall

```sh
sudo apt remove servctl        # keep configuration and logs
sudo apt purge servctl         # also remove servctl configuration
```

Removal does not stop or modify native system services. servctl has no
mandatory background service: after removal, the system runs exactly as
before. Package removal and purge do **not** delete operation history, audit
records, or recovery material under `/var/lib/servctl` and `/var/log/servctl`.
This preserves unresolved recovery evidence as required by the state contract.
Purge removes the package payload and configuration conffile only. Manual state
cleanup requires a separate operator review; never delete unresolved recovery
material as part of package removal or purge. The package starts no mandatory
background service and supplies no maintainer script. It includes inactive
systemd recovery template units for the M4-N4 design; installation does not
enable them.

## Known limitations

- Hostname and local account create/modify mutations are implemented. Service,
  package, and storage mutations are not implemented or advertised. Networkd
  address/route/DNS operations provide dry-run plans and the M4-N4 recovery
  backend. The M4-N5 disposable-VM matrices passed at `ac2b823`, but normal
  builds still refuse live network apply until the owner separately authorizes it.
- ADR-0010 is approved only for M4-N3 planning/implementation and the selected
  persistent M4-N4 recovery design; no production network apply is authorized.
  ADR-0011 remains a proposal pending owner review.
- VM evidence covers the declared Debian 13.8 QEMU configuration and guarded
  test-only apply build; it is development evidence, not a universal support claim.
