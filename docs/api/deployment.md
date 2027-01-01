
The servctl API is optional and is never enabled by default. The CLI and TUI remain fully functional without it. The API has three client-facing transports — Unix socket, loopback HTTP, and opt-in remote TLS — backed by a separate root-only executor.

## Architecture and trust boundary

```text
local/remote client
        |
        v
unprivileged API frontend (HTTP, HTTPS, or Unix proxy)
        |
        | protected Unix IPC: /run/servctl-executor/executor.sock
        v
root-only servctl executor (Executor, mutation engines, operation journal)
```

The frontend never constructs an `Executor` or a mutation backend. The root executor reauthorizes every request and derives permission from the IPC peer UID; a frontend-supplied flag or JSON field cannot grant mutations. The executor IPC socket is root-owned, group `servctl-api`, mode `0660`. The frontend services receive that group as a supplementary group, while the executor maps the actual peer UID to its policy:

| Frontend identity | IPC permission |
| --- | --- |
| `servctl-api-local` | Local HTTP reads and confirmed mutations; journal reads allowed |
| `servctl-api-unix` | Unix proxy reads and journal reads; mutations and cancellation refused |
| `servctl-api-remote` | Remote TLS reads; mutations and cancellation refused; journal reads follow `allow_remote_journal_reads` |

UID 0 is reserved for read-only local administrator diagnostics; IPC never grants mutation authority to UID 0 (root uses the CLI for mutations). Unknown or duplicate frontend identities are refused at executor startup or connection time. The package installs `servctl.sysusers`, and `servctl-executor.service` requires `systemd-sysusers.service` so identities exist before startup. For a manual non-systemd invocation, run `systemd-sysusers /usr/lib/sysusers.d/servctl.conf` first. No maintainer script enables or starts an API service.

## Transports

| Transport | Command | Client identity | Mutation policy |
| --- | --- | --- | --- |
| Unix socket | `servctl api serve --socket /run/servctl/api.sock --executor-socket /run/servctl-executor/executor.sock` | SO_PEERCRED on the client socket, then the Unix frontend UID at IPC | Refused; reads and journal status only |
| Loopback HTTP | `servctl api serve-http --listen 127.0.0.1:8089 --token-file PATH --executor-socket /run/servctl-executor/executor.sock` | Bearer token from a mode-0600 file | Allowed with explicit confirmation words through the local frontend policy |
| Remote TLS | `servctl --config /etc/servctl/servctl.toml api serve-https --token-file PATH --executor-socket /run/servctl-executor/executor.sock` | mTLS client certificates or bearer token over TLS 1.3 | Reads only; mutations and cancellation are refused by the executor |

The Unix and loopback HTTP client listeners remain local only. The HTTP transport refuses non-loopback listen addresses. The remote TLS listener is explicitly opt-in through `[remote_tls]` configuration. The root executor is a separate optional service and is not enabled by the package.

## HTTP quick start

The packaged units use systemd credentials so an unprivileged frontend does not need direct access to a root-owned token file:

```sh
# Create identities if they do not already exist (the package installs this file):
sudo systemd-sysusers /usr/lib/sysusers.d/servctl.conf

# Create a root-only bearer token (at least 32 characters). The systemd
# LoadCredential directive gives the selected frontend a private copy:
sudo install -m 0600 /dev/null /etc/servctl/api.token
sudo sh -c 'head -c 48 /dev/urandom | base64 > /etc/servctl/api.token'

# Start the root executor explicitly, then start the desired frontend unit:
sudo systemctl start servctl-executor.service
sudo systemctl start servctl-api-http.service

# Call the loopback API:
curl -s http://127.0.0.1:8089/v1/operations \
  -H "Authorization: Bearer $(cat /etc/servctl/api.token)"
```

For a manual unprivileged invocation, make the token file owned by that frontend user with mode `0600`, add that user to the supplementary `servctl-api` group, start `servctl api executor` as root in another terminal, and pass `--executor-socket /run/servctl-executor/executor.sock` to the frontend command. Do not run the HTTP or HTTPS frontend as root.

The OpenAPI description of every endpoint, schema, and error status is in [openapi.yaml](openapi.yaml).

## Socket activation

The package includes `servctl-api-http.socket` and `servctl-api-unix.socket` units in addition to the always-on frontend services. Both client-facing servers support systemd socket activation through `LISTEN_FDS` (fd 3). The executor IPC socket is created by `servctl-executor.service`, not by a client socket unit.

```sh
# Enable and start an API client socket; its frontend requires the executor:
sudo systemctl enable --now servctl-api-http.socket
sudo systemctl enable --now servctl-api-unix.socket

# Inspect client socket status
systemctl status servctl-api-http.socket servctl-api-unix.socket --no-pager
```

Create and protect the token file before enabling the HTTP socket or service. Socket activation does not change authentication, IPC peer policy, or mutation policy. The Unix client socket is owned by `servctl-api-unix` with mode `0600` by default; an operator who deliberately wants broader access must review both the client socket and the executor IPC policy.

## Remote TLS transport

The remote TLS listener exposes the HTTP API over TLS 1.3 on a non-loopback address. It is disabled by default and requires explicit operator configuration:

```toml
[remote_tls]
enabled = true
bind_address = "192.168.1.10:8443"
certificate_path = "/etc/servctl/tls/server-cert.pem"
private_key_path = "/etc/servctl/tls/server-key.pem"
# Optional for manual mTLS; the packaged unit needs a CA credential drop-in:
# client_ca_path = "/etc/servctl/tls/ca-cert.pem"
# Optional override; wildcard addresses are refused by default:
# allow_wildcard_bind = true
# Optional explicit opt-in for remote journal list/show requests:
# allow_remote_journal_reads = true
```

Start the root executor and the remote frontend explicitly:

```sh
sudo systemctl start servctl-executor.service
sudo systemctl start servctl-api-https.service
```

A manual frontend invocation is equivalent to:

```sh
servctl --config /etc/servctl/servctl.toml api serve-https \
  --token-file /etc/servctl/api.token \
  --executor-socket /run/servctl-executor/executor.sock
```

The packaged HTTPS unit uses `LoadCredential` for the bearer token, server certificate, and private key, and passes their `/run/credentials/...` paths with `--tls-certificate` and `--tls-private-key`. This keeps root-only key material unreadable by the frontend user. For mTLS, also deliver the CA with a `LoadCredential=tls_client_ca:...` drop-in and add `--tls-client-ca /run/credentials/servctl-api-https.service/tls_client_ca` to the unit's `ExecStart`; do not leave a root-only `client_ca_path` unreadable by the unprivileged frontend.

### Configuration reference

| Key | Required | Description |
| --- | --- | --- |
| `enabled` | Yes | Explicit opt-in. Default: `false`. |
| `bind_address` | When enabled | Operator-supplied `IP:port`. Wildcard addresses are refused by default. |
| `certificate_path` | When enabled | PEM server certificate chain. |
| `private_key_path` | When enabled | PEM private key. |
| `client_ca_path` | No | PEM CA bundle for mTLS client certificate verification. When set, client certificates are required; when absent, bearer tokens are the fallback over validated TLS. |
| `allow_wildcard_bind` | No | Allow `0.0.0.0` or `[::]` bind. Default: `false`. |
| `allow_remote_journal_reads` | No | Explicitly allow remote `GET /v1/operations` and `GET /v1/operations/{id}`. Default: `false` (HTTP 403 at the frontend and an executor-side refusal for direct IPC requests). |

### Authentication and remote scope

- **mTLS (preferred):** when `client_ca_path` is configured, clients must present a certificate signed by that CA.
- **Bearer token (fallback):** when `client_ca_path` is absent, the token from `--token-file` is used over validated TLS.
- TLS 1.3 is the minimum protocol version; TLS 1.2 handshakes are refused.
- Cross-origin requests from non-loopback origins are refused on the remote transport.
- Remote journal reads (`GET /v1/operations` and `GET /v1/operations/{id}`) are refused with HTTP 403 by default. Set `allow_remote_journal_reads = true` to opt in explicitly; authentication and origin/Host checks still apply. The root executor independently applies the same journal policy to direct IPC requests.
- Remote mutations and `POST /v1/operations/{id}/cancel` are refused with `unsupported_backend` by the executor's `servctl-api-remote` UID policy. This remains true until the separate privilege and disposable-VM adversarial gates approve remote mutation enablement.
- Wrong tokens are refused with HTTP 401; bearer tokens are not written to logs.

## Mutation confirmation contract

Mutation requests include a `confirmation` field:

- `"yes"` for standard reversible or recoverable plans;
- `"destructive-yes"` for destructive or irreversible plans.

Missing or mismatched words are refused with `authorization_denied` before any native action. The root executor builds the plan and issues the confirmation token itself; clients never send plans, digests, or tokens. Mutation responses carry `operation_id`, `outcome`, and `plan_digest`, so clients can reconnect and inspect durable status with `GET /v1/operations` and `GET /v1/operations/{id}` on transports where journal reads are allowed.

### Queued loopback HTTP mutations and cancellation

On authenticated loopback HTTP transports, a valid mutation is persisted as a durable `planned` operation and returns HTTP `202 Accepted` with `data.status = "queued"`, its `operation_id`, and its `plan_digest`. The root executor starts queued operations sequentially on its existing single thread, with a 100 ms dequeue grace window for pending control connections. A queued operation can be cancelled before it starts with:

```sh
curl -s -X POST "http://127.0.0.1:8089/v1/operations/OPERATION_ID/cancel" \
  -H "Authorization: Bearer $(cat /etc/servctl/api.token)"
```

The same `operations.cancel` operation can be sent to `/v1/execute` with exactly one `operation_id` parameter. Cancellation is allowed only while the durable phase is `planned`; running, applying, verifying, recovery, and terminal operations are refused. A successful cancellation produces a `cancelled` outcome and prevents native apply. The queue holds at most eight pending mutations; additional submissions receive `lock_busy`.

The executor does not support true mid-native-command cancellation: while a synchronous backend command is running, status and cancellation requests wait for that command's bounded deadline. The IPC client wait covers the bounded busy window (six thousand seconds for one applying operation plus eight queued operations); if a response is late or lost, the API returns `outcome_unknown` with `retryable = false` and `recovery_required = true`. Inspect the durable operation journal before retrying any mutation. Queued-never-started records remain durable across an executor restart, but their in-memory queue entries are not automatically resumed; an operator must explicitly review them and cancel them with `operations.cancel` or use a future explicit resume workflow rather than assuming they will run. Subvolume and snapshot deletion are currently refused by the asynchronous HTTP queue because their recovery streams must be staged at execution time; use the CLI for those operations until that staging path is redesigned.

Destructive plans include package installation or upgrade, formatting, partition changes, quota changes, fstab changes, firewall changes, repository changes, and user or group deletion where those operations are exposed by the selected transport.

## Advertised operation set

Read operation IDs available to the API executor:

- `system.info`
- `packages.status`, `packages.repositories`
- `system.services`
- `accounts.directory`
- `network.interfaces`, `network.routes`, `network.dns`
- `storage.block_devices`, `storage.mounts`, `storage.swaps`, `storage.quotas`, `storage.subvolumes`
- Journal operations: `operations.list`, `operations.show` on transports that permit them
- Cancellation: `operations.cancel` on mutation-capable local HTTP transports

Mutation operation IDs available to authenticated local HTTP transports:

- `system.hostname.set`
- `system.services.start`, `stop`, `restart`, `enable`, `disable`
- `packages.refresh`, `packages.install`, `packages.upgrade`
- `packages.repository.add`, `packages.repository.remove`
- `storage.mount.set`, `storage.unmount.set`, `storage.format.set`
- `storage.partition.create`, `storage.partition.delete`
- `storage.quota.set`
- `storage.subvolume.create`, `storage.subvolume.delete`
- `storage.snapshot.create`, `storage.snapshot.delete`
- `storage.fstab.add`, `storage.fstab.remove`

Account and network mutations are not exposed through this API. There is no arbitrary command execution or shell-out through the API.

## Packaged units and identities

The Debian package ships optional units. Frontend services and the executor have no install sections; client socket units have explicit operator install sections, but no maintainer script enables or starts any of them:

- `servctl-executor.service` — root-only executor and protected IPC socket
- `servctl-api-http.service` and `servctl-api-http.socket` — unprivileged local HTTP frontend
- `servctl-api-unix.service` and `servctl-api-unix.socket` — unprivileged Unix frontend proxy
- `servctl-api-https.service` — unprivileged remote TLS frontend
- `servctl.sysusers` — local, Unix, remote frontend identities and the common `servctl-api` group

Start them only after an operator explicitly creates the token file, installs or runs the sysusers identities, and reviews this guide. The units use sandboxing such as `NoNewPrivileges`, `PrivateTmp`, `ProtectSystem=strict`, and `ProtectHome`; only the root executor receives write access to the operation journal, audit log, lock directory, and executor runtime directory.

## Security and operational notes

- **Token handling:** the token file must be mode 0600, a regular file, owned by root or the serving user, and contain at least 32 characters. It is re-read and re-validated on every request, so tokens rotate without a frontend restart. Packaged units use `LoadCredential` rather than exposing a root-only file directly to an unprivileged process.
- **Authentication logging:** authentication outcomes are logged as structured events without tokens or request bodies.
- **Rate and size limits:** per-client fixed-window rate limiting of 60 requests/minute is applied before authentication; request bodies are limited to 64 KiB and responses to 1 MiB. Bounded pending requests and execution timeouts provide additional protection. The executor accepts bounded IPC batches, applies the same frame limits, and uses an absolute 30-second deadline for each peer connection; the client wait covers the bounded executor busy window.
- **Unix socket permissions:** the client socket is owner-only by default inside an owner-only directory. The separate executor IPC socket is root-owned, group `servctl-api`, mode `0660`; frontend UIDs are checked again by the executor.
- **Journal access:** operation records can contain sensitive plan parameters. Protect tokens and sockets accordingly, and treat journal reads as full-operator access. Remote journal policy is enforced by both the frontend and the root executor. Journal actor attribution identifies the authenticated frontend identity (`api-operator` for local mutation-capable HTTP or the read-only frontend UID); the original HTTP client identity is not available to the executor and requires a future schema for per-client attribution.
- **Sequential execution:** the root executor handles one request and one native mutation at a time. Clients should use durable operation IDs and poll status rather than assuming concurrent execution.
- **Disconnects and restarts:** a frontend restart does not terminate the root executor or its durable operation journal. In-flight native operations complete under the journal and recovery contracts; queued-never-started records require the explicit reconciliation runbook described above.
