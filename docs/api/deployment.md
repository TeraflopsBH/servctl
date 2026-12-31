# servctl API deployment guide

The servctl API is optional and is never enabled by default. The CLI and TUI remain fully functional without it. This guide covers the three implemented transports: Unix socket, loopback HTTP, and opt-in remote TLS.

## Transports

| Transport | Command | Identity | Mutations |
| --- | --- | --- | --- |
| Unix socket | `servctl api serve --socket /run/servctl/api.sock` | SO_PEERCRED peer credentials | Refused; reads and journal status only |
| Loopback HTTP | `servctl api serve-http --listen 127.0.0.1:8089 --token-file /etc/servctl/api.token` | Bearer token from a root-only file | Allowed with explicit confirmation words |
| Remote TLS | `servctl --config /etc/servctl/servctl.toml api serve-https --token-file /etc/servctl/api.token` | mTLS client certificates or bearer token over TLS 1.3 | Reads only until executor separation and VM adversarial gates pass; mutations and cancellation are refused |

The Unix socket and loopback HTTP transports are local only. The HTTP transport refuses non-loopback listen addresses. The remote TLS listener is explicitly opt-in through `[remote_tls]` configuration.

## HTTP quick start

```sh
# 1. Create a root-only bearer token (at least 32 characters):
install -m 0600 /dev/null /etc/servctl/api.token
head -c 48 /dev/urandom | base64 > /etc/servctl/api.token

# 2. Start the server explicitly, or use a packaged socket/service unit:
servctl api serve-http --listen 127.0.0.1:8089 --token-file /etc/servctl/api.token

# 3. Call it:
curl -s http://127.0.0.1:8089/v1/operations \
  -H "Authorization: Bearer $(cat /etc/servctl/api.token)"
```

The OpenAPI description of every endpoint, schema, and error status is in [openapi.yaml](openapi.yaml).

## Socket activation

The package includes `servctl-api-http.socket` and `servctl-api-unix.socket` units in addition to the always-on service units. The HTTP server supports systemd socket activation through `LISTEN_FDS`.

```sh
# Enable and start an API socket
servctl api socket enable http    # loopback HTTP socket
servctl api socket enable unix    # /run/servctl/api.sock

# Inspect socket status
servctl api socket status

# Disable and stop a socket
servctl api socket disable http
servctl api socket disable unix
```

Create and protect the token file before enabling the HTTP socket or service. Socket activation does not change the authentication or mutation policy.

## Remote TLS transport

The remote TLS listener exposes the HTTP API over TLS 1.3 on a non-loopback address. It is disabled by default and requires explicit operator configuration:

```toml
[remote_tls]
enabled = true
bind_address = "192.168.1.10:8443"
certificate_path = "/etc/servctl/tls/server-cert.pem"
private_key_path = "/etc/servctl/tls/server-key.pem"
client_ca_path = "/etc/servctl/tls/ca-cert.pem"
# Optional override; wildcard addresses are refused by default:
# allow_wildcard_bind = true
# Optional explicit opt-in for remote journal list/show requests:
# allow_remote_journal_reads = true
```

Start the listener:

```sh
servctl --config /etc/servctl/servctl.toml api serve-https \
  --token-file /etc/servctl/api.token
```

### Configuration reference

| Key | Required | Description |
| --- | --- | --- |
| `enabled` | Yes | Explicit opt-in. Default: `false`. |
| `bind_address` | When enabled | Operator-supplied `IP:port`. Wildcard addresses are refused by default. |
| `certificate_path` | When enabled | PEM server certificate chain. |
| `private_key_path` | When enabled | PEM private key. |
| `client_ca_path` | No | PEM CA bundle for mTLS client certificate verification. When set, client certificates are required; when absent, bearer tokens are the fallback over validated TLS. |
| `allow_wildcard_bind` | No | Allow `0.0.0.0` or `[::]` bind. Default: `false`. |
| `allow_remote_journal_reads` | No | Explicitly allow remote `GET /v1/operations` and `GET /v1/operations/{id}`. Default: `false` (HTTP 403). |

### Authentication and remote scope

- **mTLS (preferred):** when `client_ca_path` is configured, clients must present a certificate signed by that CA.
- **Bearer token (fallback):** when `client_ca_path` is absent, the token from `--token-file` is used over validated TLS.
- TLS 1.3 is the minimum protocol version; TLS 1.2 handshakes are refused.
- Cross-origin requests from non-loopback origins are refused on the remote transport.
- Remote journal reads (`GET /v1/operations` and `GET /v1/operations/{id}`) are refused with HTTP 403 by default. Set `allow_remote_journal_reads = true` to opt in explicitly; authentication and origin/Host checks still apply.
- Remote mutations and `POST /v1/operations/{id}/cancel` are refused with `unsupported_backend` until the unprivileged-frontend/root-only-executor separation and disposable-VM adversarial gates are complete. Remote reads remain available under the journal policy above.
- Wrong tokens are refused with HTTP 401; bearer tokens are not written to logs.

## Mutation confirmation contract

Mutation requests include a `confirmation` field:

- `"yes"` for standard reversible or recoverable plans;
- `"destructive-yes"` for destructive or irreversible plans.

Missing or mismatched words are refused with `authorization_denied` before any native action. The executor builds the plan and issues the confirmation token itself; clients never send plans, digests, or tokens. Mutation responses carry `operation_id`, `outcome`, and `plan_digest`, so clients can reconnect and inspect durable status with `GET /v1/operations` and `GET /v1/operations/{id}` on transports where journal reads are allowed.

### Queued HTTP mutations and cancellation

On authenticated loopback HTTP transports, a valid mutation is persisted as a durable `planned` operation and returns HTTP `202 Accepted` with `data.status = "queued"`, its `operation_id`, and its `plan_digest`. The executor starts queued operations sequentially on its existing single thread. A queued operation can be cancelled before it starts with:

```sh
curl -s -X POST "http://127.0.0.1:8089/v1/operations/OPERATION_ID/cancel" \
  -H "Authorization: Bearer $(cat /etc/servctl/api.token)"
```

The same `operations.cancel` operation can be sent to `/v1/execute` with exactly one `operation_id` parameter. Cancellation is allowed only while the durable phase is `planned`; running, applying, verifying, recovery, and terminal operations are refused. A successful cancellation produces a `cancelled` outcome and prevents native apply. The queue holds at most eight pending mutations; additional submissions receive `lock_busy`.

The executor does not support true mid-native-command cancellation: while a synchronous backend command is running, status and cancellation requests wait for that command's bounded deadline. Queued-never-started records remain durable across a restart, but their in-memory queue entries are not automatically resumed; an operator must explicitly review and reconcile them before any later execution. Subvolume and snapshot deletion are currently refused by the asynchronous HTTP queue because their recovery streams must be staged at execution time; use the CLI for those operations until that staging path is redesigned.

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

Mutation operation IDs available to authenticated HTTP transports:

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

## Packaged units

The Debian package ships optional units without install sections; they are not started or enabled by maintainer scripts:

- `servctl-api-http.service` and `servctl-api-http.socket`
- `servctl-api-unix.service` and `servctl-api-unix.socket`

Start them only after an operator explicitly creates the token file and reviews this guide. The units use sandboxing such as `NoNewPrivileges`, `PrivateTmp`, `ProtectSystem=strict`, and `ProtectHome`, with the operation journal writable where required.

## Security and operational notes

- **Token handling:** the token file must be mode 0600, a regular file, owned by root or the serving user, and contain at least 32 characters. It is re-read and re-validated on every request, so tokens rotate without a restart.
- **Authentication logging:** authentication outcomes are logged as structured events without tokens or request bodies.
- **Rate and size limits:** per-client fixed-window rate limiting of 60 requests/minute is applied before authentication; request bodies are limited to 64 KiB and responses to 1 MiB. Bounded pending requests and execution timeouts provide additional protection.
- **Unix socket permissions:** the socket is owner-only by default inside an owner-only directory. An operator who deliberately wants group access must change permissions explicitly.
- **Journal access:** operation records can contain sensitive plan parameters. Protect tokens and sockets accordingly, and treat journal reads as full-operator access.
- **Sequential execution:** the executor handles one request at a time. Clients should use durable operation IDs and poll status rather than assuming concurrent execution.
- **Disconnects and restarts:** in-flight operations complete under the journal and recovery contracts; clients reconnect with durable operation IDs.
