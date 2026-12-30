# servctl API deployment guide (M6, ADR-0014)

The servctl API is **optional** and is never enabled by default. Local
installation and the CLI remain fully functional without it. This guide
covers the two implemented transports; remote/TLS transports and remote
mutation are **not implemented** and remain gated on independent security
review.

## Transports

| Transport | Command | Identity | Mutations |
| --- | --- | --- | --- |
| Unix socket | `servctl api serve --socket /run/servctl/api.sock` | SO_PEERCRED peer credentials | Never (read-only + journal) |
| Loopback HTTP | `servctl api serve-http --listen 127.0.0.1:8089 --token-file /etc/servctl/api.token` | Bearer token from a root-only file | Advertised set with explicit confirmation |

Both transports are local only. The HTTP transport refuses every non-loopback
listen address; no root network listener is created.

## HTTP quick start

```sh
# 1. Create a root-only bearer token (at least 32 characters):
install -m 0600 /dev/null /etc/servctl/api.token
head -c 48 /dev/urandom | base64 > /etc/servctl/api.token

# 2. Start the server explicitly (or start the packaged unit manually):
servctl api serve-http --listen 127.0.0.1:8089 --token-file /etc/servctl/api.token
# or: systemctl start servctl-api-http.service

# 3. Call it:
curl -s http://127.0.0.1:8089/v1/operations \
  -H "Authorization: Bearer $(cat /etc/servctl/api.token)"
```

The OpenAPI description of every endpoint, schema, and error status is in
[openapi.yaml](openapi.yaml).

## Mutation confirmation contract

Mutation requests include a `confirmation` field:

- `"yes"` — standard (reversible/recoverable) plans;
- `"destructive-yes"` — destructive plans (package install/upgrade, storage
  mount).

Missing or mismatched words are refused with `authorization_denied` before
any native action. The executor always builds the plan and issues the
confirmation token itself; clients never send plans, digests, or tokens.
Mutation responses carry `operation_id`, `outcome`, and `plan_digest`, so
clients can reconnect and inspect durable status with `GET /v1/operations`
and `GET /v1/operations/{id}`. Identical replays are truthfully reconciled as
`no_change` under new operation IDs.

## Advertised operation set

- Reads: `system.info`, `packages.status`, `system.services`,
  `accounts.directory`, `network.interfaces`, `network.routes`,
  `network.dns`, `storage.block_devices`, `storage.mounts`, `storage.swaps`.
- Journal: `operations.list`, `operations.show`.
- Mutations (HTTP only): `system.hostname.set`, `system.services.start|stop|
  restart|enable|disable`, `packages.refresh|install|upgrade`,
  `packages.repository.add|remove`, `storage.mount.set`,
  `storage.unmount.set`, `storage.fstab.add|remove`, and
  `storage.format.set` (M4-S4, ADR-0016: irreversible — formatting never
  rolls back automatically; recovery is operator-driven through a new linked
  operation).

Everything else is refused with `unsupported_backend`. There is no arbitrary
command execution or shell-out through the API (T10).

## Packaged units (not enabled by default)

The Debian package ships two optional units **without install sections** and
no maintainer scripts that could start or enable them:

- `servctl-api-http.service` — loopback HTTP on `127.0.0.1:8089` with token
  file `/etc/servctl/api.token`;
- `servctl-api-unix.service` — Unix socket at `/run/servctl/api.sock`.

Both run with `NoNewPrivileges`, `PrivateTmp`, `ProtectSystem=strict`,
`ProtectHome`, and `ReadWritePaths=/var/lib/servctl` so the operation journal
stays writable. Start them only after an operator explicitly creates the
token file and reviews this guide:

```sh
systemctl start servctl-api-http.service   # or servctl-api-unix.service
```

## Security and operational notes

- **Token handling:** the token file must be mode 0600, a regular file (not a
  symlink), owned by root or the serving user, and hold at least 32
  characters. The file is re-read and re-validated on every request, so
  tokens rotate without a restart; rotation is logged as an auth event.
  Tokens are zeroized after use and never appear in logs, journals, or audit
  records.
- **Authentication logging:** every authentication outcome is logged as a
  structured event (`event=auth result=... reason=... peer=...`) with the
  peer address and never the token or request body.
- **Rate and size limits:** per-client fixed-window rate limiting of 60
  requests/minute applied before authentication (429), 64 KiB request bodies
  (413), a 1 MiB response cap, and a bounded number of pending requests
  (503). An execution wait timeout (504) bounds client waits as defense in
  depth; native backend commands are independently deadline-bounded
  (30-600 s), which is the primary execution bound on the single-threaded
  executor.
- **Unix socket permissions:** the socket is owner-only (0600) inside an
  owner-only directory (0750) by default. An operator who deliberately wants
  group access must chmod the socket explicitly.
- **Journal access policy:** `operations.list` and `operations.show` return
  full operation records including plan parameters to any authenticated
  peer. On the HTTP transport that peer is the single `api-operator`
  identity; on the owner-only socket it is the socket owner (typically
  root). Plan parameters can include sensitive values (for example
  repository URIs); protect the token file and socket accordingly, and
  treat journal reads as full-operator access. Repository URIs with
  embedded credentials are proactively refused in operation records.
- **Sequential execution:** the executor handles one request at a time on a
  single thread. A long-running mutation temporarily serializes other API
  requests; clients should use durable operation IDs and poll status rather
  than assuming concurrent execution.
- **Disconnects and restarts:** in-flight operations complete under the
  existing journal/recovery contracts; clients reconnect with durable
  operation IDs. Operation records and intents survive server restarts.
- **Remote access:** do not expose these listeners beyond loopback. Remote
  TLS and remote mutation require the separate M6 gate: independent security
  review plus the full adversarial integration matrix.
