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
  `storage.mount.set`.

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

- **Token handling:** the token file must be mode 0600 (group/other access is
  refused at startup) and hold at least 32 characters. Tokens never appear in
  logs, journals, or audit records.
- **Rate and size limits:** 60 requests/minute (429), 64 KiB request bodies
  (413), and a bounded number of pending requests (503).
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
