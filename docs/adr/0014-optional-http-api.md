# ADR-0014: Optional HTTP API transport (M6)

- Status: **Approved with limits for implementation; remote mutation remains gated on independent security review and adversarial tests**
- Date: 2026-12-29
- Review: M6 (plan section 10); implements ADR-0003 (local privileges) and ADR-0009 (test isolation)
- Owner approval: **approved 2026-12-29 for implementation** — the Unix socket and authenticated loopback HTTP transports may be implemented; any remote/TLS listener or remote mutation still requires the independent security review and adversarial integration tests required by the M6 gate

## Context

The plan defers an optional HTTP API (M6) until the local engine, operation
journal, and recovery contracts are proven. M6 must add remote management
without weakening the existing local privilege model: no root network
listener by default, no unrestricted privileged proxy, and local installation
remains independent of the API.

The threat model for this transport is recorded separately in
[the M6 API threat model](../security/m6-api-threat-model.md).

## Decision (proposed)

### Transport progression

1. **Local Unix socket first** where appropriate, using peer credentials and
   restrictive socket permissions for principal identification.
2. **Authenticated loopback HTTP** as the initial network transport.
3. **Explicit remote TLS opt-in** only; remote mutation additionally requires
   the independent security review and adversarial integration tests required
   by the M6 gate.

### Trust boundaries

- The API frontend is unprivileged; the trusted executor is the servctl
  engine with the privileges required for each operation.
- Every request is re-authorized executor-side. Clients submit operation
  types and parameters; plans and their digests are constructed and bound by
  the engine, never accepted from the client as trusted input.
- Principal, authentication, and role/capability mapping follow the M6 threat
  model: Unix peer credentials for the socket, authenticated tokens for HTTP,
  and per-operation capability checks.

### Engine contract

- Axum-based transport with versioned request/response schemas and strict
  validation.
- Durable operation IDs and status so clients can reconnect after disconnects
  or restarts; cancellation and concurrency behavior documented and tested
  against the existing operation-lock and recovery contracts.
- No secrets in logs, journal, or audit records; rate limits, request size
  limits, and concurrency bounds enforced at the transport.

### Packaging

Optional service/socket units are packaged but **not enabled by default**.
OpenAPI documentation and secure deployment guidance are produced before any
remote use. Enabling a listener remains a separate explicit operator action.

## Considered alternatives

- **Root HTTP listener on all interfaces.** Rejected: violates the no-root-
  network-listener gate and expands the privileged attack surface.
- **Trusting client-supplied plans or authorization tokens as proof.**
  Rejected: the executor must re-authorize every operation; forged-plan and
  authorization-bypass tests are mandatory.
- **Deferring the API until after M7/M8.** Accepted as the current plan
  order; this ADR records the design so the deferral is an explicit decision,
  not an oversight.

## Consequences

No API code, listener, or unit is implemented or enabled by this ADR. M6
implementation may start only after owner approval, and remote mutation
additionally requires independent security review and the adversarial
integration test matrix from the threat model. The CLI and local installation
remain fully functional without the API.

## Verification

Owner review of this ADR and the threat model; then the adversarial
integration tests (authorization bypass, forged plans, stale requests,
cross-user access, malformed inputs, rate limits, secrets, disconnects,
restart recovery) and disposable-VM evidence per ADR-0009 before any support
claim.

## Owner approval

**Approved by the owner on 2026-12-29 for implementation with limits.** The
transport progression (Unix socket first, authenticated loopback HTTP,
explicit remote TLS opt-in) is accepted. The M6 gate is unchanged: remote
mutation additionally requires independent security review and the adversarial
integration test matrix from the threat model, and no root network listener
or unrestricted privileged proxy is permitted. Local installation remains
independent of the API.

## Implementation evidence (2026-12-29)

M6 increment 1 (local Unix-socket transport) is implemented at `a2c6c1c` in
the new `servctl-api` crate: `SO_PEERCRED` peer credentials establish the
principal, every request is re-authorized executor-side with read
capabilities only, strict versioned schemas reject unknown fields (forged
plans/digests never decode), frames are bounded (64 KiB request / 1 MiB
response) with sequential handling and socket timeouts, and the socket is a
local file with restrictive 0660 permissions — no network listener exists.
Every mutation operation is refused for every peer in this increment; the
advertised set is the read-only operations plus journal `list`/`show`.
Disposable VM run `453157f9-b2a8-4ac7-8978-66e4de269f0a` passed the socket
matrix including cross-user connect refusal and read-only unprivileged
peers. `make check` passed **280 Rust tests**, **37 Python VM tests**, and
**12 packaging tests**.

M6 increment 2 (authenticated loopback HTTP) is implemented at `f1ab2ec`:
Axum on loopback addresses only (non-loopback refused, T9), bearer tokens
from root-only token files (mode 0600, ≥32 characters, constant-time
comparison, T7), a single-threaded tokio runtime where HTTP tasks and the
sequential executor share one thread through a channel, a global
fixed-window rate limit (429), a pending-request bound (503), and a 64 KiB
body limit (413). Endpoints: `POST /v1/execute`, `GET /v1/operations`,
`GET /v1/operations/{id}`. Disposable VM run
`fecd0f0b-b60d-497d-a78b-8c18a473abe0` passed on the first attempt with real
HTTP requests (401 token failures, authenticated reads, mutation and
forged-plan refusal, 413, 429 burst, liveness). `make check` passed **287
Rust tests**, **37 Python VM tests**, and **12 packaging tests**.
Authenticated mutation exposure and any remote/TLS transport remain gated on
the full adversarial matrix and independent security review.

M6 increment 3 (authenticated API mutations) is implemented at `36fd822`:
the loopback HTTP transport executes an advertised mutation set with strict
per-operation parameters (`system.hostname.set`, `system.services
start|stop|restart|enable|disable`, `packages refresh|install|upgrade`,
`storage.mount.set`). Clients supply only the operation, parameters, and an
explicit confirmation word (`yes` for standard plans, `destructive-yes` for
destructive plans); plans and confirmation tokens are always constructed and
bound executor-side for the token-authenticated operator principal (T1/T2).
The Unix-socket transport keeps every mutation refused (T10). Mutation
responses carry durable operation IDs, outcomes, and plan digests; identical
replays reconcile as `no_change` under new operation IDs (T3). Disposable VM
run `67044aad-c721-4c95-a277-538a69cb253f` passed on the first attempt:
confirmation refusals with no records, destructive install succeeded, replay
no_change, service start/stop, socket refusal, hostname round-trip, and
journal/intent survival across a server restart (T8). `make check` passed
**287 Rust tests**, **37 Python VM tests**, and **12 packaging tests**.
Remote/TLS mutation remains gated on independent security review.

M6 finish (2026-12-29): `docs/api/openapi.yaml` and `docs/api/deployment.md`
document both transports, every endpoint/schema/error, the mutation
confirmation contract, and secure deployment. The Debian package ships
optional `servctl-api-http.service` and `servctl-api-unix.service` without
install sections and with no maintainer scripts — packaged but never enabled
by default — with packaging contract tests asserting that property. Deepened
adversarial VM run `0af3a9cc-1f6d-494d-b528-6f9ef93a9522` passed first
attempt: replay after external drift yields a fresh durable operation (T3),
disconnect during an in-flight mutation completes with a durable `succeeded`
record (T8), and no bearer token appears in server output (T7). Remote/TLS
transports and remote mutation remain gated on independent security review.
