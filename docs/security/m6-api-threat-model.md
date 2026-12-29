# M6 optional HTTP API — threat model

- Status: **Proposed — pending owner review and independent security review**
- Date: 2026-12-29
- Scope: M6 optional HTTP API (plan section 10); implements ADR-0003 (local privileges) and ADR-0009 (test isolation)
- Companion decision: [ADR-0014](../adr/0014-optional-http-api.md)

## Scope and non-goals

M6 adds an **optional** remote-management transport in front of the existing
CLI/core engine. It is not enabled by default, does not change local
installation independence, and must not become a root network listener or an
unrestricted privileged proxy. The trusted executor remains the servctl
engine running with the privileges required for the requested operation; the
API frontend is unprivileged wherever possible.

## Assets

- Root-level mutation capability (hostname, accounts, networkd, and any
  future service/package/storage operations).
- The durable operation journal, audit records, plans, and recovery material
  under `/var/lib/servctl`.
- Authentication material (tokens, keys) and any operator-supplied secrets.

## Threat actors

- Local unprivileged users able to reach a Unix socket or loopback port.
- Remote network attackers when remote TLS is explicitly enabled.
- Malicious or compromised API clients with valid-looking requests.
- Accidental operators sending stale, duplicated, or malformed requests.

## Threats and controls

| # | Threat | Control (required before implementation) |
| --- | --- | --- |
| T1 | Authorization bypass through the API | The engine re-authorizes every operation server-side; client-supplied plans, digests, or authorization assertions are untrusted and never trusted as proof of approval. |
| T2 | Forged or tampered plans | Plans are constructed and digest-bound executor-side; clients reference operation types and parameters, not arbitrary plan JSON. |
| T3 | Stale requests and replay | Operation IDs are durable and unique; replayed or stale requests are refused or reconciled, never re-executed blindly. |
| T4 | Cross-user or cross-principal access | Principal identity is established from Unix peer credentials (socket) or authenticated tokens (HTTP); role/capability mapping is enforced per operation. |
| T5 | Malformed or hostile inputs | Versioned schemas with strict validation; malformed inputs rejected before any native action. |
| T6 | Resource exhaustion | Rate limits, request size limits, and concurrency bounds; lock contention follows the existing operation-lock contract. |
| T7 | Secrets in logs or audit records | No tokens, keys, or secret parameters in logs, journal, or audit events. |
| T8 | Disconnects and restart recovery | Durable operation IDs and status let clients reconnect and inspect; in-flight operations follow the existing recovery/quarantine contract. |
| T9 | Root network listener | No root-owned network listener by default; loopback HTTP only unless the operator explicitly opts into remote TLS with authentication. |
| T10 | Privileged proxy abuse | The API exposes only the advertised operation set; arbitrary command execution or shell-out through the API is prohibited. |

## Required adversarial tests

Authorization bypass, forged plans, stale requests, cross-user access,
malformed inputs, rate limits, secret leakage, disconnects, and restart
recovery must each have adversarial integration tests before M6 exits its
gate. Remote mutation additionally requires independent security review.

## Implementation status (2026-12-29)

ADR-0014 increments 1–3 are implemented with VM evidence: the Unix-socket
transport (peer credentials, read-only) and the authenticated loopback HTTP
transport (bearer tokens, loopback only, rate/size/pending bounds) with the
advertised mutation set under executor-issued confirmation. Adversarial
coverage includes forged plans/digests (T1/T2), confirmation refusal (T1),
cross-user connect refusal (T4), malformed and oversized inputs (T5/T6),
rate limiting (T6), mutation separation between transports (T10), replay as
truthful `no_change` under new durable operation IDs (T3), and journal/intent
survival across server restart (T8). Still gated: remote/TLS transports and
any remote mutation require the independent security review and the remaining
adversarial integration tests (stale-request replay against drifted state,
disconnect during in-flight mutation, secret-leakage log review).

M6 finish addendum (2026-12-29): OpenAPI and secure deployment documentation
are complete (`docs/api/`), and optional API units are packaged without
enablement. Additional adversarial VM evidence (`0af3a9cc-1f6d-494d-b528-6f9ef93a9522`): stale-request replay against externally drifted state produces a fresh durable operation rather than blind re-execution (T3), disconnect during an in-flight mutation completes under the journal contract (T8), and captured server output contains no bearer token (T7). Remote/TLS and remote mutation remain gated on independent security review.
