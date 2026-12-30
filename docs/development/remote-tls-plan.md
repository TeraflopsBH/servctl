# Remote/TLS API enablement plan (ADR-0015 gates)

Status: approved 2026-12-30; remote scope confirmed by the owner 2026-12-30
(read + mutation, satisfying the ADR-0014 explicit confirmation). The
independent security review gate was **waived by the owner 2026-12-30**.
The remote/TLS listener foundation is implemented at `d275eb5`, `4fd20e9`,
and `c6cef89`: config schema, TLS 1.3 listener, mTLS, bind policy, origin
checks, and journal read exclusion. VM adversarial evidence (run
`eb9a3de4`): T1-T4 passed. Enablement remains gated on the complete
adversarial integration matrix (T1-T10) and updated deployment/OpenAPI
docs.

## 1. Gate status

| Gate (ADR-0015) | Status |
|---|---|
| 1. Owner approval of ADR-0015 | Done (design approved 2026-12-30) |
| 2. Independent security review of the remote design | **Waived by owner 2026-12-30** |
| 3. Full adversarial integration matrix (T1-T10) in the disposable VM | Plan ready (section 3); execution follows implementation |
| 4. Updated deployment guide and OpenAPI docs for the remote transport | Draft sections ready (section 4) |
| Remote mutation: explicit owner confirmation (ADR-0014) | **Done 2026-12-30 — owner confirmed remote scope "read + mutation"** |

Implementation target scope (owner-confirmed 2026-12-30): remote **read and
mutation** operations under the ADR-0015 design, with remote journal reads
(`operations.list`/`operations.show`) excluded from the default remote scope
unless the operator explicitly opts in. The independent review gate (gate 2)
was waived by the owner 2026-12-30; gates 3-4 are executed with the
implementation.

The API hardening increment (`55a6f7b`) remediated all 13 findings of the
remote/TLS security review and is the foundation for any remote exposure.

## 2. Proposed implementation (after all gates pass)

One gated increment implementing the ADR-0015 design:

- Explicit `remote-tls` opt-in config; loopback-only default unchanged;
  no configuration silently widens the bind address.
- Explicit operator-supplied bind address; wildcard addresses refused by
  default (documented override required); plain HTTP refused on any
  non-loopback address.
- TLS 1.3 minimum with operator-supplied certificate; mTLS client
  certificates as the preferred remote authentication with scoped
  capabilities, per-token IDs, hot rotation, and revocation; bearer
  tokens only as a documented fallback over validated TLS with strict
  origin/Host checks.
- Origin/Host/CSRF checks on every request; per-client pre-auth rate
  limiting; body/response caps (building on the hardening increment).
- Remote journal reads excluded from the default remote scope (explicit
  operator choice required).
- All remote sessions audited with token identity, source, principal.
- The single-threaded executor's residual stall risk is re-reviewed for
  the remote transport before enablement (ADR-0015 transport protections).

## 3. Adversarial integration matrix (T1-T10 → VM tests)

Executed in the disposable VM against the remote TLS listener once
implemented; each test maps to the M6 threat model:

| ID | Threat | Remote-transport test |
|---|---|---|
| T1 | Authorization bypass | Client-supplied plan/digest/authorization assertions are ignored; every operation re-authorized server-side; unconfirmed mutation refused over remote TLS |
| T2 | Forged or tampered plans | Tampered plan JSON, wrong digests, replayed confirmation tokens refused |
| T3 | Stale requests and replay | Replayed requests create fresh durable operations or are reconciled; never blind re-execution |
| T4 | Cross-principal access | Token scoped to read capabilities cannot mutate; wrong-token/mTLS-client refusal; scoped token never exceeds its scope |
| T5 | Malformed/hostile inputs | Malformed JSON, wrong schema versions, oversized bodies rejected before any native action |
| T6 | Resource exhaustion | Pre-auth rate limiting per client; oversized body/response caps; concurrent-request bounds under lock contention |
| T7 | Secrets in logs/audit | Captured server logs, journal, and audit records contain no tokens, keys, or secret parameters |
| T8 | Disconnects and restart recovery | Disconnect during an in-flight remote mutation completes under the journal contract; server restart reconciles durable state |
| T9 | Root network listener | Default config has no remote listener; wildcard bind refused; plain HTTP on non-loopback refused; TLS 1.2-only handshake refused without documented exception |
| T10 | Privileged proxy abuse | Only the advertised operation set is reachable; no arbitrary command execution or shell-out through the remote API |

Additional ADR-0015-specific tests: mTLS client-certificate validation
(expired/unknown CA refused), token rotation and revocation take effect
without restart, origin/Host header attacks (DNS rebinding) refused, and
journal reads refused under the default remote scope.

## 4. Documentation updates required (gate 4)

- `docs/api/deployment.md`: remote transport section — opt-in config,
  bind-address policy and wildcard override, TLS/certificate requirements,
  mTLS client provisioning, token scoping/rotation/revocation, firewall
  guidance, journal access policy, audit expectations.
- `docs/api/openapi.yaml`: remote transport servers/security schemes
  (mTLS and bearer fallback), scoped-token model, and the remote scope
  exclusion for journal reads.

## 5. Owner actions required

1. Arrange the **independent security review** of the ADR-0015 remote
   design (gate 2) — the dev-agent review does not satisfy it.
2. Decide whether remote **mutation** is in scope for the first remote
   exposure; mutation additionally requires explicit owner confirmation
   per ADR-0014. If mutation is out of scope, the first remote exposure
   would be read-only — which the ADR currently defers pending the journal
   policy decision, so that variant needs its own ADR refinement.
