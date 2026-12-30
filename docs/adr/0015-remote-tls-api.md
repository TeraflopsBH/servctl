# ADR-0015: Remote TLS API exposure

- Status: **Approved 2026-12-30; independent security review gate waived by owner 2026-12-30; enablement gated on the adversarial integration matrix**
- Date: 2026-12-29
- Review: follows ADR-0014 (optional HTTP API) and the remote/TLS security review in [docs/security/remote-api-review.md](../security/remote-api-review.md); the API hardening increment remediating all 13 review findings is the foundation for this proposal
- Owner approval: **approved 2026-12-30 (design); independent security review gate waived by owner 2026-12-30** — the design is accepted; no remote listener may be enabled until the remaining gates are satisfied (adversarial integration matrix + updated deployment/OpenAPI docs). Remote mutation additionally requires explicit owner confirmation per ADR-0014 (confirmed 2026-12-30: read + mutation).

## Context

ADR-0014 approved the Unix socket and authenticated loopback HTTP transports
with limits: any remote/TLS listener or remote mutation remains gated on an
independent security review and adversarial integration tests. The remote/TLS
security review identified 13 findings in the current transports; all 13 are
remediated in the API hardening increment (see the remediation table in the
review document). This ADR proposes the design for the first remote exposure,
which remains disabled until every gate below is satisfied.

## Decision

### Opt-in and bind policy

- Remote exposure requires an explicit `remote-tls` opt-in; the loopback-only
  default is unchanged. There is no configuration that silently widens the
  bind address.
- The bind address must be an explicit operator-supplied address; wildcard
  addresses (`0.0.0.0`, `::`) are refused by default and require a separate
  documented override. The deployment guide carries firewall guidance.
- TLS 1.3 minimum (TLS 1.2 only with a documented exception), with an
  operator-supplied certificate and a documented cipher policy. Plain HTTP
  is refused on any non-loopback address.

### Authentication

- **mTLS client certificates are the preferred remote authentication.** A
  token store with per-token IDs, scoped capabilities, hot rotation, and
  revocation replaces the single all-powerful bearer token; bearer tokens
  are acceptable only over validated TLS with strict origin/Host checks.
- Tokens are never logged; every authentication outcome is audited with the
  token identity, source address, and resulting principal (building on the
  hardening increment's structured auth events).
- Scoped tokens map to capability sets; no token grants more than its scope,
  and mutation scopes require the executor-side confirmation contract to be
  re-authorized per operation exactly as today.

### Transport protections

- Origin/Host/CSRF checks on every request (mandatory even for loopback
  today against DNS rebinding; mandatory before remote exposure).
- Per-client rate limiting before authentication, body and response size
  caps, and pending-request bounds as deployed by the hardening increment.
- Per-request execution deadlines: native backend commands are
  deadline-bounded (30-600 s); the single-threaded executor's residual
  stall risk is documented and accepted only for the local transports —
  remote exposure requires the deadline design to be re-reviewed.

### Journal and audit policy

- Remote journal reads (`operations.list`/`operations.show`, which include
  full plan parameters) require an explicit operator choice; the default
  remote scope excludes journal reads. Journal access follows the policy
  recorded in the deployment guide.
- All remote sessions are recorded in the audit log with token identity,
  source, and principal.

### Gates before enablement

1. Owner approval of this ADR.
2. Independent security review of the remote design (the dev-agent review
   in the review document is not independent).
3. The full adversarial integration matrix (T1-T10 from the M6 threat
   model) executed in the disposable VM.
4. Updated deployment guide and OpenAPI documentation for the remote
   transport.

Remote **mutation** additionally requires all of the above plus explicit
owner confirmation per the ADR-0014 approved-with-limits status.

## Considered alternatives

- **Bearer tokens over TLS only.** Rejected as the primary remote
  authentication: a single shared bearer token cannot express scoped
  capabilities or per-client revocation; acceptable only as a documented
  fallback over validated TLS.
- **Remote read-only exposure first.** Deferred: even read-only remote
  exposure requires the independent review per ADR-0014's status, and the
  journal policy question must be settled first.
- **SSH-based management.** Out of scope for this ADR; the API transport
  remains the management plane if this ADR is approved.

## Consequences

- No remote listener code exists yet; the loopback transports remain exactly
  as hardened by the API hardening increment.
- After the gates are satisfied, implementation proceeds as a new gated
  increment with VM adversarial evidence recorded per the project's evidence
  contracts.

## Owner approval

**Approved by the owner on 2026-12-30 (design approval).** The gates in this
ADR remain in force: independent security review, the full adversarial
integration matrix in the disposable VM, and updated deployment/OpenAPI
documentation are required before any remote listener is enabled, and remote
mutation requires explicit owner confirmation per ADR-0014. No remote
listener code has been written.
