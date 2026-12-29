# Remote/TLS API — security review

- Status: **Review complete — findings recorded; remote/TLS remains gated**
- Date: 2026-12-30
- Scope: `servctl-api` crate (M6, ADR-0014) — Unix-socket and loopback HTTP
  transports — assessed for extension to a remote/TLS transport and remote
  mutation.
- Method: code review of `crates/servctl-api/src/{lib,http}.rs`,
  `crates/servctl-core/src/authorization.rs`, `docs/adr/0014-optional-http-api.md`,
  `docs/api/deployment.md`, and `docs/security/m6-api-threat-model.md`, with
  independent spot-checks of every finding below.
- **Independence caveat:** this review was performed by the development agent,
  not by an independent third party. ADR-0014 gates remote mutation on an
  *independent* security review; if that gate is to be satisfied literally,
  an external reviewer should validate this document before remote/TLS is
  approved.

## Executive summary

The local transports are solidly built around the right architecture:
clients never supply plans or authorization proof; the executor builds plans,
issues confirmation tokens, and re-authorizes every operation server-side.
However, the review found **13 concrete weaknesses** in the current code —
most of which affect the *local* transports today, independent of any remote
extension — and **11 capabilities that do not exist yet** and must be added
before any non-loopback listener is permitted.

**Recommendation:** fix the 13 findings as a hardening increment now (they are
local-transport bugs), and treat remote/TLS as a new ADR requiring owner
approval, with the additions below as entry criteria. Remote mutation stays
gated until both are done plus the adversarial test matrix.

## Findings (current code)

| # | Severity | Location | Finding |
|---| --- | --- | --- |
| 1 | High | `http.rs:219-227`, `lib.rs:1074-1088` | **No execution timeout.** A hung backend command stalls the single-threaded executor forever; 8 stuck HTTP requests exhaust the pending permits (permanent 503); one stuck socket mutation blocks all connections. Remote DoS amplifier. |
| 2 | High | `lib.rs:850-865`, `http.rs:65` | Single global bearer token maps to a hardcoded full-power `operator_principal()` (uid 0, all capabilities). No token scoping, rotation, or revocation without restart. Reads are attributed `"root"`, mutations `"api-operator"` — inconsistent, unauditable identity. |
| 3 | High | `http.rs` (entire) | **No security logging at all** — no auth success/failure records, no transport audit. Brute-force detection and remote session audit are impossible. |
| 4 | Medium | `http.rs:159-188` | Rate limit applies only after authentication; unauthenticated requests are unthrottled, so token brute-force is not rate-limited. Bucket is global, not per-client. |
| 5 | Medium | `http.rs:242,292-302` | 64 KiB body limit enforced **after** full buffering; no axum `DefaultBodyLimit`, so bodies up to ~2 MiB are fully read before rejection. |
| 6 | Medium | `http.rs:70-78` | HTTP responses have **no size cap**, unlike the socket transport's 1 MiB check. |
| 7 | Medium | `http.rs:127-129` | `constant_time_eq` early-returns on length mismatch — leaks token length via timing. |
| 8 | Medium | `http.rs:321-366` | Token file check follows symlinks and checks mode bits only — **no owner uid check**. |
| 9 | Medium | `http.rs:373` | Token read once at startup into a non-zeroized `String`; no rotation or revocation without restart. |
| 10 | Low | `lib.rs:1095` vs `1069-1071` | Socket set to `0o660` while the comment claims owner-only — group members can connect and read the full operation journal. Code/comment mismatch. |
| 11 | Low | `lib.rs:1039` | Socket parent directory created with umask-default permissions, no explicit mode. |
| 12 | Low | `lib.rs:507-536` | `operations.list`/`show` return full plan parameters (URIs, mount targets, package names) to any authenticated peer; only repository-URI credentials are proactively rejected elsewhere. |
| 13 | Low | `lib.rs:867-872` | `now_unix()` falls back to `0` on clock error; wall-clock token TTL is susceptible to clock steps. |

## Required additions before any remote/TLS exposure

1. **TLS configuration** — TLS 1.2/1.3 minimum with a documented cipher and
   certificate policy; an explicit remote-TLS opt-in gate replacing the hard
   loopback reject (`http.rs:310`).
2. **Token transport security** — bearer tokens and confirmation words are
   cleartext today; TLS is mandatory before any non-loopback bind. Consider
   mTLS client certificates instead of a shared bearer token.
3. **Auth-endpoint protection** — rate-limit and log failed authentication;
   add per-client buckets.
4. **Scoped tokens with rotation/revocation** — multiple tokens with
   per-token capability mapping instead of one all-powerful credential.
5. **Remote session audit** — record token identity, source, and principal in
   audit events; fix the read/mutation attribution inconsistency.
6. **Origin/Host/CSRF checks** — none exist; relevant even today via loopback
   DNS rebinding, mandatory before remote exposure.
7. **Bind-address policy** — explicit configuration with anti-`0.0.0.0`
   safeguards and firewall guidance in the deployment guide.
8. **Edge-enforced limits** — `DefaultBodyLimit` at the axum layer and a
   response-size cap parity with the socket transport.
9. **Execution deadlines** — per-request deadline so a hung backend cannot
   permanently stall the executor or exhaust pending permits.
10. **Journal access policy** — define who may read operation intents
    (full plan parameters) remotely.
11. **Gate compliance** — ADR-0014 requires an independent security review
    plus the full adversarial integration matrix before any remote mutation;
    remote read-only exposure also needs the review per the ADR's approved-
    with-limits status.

## Proposed secure design outline (for a future ADR)

- Explicit `remote-tls` opt-in with TLS 1.3, operator-supplied certificate,
  and a bind-address allowlist that refuses wildcard addresses by default.
- Token store with per-token IDs, scoped capabilities, hot rotation, and
  revocation; tokens never logged; auth events audited with source identity.
- Per-request execution deadlines and edge-enforced body/response limits.
- mTLS as the preferred remote authentication; bearer tokens acceptable only
  over validated TLS with strict origin/Host checks.
- Full adversarial integration matrix (T1–T10 from the threat model) executed
  in the disposable VM before any remote mutation enablement.

## Verification

Every finding above was spot-checked against the cited source lines during
this review. The proposed hardening increment and the remote/TLS ADR require
owner approval before implementation.
