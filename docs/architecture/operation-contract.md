# Operation contract

- Status: Accepted for bootstrap scope with limits under ADR-0004 (owner decision 2026-12-24)
- Schema version: 1
- Scope: the shared operation engine used by CLI, TUI, and any future interface

This document specifies a contract, not an implementation or an approval to mutate a host. All interfaces must use the engine; module methods and adapters are not alternative public mutation entry points.

**Bootstrap conformance boundary:** the read-only slice implements registered read descriptors, capability-checked `ReadContext`/`ReadEngine` dispatch, and backend registration. The M2 core implements typed plans/outcomes, canonical IDs and digests, exact confirmation tokens, root/capability authorization, legal lifecycle transitions, duplicate/stale handling, fake-backend orchestration, and the schema-1 error envelope/codes in §5. The fixture-tested hostname adapter, M2-07 CLI preview/apply/history/recovery commands, and separate native M2-06/M2-07 Debian VM runs are implemented, but the complete M2-08 reconciliation/fault matrix remains pending; no development-host mutation support is claimed.

## 1. Registry and typed descriptors

Operation and correlation IDs are canonical UUID strings. Operation types, schema versions, module IDs, and backend IDs are stable strings; unknown versions or types are rejected rather than interpreted heuristically. The bootstrap registry contains only closed built-in operations. A closed enum or internal type-erased adapter is permitted; a stable external Rust ABI or general plug-in loader is not.

Every operation descriptor must declare:

| Field | Required content |
|---|---|
| `module_id`, `module_version` | Owning built-in module and its version |
| `operation_type`, `schema_version` | Stable type such as `system.hostname.set` and the request/plan schema version |
| `request_schema`, `plan_schema`, `output_schema` | Versioned typed input, normalized plan, and output shapes |
| `resource_keys` | Stable affected-resource identities; device names alone are insufficient where stable IDs exist |
| `required_capabilities` | Exact application capabilities checked at dispatch and execution |
| `required_privileges` | OS privilege required in addition to application capabilities |
| `risk` | `reversible`, `recoverable`, or `irreversible`, including downtime and blast-radius notes |
| `support_requirements` | Debian release, architecture, native backend, and prerequisites |
| `idempotency` | `declarative` or `non_idempotent`, with duplicate-request semantics |
| `verification` | Native state and fingerprint checks required for a truthful outcome |
| `recovery` | Recovery strategy, limits, and whether independent recovery is required |
| `interrupt_policy` | Safe cancellation/timeout behavior for the native operation |

Registration rejects duplicate IDs, unknown operation types, missing required fields, and descriptors whose capabilities or resource keys cannot be enforced. Initialization discovers availability only; it does not mutate the host.

## 2. Requests, plans, and confirmation binding

Requests are typed and validated before planning. A client-supplied serialized plan is data to inspect, never trusted authority. The engine creates the normalized plan from current native state and the typed request.

A plan must contain:

- operation ID/type and schema version;
- a digest of the typed request and any non-secret typed `parameters` needed by the backend;
- structured, non-secret changes and a redacted human-readable summary;
- target identity and stable resource keys;
- current-state fingerprints/preconditions;
- required capabilities and privileges;
- risk, known side effects, and recovery limitations;
- verification and recovery strategy; and
- the confirmation policy.

Secrets are never included in public plan output, JSON results, logs, or audit records. A secret needed by a native operation is handled only by the approved backend and is redacted from diagnostics.

The plan digest is lowercase hexadecimal SHA-256 over the RFC 8785 JSON Canonicalization Scheme (JCS) encoding of a versioned `plan_body` containing the operation ID/type/schema, request digest, structured changes, resource keys, preconditions, capabilities/privileges, risk/side effects, verification/recovery strategy, and confirmation policy. Object keys are canonicalized by JCS; array order is significant. The canonicalization test vectors are part of the contract tests. The human-readable summary is not an authority for the digest.

Schema-1 plans may carry an optional string-to-string `parameters` map for non-secret typed request data required by an adapter. Empty maps are omitted so existing plans remain compatible; non-empty parameters are included in the digest and must have non-empty keys and values. Secrets must never be placed in parameters or public plan output. The hostname adapter's typed parameter and recovery boundary are specified in [hostname-adapter.md](hostname-adapter.md).

Confirmation is engine-issued, single-use, time-limited, and bound to the operation ID, exact `plan_digest`, requester identity, and confirmation policy. Its binding digest is SHA-256 over JCS of those four fields. An expired, reused, wrong-requester, or different-plan token is `authorization_denied`. The engine revalidates native preconditions after confirmation; a token never authorizes a stale or silently replanned operation. Because schema-1 summaries are display text rather than digest authority, the interactive confirmation prompt is derived from the digest-bound operation type and resource keys instead of `plan.summary`; plan summaries are redacted when plans are loaded or emitted.

## 3. Lifecycle and legal transitions

The journal uses the following state names. The pre-mutation path is:

| Current state | Allowed next states | Required condition |
|---|---|---|
| `pending` | `planned`, `rejected`, `cancelled`, `failed`, `recovery_required`, `unknown` | Request accepted and typed |
| `planned` | `previewed`, `rejected`, `cancelled`, `failed`, `recovery_required`, `unknown` | Typed plan produced |
| `previewed` | `confirmed`, `planned`, `rejected`, `cancelled`, `failed`, `recovery_required`, `unknown` | `planned` only through a new explicit preview, never silent replanning |
| `confirmed` | `authorized`, `rejected`, `cancelled`, `failed`, `recovery_required`, `unknown` | Exact confirmation bound to plan and requester |
| `authorized` | `locked`, `rejected`, `cancelled`, `failed`, `recovery_required`, `unknown` | Authorization succeeded; lock acquisition is still required |
| `locked` | `intent_persisted`, `rejected`, `cancelled`, `failed`, `recovery_required`, `unknown` | Host lock held and state revalidated |
| `intent_persisted` | `applying`, `reconciling`, `recovering`, `interrupted`, `unknown`, `recovery_required` | Intent, usable recovery material, and pre-mutation audit are durable before `applying` |

After intent exists, the only legal transitions are:

| Current state | Allowed next states |
|---|---|
| `intent_persisted` | `applying`, `reconciling`, `recovering`, `interrupted`, `unknown`, `recovery_required` |
| `applying` | `verifying`, `reconciling`, `recovering`, `interrupted`, `unknown`, `partially_applied` |
| `verifying` | `succeeded`, `no_change`, `failed`, `partially_applied`, `reconciling`, `recovering`, `interrupted`, `unknown` |
| `reconciling` | `succeeded`, `no_change`, `failed`, `partially_applied`, `rolled_back`, `recovery_required`, `interrupted`, `unknown` |
| `recovering` | `rolled_back`, `rollback_failed`, `recovery_required`, `unknown` |
| `partially_applied` | `reconciling`, `recovering`, `recovery_required`, `unknown` |
| `recovery_required` | `recovering`, `unknown` |
| `interrupted` | `reconciling`, `recovery_required`, `unknown` |
| `unknown` | `reconciling`, `recovery_required` |

`failed` is permitted in a pre-intent row only when no intent is durable and no native call has occurred. `recovery_required` or `unknown` is permitted in a pre-intent row when state corruption or uncertain persistence requires intervention and a journal can be written. Once intent is durable, setup failure before a native step uses `reconciling`, `recovery_required`, or `unknown`, never `failed` or `rejected`. After a native step, `failed` is legal only from `verifying` or `reconciling` when no relevant native change is verified; otherwise the unresolved outcomes apply. If the journal itself cannot be written, the engine returns the error and leaves mutation blocked without inventing a durable transition. Process-crash recovery may move any nonterminal persisted state to `interrupted`, `reconciling`, `recovery_required`, or `unknown` as evidence permits; it never automatically replays a write.

`succeeded`, `no_change`, `failed`, `rejected`, `cancelled`, `rolled_back`, and `rollback_failed` are terminal for that operation ID. A later recovery attempt uses a new operation ID and references the original; it does not rewrite history. `partially_applied`, `recovery_required`, `interrupted`, and `unknown` are unresolved states and must not be presented as clean success. `rolled_back` describes completed native restoration, not necessarily a zero-exit original apply: an ordinary apply that automatically rolls back remains a non-clean apply result, while explicit recovery or reconciliation of a verified `rolled_back` operation follows the exit rules below.

Outcome meanings are normative:

| Outcome | Meaning |
|---|---|
| `succeeded` | Desired native state was verified after the approved changes |
| `no_change` | Desired state was already present and verified; no unnecessary write occurred |
| `failed` | The attempt failed and no relevant native change is verified |
| `partially_applied` | Some, but not all, intended changes are verified; recovery/reconciliation remains required |
| `rolled_back` | The documented restoration was completed and verified |
| `rollback_failed` | Recovery was attempted but restoration was not verified; quarantine remains |
| `recovery_required` | State is partial, uncertain, or externally changed and safe recovery is not complete |
| `interrupted` | Execution was interrupted and reconciliation is pending; no-change is not assumed |
| `rejected` | Validation, authorization, confirmation, stale-state, or lock refusal occurred before intent and native mutation |
| `cancelled` | Cooperative pre-intent cancellation occurred at a safe boundary with no relevant native change |
| `unknown` | Durable evidence is insufficient to determine actual native state; conflicting mutation is blocked |

`rejected` and `cancelled` are illegal once intent is durable. After intent, setup failure before a native step uses `reconciling`, `recovery_required`, or `unknown`; interruption uses `reconciling`, `recovery_required`, `interrupted`, or `unknown` as appropriate. No native mutation may be inferred, and the post-step `failed` transition requires the native evidence specified above.

## 4. Preview, risk, idempotency, and cancellation

A dry-run stops after preview. It must not mutate native state, acquire a persistent mutation lock, or write privileged journal, recovery, or audit state. This applies to hostname preview and `operations recover --dry-run`.

The CLI exposes `system hostname set`, `operations list`, `operations show`, `operations recover`, and root-only `operations reconcile` through the shared engine; it has no direct native-write path. History commands are read-only. Reconciliation requires root, takes the host lock, reads actual native state, and finalizes the durable outcome/audit without replaying native writes. Explicit recovery creates a new linked operation ID and `recovery_of` reference, preserves the original journal and errors, copies and verifies the original recovery material, and never blindly replays an uncertain write. A verified linked `rolled_back` recovery clears quarantine without rewriting the original phase or errors; failure to clear quarantine remains uncertain. Recovery JSON uses the same flat operation-report shape as apply and includes `recovery_of` in the envelope. Verified recovery returns exit 0; unresolved or failed recovery remains a truthful error outcome. Reconciliation returns exit 0 for verified `succeeded`, `no_change`, or `rolled_back` outcomes; failed and unresolved outcomes retain their truthful error envelopes and exit codes.

At execution the engine reauthorizes the exact confirmed plan, acquires the required lock, and revalidates every precondition. Before intent, a fingerprint mismatch produces `stale_plan` and `rejected` (exit 5); the operator must preview and confirm a new plan. A mismatch after intent follows reconciliation/quarantine rather than `rejected`. Recovery must likewise detect unexpected external edits before overwriting anything.

### Operator recovery procedure

1. Preserve the original operation ID and its JSON/history output. Do not retry the original apply while its journal is unresolved; a disconnected terminal or timeout does not prove that native work stopped.
2. Use read-only `operations list --json` and `operations show OPERATION_ID --json` to inspect the durable record. After a reboot or control-channel loss, wait for a stable new boot and a verified independent control channel before continuing.
3. As root, run `operations reconcile OPERATION_ID --json`. Reconciliation takes the engine lock and reads actual native state; it does not replay the write. Check both the JSON outcome and exit code. Verified `succeeded`, `no_change`, or `rolled_back` is successful; `recovery_required`, `failed`, and unresolved outcomes remain errors.
4. If reconciliation returns `recovery_required`, preview `operations recover OPERATION_ID --dry-run --json`, review the linked plan and recovery material, then explicitly run `operations recover OPERATION_ID --yes --json`. Recovery must create a new operation ID with `recovery_of` set to the original ID; never replay an uncertain write blindly.
5. If native state is externally changed or ambiguous, recovery fails, or quarantine cannot be cleared, stop and preserve the journal, recovery material, and error output for operator review. Do not overwrite the external state or report clean success. A verified linked `rolled_back` result is required before quarantine is cleared.

For a pre-intent `lock_busy` result, do not start another concurrent writer or kill the lock holder. Inspect read-only operation history, wait for the active writer to finish, and retry only with a newly reviewed plan. A lock or interruption after durable intent instead requires reconciliation and possible linked recovery; it must not be treated as a clean pre-intent refusal.

If audit persistence fails after durable intent, do not blindly retry the mutation. Preserve the intent and native-state evidence, repair the audit path under operator control, then reconcile before any conflicting write. If native state is unresolved, use the documented linked recovery procedure rather than assuming that the failed audit means the apply did or did not happen.

Final audit and journal finalization are ordered to avoid a false clean terminal record. The engine attempts the final audit before the terminal transition; if either step fails, it best-effort transitions the operation to unresolved `unknown` with quarantine and returns `partial_or_uncertain`. The original and recovery errors are retained for reconciliation. A later verified reconciliation or linked recovery must establish the actual native outcome before quarantine is cleared.

Risk determines confirmation policy:

- **Reversible:** verified prior state and a tested restoration procedure are required.
- **Recoverable:** partial failure, downtime, operational effects, and the repair path must be disclosed; no undo guarantee is implied.
- **Irreversible:** exact stable target identification, explicit destructive authorization, typed confirmation, and a data-loss warning are required. Uncertain targets fail closed.

`--yes` may acknowledge only an ordinary reviewed plan whose descriptor declares standard confirmation and whose risk is reversible or recoverable. It never bypasses authorization, stale-state checks, locking, journaling, or additional destructive confirmation. Irreversible operations cannot use `--yes` as a substitute for destructive confirmation. Mutations without a TTY require their documented explicit confirmation policy.

Declarative operations are idempotent only where the backend verifies that property. The descriptor must declare non-idempotent operations such as service restarts. Before applying, the engine checks the durable operation/idempotency record under the lock. A duplicate operation ID or idempotency key must return or reconcile the existing operation, never execute the mutation twice. If completion is uncertain, the result is `unknown` or `recovery_required`, not an automatic retry. Non-idempotent retries require a new operation ID and explicit confirmation.

Cancellation is cooperative and only at safe boundaries. In schema 1, `cancelled` is a pre-intent outcome only. A disconnected terminal does not prove that native work stopped. A timeout, killed process, or lost connection after intent produces `interrupted`, `recovery_required`, or `unknown` until native state is reconciled. Generic cancellation must not forcibly terminate dpkg or similarly sensitive native work; those operations use their native recovery mechanisms and an explicit unknown/recovery outcome.

## 5. Stable errors and exit codes

JSON errors use a versioned envelope with `schema_version`, nullable `operation_id`, `correlation_id`, nullable `plan_digest`, `outcome`, optional `recovery_of` for linked recovery, and an `error` object containing `code`, redacted `message`, `retryable`, and `recovery_required`. Prompts and progress go to stderr; JSON stdout is not mixed with them. The durable journal retains structured original and recovery errors independently.

The following codes are stable within schema version 1:

| Code | Exit code | Meaning and outcome constraint |
|---|---:|---|
| `invalid_input` | 2 | Validation failure; `rejected` |
| `authorization_denied` | 3 | Identity, capability, requester, or confirmation failure; `rejected` |
| `unsupported_backend` | 4 | Unsupported host, backend, or operation; `rejected` |
| `stale_plan` | 5 | Precondition/fingerprint mismatch; `rejected`, new preview required |
| `lock_busy` | 5 before intent; 6/7 after intent | Servctl or native lock unavailable; before intent `rejected` with no mutation. After intent, use `execution_failed` (exit 6) only after a native step with verified no relevant change; otherwise use `recovery_required`/`unknown` (exit 7) |
| `state_corrupt` | 7 | Unknown/corrupt journal or unsafe state; fail closed, `recovery_required` or `unknown` |
| `state_unavailable` | 6 if no intent is durable; 7 if intent persistence is uncertain | Required state could not be persisted; no native call; `failed` only when no intent is durable, otherwise `recovery_required`/`unknown` |
| `audit_unavailable` | 6 if no intent is durable; 7 if intent is durable or after mutation | Required audit could not be persisted; `failed` only when no intent is durable, otherwise `unknown`/`recovery_required` |
| `execution_failed` | 6 only with verified no relevant change | Native/execution failure; otherwise use exit 7 and an uncertain/partial outcome |
| `partial_or_uncertain` | 7 | Partial, interrupted, unknown, or post-mutation state/audit failure |
| `recovery_failed` | 7 | Recovery was attempted but not verified; quarantine remains |
| `cancelled` | 8 | Cooperative pre-intent cancellation at a verified safe boundary |
| `internal_error` | 6 only if no intent is durable and no native call occurred; otherwise 7 | Unexpected failure; never report clean success when intent or state may have changed |

The `rejected` mappings for `authorization_denied`, `unsupported_backend`, and `stale_plan` apply only before intent. A failure of those checks after intent fails closed and uses `recovery_required` or `unknown` (exit 7), never a clean `rejected` result. The `lock_busy` row above defines its separate post-intent native-lock mapping.

Verified `succeeded` and `no_change` use exit 0. New error codes require a contract revision; implementations must not silently reuse or remap codes in a way that changes automation meaning.

## 6. Required contract tests

Before mutation implementation, test descriptor validation, canonical digest vectors, requester/plan binding, every legal transition and illegal transition, stale plans, redaction, duplicate IDs/idempotency keys, dry-run side-effect absence, safe and unsafe cancellation, timeout/unknown handling, and every error/envelope/exit-code mapping. Fake-backend tests must cover failures before and after a native write; representative cases must later run in disposable Debian VMs under ADR-0009.
