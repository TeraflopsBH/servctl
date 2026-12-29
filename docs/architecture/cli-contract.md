# CLI JSON and exit-code contract

This document is the user-facing contract for `servctl` command output. The
contract is covered by tests in `crates/servctl-cli` and
`crates/servctl-core`; change it only through a reviewed schema change.

## JSON envelopes (schema version 1)

Every `--json` command prints exactly one JSON object on stdout.

Success:

```json
{
  "schema_version": 1,
  "success": true,
  "data": { "...": "command-specific payload" }
}
```

Error:

```json
{
  "schema_version": 1,
  "success": false,
  "error": {
    "code": "invalid_input",
    "message": "human-readable detail",
    "retryable": false,
    "recovery_required": false
  }
}
```

Mutation and recovery commands additionally carry context fields when
available: `operation_id`, `correlation_id`, `plan_digest`, `outcome`, and
`recovery_of` (the original operation ID for linked recovery). An apply that
ended in `rolled_back` is reported as an **error envelope** whose `error.code`
is the original apply failure and whose top-level `outcome` is
`rolled_back`; a successful linked recovery or reconciliation of the same
operation reports `success: true` with `outcome: rolled_back`.

Without `--json`, human-readable text goes to stdout and diagnostics/errors go
to stderr. Sensitive values are redacted from all output.

## Error codes and exit codes

| Exit | Code | Meaning |
| --- | --- | --- |
| 0 | — | Success, including `no_change` and verified `rolled_back` from recover/reconcile |
| 2 | `invalid_input` | Invalid arguments, unknown names, or refused plans |
| 3 | `authorization_denied` | Missing capability, non-root mutation, or missing `--yes` on non-interactive stdin |
| 4 | `unsupported_backend` | Native state is ambiguous or the operation is not supported |
| 5 | `stale_plan`, `lock_busy` | Preconditions changed or another servctl mutation holds the lock |
| 6 | `state_unavailable`, `internal_error` | State storage or internal failure before/around mutation |
| 7 | `state_corrupt`, `partial_or_uncertain`, `recovery_failed` | Corrupt state, unknown native outcome, or failed recovery; operator attention required |
| 8 | `cancelled` | Confirmation was declined |

Operation outcomes map to exit codes as follows: `succeeded` and `no_change`
return 0; `cancelled` returns 8; `failed` and `rejected` return the original
error's exit code (defaulting to 6 and 3); `rolled_back`, `partially_applied`,
`rollback_failed`, `recovery_required`, `interrupted`, and `unknown` return 7
for apply commands, while recover/reconcile commands return 0 only for a
verified `rolled_back`.

## Recovery workflow

1. `servctl operations list --json` — list durable records without changes.
2. `servctl operations show ID` — inspect the record and immutable intent;
   plain output prints next-step guidance for unresolved operations.
3. `servctl operations reconcile ID --json` — read-only native inspection that
   finalizes crashed intents without replaying writes.
4. `servctl operations recover ID --dry-run` — preview the linked recovery
   plan without writes or locks.
5. `servctl operations recover ID --yes` — perform linked recovery.

`servctl doctor --json` includes a read-only `operations` check that warns
when unresolved records exist. The full operator procedure is in
[operation-contract.md](operation-contract.md).

## Recovery-gated networkd planning and recovery

`servctl network mutate address|route|dns ... --dry-run` emits the same schema-1
plan envelope as other mutation previews. The backend now implements the
journaled apply/verification/recovery contract and the persistent M4-N4
watchdog, but the CLI deliberately keeps live apply closed: a non-dry-run
network mutation returns `unsupported_backend` (exit 4) before planning, native
commands, or operation-state writes. The eligible persistent snippet and
ownership rules are specified in [networkd-adapter.md](networkd-adapter.md).
The internal `network recovery-run ID` command is used by the packaged systemd
template; `network recovery-disarm ID` is the explicit clean-terminal operator
path. Recovery uses a new linked operation ID and does not rewrite the original
history. A missing watchdog is an idempotent no-op only after the required clean
readback; an unresolved original operation is still refused by `recovery-disarm`.
At `ac2b823`, disposable-VM runs verified clean disarm/no-op, persistent timer
recovery, disconnect, reboot, drift, lock, failure, preservation, and confirmation
expiry behavior. Neither recovery command is a live network apply. The separate
`network-apply-test` compile-time feature is restricted to the documented
disposable VM UUID, `servctl0`, and an explicit test environment variable; it is
not part of normal builds or packages. The `network-apply` feature is a separate
default-closed release-candidate path for ADR-0012's limited Debian 13 amd64
scope and is not enabled in packages until the release gates complete. Normal
builds without either feature retain `unsupported_backend`; this refusal does not
authorize or perform a network change.

## Mutation authorization

The CLI principal does not receive a blanket set of mutation capabilities.
Hostname set/recovery grants only `system.hostname.set`; account create/modify
and linked account recovery grant only `system.accounts.set`; service
start/stop/restart/enable/disable and linked service recovery grant only
`system.services.set`; package refresh, install, and upgrade grant only
`packages.set`; network mutation and network recovery grant only
`network.set`; reconciliation retains its
separate root check and selects the backend from the durable operation type. The mutation engine still verifies the exact capability set required by
the bound plan. Interactive confirmation uses digest-bound operation and
resource fields rather than the non-authoritative human-readable summary.

Destructive plans (M3-04 `packages.install`/`packages.upgrade`,
`packages.repository.add`/`packages.repository.remove`, M4-S2
`storage.mount.set`, `storage.unmount.set`, `storage.fstab.add`,
`storage.fstab.remove`, and their linked recoveries) use the separate destructive
confirmation policy: non-interactive use requires the explicit
`--destructive-yes` flag after reviewing the plan, and interactive use asks a
separate destructive confirmation prompt. Ordinary `--yes` never authorizes a
destructive plan. Storage apply is additionally default-closed: normal builds
refuse every storage mutation, and the test-only apply gate requires the
`storage-apply-test` feature, the disposable VM identity, and virtio/loop
virtual media.

### API mutation confirmation contract (M6)

The authenticated loopback HTTP transport (`servctl api serve-http`) executes
the advertised mutation set. Mutation requests carry an optional
`confirmation` field: `"yes"` for standard plans and `"destructive-yes"` for
destructive plans. Missing or mismatched confirmation words are refused with
`authorization_denied` before any native action. The executor always builds
the plan and issues the confirmation token itself; clients never supply
plans, digests, or tokens. Mutation responses use the schema-1 envelope with
`operation_id`, `outcome`, and `plan_digest` context fields so clients can
reconnect and inspect durable status. The Unix-socket transport
(`servctl api serve`) never exposes mutations.