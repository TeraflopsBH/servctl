# M2-08 acceptance matrix closure review

Date: 2026-12-29
Configuration: Debian 13.8 amd64 genericcloud, hostname native backend, disposable QEMU/KVM VM (`servctl-m2-08`), trusted QEMU adapter, source revision `48093b0e52ee5520c951ddc1e339900856370899` unless noted.
Scope: development evidence for the declared supported configuration. This is not release acceptance, production signing, or owner sign-off.

This document maps every case of the M2 acceptance matrix in `docs/development/plan.md` section 6.3 to validated VM evidence under `target/vm-evidence/qemu-debian-13/runs/`.

| # | Matrix case | Status | Evidence and notes |
|---|---|---|---|
| 1 | Unprivileged read | Pass | `8b59d171-1db5-4ed7-91c7-f420218bad60`: unprivileged `system info --json` succeeded with no privileged state writes |
| 2 | Unprivileged apply | Pass | `8b59d171-1db5-4ed7-91c7-f420218bad60`: `authorization_denied`/exit 3, no native or durable mutation |
| 3 | Invalid hostname | Pass | `8b59d171-1db5-4ed7-91c7-f420218bad60`: six invalid forms returned `invalid_input`/exit 2 before apply |
| 4 | Dry-run | Pass | `b19f7e4e-71e7-4b10-aedf-a9821895f4b2` (M2-07 no-write linked recovery dry-run), `775dd204-fa5f-4e0b-ac9c-889a4e1ac91b` (M2-06 plan dry-run), and `3cd83ba0-fa95-477f-a94b-fa9e169de6c6` (recovery dry-run with byte-identical native, operations-tree, audit, and list state and a free lock) |
| 5 | Identical desired state | Pass | `b19f7e4e-71e7-4b10-aedf-a9821895f4b2` and `68e201bf-9467-40d9-9e0a-38b7ad31f22f`: truthful `no_change` with a distinct operation id and no write |
| 6 | Root/sudo apply | Pass | `b19f7e4e-71e7-4b10-aedf-a9821895f4b2` and all apply runs: exact approved change verified against native state |
| 7 | External edit after preview | Pass | `775dd204-fa5f-4e0b-ac9c-889a4e1ac91b` (M2-06 stale-plan refusal) and `f5a0a7dd-13ee-4d7a-b877-df78ab002596` (external edit after intent preserved; recovery refused; no overwrite) |
| 8 | Two writers | Pass | `0b30b4a1-23bd-44ad-b332-af13884bb54e` (servctl-vs-servctl `lock_busy`/exit 5) and `df0c6179-f69d-454a-8ee9-f621872cda6b` (non-servctl lock holder) |
| 9 | Recovery material cannot be persisted | Pass | `6a836294-7e46-4506-9239-890bda764ffa` (operations root as a regular file: `state_unavailable`/exit 6 before intent) and `84c8381d-86cc-45c5-b41e-02c376a7c092` (tampered material digest refusal) |
| 10 | Audit unavailable before apply | Pass | `6c372e22-627b-4f2b-bfbc-0cbadf34c0c0` (audit path as a directory) and `94a66058-918f-44b7-a39a-b095bfe8df52` (confirmed ENOSPC on a filled tmpfs) |
| 11 | Native command fails before mutation | Pass (boundary equivalent) | `d147e642-932b-4b55-8d4d-69ce2cda91bb`: the native update publish failed before any byte changed and finalized a terminal `failed` record with no change. For the hostname backend the set-command always runs after the static file write, so a command failure before any mutation is unreachable by construction; this case covers the same verified-failure/no-change boundary |
| 12 | Native command partly changes state then fails | Pass | `8c15056d-7763-457a-8c56-222d76a32570` (`execution_failed` with automatic exact rollback) and `5293b20a-434a-4086-baeb-2433f9de948a` (crash after native write with linked recovery) |
| 13 | Verification mismatch | Pass | `95230cdb-5128-43a5-82de-cedebc7bfbb4`: false-success readback caught; automatic recovery restored exact hashes; original apply stayed non-clean |
| 14 | Process terminated after intent | Pass | `a2fab828-81eb-4b21-ba35-afb52549b2e4` (crash after intent) and `c6605baf-0565-4458-abef-0cbeecf0521e` (crash during linked recovery, truthful unresolved state) |
| 15 | Process terminated after native write | Pass | `5293b20a-434a-4086-baeb-2433f9de948a` and `ccf306c3-aad9-4a78-abca-a43e17e1e8b2` (SIGTERM during write; reconciliation truthfully finalized the completed write as succeeded without replay) |
| 16 | External edit before rollback | Pass | `811e3a0e-099a-4696-85b4-6048b06b54ab` (`/etc/hosts` edit preserved through refused recovery) and `f5a0a7dd-13ee-4d7a-b877-df78ab002596` (`/etc/hostname` edit preserved) |
| 17 | Recovery failure | Pass | `811e3a0e-099a-4696-85b4-6048b06b54ab` (`recovery_failed` with quarantine), `84c8381d-86cc-45c5-b41e-02c376a7c092` (`state_corrupt` digest mismatch with no state transition), and `c6605baf-0565-4458-abef-0cbeecf0521e` (crashed recovery preserved unresolved); original and recovery errors are persisted separately and conflicting changes are blocked |
| 18 | Audit failure after apply | Pass | `bf1a2b80-4c53-45de-aa96-0e33500cc1dd`: final audit failure left `unknown`/quarantine rather than clean success, with linked recovery and audit history preserved (safety fix `6d7125e`) |
| 19 | Reboot during operation | Pass | `0d5a02bf-037c-4b79-83cc-ab157c94e370`: stable new boot detected, reconciliation without native replay, separate restoration |
| 20 | Existing unsupported config | Pass | `dfed8ba7-01e1-4b5d-9654-8ce8dc045122`: ambiguous static/kernel hostnames refused with `unsupported_backend`/exit 4 at plan time; ambiguous state preserved exactly with no operation records |
| 21 | Reinstall/upgrade/removal | Pass | `f038ecd2-87e4-4d46-a1db-df2767a28a82` at `1dc0e2e`: fresh install, modified-conffile upgrade/reinstall, removal, purge, and clean reinstall passed; the native hostname and files stayed unchanged, and operation intent, quarantine, unresolved recovery material, and audit data survived removal and purge. The earlier `5981024b-fb69-4551-89d8-a7d064098955` run at `e3cee33` remains the initial package lifecycle evidence. |

## Operator recovery guidance verification

The operator guidance in `docs/architecture/state-contract.md` and `docs/architecture/hostname-adapter.md` is exercised by the same runs: read-only inspection and `operations list/show`, root-only read-only `operations reconcile` without replay (cases 14, 15, 17), linked recovery with dry-run and verified material digests (cases 9, 14, 17 and the dry-run case 4), external/ambiguous state refusal with quarantine and recorded manual cleanup (cases 7, 16, 17, 20), pre-intent `lock_busy` and insecure-path refusal (cases 8 and the lock-path run `a3f8d8b1-0fbb-41b7-a2f3-3762bc924a6c`), and pre-/post-mutation audit failure semantics (cases 10 and 18).

## Closure statement

For the declared supported configuration, all 21 matrix cases now have passing validated VM development evidence; case 21 is covered by the `1dc0e2e` package lifecycle run `f038ecd2-87e4-4d46-a1db-df2767a28a82`, including the config/history preservation policy and native hostname check. The M2-08 fault-injection and recovery-guidance matrix is therefore complete as development evidence for this configuration. Release acceptance, production packaging, signing/publication/CI infrastructure, and owner release decisions remain separate open gates.
