# ADR-0010: Network write backend selection

- Status: **Accepted for M4-N3 planning and the selected M4-N4 recovery design with safety limits; M4-N5 development evidence recorded; limited live apply/support approved with limits in ADR-0012 with release gates pending**
- Date: 2026-12-29
- Review: M4-N2; implements the M4 high-risk gate and ADR-0009 test-isolation policy
- Owner approval: **approved 2026-12-29 for M4-N3 planning/implementation only** — no network apply or support claim is authorized

## Context

M4-N1 delivered read-only network discovery: interfaces, addresses, routes, DNS, and per-interface management ownership (`network_manager`, `systemd_networkd`, `ifupdown`, `conflict`, `unknown`). M4-N2 requires choosing one supported write backend through an ADR backed by fixture/VM evidence. NetworkManager, systemd-networkd, and ifupdown are separate capabilities, not interchangeable promises, and no manager may be migrated or replaced by servctl.

The schema-1 mutation engine's recovery model is file-centric: `RecoveryMaterial` stores native files copied and digest-verified by the engine. Any write backend whose desired state exists only as runtime state (not native files) cannot use that recovery model without a new ADR, the same constraint that gates the M3-03/M3-04 service and package mutations.

## Decision (approved with limits)

**Approved first network write backend for M4-N3 planning: systemd-networkd, through persistent file-centric native configuration only, and only after every safety condition below is satisfied.**

Rationale:

1. **Recovery-model fit.** Persistent networkd configuration can live in administrator-owned files under `/etc/systemd/network` (`*.network`, `*.netdev`). Servctl can snapshot exact previous bytes as recovery material, verify digests, and restore them — the same proven pattern as the hostname and accounts backends. Runtime files under `/run`, distribution files under `/lib` or `/usr/lib`, and netplan-generated configuration are not eligible write targets.
2. **No D-Bus dependency.** Persistent networkd configuration is declarative; servctl never needs the NetworkManager D-Bus API for writes.
3. **Manager safety.** Writes require positive proof that networkd is active and that the exact target interface is bound to an eligible persistent networkd configuration. `conflict`, `unknown`, wildcard-only, generated, or otherwise ambiguous ownership is refused. No manager is migrated or disabled.
4. **Narrow scope.** The first increment covers narrow IP/address/route/DNS changes on explicitly owned, networkd-managed interfaces only (M4-N3). The native apply and verification sequence must be scoped to the named target; a global networkd reload or restart is not a narrow per-interface operation.

### Considered alternatives

- **Direct `ip`/netlink writes — rejected for the first slice.** Runtime-only changes have no native file to snapshot as recovery material, drift with whichever manager is active, and cannot satisfy the file-centric recovery contract.
- **NetworkManager writes — deferred.** The D-Bus API and keyfile semantics add substantial complexity, and NetworkManager is a desktop-oriented manager; a separate ADR would be required if it ever becomes a target.
- **ifupdown writes — rejected for the first slice.** `ifup`/`ifdown` are disruptive runtime operations with weaker Debian 13 tooling support and no independent rollback story.

### Required safety conditions before implementation or any support claim

- **Owner approval.** The owner approved this revised ADR on 2026-12-29 for M4-N3 planning and implementation only. No network apply or support claim is authorized by that approval; the remaining conditions below are mandatory.
- **Eligible ownership and targets.** Only persistent, administrator-owned configuration below `/etc/systemd/network` with an exact, unambiguous interface match is eligible. Refuse `/run`, `/lib`, `/usr/lib`, netplan-generated files, wildcard matches, symlink/unsafe paths, unsupported file types, and any conflicting or unknown manager state. Recheck ownership and native preconditions immediately before mutation.
- **Active-manager and binding proof.** Verify that systemd-networkd is active and that the target interface is actually configured by the selected persistent file. File presence alone is not ownership proof. Detection must conservatively account for wildcard and generated configuration rather than treating an ignored match as proof of unmanaged state.
- **Fixed native apply and verification.** Use closed, absolute-path, bounded, noninteractive native commands with the backend contract's environment, output, timeout, and process-lifecycle controls. On Debian 13 the sequence is `networkctl reload` followed by `networkctl reconfigure INTERFACE`; `reload --no-reconfigure` is unsupported. `reload` applies changed `.network`/`.netdev` files and reconfigures their matching interfaces, so the VM must prove that only the intended target changes and that no unrelated interface is affected; a global restart is not permitted. Verify addresses, routes, DNS, and unrelated-interface state after every apply and recovery attempt. Sensitive network operations must never be generically killed on timeout or cancellation; uncertain outcomes require reconciliation.
- **Independent recovery before apply.** File snapshots alone do not capture runtime addresses, routes, resolver state, or tmpfs loss. Before any disruptive write, M4-N4 must provide an armed rollback/watchdog mechanism independent of the initiating terminal, with durable state, confirmation/rollback race handling, connectivity verification through an independent administrator action, and reboot recovery or an explicit refusal. No apply may run without that mechanism armed.
- **Eligible disposable VM target.** Provision an isolated virtual interface with persistent exact-match networkd configuration under `/etc/systemd/network` and an independent control channel. The current netplan-generated `/run` wildcard configuration is not an eligible target. Do not migrate the VM's existing manager or disable its control connectivity to create a test target.
- **ADR-0009 matrices.** Record native read/write, failure, recovery, disconnect, and reboot matrices (M4-N5) in the declared disposable VM configuration, using the independent control channel. Test refusal paths for `conflict`/`unknown` manager, wildcard/generated configuration, external drift, stale plan, lock contention, unsupported manager, and recovery failure. Fixture tests alone are not support evidence.

## Safety review — 2026-12-29

Read-only disposable Debian 13.8 QEMU runs `01d4005d-f3b8-4a18-95e0-d4f24f79f47a` and `e4070d09-7de4-4c71-b848-d0c6779a46ca` at source revision `a7f671a13bad48c70acb54c08dfc0ddefb42f273` established that systemd-networkd is active and enabled, but `ens3` is configured from `/run/systemd/network/10-netplan-all.network` with `[Match] Name=en*`. That file is netplan-generated runtime configuration, not an eligible persistent `/etc` target. servctl reports the interface as `unknown` because the current read-only detector intentionally ignores wildcard matches. This is a safe refusal for the observed configuration, but it also demonstrates that the current detector is not a complete ownership proof for mixed or generated configurations. The ADR was therefore revised with the mandatory conditions above and approved only for M4-N3 planning/implementation; it is not a network apply or support approval.

## Consequences

Read-only discovery and manager detection remain available and unchanged. The M4-N4 recovery backend is implemented behind the CLI's closed live-apply gate and was armed only in the guarded disposable-VM test configuration; it is not production evidence. M4-N5 matrices passed at `ac2b823`, but normal apply remains closed. [ADR-0012](0012-network-apply-support.md) records the owner’s limited live-apply/support approval with release gates still pending; it is not production authorization. If VM evidence shows that the declared VM does not provide an eligible persistent networkd target, the design must be revised rather than silently switching backends or editing generated configuration.

## Verification

Owner approval of the revised ADR was recorded on 2026-12-29. The M4-N3 plan-only increment is `fbb5ae0`; its exact snippet and refusal contract, and the M4-N4 recovery implementation contract, are recorded in `docs/architecture/networkd-adapter.md`. At `ac2b823`, the M4-N5 disposable-VM matrices passed for clean apply, external drift, SSH disconnect, host reboot, confirmation/expiry, persistent timer/service recovery, unrelated-interface preservation, lock contention, injected reload failure, and clean/idempotent disarm. Their run manifests and observed results are under `target/vm-evidence/`; failed test-script attempts remain preserved. The read-only manager-review runs above are evidence about the current VM only, not network write or recovery evidence. These results are development evidence for one guarded VM configuration; the CLI apply gate stays closed pending separate owner authorization.

## Owner approval

**Approved by the owner on 2026-12-29 for M4-N3 planning and implementation with the safety limits in this ADR.** The owner also selected an **operation-bound persistent systemd template timer/service** for M4-N4 independent recovery. This is not authorization for a network apply, production use, or a support claim. M4-N4 was implemented and armed only in the guarded disposable-VM test configuration; M4-N5 development evidence is recorded. A separate support/release approval remains required.
