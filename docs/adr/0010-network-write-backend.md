# ADR-0010: Network write backend selection

- Status: **Proposed — pending owner review and disposable-VM evidence**
- Date: 2026-12-29
- Review: M4-N2; implements the M4 high-risk gate and ADR-0009 test-isolation policy
- Owner approval: **pending** — no network mutation is authorized or implemented by this ADR

## Context

M4-N1 delivered read-only network discovery: interfaces, addresses, routes, DNS, and per-interface management ownership (`network_manager`, `systemd_networkd`, `ifupdown`, `conflict`, `unknown`). M4-N2 requires choosing one supported write backend through an ADR backed by fixture/VM evidence. NetworkManager, systemd-networkd, and ifupdown are separate capabilities, not interchangeable promises, and no manager may be migrated or replaced by servctl.

The schema-1 mutation engine's recovery model is file-centric: `RecoveryMaterial` stores native files copied and digest-verified by the engine. Any write backend whose desired state exists only as runtime state (not native files) cannot use that recovery model without a new ADR, the same constraint that gates the M3-03/M3-04 service and package mutations.

## Decision (proposed)

**Proposed first supported network write backend: systemd-networkd, through file-centric native configuration only.**

Rationale:

1. **Recovery-model fit.** networkd configuration lives in native files (`/etc/systemd/network/*.network`, `*.netdev`). Servctl can snapshot exact previous bytes as recovery material, verify digests, and restore them — the same proven pattern as the hostname and accounts backends. Applying a change ends with `networkctl reload`, a bounded runtime step whose outcome is verifiable by read-back.
2. **No D-Bus dependency.** networkd configuration is declarative files; servctl never needs the NetworkManager D-Bus API for writes.
3. **Manager safety.** Writes are refused unless read-only detection reports the interface as `systemd_networkd`. `conflict` and `unknown` manager states are refused, and no manager is ever migrated or disabled.
4. **Narrow scope.** The first increment covers narrow IP/address/route/DNS changes on networkd-managed interfaces only (M4-N3), with independent rollback (M4-N4) and the M4-N5 fault matrix before any support claim.

### Considered alternatives

- **Direct `ip`/netlink writes — rejected for the first slice.** Runtime-only changes have no native file to snapshot as recovery material, drift with whichever manager is active, and cannot satisfy the file-centric recovery contract.
- **NetworkManager writes — deferred.** The D-Bus API and keyfile semantics add substantial complexity, and NetworkManager is a desktop-oriented manager; a separate ADR would be required if it ever becomes a target.
- **ifupdown writes — rejected for the first slice.** `ifup`/`ifdown` are disruptive runtime operations with weaker Debian 13 tooling support and no independent rollback story.

### Conditions before any support claim

- Owner approval of this ADR.
- Disposable-VM evidence per ADR-0009 for the declared backend/release: native read/write, failure, recovery, disconnect, and reboot matrices (M4-N5), using the independent VM control channel.
- M4-N4 independent rollback: durable snapshot plus an armed watchdog that survives the original terminal, with confirmation/rollback race handling and reboot reconciliation.
- Refusal paths tested: `conflict`/`unknown` manager, external drift, stale plan, lock contention, and unsupported manager.

## Consequences

No network mutation code is written by this ADR. Read-only discovery and manager detection remain available and unchanged. Implementation of M4-N3 narrow writes may start only after owner approval; until then every network write operation remains absent or explicitly refused. If VM evidence shows the declared VM does not run systemd-networkd, this proposal must be revised rather than silently switching backends.

## Verification

Owner review of this ADR; then M4-N3 implementation with fixture tests and the M4-N4/M4-N5 disposable-VM matrices recorded as run manifests with observed results under `target/vm-evidence/`.

## Owner approval

**Pending.** This document is a proposal for owner review, not an accepted decision.
