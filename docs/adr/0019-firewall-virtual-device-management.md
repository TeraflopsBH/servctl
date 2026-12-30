# ADR-0019: Firewall and network virtual device management

- Status: **Approved by owner 2026-12-30** — M4-N6 implementation may proceed under this policy
- Date: 2026-12-30
- Review: M4-N6; implements the M4 high-risk gate and ADR-0009 test-isolation policy
- Owner approval: **approved 2026-12-30** — M4-N6 increments may proceed; all mutation testing remains confined to disposable VMs per ADR-0009

## Context

M4-N1 delivered read-only network discovery (interfaces, addresses,
routes, DNS, manager ownership). M4-N2 through M4-N5 established the
systemd-networkd persistent file-centric write pattern with independent
watchdog recovery (ADR-0010, ADR-0012). M4-N6 extends this to two
remaining network administration areas:

1. **Network virtual devices** — bridges, VLANs, and bonds, configured
   through networkd `.netdev` files under `/etc/systemd/network`.
2. **Firewall management** — nftables ruleset inspection and persistent
   rule configuration, owned through administrator-managed files.

Both areas share the same safety requirements as M4-N3/M4-N4: file-centric
recovery material, independent watchdog/rollback, protected-target
refusals, and disposable-VM evidence. Firewall changes are particularly
high-risk because an incorrect rule can sever all remote access.

## Decision (proposed)

### Scope: file-centric only, no runtime-only writes

All mutations operate on persistent configuration files:

- **Bridges/VLANs/bonds**: `.netdev` files under `/etc/systemd/network/`
  following the same ownership and binding rules as ADR-0010.
- **Firewall**: nftables ruleset files owned by the administrator
  (e.g. `/etc/nftables.conf` or included files under `/etc/nftables/`).
  Servctl never writes to runtime nftables state directly; all changes
  go through persistent files plus `nft -f` reload.

### Protected targets — always refused

1. The active default route's interface when changing its address/route
   without an armed watchdog (same as M4-N4).
2. Firewall rulesets that would drop the servctl control connection
   (SSH, API listener) without an explicit operator override.
3. Any networkd `.netdev` file that is generated, wildcard-matched, or
   owned by another manager (netplan, NetworkManager).
4. Any nftables file that is symlinked, in `/run`, or generated.

### Stable binding and revalidation

Every mutation plan binds its target files by path, size, and SHA-256
digest at plan time. Immediately before native action, files are
re-read and refused with `stale_plan` if changed. The same pattern as
ADR-0011 and ADR-0018.

### Typed confirmation

- Bridge/VLAN/bond creation: `ConfirmationPolicy::Reversible` with
  inverse-delete recovery (remove the created `.netdev` file).
- Firewall rule changes: `ConfirmationPolicy::Destructive` — firewall
  changes can sever connectivity, requiring explicit
  `--destructive-yes` confirmation.

### Independent recovery

Before any firewall or virtual-device apply, the M4-N4 watchdog pattern
(operation-bound persistent systemd timer/service) must be armed.
Firewall recovery restores previous file bytes via `nft -f` reload;
virtual-device recovery removes the created `.netdev` file and reloads
networkd.

### Read-only operations (no gate)

- `network firewall list` — list nftables tables, chains, and rules
  through bounded `nft list ruleset` parsing.
- `network bridges` / `network vlans` / `network bonds` — list existing
  virtual devices from networkd state.

## Considered alternatives

- **Runtime `ip link add` for bridges/VLANs** — rejected: no native file
  to snapshot as recovery material; changes vanish on reboot and drift
  with whichever manager is active.
- **Direct `nft` rule insertion** — rejected: runtime-only, no file
  recovery material, cannot satisfy the file-centric recovery contract.
- **NetworkManager for firewall** — rejected: nftables is the Debian 13
  native firewall backend; NetworkManager does not manage nftables rules.

## Consequences

No code is written by this ADR. Read-only network discovery remains
unchanged. M4-N6 implementation may start only after owner approval;
until then firewall and virtual-device write operations remain absent
or explicitly refused. The file-centric pattern established by ADR-0010
is reused; no new recovery model is required.

## Verification

Owner review of this ADR; then fixture tests for protected-target
refusals, file binding, digest verification, and confirmation policy;
plus disposable-VM evidence per ADR-0009 before any support claim.
Firewall matrices must include: clean rule add/remove, injected failure
with linked recovery, SSH-lockout prevention, unrelated-rule
preservation, and reboot persistence.
