# M4-N6 execution plan — firewall and network virtual device operations

Status: **complete** — all 4 increments implemented and VM-verified —
read-only inspection at `37d8dfb`, bridge/VLAN/bond CRUD at `3293e6c`,
firewall rule management at `afcdc51`, and VM evidence matrix at run
`7b0bac12` (14 tests passed including reboot persistence). Approved by
the owner 2026-12-30 together with
[ADR-0019](../adr/0019-firewall-virtual-device-management.md).

## 1. Owner-decided scope

Approved by the owner on 2026-12-30 together with ADR-0019.

M4-N6 covers the two remaining network administration areas from the
development plan:

- **Bridges/VLANs/bonds**: create and delete networkd `.netdev` files
  for virtual devices (file-centric, ADR-0010 pattern).
- **Firewall (nftables)**: inspect and manage persistent nftables
  ruleset files (file-centric, destructive confirmation).

## 2. Proposed increments

### Increment 1: Read-only firewall and virtual device inspection

- `network firewall list` — parse `nft list ruleset` output into typed
  tables/chains/rules. Read-only, no mutation gate.
- `network bridges` / `network vlans` / `network bonds` — list existing
  virtual devices from `ip -json link` and networkd state. Read-only.

### Increment 2: Bridge/VLAN/bond creation and deletion

- `network bridge create|delete NAME` — manage `.netdev` files for
  bridge devices under `/etc/systemd/network/`.
- `network vlan create|delete NAME` — manage `.netdev` files for VLAN
  devices (requires parent interface).
- `network bond create|delete NAME` — manage `.netdev` files for bond
  devices.
- Recovery: inverse-delete (remove the created `.netdev` file) with
  digest-verified previous-state evidence.
- Confirmation: `Reversible` (inverse delete restores prior state).

### Increment 3: Firewall rule management

- `network firewall rule add|remove` — manage rules in an
  administrator-owned nftables file.
- Recovery: exact previous file bytes staged as recovery material,
  restored via `nft -f` reload.
- Confirmation: `Destructive` — firewall changes can sever connectivity.
- Protected: rules that would drop the control connection are refused
  without explicit override.

### Increment 4: VM evidence matrix

All increments follow ADR-0009 disposable-VM testing with the M4-N4
watchdog pattern armed for any apply.

## 3. Safety policy

- All mutations are file-centric: snapshot previous file bytes as
  digest-verified recovery material before any native action.
- Protected targets refused: generated/wildcard networkd files,
  symlinked nftables files, rulesets that would drop the control
  connection.
- M4-N4 watchdog armed before any firewall or virtual-device apply.
- `stale_plan` revalidation on all bound file identifiers.
- Disposable-VM evidence required per ADR-0009 before any support claim.

## 4. Dependencies

- ADR-0019 (this plan's recovery policy) — **approved 2026-12-30**
- ADR-0010 (networkd file-centric pattern) — approved
- ADR-0012 (network apply support with limits) — approved
- M4-N4 watchdog implementation — done

## 5. Out of scope

- Runtime-only `ip link add` / direct `nft` insertion
- NetworkManager D-Bus writes
- ifupdown writes
- Firewall rule generation from high-level policies (servctl manages
  explicit rules only, never auto-generates firewall policy)
