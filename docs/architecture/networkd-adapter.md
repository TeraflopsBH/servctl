# systemd-networkd adapter — plan-only M4-N3 slice

- Status: **Plan-only implementation; no network apply is authorized**
- Date: 2026-12-29
- Design: ADR-0010, approved by the owner for M4-N3 planning/implementation with safety limits

## Scope

The current backend supports dry-run plans for three operations:

- `network.networkd.address.set`
- `network.networkd.route.set`
- `network.networkd.dns.set`

It does not implement `MutationBackend`, an apply engine, or a live network write.
`servctl network mutate ...` without `--dry-run` is refused with
`unsupported_backend` before planning, native commands, or operation-state writes.
M4-N4 independent recovery and M4-N5 disposable-VM evidence remain mandatory
before any apply or support claim.

## Eligible native configuration

A target must be an existing regular file at:

```text
/etc/systemd/network/50-servctl-INTERFACE.network
```

The file must be a servctl-owned, versioned snippet with this strict shape:

```ini
# servctl-networkd-v1
[Match]
Name=INTERFACE

[Network]
Address=192.0.2.10/24
DNS=192.0.2.53

[Route]
Destination=0.0.0.0/0
Gateway=192.0.2.1
```

Only the existing `Address`, `DNS`, `Destination`, and `Gateway` directives are
replaceable. The backend does not create files or synthesize missing directives.
Unknown sections/directives, duplicate sections/directives, missing exact
`Name=INTERFACE`, missing required route pairs, CRLF, missing final newline, and
unsupported values are refused. Comments and unrelated bytes in the strict
snippet are preserved by the line-oriented transformation.

The interface name is limited to a conservative Linux name of at most 15 bytes.
Addresses and gateways must be numeric IPs; addresses and non-default route
destinations use CIDR notation. DNS currently accepts one numeric nameserver.

## Ownership and active-binding checks

Planning is refused unless all of these checks pass:

1. The eligible file exists below `/etc/systemd/network` and is a regular,
   non-symlink file readable through the bounded native-file helpers.
2. No other `.network` file in `/etc`, `/run`, `/lib`, or `/usr/lib` claims the
   interface by an exact or wildcard name. Empty or unnamed match sections in
   `/etc` or `/run` are also refused. Character classes are treated as
   potentially matching rather than guessed.
3. `/usr/bin/systemctl is-active systemd-networkd` returns `active` through the
   fixed bounded command runner.
4. `/usr/bin/networkctl status INTERFACE --no-pager` succeeds and identifies the
   exact eligible `/etc/systemd/network/50-servctl-INTERFACE.network` file as the
   active configuration.

These are read-only checks during planning. They do not acquire the mutation
lock or write journal, audit, recovery, or native state. Generated `/run`
configuration, netplan wildcards, symlinks, unsafe paths, and conflicting or
unknown ownership are not eligible targets.

## Plan and recovery contract

Each plan contains one structured change and one SHA-256 precondition for the
eligible file, typed non-empty parameters, the `network.set` capability, root
privilege, `recoverable` risk, native-readback verification, and the schema-1
plan digest. The plan summary is display text only and remains outside the
digest, as required by the schema-1 contract.

The exact previous file bytes must be captured as recovery material before any
future apply. File recovery alone is not sufficient for disruptive network
changes: M4-N4 must additionally provide an armed, independent rollback/watchdog,
confirmation/rollback race handling, connectivity verification, and reboot
recovery or an explicit refusal. No network apply may be enabled until those
mechanisms are implemented and tested in the eligible disposable VM target.
