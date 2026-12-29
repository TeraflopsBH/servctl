# systemd-networkd adapter — recovery-gated M4-N3/M4-N4 slice

- Status: **Recovery backend implemented; live network apply remains disabled pending M4-N5 disposable-VM evidence**
- Date: 2026-12-29
- Design: ADR-0010, approved by the owner for M4-N3 planning/implementation with safety limits; the owner selected the operation-bound persistent systemd template timer/service for M4-N4

## Scope

The backend supports typed, digest-bound dry-run plans for three operations:

- `network.networkd.address.set`
- `network.networkd.route.set`
- `network.networkd.dns.set`

It also implements the `MutationBackend` inspection, recovery-material, apply,
verification, and recovery contract for those plans. The apply path is present
in the backend but is deliberately not exposed by `servctl network mutate`:
without `--dry-run`, the CLI still returns `unsupported_backend` before
planning, native commands, or operation-state writes. No live network apply,
production use, or support claim is authorized until M4-N5 VM evidence and a
separate owner approval are complete.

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
replaceable. The backend does not create files or synthesize missing
directives. Unknown sections/directives, duplicate sections/directives, missing
exact `Name=INTERFACE`, missing required route pairs, CRLF, missing final
newline, and unsupported values are refused. Comments and unrelated bytes in
the strict snippet are preserved by the line-oriented transformation.

The interface name is limited to a conservative Linux name of at most 15
bytes. Addresses and gateways must be numeric IPs; addresses and non-default
route destinations use CIDR notation. DNS currently accepts one numeric
nameserver.

## Ownership and active-binding checks

Planning, inspection, apply, verification, and recovery are refused unless all
of these checks pass:

1. The eligible file exists below `/etc/systemd/network` and is a regular,
   non-symlink file readable through the bounded native-file helpers.
2. No other `.network` file in `/etc`, `/run`, `/lib`, or `/usr/lib` claims the
   interface by an exact or wildcard name. Empty or unnamed match sections in
   `/etc` or `/run` are also refused. Character classes are treated as
   potentially matching rather than guessed.
3. `/usr/bin/systemctl is-active systemd-networkd` returns `active` through the
   fixed bounded command runner.
4. `/usr/bin/networkctl status INTERFACE --no-pager` succeeds and identifies
   the exact eligible `/etc/systemd/network/50-servctl-INTERFACE.network` file
   as the active configuration.

These checks do not make the current netplan-generated `/run` wildcard
configuration eligible. Generated `/run` configuration, netplan wildcards,
symlinks, unsafe paths, and conflicting or unknown ownership are not eligible
targets. The VM target must instead provide a persistent exact-match file under
`/etc/systemd/network` and an independent control channel.

## Plan and recovery contract

Each plan contains one structured change and one SHA-256 precondition for the
eligible file, typed non-empty parameters, the `network.set` capability, root
privilege, `recoverable` risk, native-readback verification, and the schema-1
plan digest. The plan summary is display text only and remains outside the
digest, as required by the schema-1 contract.

The exact previous file bytes are captured as recovery material before any
apply. The backend refuses stale preconditions, external or ambiguous edits,
and recovery-material digest mismatches. Recovery restores the exact previous
bytes, performs the explicitly defined Debian 13 `networkctl reload` followed by
`networkctl reconfigure INTERFACE` sequence, and verifies the restored state
before reporting `Restored`. Debian 13 does not support `reload
--no-reconfigure`; `reload` applies changed `.network`/`.netdev` files and
reconfigures their matching interfaces, while the explicit reconfigure command
is the final named-target boundary. The VM matrix must prove that no unrelated
interface changes during either step.

## Independent persistent watchdog (M4-N4)

The apply path arms an operation-bound persistent recovery unit **before** the
first snippet write:

```text
/usr/lib/systemd/system/servctl-network-recovery@.service
/usr/lib/systemd/system/servctl-network-recovery@.timer
/var/lib/servctl/operations/OPERATION_ID/recovery/watchdog.json
```

The state file is mode `0600`, schema-versioned, and bound to the original
operation ID, plan digest, unit name, and armed state. It is recovery metadata,
not a replacement for the operation journal or recovery manifest. The package
installs the templates but does not enable them or start a mandatory background
service.

The timer starts `servctl-network-recovery@OPERATION_ID.service`, which runs:

```text
/usr/bin/servctl network recovery-run OPERATION_ID --json
```

The recovery service first reads the durable journal and reconciles unresolved
operations without replaying native writes. If recovery is still required, it
creates and executes a linked recovery operation with a fresh root/systemd
principal and a short-lived plan-bound confirmation token. A terminal successful
operation is disarmed only after desired file and runtime readback matches. A
terminal failed or rolled-back operation is disarmed only after the previous
file and runtime values are verified from recovery material. Otherwise the
watchdog remains armed.

The operator-only `servctl network recovery-disarm OPERATION_ID` path performs
the same clean-terminal readback check but does not reconcile or write network
state. Sensitive `systemctl` and `networkctl` commands use the non-killing
sensitive command path on timeout or output failure; an uncertain outcome is
left for journal reconciliation rather than hidden by a generic SIGKILL.

## Disposable-VM-only apply build (M4-N5)

The production CLI and normal Debian package never enable live apply. For the
M4-N5 disposable matrix only, a separate test binary may be built with:

```sh
CARGO_TARGET_DIR=target/network-apply-test \
  cargo build -p servctl-cli --release --locked --features network-apply-test
```

That feature is not enabled by `make check` or the package build. The test binary
additionally requires `SERVCTL_NETWORK_APPLY_TEST=1`, the exact disposable VM
UUID `e3eac639-1eae-43f0-bb7b-9cb2f12fcd9c` from DMI, and interface `servctl0`.
Any other interface, UUID, environment, or a normal binary retains the
`unsupported_backend` refusal before planning or state writes. The test binary
and its hash must be recorded with the VM run; it is not a production or support
artifact.

## Runtime verification and remaining gates

File hashes alone are not sufficient for a disruptive network change. Verification
uses `networkctl status` for the target's actual address, gateway, and DNS values,
in addition to the exact snippet fingerprint. During recovery, previous runtime
values are derived from the preserved snippet in recovery material.

M4-N5 must still test the eligible isolated VM target for arming, apply failure,
terminal disconnect, lock contention, clean-outcome disarm/no-op, recovery, and
reboot. The current CLI gate remains closed until those matrices pass and the
owner separately authorizes apply/support/release.
