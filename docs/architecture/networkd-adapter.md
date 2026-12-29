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

## Limited release-candidate apply build (ADR-0012)

The owner approved a limited Debian 13 amd64 live-apply scope for implementation
after the ADR-0012 release gates. The separate `network-apply` Cargo feature is
therefore available for a release-candidate build, but it is **disabled by
default and is not enabled in packages**. It uses the existing bounded system
information read to require `ID=debian`, a Debian 13 or 13.x version, and
`amd64`; it does not use the disposable VM DMI, environment, or interface test
guards. The backend still requires an exact eligible persistent networkd target,
root/sudo, plan-bound confirmation, and an armed recovery watchdog.

```sh
CARGO_TARGET_DIR=target/network-apply-release \
  cargo build -p servctl-cli --release --locked --features network-apply
```

Normal builds without this feature retain `unsupported_backend`. Enabling the
feature in a production package still requires the final release version/MSRV,
support matrix, signing/repository/artifact authentication, CI/provider, and
normal-build approvals listed in ADR-0012.

## Runtime verification and M4-N5 evidence

File hashes alone are not sufficient for a disruptive network change. Verification
uses `networkctl status` for the target's actual address, gateway, and DNS values,
in addition to the exact snippet fingerprint. During recovery, previous runtime
values are derived from the preserved snippet in recovery material.

At `ac2b823f1e6b47f4d537bc3a9fa58cf3e55a6c3b`, the guarded disposable Debian
13.8 QEMU target passed clean apply, external drift, SSH disconnect, host-controlled
reboot, confirmation/expiry, persistent timer/service recovery, unrelated-interface
preservation, lock contention, injected reload failure, and clean/idempotent disarm
matrices. The passed run IDs are `12f97044-bbd8-4b7a-81dc-e60c06cf9c97`,
`8f49ee3d-e17f-4654-8415-6ffd673ba68a`, `37bff293-72f8-4725-8d8a-27ec92f06edf`,
`90ccaaf4-03cc-4174-a573-c17672bead1a`, `c77aa804-c09a-4168-9f0d-b8c1175ec9d9`,
`e947e8f6-06a8-4b09-9e0d-c48e26923f46`, `0347c716-aab5-4729-96c7-cdac91f1e2eb`,
`03959340-bac5-424f-ac56-b4086cdebe3e`, `22e6349d-0744-4886-a8bc-a8fb3d95e144`,
and `eb09f7d8-8e38-4a40-b6d2-0cd9f8f48a0a`. Failed test-script attempts remain
preserved under `target/vm-evidence/` and are not counted as passes.

The normal CLI gate remains closed. These are development results for one guarded
VM configuration, not production use or a support claim; the owner must separately
authorize any live apply, support, or release.

## Release-candidate evidence at `8ca6842`

At `8ca68428f48423dc6c32483cd07af281e94c208a`, the separate `network-apply`
release-candidate build and the normal packaged binary were validated in the
same disposable Debian 13.8 amd64 QEMU target (snapshot `clean-m4n5`). The
Debian package `servctl_0.1.0_amd64.deb` SHA256 is
`01488606e5f0e91e3627723f500ea2f2c66d4f7216bafaf146cd10f94c3d6183`; container
lifecycle run `a6c2ac43-415e-45bc-b91a-39ed23121bba` passed all 13 steps at the
same revision. Three release-candidate QEMU runs passed:

- clean/gates `2ac72ba2-96e8-4699-ae05-8a7be786e912`: the normal packaged binary
  refused live apply with `unsupported_backend`, the release-feature binary
  refused the ineligible `ens3` target, and the release-feature apply/restore
  plus packaged `recovery-disarm` completed with exact restoration;
- preservation `67a2516b-c7f6-4430-bdf4-1b3a8c0b6483`: release-feature
  address/route/DNS changes were applied and verified while unrelated `ens3`
  runtime state and configuration remained unchanged, then the original snippet
  hash and all runtime values were restored exactly;
- reload failure `8a42271b-1667-435d-ae7f-6865aebae57b`: an injected first
  `networkctl reload` failure produced a `partial_or_uncertain`/
  `recovery_required` result, exact rollback to the previous state with a
  linked `rolled_back` operation, and exact restoration of the original
  snippet, runtime address, and `networkctl` binary.

These are release-candidate development results for one guarded VM
configuration. They do not enable the feature in packages, satisfy the remaining
ADR-0012 release gates (final version/MSRV, published support matrix,
signing/repository/artifact authentication, CI/provider selection, and
normal-build approval), or authorize production apply, publication, or support.
