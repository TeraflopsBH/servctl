# servctl release notes — draft

**Status:** draft for the unsigned `0.1.0` development package; not approved for
publication.  
**Date:** 2026-12-29  
**Development source revision:** `f93fc17af415e6d91d2229d1f4be666069b4268b`

This document describes the current local development snapshot. It is not a
final release announcement, a production support matrix, or authorization to
publish artifacts. Final version/package revision, release MSRV/toolchain
policy, production signing, repository publication, and owner publication
approval remain open.

## Development snapshot

servctl is a Debian-native, terminal-first administration tool with a shared
durable operation engine. This snapshot provides read-only diagnostics and
TUI read parity, plus native hostname changes and local account create/modify
operations with typed plans, authorization, journaling, verification, and
exact-file recovery.

### Advertised operations

Read-only operations:

- `system.info`
- `packages.status`
- `system.services`
- `accounts.directory`
- `network.interfaces`, `network.routes`, and `network.dns`
- `storage.block_devices`, `storage.mounts`, and `storage.swaps`
- `doctor`, operation history inspection, and TUI read-only execution

Mutation operations:

- `system.hostname.set`
- `accounts.user.create`
- `accounts.user.modify`
- `accounts.group.create`
- `packages.refresh` — **M3-04 increment 1: APT package list refresh with
  journaled runtime evidence and no automatic rollback; validated in the
  disposable VM at `f93fc17`**
- `system.services.start`, `system.services.stop`, `system.services.restart`,
  `system.services.enable`, and `system.services.disable` — **M3-03 service
  mutations with ADR-0013 recover-by-inverse; validated in the disposable VM
  at `cfc49f1`**
- `network.networkd.address.set`, `network.networkd.route.set`, and
  `network.networkd.dns.set` — **dry-run plans and M4-N4 recovery backend;
  normal builds keep live CLI apply disabled. The guarded M4-N5 disposable-VM
  matrices passed at `ac2b823`, and the default-closed `network-apply`
  release-candidate feature passed limited QEMU matrices at `8ca6842`, but
  separate owner authorization and the ADR-0012 release gates are still
  required**

The generic operations CLI also provides `list`, `show`, `reconcile`, and
`recover`. Reconciliation inspects native state without replaying writes;
linked recovery uses the operation's durable recovery material.

## Verified development boundary

| Environment | Current evidence and claim |
| --- | --- |
| Debian 13.8 amd64, disposable QEMU/KVM VM | Development validation for advertised reads, hostname/account/service mutations, package lifecycle, the guarded M4-N5 network recovery matrices at `ac2b823`, the limited `network-apply` release-candidate matrices at `8ca6842`, and the M3-03 service mutation matrix at `cfc49f1`. This is not a universal production support claim or live-apply authorization. |
| Debian 13 arm64 | Approved initial development/validation target, but no arm64 VM evidence has been recorded. |
| Debian 12 amd64 | Compatibility candidate only; no support claim or mutation evidence. |
| Zorin OS and other non-Debian/derivative hosts | Safe read-only diagnostics may be useful, but native mutation is not supported or authorized. |
| Docker containers | Container-only lifecycle evidence; not ADR-0009 VM or release acceptance. |

Support is per Debian release, architecture, operation, and backend. See
[ADR-0002](adr/0002-support-and-toolchain.md) for the bootstrap targets and
limits.

## Safety and recovery

Review every mutation with `--dry-run` before applying it. Mutations require
root or sudo and, on non-interactive stdin, `--yes` after plan review. Dry-run
plans do not write native state or acquire the mutation lock.

If an operation is interrupted or its outcome is uncertain:

1. Run `servctl operations list --json` and `servctl operations show ID`.
2. Run `servctl operations reconcile ID --json` to inspect state without
   replaying native writes.
3. Preview linked recovery with `servctl operations recover ID --dry-run`.
4. Run `servctl operations recover ID --yes` only after reviewing the plan.

Recovery verifies exact previous bytes and refuses to overwrite external or
ambiguous edits. `servctl doctor --json` reports unresolved operation records.
The JSON envelope, error codes, and exit-code contract are specified in
[the CLI contract](architecture/cli-contract.md); the operator procedure is in
[the operation contract](architecture/operation-contract.md).

## Packaging and uninstall

The development package is unsigned `0.1.0`, built through the local debhelper
workflow. The thin installer supports:

```sh
sudo sh packaging/install.sh --install-local /path/to/servctl_0.1.0_amd64.deb
sudo sh packaging/install.sh --install-repo REPOSITORY_URL KEY_URL
```

A signed local `file://` repository and a real APT upgrade were tested only in
a disposable VM. No external repository, production key, or production
publication is approved by this draft.

Package removal and purge do **not** delete operation history, audit records,
or recovery material under `/var/lib/servctl` and `/var/log/servctl`. Purge
removes the package payload and configuration conffile only. Manual state
cleanup requires separate operator review; unresolved recovery material must
never be deleted as part of package removal or purge. The package starts no
mandatory background service and supplies no maintainer script. It includes
inactive systemd recovery template units for the M4-N4 design; installation
does not enable them.

## Known limitations

- Package and storage mutations are not implemented or advertised. Service
  mutations (M3-03) are implemented under ADR-0013 with recover-by-inverse and
  passed the disposable-VM matrix at `cfc49f1`; M3-04 package mutations remain
  blocked pending a separate owner decision. Networkd address/route/DNS
  operations provide dry-run plans and the M4-N4 recovery backend. The M4-N5
  disposable-VM matrices passed at `ac2b823`, and the default-closed
  `network-apply` release-candidate feature passed limited QEMU matrices at
  `8ca6842`, but normal builds still refuse live network apply until the owner
  separately authorizes it and the ADR-0012 release gates are complete.
  ADR-0010 is approved only for M4-N3 planning/implementation with those
  limits; ADR-0011 remains proposed. ADR-0012 records the limited
  live-apply/support approval with release gates still pending.
- User/group deletion, UID/GID changes on existing users, and destructive
  account operations remain deferred.
- M3-03/M3-04 runtime-state mutations remain gated on a recovery-material
  design decision; untracked state files are not a substitute for the
  journal-first contract.
- No HTTP API, database, plugins, or independent web interface is included.
- Debian 13 arm64, Debian 12 amd64, other architectures, and production
  support claims are not established by the current amd64 QEMU evidence.
- The final release version/package revision, release MSRV/toolchain policy,
  production signing keys, repository metadata, artifact authentication, CI
  provider, and publication approval remain owner decisions.
- Schema 1 does not automatically rotate/delete audit records or operation
  recovery material. Configuration owner/permission hardening and an explicit
  native-command allowlist remain defense-in-depth work.

## Verification behind this draft

At source revision `ac2b823f1e6b47f4d537bc3a9fa58cf3e55a6c3b`, `make check`
passed formatting, Clippy with warnings denied, **223 Rust tests**, **37 Python
VM-harness tests**, **12 packaging tests**, and the locked release build.

The guarded M4-N5 disposable Debian 13.8 QEMU matrix passed clean apply
`12f97044-bbd8-4b7a-81dc-e60c06cf9c97`, external drift
`8f49ee3d-e17f-4654-8415-6ffd673ba68a`, SSH disconnect
`37bff293-72f8-4725-8d8a-27ec92f06edf`, host reboot
`90ccaaf4-03cc-4174-a573-c17672bead1a`, confirmation/expiry
`c77aa804-c09a-4168-9f0d-b8c1175ec9d9`, persistent timer/service recovery
`e947e8f6-06a8-4b09-9e0d-c48e26923f46`, unrelated-interface preservation
`0347c716-aab5-4729-96c7-cdac91f1e2eb`, lock contention
`03959340-bac5-424f-ac56-b4086cdebe3e`, injected reload failure
`22e6349d-0744-4886-a8bc-a8fb3d95e144`, and clean/idempotent disarm
`eb09f7d8-8e38-4a40-b6d2-0cd9f8f48a0a`. Container lifecycle run
`90e376cb-a0ae-4b37-865d-f8ca9b286c9a` passed all 13 steps; the ac2b823 package
SHA256 is `a5a858cd0fed240b566bc2046ee708b2c77f67575230acd811eba1036a8544ee`.
Failed test-script attempts remain preserved and are not counted as passes.

At source revision `8ca68428f48423dc6c32483cd07af281e94c208a`, `make check`
passed **224 Rust tests**, **37 Python VM-harness tests**, and **12 packaging
tests**, plus 14 CLI tests under each of the `network-apply`,
`network-apply-test`, and combined feature builds. The Debian package
`servctl_0.1.0_amd64.deb` SHA256 is
`01488606e5f0e91e3627723f500ea2f2c66d4f7216bafaf146cd10f94c3d6183`; container
lifecycle run `a6c2ac43-415e-45bc-b91a-39ed23121bba` passed all 13 steps. The
release-candidate QEMU runs passed clean/gates
`2ac72ba2-96e8-4699-ae05-8a7be786e912`, preservation
`67a2516b-c7f6-4430-bdf4-1b3a8c0b6483`, and reload failure with exact rollback
`8a42271b-1667-435d-ae7f-6865aebae57b`. These results are development evidence
for the named guarded configurations, not release acceptance or production
support.

At source revision `cfc49f1630e70228947a6d30bf35564166b1a60c`, `make check`
passed **237 Rust tests**, **37 Python VM-harness tests**, and **12 packaging
tests**. The M3-03 disposable Debian 13.8 QEMU run
`135ad3c8-b730-4a18-a8d3-57cac0e22cf2` passed dry-run cleanliness, clean and
idempotent start/stop, enable/disable readback, masked/protected/non-service
refusals, injected-failure `recovery_required` with linked inverse recovery to
the exact previous state, and automatic inverse recovery of a partial apply.
Two earlier test-script attempts are preserved as failed runs and are not
counted as passes. No service mutation was performed on the development host.

At source revision `e85ef027b969cf52b51821c59d8fdddc1158dce0`, `make check`
passed **243 Rust tests** (including **22 TUI tests**), **37 Python VM-harness
tests**, and **12 packaging tests**. The TUI now provides plan → confirm →
apply for every approved mutation (hostname, service, and account create/
modify) through the same engines and confirmation tokens as the CLI. TUI
apply was validated in the disposable VM (run `8c7c6797-1000-4ae7-969a-1eff22344677`:
service start, account user create, account user modify, and hostname set each
driven through plan confirmation and apply, with the journal recording every
mutation succeeded); no TUI apply was executed on the development host.

M3-04 increment 1 added `packages.refresh` at `f93fc17`: disposable VM run
`55475aad-4baa-4895-a802-12631bc5c5ee` passed dry-run cleanliness, clean
refresh, idempotent no_change, failed-with-unchanged-lists `failed`, partial
failure `recovery_required` with reconciliation unresolved, and
operator-driven recovery against an isolated local file repository. Package
install/upgrade remain increment 2 under the same no-automatic-rollback
policy.

Packaging at the same revision was verified reproducible: two independent
Debian 13 container builds produced byte-identical artifacts (main package
SHA256 `bfc783b64704d10569047d16a6c99414b8b09a63a51921b054b0869e8100fc6a`).
The container lifecycle matrix (run `e8004fd9-c5b4-4e4d-9fcc-37d5cdabaa25`)
and the disposable Debian 13.8 QEMU lifecycle matrix (run
`4deb66a1-f963-4517-95b0-6a1d1930dbdb`) each passed all 13 steps with that
package, including removal/purge preservation of operation history, audit
data, quarantine, and unresolved recovery material. These are development
results for the unsigned package, not production signing or publication
approval.

Disposition evidence also includes the M2-08 matrix in
[the development matrix](development/m2-08-matrix.md), hostname/account
mutation and linked-recovery runs, and earlier disposable package lifecycle
runs. These results are development evidence for the named guarded
configurations, not release acceptance or production support.

Before publication, the owner must approve the final release scope and support
matrix, complete production signing/repository/artifact authentication, and
approve publication explicitly.
