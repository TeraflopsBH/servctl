# ADR-0012: Network apply and support scope

- Status: **Proposed — pending owner review**
- Date: 2026-12-29
- Review: M4-N2/M4-N5; implements ADR-0010 and ADR-0009
- Owner approval: **pending** — no live network apply or support claim is authorized by this ADR

## Context

ADR-0010 selected persistent, file-centric systemd-networkd configuration as the
first network write backend with strict ownership, verification, and independent
recovery limits. At `ac2b823f1e6b47f4d537bc3a9fa58cf3e55a6c3b`, the guarded
`network-apply-test` build passed the M4-N5 disposable Debian 13.8 amd64 QEMU
matrices for clean apply, external drift, SSH disconnect, host-controlled reboot,
confirmation/expiry, persistent timer/service recovery, unrelated-interface
preservation, lock contention, injected reload failure, and clean/idempotent
disarm. The exact run IDs and preserved failed attempts are recorded in
`docs/architecture/networkd-adapter.md` and `docs/development/bootstrap-status.md`.

Normal builds and the unsigned development package still refuse non-dry-run
network mutation. The test-only feature requires the compile-time feature,
`SERVCTL_NETWORK_APPLY_TEST=1`, the disposable VM DMI UUID, and interface
`servctl0`; it is not a production apply mechanism.

## Decision proposed for owner review

Consider a **limited Debian 13 amd64 live-apply increment** only after the owner
explicitly approves this ADR and the release prerequisites below. The proposed
scope is deliberately narrow:

- operations `network.networkd.address.set`, `network.networkd.route.set`, and
  `network.networkd.dns.set` only;
- active systemd-networkd with an exact, unambiguous, administrator-owned
  persistent target below `/etc/systemd/network`;
- Debian 13 amd64 with the validated recovery/watchdog design; no support claim
  for arm64, other Debian releases, other architectures, or other backends
  without separate evidence and approval;
- no NetworkManager or ifupdown writes, direct `ip`/netlink writes, manager
  migration, wildcard/generated targets, bridges, VLANs, bonds, firewall rules,
  storage mutations, service mutations, or package mutations.

This proposal does not itself enable apply. The normal CLI and package gate must
remain closed until the owner makes an explicit approval decision and the
following conditions are complete:

1. Final release version/package revision and release MSRV/toolchain policy are
   approved.
2. The published support matrix names the exact Debian release, architecture,
   operation, and backend scope; arm64 is either evidenced or explicitly excluded.
3. Production repository Release/InRelease signing, package indexes,
   signatures/checksums, standalone artifact authentication, trusted key
   documentation, and no-same-version-replacement policy are approved and tested.
4. CI/provider selection and the release-candidate VM matrix are approved.
5. The normal release binary and package are built without the disposable
   `network-apply-test` feature or its runtime environment/DMI guards. The test
   hook remains confined to the disposable VM and is not a support artifact.
6. Operators have the independent control-channel, dry-run/confirmation,
   watchdog, reconciliation, linked-recovery, and exact-restoration procedures
   documented in `docs/architecture/networkd-adapter.md` and `docs/user-guide.md`.

## Considered alternatives

- **Keep the normal gate closed and finish release infrastructure first.** This
  avoids treating one guarded VM matrix as production approval and remains the
  default while this ADR is pending.
- **Authorize only the limited scope above after explicit owner approval and the
  listed release gates.** This permits a reviewable release increment without
  implying universal network or platform support.
- **Enable the existing test hook in normal builds.** Rejected: the hook is
  deliberately bound to one disposable VM and is not a production authorization
  or support mechanism.

## Consequences

Until owner approval is recorded, normal non-dry-run network mutation returns
`unsupported_backend` before planning, native commands, or operation-state writes.
Read-only discovery and dry-run planning remain available. No production host
mutation, repository publication, signing-key creation, or support claim is
authorized by this document.

## Verification

Owner review of this ADR; then a normal-build gate test, a release-candidate
Debian 13 amd64 VM matrix covering apply/readback/recovery and unrelated-interface
preservation, and any additional architecture/backend evidence required by the
approved support matrix. The existing ac2b823 results are development evidence
for one guarded configuration, not release acceptance.

## Owner approval

**Pending.** This document is a proposal for owner review, not an accepted
decision or authorization for live apply, production use, publication, or support.
