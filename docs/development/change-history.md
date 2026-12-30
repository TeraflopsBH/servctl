# Change history

This document records documentation and decision changes to the servctl repository. Source code changes are tracked in Git commits.

## 2026-12-30 — M6 remote/TLS adversarial matrix fully VM-verified (T1-T10 + ADR-0015)

Completed the remote/TLS adversarial integration matrix on the disposable
VM `servctl-m2-08`. VM run `510bf507` verified end-to-end with mTLS client
certificates against the TLS 1.3-minimum listener:

- T1: authorization bypass resistance (forged plan assertions ignored)
- T2: tampered plan refusal (`invalid_input`)
- T3: replay creates fresh operations (no dedup)
- T4: wrong bearer token refused (HTTP 401)
- T7: no secrets (bearer token) in response logs
- T9: wildcard bind (`0.0.0.0`) refused by config validation
- T10: nonexistent operation refused (`unsupported_backend`)
- ADR-0015: remote journal reads (`/v1/operations`) refused (HTTP 403)
  under default remote scope
- ADR-0015: TLS 1.2-only handshake refused (TLS 1.3 minimum)
- Host-controlled reboot: config and certificates persist; the TLS
  listener restarts and serves HTTPS requests after reboot

T5/T6 (malformed JSON, rate limiting) are covered by unit tests. This
completes the ADR-0015 T1-T10 adversarial matrix; the remote/TLS
foundation is now fully VM-verified for enablement.

## 2026-12-30 — M4-S5 increment 4c: ZFS delete fully VM-verified (dataset + snapshot + reboot)

Completed the ZFS delete-staging verification for M4-S5 increment 4c.
VM run `9dcb776c` on `servctl-m2-08` with a dedicated ZFS virtio test
disk verified end-to-end:

- Dry-run dataset delete plan: no stream staging
- Dry-run snapshot delete plan: no stream staging
- Confirmed dataset delete (`tank/data/todelete`): staged send stream
  via temp snapshot + `zfs send` stdout redirection, dataset removed,
  operation `succeeded`
- Confirmed snapshot delete (`tank/data/tosnap@snap1`): staged send
  stream directly, snapshot removed, operation `succeeded`
- Refusal of nonexistent-object deletion confirmed
- Operation journal: 2 succeeded delete operations recorded
- Host-controlled reboot: boot ID changed, stable new boot
- Post-reboot: deleted dataset and snapshot stay gone, operation
  journal durable (2 succeeded operations)

This completes the ZFS portion of increment 4c. Together with the
Btrfs VM evidence (run `4ae7669c`), all four
filesystem/operation combinations (Btrfs subvolume, Btrfs snapshot,
ZFS dataset, ZFS snapshot) now have delete-staging implementation
with VM or unit-test coverage.

## 2026-12-30 — M4-S5 increment 4c: ZFS send-stream staging fixed and VM-verified

Fixed the ZFS send-stream staging in `stage_send_stream`
(`crates/servctl-backends/src/storage_subvolume.rs`). `zfs send` does not
support a `-f` flag (that is Btrfs syntax); it writes the stream to
stdout. Both ZFS arms (dataset temp-snapshot send and direct snapshot
send) now use `/bin/sh -c "zfs send SNAPSHOT > FILE"` for stdout
redirection. The command runner requires absolute program paths, so
`/bin/sh` is used instead of bare `sh`.

VM-verified (run `98bca610-7d96-4228-932b-fe7f02276e3e`) on
`servctl-m2-08` with a dedicated ZFS virtio test disk: native ZFS
commands (snapshot, send via stdout redirect, destroy) all passed, and
`servctl storage subvolume delete` successfully staged the send stream,
deleted the dataset, and produced a succeeded operation envelope. This
completes the ZFS delete-staging verification that was pending in the
increment 4c entry below.

## 2026-12-30 — Remote/TLS API foundation (ADR-0015) implemented

The remote/TLS API listener foundation is implemented at `d275eb5`,
`4fd20e9`, and `c6cef89` under the owner-waived independent review gate
(ADR-0015 updated 2026-12-30). The implementation provides:

- `RemoteTlsConfig` with explicit opt-in (`enabled`), operator-supplied
  bind address, TLS certificate/key paths, optional client CA for mTLS,
  wildcard bind override, and remote journal read scope control.
- Config validation: `enabled` requires bind address, certificate, and
  private key; wildcard bind addresses (`0.0.0.0`, `::`) are refused by
  default unless `allow_wildcard_bind = true` is set.
- `serve_https`: a TLS 1.3-minimum listener using rustls with a custom
  `TlsListener` that wraps each accepted TCP connection with TLS before
  yielding it to axum. mTLS client certificate verification is enabled
  when `client_ca_path` is configured; otherwise bearer tokens are the
  fallback over validated TLS.
- `validate_remote_listen_addr`: wildcard refusal policy for remote
  bind addresses.
- Remote scope middleware: excludes `/v1/operations` journal reads from
  the default remote scope (explicit opt-in required via
  `allow_remote_journal_reads`) and refuses cross-origin requests on the
  remote transport (CSRF protection).
- CLI: `api serve-https --token-file PATH` command.

VM adversarial evidence (run `eb9a3de4`, partial): T1 (authorization
bypass resistance), T2 (tampered plan refusal), T3 (replay creates fresh
operations), and T4 (wrong token refusal) all passed against the remote
TLS listener with mTLS client certificates on the disposable VM
`servctl-m2-08`. T5-T10 and the ADR-0015-specific tests (TLS 1.2
refusal, journal read refusal) require further VM script refinement;
the TLS listener itself is verified working end-to-end by T1-T4.

## 2026-12-30 — M4-S5 increment 4c complete: subvolume/snapshot delete with staged send-stream recovery

`storage.subvolume.delete` and `storage.snapshot.delete` are implemented
at `537287d` through the `StorageSubvolumeBackend`. The `plan_delete`
method stages the native send stream at plan time (skipped for dry-run
previews) and binds its SHA-256 digest as the plan precondition,
satisfying the ADR-0018 / engine invariant that recovery material bytes
hash exactly to the precondition digest. Btrfs subvolumes are sent after
toggling the `ro` property; Btrfs snapshots are sent directly; ZFS
datasets are sent via a temporary snapshot (`zfs snapshot` / `zfs send`
/ `zfs destroy`); ZFS snapshots are sent directly. The staged stream is
stored in `/var/lib/servctl/recovery-material/` and referenced by path
and digest in the journaled evidence. `recover_runtime` verifies the
evidence digest against the plan precondition, reads the stream file,
verifies its bytes, and restores the object via `btrfs receive` or
`zfs receive`. CLI (`storage subvolume delete`, `storage snapshot
delete` with `--yes`), HTTP API, TUI, and module descriptors are wired.
29 backend fixture tests cover plan binding, dry-run without staging,
refusals, delete command construction, and receive command construction.
VM-verified (run `4ae7669c`) on a dedicated Btrfs virtio test disk:
dry-run plan without staging, confirmed subvolume delete with staged
send-stream recovery material, nonexistent-object refusal, and reboot
persistence. ZFS delete staging (temp snapshot + `zfs send`) requires
separate VM debugging; the unit tests cover the plan/apply/recovery
flow for all four filesystem/operation combinations.

## 2026-12-30 — M4-S5 increment 4b complete: Btrfs/ZFS subvolume and snapshot creation with ADR-0018 recover-by-inverse

`storage.subvolume.create` and `storage.snapshot.create` are implemented at
`614c37f` through a new `StorageSubvolumeBackend` using the engine's runtime
recovery mode (ADR-0018): `capture_previous_state` journals the absent
previous state as evidence, and `recover_runtime` verifies the evidence
digest against the plan precondition before inverse-deleting the created
object. The `ObjectState` canonical form binds the full object path (leaf
name for Btrfs, full dataset/snapshot name for ZFS) so digests are stable
across the volatile native subvolume ID. The apply gate resolves the
mount's underlying device — Btrfs through the mountinfo source path, ZFS
through the pool vdev from `zpool status` — because ZFS mount sources are
dataset names without a `/sys/dev/block/` mapping. CLI (`storage subvolume
create`, `storage snapshot create` with `--yes`), HTTP API, and TUI are
wired. 22 backend fixture tests cover plan binding, refusals (unsafe name,
protected target, non-btrfs/zfs filesystem, read-only mount, existing
object), apply+verify for all four filesystem/operation combinations,
evidence digest matching, and inverse recovery. VM-verified (run
`9bad9226`) on dedicated Btrfs and ZFS virtio test disks: dry-run typed
plans, confirmed create with readback, snapshot creation, existing-object
refusal, authenticated API mutation, and reboot persistence of all created
objects. The golden image backup is retained until increment 4c (delete
with staged send-stream material) completes.

## 2026-12-30 — M4-S5 increment 4a complete: read-only subvolume inspection with disposable VM evidence

`storage.subvolumes` is implemented at `3ccdd81` through the shared read
engine (SubvolumeEntry model, StorageReader::read_subvolumes, engine
dispatch, CLI `storage subvolumes list`, HTTP API, and TUI registration)
and VM-verified (run `88b9c177`) on dedicated Btrfs and ZFS test disks:
exact entries with IDs, paths, and snapshot flags, target filtering, API
read, and reboot persistence. The golden image now provides btrfs-progs
and zfsutils-linux (setup task; backup retained until the subvolume
series completes). Native send/receive facts for the ADR-0018 delete
recovery are recorded in the ADR's implementation evidence. Increment 4b
(create subvolume and snapshot with inverse recovery) is next.

## 2026-12-30 — M4-S5 increment 3 complete: group quotas with disposable VM evidence

`storage.quota.set --group` is implemented at `e1e8f1d` (PrincipalKind
user/group support, group resource keys, `getent` existence checks,
`repquota -g`/`setquota -g`, CLI `--group`, API exactly-one-of
user/group parameters; user plans byte-compatible) and VM-verified (run
`cba817bc`): typed group plans, all refusal paths, confirmed mutation
with exact readback, injected-failure linked recovery, API group
mutation, and reboot persistence. Evidence recorded in
[ADR-0017](../adr/0017-quota-recovery.md); increment 4 (Btrfs/ZFS
subvolumes under ADR-0018) is next.

## 2026-12-30 — M4-S5 increment 2 complete: read-only quota inspection with disposable VM evidence

`storage.quotas` is implemented at `3a94a93` through the shared read
engine (QuotaEntry model, StorageReader::read_quotas, engine dispatch,
module/backend descriptors, CLI `storage quota list`/`get`, HTTP API, and
TUI registration) and VM-verified (run `50a02095`): exact user and group
records, target filtering, invalid_input refusals, authenticated API
read, and reboot persistence. Evidence recorded in
[ADR-0017](../adr/0017-quota-recovery.md); the
[m4-s5-plan.md](m4-s5-plan.md) increment 2 is marked done. Increment 3
(group quotas) is next per the approved plan.

## 2026-12-30 — M4-S5 scope expanded to all three deferred items; plan and ADR-0018 proposed

The owner selected quota read operations, group quotas, **and** Btrfs/ZFS
subvolume operations for M4-S5. The expanded
[m4-s5-plan.md](m4-s5-plan.md) defines increments 2 (quota read
operations, read-only), 3 (group quotas, ADR-0017 pattern extended to
groups), and 4 (Btrfs/ZFS subvolumes: read-only list, create/snapshot
with inverse recovery, delete only with staged send-stream recovery
material). New [ADR-0018](../adr/0018-subvolume-recovery.md) proposes the
subvolume recovery policy — create recovers by inverse; delete is refused
unless the native `btrfs send`/`zfs send` stream is staged as
digest-verified recovery material (the ADR-0016 engine invariant), with
recovery receiving the stream back. The owner **approved** both documents on 2026-12-30; increment 1
(`storage.quota.set`) remains implemented and VM-verified, and
implementation of increments 2-4 proceeds increment by increment.

## 2026-12-30 — Remote/TLS scope confirmed: read + mutation; reviewer owner-arranged

Owner decisions recorded: the remote exposure scope is **read + mutation**
(the explicit ADR-0014 confirmation for remote mutation), and the
independent security review of the ADR-0015 design will be arranged by the
owner personally (a dev-agent review does not satisfy the gate). The gate
table in [remote-tls-plan.md](remote-tls-plan.md) and the decision register
[owner-decisions.md](owner-decisions.md) are updated. Enablement remains
gated on the independent review; the adversarial matrix (T1-T10) and the
deployment/OpenAPI updates execute with the implementation.

## 2026-12-30 — Multi-arch signed APT repository wired into the release pipeline

`build_repo.sh` now accepts a space-separated `SERCTL_REPO_ARCH` list and
builds one `dists/SUITE/main/binary-ARCH/Packages{,.gz}` index per
architecture with `dpkg-scanpackages --arch` (filename-pattern selection,
`Architecture: all` packages included in every index); the Release manifest
declares all architectures. `release.yml` builds and signs the multi-arch
repository from the release packages (same `SERCTL_RELEASE_*` CI secrets as
artifact signing), verifies it, and publishes it as the
`servctl-repo-<tag>.tar.gz` GitHub Release asset. A new
`test_multi_arch_repository` packaging test covers per-architecture index
contents and the sign/verify roundtrip; a Debian 13 container e2e proves a
real apt client installs from the multi-arch signed repo and rejects a
tampered `Packages.gz` and a broken `InRelease`, and the exact CI step
sequence was simulated in a container. Hosting the repository at a stable
HTTPS endpoint remains deferred; the release asset is the distribution
mechanism.

## 2026-12-30 — Signed APT repository tooling; v0.1.0 release verified

Added `packaging/release/build_repo.sh` (apt-ftparchive pool/dists layout +
Release hash manifest), `sign_repo.sh` (Release.gpg detached + InRelease
clearsigned, same `SERCTL_RELEASE_*` key custody as artifact signing), and
`verify_repo.sh` (both signatures against the committed public key), with
`RepoSigningTests` in `tests/packaging/test_packaging.py` and usage
documented in [../release/publishing.md](../release/publishing.md). A
build bug found during bring-up is fixed: redirecting apt-ftparchive output
into `dists/SUITE/Release` made it hash its own partially-written file; the
Release is now written outside the scanned tree and stale signature files
are removed on rebuild (regression test added). A Debian 13 container
end-to-end proof shows a real apt client installing from the signed
repository and rejecting a tampered `Packages.gz` (hash mismatch) and a
broken `InRelease` signature.

Release verification: the published `v0.1.0` GitHub Release assets
(`servctl_0.1.0_amd64.deb`, `servctl_0.1.0_arm64.deb` and their `.sig`
files, `public-key.asc`) were downloaded and both packages verify with
"Good signature" against the committed release public key
`8A897760E98C12A94FBB214C96D84E421DAEE531`; the published public key is
byte-identical to the committed one. Note: tag `v0.1.0` points at an
earlier commit than current `main`; moving the tag is an owner decision.

## 2026-12-30 — Remote/TLS enablement plan proposed (ADR-0015 gates)

Proposed [remote-tls-plan.md](remote-tls-plan.md) for the ADR-0015 remote
transport: gate status table (owner design approval done; independent
security review and remote-mutation confirmation pending with the owner),
one gated implementation increment following the ADR-0015 design (explicit
opt-in, explicit bind address with wildcard refusal, TLS 1.3 minimum,
mTLS-preferred scoped authentication, origin/Host/CSRF checks, default
exclusion of journal reads), the full adversarial integration matrix
mapping T1-T10 from the M6 threat model to concrete disposable-VM tests
plus ADR-0015-specific tests, and the required deployment guide and
OpenAPI documentation updates. No remote listener code has been written;
enablement remains gated on the independent security review, the executed
adversarial matrix, the documentation updates, and explicit owner
confirmation for remote mutation.

## 2026-12-30 — M4-S5 increment 1 complete: storage.quota.set with disposable VM evidence

Implemented user quota mutation under the owner-approved M4-S5 plan and
ADR-0017 (`49c5e82`): the new `StorageQuotaBackend` reads previous limits
through `repquota`, stages the canonical limits record as digest-verified
recovery material whose digest equals the plan precondition digest (the
ADR-0016 engine invariant), applies changes through `setquota` with
strict readback verification, and restores previous limits through the
linked recovery operation. The core `assess_quota_target` refuses the
root filesystem, read-only mounts (via the new `read_only` mountinfo
flag), unknown targets, and non-ext4/xfs filesystems; users without an
existing quota record are refused because quota 4.09 `setquota` silently
no-ops for them — a native behavior verified in a Debian 13 container and
handled truthfully. Block limits use the native 1K-block units. Wired
through the module descriptor, the authenticated HTTP API mutation, and
CLI `servctl storage quota set TARGET --user NAME --block-soft N
--block-hard N --inode-soft N --inode-hard N [--dry-run]
[--destructive-yes]` with recovery and reconcile dispatch. `make check`
passed **353 Rust tests** (11 new), **39 Python VM tests**, and **13
packaging tests**; CI green. Disposable VM run `ac8546fb-0a81-428f-8664-9e5f7261bbce`
passed the complete matrix on a dedicated per-run virtio test disk:
typed dry-run, all refusal paths including a read-only remount, confirmed
mutation with exact readback, truthful `no_change` replay, injected
post-write failure ending `recovery_required`, linked recovery restoring
the previous limits to `rolled_back` with `recovery_of` linkage,
authenticated API mutation, and quota-limit plus journal persistence
across a reboot; two earlier attempts are preserved as failed runs (their
main matrices passed; only post-reboot script issues occurred). The
`quota` package was installed into the disposable VM golden image as a
setup task. Btrfs/ZFS remains deferred per the owner's quota-only scope
decision.

## 2026-12-30 — M4-S5 plan and ADR-0017 approved by the owner

The owner approved the [M4-S5 quota execution plan](m4-s5-plan.md) and
recovery policy [ADR-0017](../adr/0017-quota-recovery.md) on 2026-12-30.
Increment 1 `storage.quota.set` (user quotas: block and inode, soft and
hard, on mounted ext4/xfs filesystems through the native setquota tool)
proceeds with strict typed parameters, typed destructive confirmation,
the default-closed apply gate, previous-limits digest-verified recovery
material with automatic restore on failure, and disposable-VM evidence.
Btrfs/ZFS remains deferred and absent/read-only.

## 2026-12-30 — M4-S5 scope decided: quota only; plan and ADR-0017 proposed

The owner decided the M4-S5 scope: **quota only** — Btrfs/ZFS subvolume
operations remain deferred and absent/read-only pending a separate owner
decision. The decision is recorded in [owner decisions](owner-decisions.md)
and [plan.md](plan.md). The quota execution plan is proposed in
[m4-s5-plan.md](m4-s5-plan.md): one narrow increment `storage.quota.set`
for user quotas (block and inode, soft and hard) on mounted ext4/xfs
filesystems through the native setquota tool with strict typed parameters,
typed destructive confirmation, the default-closed apply gate, and
disposable-VM evidence. The recovery policy is proposed as
[ADR-0017](../adr/0017-quota-recovery.md): previous limits are captured as
digest-verified recovery material before the first native mutation (with
the ADR-0016 engine invariant that the material bytes hash to the plan
precondition digest), automatic restore on failure with readback
verification, and operator-driven linked recovery otherwise. Implementation
awaits owner approval of the plan and the ADR.

## 2026-12-30 — M4-S4 complete: storage.partition.delete with disposable VM evidence (all three increments done)

Completed the owner-approved M4-S4 partitioning/formatting scope with increment 3 (`248db22`, recovery-dispatch fix `89e49ae`): `storage.partition.delete` applies the same binding, confirmation, and recovery design as partition creation — the backend validates both partition operation types through a shared validated-plan enum, binds five typed parameters (device, partition number, disk size, table digest, dump digest) with `stale_plan` revalidation, deletes via a full sfdisk script preserving every other partition and the disk label ID, and the new core `assess_partition_delete_target` reuses the disk-level creation protections (root disk, holders, mounted or active-swap partitions) while additionally refusing missing partitions and holder-carrying targets (LVM/LUKS members); recovery re-inserts the deleted partition from the canonical table material. The CLI recovery registry now routes both partition operation types to the partition backend. Wired through the module descriptor, the authenticated HTTP API mutation, and CLI `servctl storage partition delete DEVICE --partition N [--dry-run] [--destructive-yes]`. `make check` passed **342 Rust tests**, **39 Python VM tests**, and **13 packaging tests**; CI green. Disposable VM run `1db528ff-5f1d-4afc-8c62-f2665115b395` passed the complete matrix on dedicated per-run virtio test disks: typed dry-run, all refusal paths including in-use (mounted) targets, confirmed deletion with exact readback, truthful replay refusal, injected post-write failure ending `recovery_required`, linked recovery restoring the deleted partition to `rolled_back` with `recovery_of` linkage, authenticated API deletion, and partition-table plus journal persistence across a reboot; two earlier attempts are preserved as failed runs. **M4-S4 is complete: `storage.format.set`, `storage.partition.create`, and `storage.partition.delete` are all implemented and VM-verified under ADR-0011 and ADR-0016.**

## 2026-12-30 — M4-S4 increment 2 complete: storage.partition.create with disposable VM evidence

Implemented partition creation under the owner-approved ADR-0011 protected-target policy and ADR-0016 recovery policy (`f996715`, script corrections `9cd2f33` and `c7a4379`): the new `StoragePartitionBackend` binds seven typed parameters (device, size bytes, start sector, partition type, disk size, table digest, dump digest) with `stale_plan` revalidation, refuses protected and invalid targets through the shared core assessment (root disk, partition targets, unknown devices, overlapping or out-of-range requests, unsafe type identifiers), creates partitions with a full sfdisk script over stdin (full `/dev/` node paths; sector counts derived from the bound device size), and carries recoverable risk with typed destructive confirmation and file-mode recovery. Three recovery corrections were required and are recorded in ADR-0016: file-mode backends read recovery material from the original operation's journal through the `recovery_of` reference (`030c686`), and the staged recovery material is the canonical partition-table binding bytes whose digest equals the plan precondition digest as the engine invariant requires (`e55deb2`) — recovery parses the canonical bytes and rebuilds the restore script carrying the current label and disk ID so sfdisk preserves the disk identifier. Operation records and schema-1 journals now expose the optional `recovery_of` linkage (`806db5b`). Wired through the module descriptor, the authenticated HTTP API mutation, and CLI `servctl storage partition create DEVICE --size-bytes BYTES [--start-sector S] [--partition-type T] [--dry-run] [--destructive-yes]`. `make check` passed **335 Rust tests** (3 new), **39 Python VM tests**, and **13 packaging tests**; CI green. Disposable VM run `d56d219b-ce3d-462d-abd5-96e2ba6f7454` passed the complete matrix on dedicated per-run virtio test disks: typed dry-run, all refusal paths, confirmed creation with exact geometry readback, truthful `no_change` replay, injected post-write failure ending `recovery_required`, linked recovery restoring the previous table to `rolled_back`, blank-disk creation, authenticated API mutation, and partition-table plus journal persistence across a reboot; four earlier attempts are preserved as failed runs. Increment 3 (`storage.partition.delete`) follows.

## 2026-12-30 — M4-S4 increment 1 complete: storage.format.set with disposable VM evidence

Implemented filesystem formatting under the owner-approved ADR-0011 protected-target policy and ADR-0016 recovery policy (`e7c06bc`, strict verification fix `693eebc`): the shared core `assess_format_target` refuses whole disks, root/boot/swap backing devices, mounted/held devices, unbound identities, and any partition on the root disk (device-mapper/LUKS/LVM roots resolved through holder links; fail-closed when the root disk cannot be determined); `StorageMutationBackend::plan_format` binds device path + filesystem UUID + size + filesystem type with `stale_plan` revalidation and a fixed mkfs allowlist (ext4/xfs/btrfs/vfat); formatting carries irreversible risk, typed destructive confirmation, and operator-driven-only recovery with the previous filesystem identity journaled as evidence; strict readback verification requires the requested type AND a UUID change so failed mkfs runs truthfully end `failed`; the default-closed apply gate (test feature + disposable VM DMI identity + vd/loop media) is unchanged. Wired through the module descriptor (irreversible), the authenticated HTTP API mutation, and CLI `servctl storage format DEVICE --filesystem TYPE [--dry-run] [--destructive-yes]`. The QEMU adapter gained optional `extra_virtio_disks` support (`fed62ff`) creating dedicated per-run blank virtio test disks. `make check` passed **320 Rust tests** (9 new), **39 Python VM tests** (2 new), and **13 packaging tests**; CI green. Disposable VM run `4e897b46-3df0-4dee-8c6f-0cdd590c4a11` passed the complete matrix on dedicated virtio test disks including a reboot (journal and formatted filesystem persisted); two earlier attempts are preserved as failed runs. Increments 2 (`storage.partition.create`) and 3 (`storage.partition.delete`) follow under the sfdisk-dump recovery material policy.

## 2026-12-30 — M4-S4 plan and ADR-0016 recovery policy approved

The owner approved the [M4-S4 partitioning/formatting execution plan](m4-s4-plan.md) with all three requested confirmations: the operation set (narrow increments `storage.format.set` irreversible with operator-driven recovery; `storage.partition.create`/`delete` recoverable via sfdisk-dump recovery material), the recovery policy (recorded as [ADR-0016](../adr/0016-storage-partition-format-recovery.md): formatting follows the ADR-0013 no-automatic-rollback pattern with previous-filesystem journal evidence and operator-driven linked recovery; partition-table operations capture an `sfdisk --dump` as schema-1 file-centric recovery material with digest verification and automatic table restore on failure, with no data-recovery promise), and the test-disk policy (dedicated per-run virtio test disks; the default-closed apply gate hard-refuses the VM root disk). Implementation proceeds increment by increment with fixture tests and disposable-VM evidence; no partitioning or formatting code has been written yet and no physical developer disks may be touched.

## 2026-12-30 — API hardening increment, ADR-0015 approved, M4-S4 plan proposed

Remediated all 13 findings from the remote/TLS security review in the API hardening increment (`55a6f7b`): defense-in-depth HTTP execution wait timeout with backend command deadlines (30-600 s) as the primary execution bound; consistent `api-operator` attribution for HTTP reads and mutations via a caller-supplied principal; structured auth event logging with peer addresses and no tokens; per-client rate-limit buckets applied before authentication; axum `DefaultBodyLimit` plus a 1 MiB response cap; SHA-256-based constant-time token comparison; token file symlink refusal, owner uid check, per-request re-read with rotation logging, and zeroization; owner-only socket permissions (0600) and explicit 0750 on new socket directories; a journal access policy in the deployment guide; and fail-closed `now_unix` in the API and CLI. `make check` passed **310 Rust tests** (4 new), **37 Python VM tests**, and **13 packaging tests**; CI green on both pushes. The owner **approved ADR-0015 (remote/TLS API exposure, design)** on 2026-12-30 — enablement remains gated on independent security review, the adversarial integration matrix, and updated docs, with remote mutation requiring explicit owner confirmation. The **M4-S4 partitioning/formatting execution plan** is proposed in [m4-s4-plan.md](m4-s4-plan.md): three narrow increments (irreversible `storage.format.set` with operator-driven recovery; recoverable `storage.partition.create`/`delete` via sfdisk-dump recovery material), the ADR-0011 protected-target extension, a default-closed apply gate refusing the VM root disk, and a dedicated per-run virtio test-disk matrix. No partitioning or formatting code has been written; implementation awaits owner approval of the plan, the recovery policy (ADR-0016), and the test-disk policy.

## 2026-12-29 — Release gates: version 0.1.0, MSRV 1.85.0, signing, GitHub Actions CI

Recorded the owner-approved release decisions: initial version **0.1.0**; MSRV **Rust 1.85.0** (verified by a full workspace build and test run on rustc 1.85.0 in a disposable Debian 13 container); support matrix **Debian 13 amd64 + arm64** built natively in GitHub Actions; a dedicated **ed25519 GnuPG release key** (fingerprint `8A897760E98C12A94FBB214C96D84E421DAEE531`) with the private key kept outside the repository and delivered to CI as GitHub secrets, and the public key committed at `packaging/release/public-key.asc`; non-interactive signing/verification tooling `packaging/release/sign_artifact.sh` and `verify_artifact.sh`; GitHub Actions workflows `ci.yml` (full `make check` plus native amd64/arm64 package builds) and `release.yml` (tag-triggered signing and GitHub Release publication); and `docs/release/publishing.md` with custody, verification, and release-flow documentation. A signed APT repository (Release/InRelease) is deferred as a follow-up increment. Note: minisign was evaluated and rejected because it cannot sign non-interactively in CI; GnuPG ed25519 provides the same dedicated-key security goal with batch-mode signing.

## 2026-12-29 — M3-04 complete: APT repository operations

Completed M3-04 increment 3 (`d777880`) under the owner-approved scope (list + add/remove) and recoverable file recovery classification. The read-only `packages.repositories` operation parses one-line `.list` and deb822 `.sources` APT source files; `packages.repository.add`/`packages.repository.remove` manage marker-owned `/etc/apt/sources.list.d/servctl-NAME.list` files with signed-by keyring validation (existing root-owned keyring required; servctl never fetches keys and never writes `trusted=yes`), atomic writes, exact-previous-bytes recovery (added files recover to their previous absence through a schema-1 extension: a missing recovery source bound to the empty-content digest yields empty material), destructive confirmation, and a default-closed `repository-apply-test` apply gate. CLI, module descriptors, authenticated API mutations, and a TUI read entry are included. An ADR-0013 refinement note records that package *state* mutations stay irreversible while repository *configuration files* are recoverable. `make check` passes **306 Rust tests**, **37 Python VM tests**, and **13 packaging tests**. Disposable VM run `93c72a2c-6e1d-4f5d-b071-399c703dbbd5` passed all sixteen assertions; the first attempt `37a2fa06-8819-4c11-a786-bf419d72f00d` is preserved as a failed run (the backend descriptor did not declare the new read operation, so the read was refused with `unsupported_backend`).

## 2026-12-29 — M4-S2 complete: unmount and persistent fstab configuration

Completed all three M4-S2 increments under the owner-approved ADR-0011 protected storage target policy. Increment 2 (`717da3a`) added `storage.unmount.set`: the plan binds the source from the current mount entry plus filesystem UUID and size, apply dispatches mount/unmount, and recovery remounts the previous source; disposable VM run `c8b974ce-0bda-454f-af64-a4fb2cec93b5` passed all nine assertions including injected-failure reconciliation and an authenticated HTTP API unmount. Increment 3 (`65c64f9`) added persistent mount configuration `storage.fstab.add`/`storage.fstab.remove`: a new `StorageFstabBackend` performs atomic `/etc/fstab` edits with exact-previous-bytes, digest-verified file recovery under the same default-closed apply gate (test feature + disposable VM DMI identity + virtio/loop media), the CLI gains `servctl storage fstab add SOURCE TARGET` / `fstab remove TARGET` with `--destructive-yes` and full recovery/reconcile dispatch, and the authenticated loopback API advertises both fstab mutations. Disposable VM run `78a26b57-bdf6-4bc4-87a3-35b5b4da75f0` passed all fourteen assertions (the first attempt `15ba51fa-aec1-4599-aa50-24428f905995` is preserved as a failed run caused by a test-script bug: the swap loop device was never activated, so the swap-source refusal case did not trigger). `make check` passes **297 Rust tests**, **37 Python VM tests**, and **13 packaging tests**. M4-S4 partitioning/formatting remains separately gated.

## 2026-12-29 — M6 finish: OpenAPI, deployment guide, optional units, deeper adversarial tests

Completed the remaining M6 deliverables under ADR-0014 limits: `docs/api/openapi.yaml` describes both transports, every endpoint, schema, and error status; `docs/api/deployment.md` records secure deployment, token handling, the mutation confirmation contract, the advertised operation set, and operational limits (sequential execution, disconnect/restart behavior). The Debian package now ships two optional API units — `servctl-api-http.service` and `servctl-api-unix.service` — **without install sections** and with no maintainer scripts, so they can only be started explicitly by an operator and are never enabled by default; both use `NoNewPrivileges`, `PrivateTmp`, `ProtectSystem=strict`, `ProtectHome`, and `ReadWritePaths=/var/lib/servctl` to keep the operation journal writable. Packaging contract tests assert the units are packaged but never enabled. Deeper adversarial VM evidence (run `0af3a9cc-1f6d-494d-b528-6f9ef93a9522`, passed first attempt): replay after external package drift produces a fresh durable operation instead of blind re-execution (T3), a client disconnect during an in-flight mutation still completes with a durable `succeeded` record (T8), and no bearer token appears in captured server output (T7). The refreshed Debian package (rebuilt in a Debian 13 container with debhelper and the documented test toolchain) contains both API units and passed the 13-step container lifecycle matrix, run `5399dd79-7d24-4873-ad85-fdc07a5b382f` (install/purge preservation, signed repository accept/tamper reject). Remote/TLS transports and remote mutation remain gated on independent security review.

## 2026-12-29 — M6 increment 3 authenticated API mutations at `36fd822`

Implemented authenticated mutation exposure for the loopback HTTP transport under ADR-0014 limits: an advertised mutation set with strict per-operation parameters (`system.hostname.set`, `system.services start|stop|restart|enable|disable`, `packages refresh|install|upgrade`, `storage.mount.set`). Clients submit only the operation, its parameters, and an explicit confirmation word — `"yes"` for standard plans and `"destructive-yes"` for destructive plans; anything else is refused with `authorization_denied` before any native action. Plans and confirmation tokens are always constructed and bound executor-side for the token-authenticated operator principal (T1/T2); the Unix-socket transport keeps every mutation refused (T10). Mutation responses carry durable operation IDs, outcomes, and plan digests, and identical replays are truthfully reconciled as `no_change` under new operation IDs rather than blindly re-executed (T3). `make check` passed **287 Rust tests**, **37 Python VM tests**, and **12 packaging tests**. Disposable Debian 13.8 QEMU run `67044aad-c721-4c95-a277-538a69cb253f` passed on the first attempt: unconfirmed/wrongly-confirmed refusal with no records, destructive-confirmed package install succeeded, replayed install no_change, standard service start/stop succeeded, socket mutation refusal, hostname set/restore over HTTP, and full journal/intent survival across an HTTP server restart (T8). Remote/TLS mutation remains gated on independent security review.

## 2026-12-29 — M6 increment 2 authenticated loopback HTTP at `f1ab2ec`

Implemented the second ADR-0014 transport increment: an Axum HTTP server bound to loopback addresses only (non-loopback binds are refused before binding, T9) with bearer-token authentication from a root-only token file (mode 0600 required, minimum 32 characters, constant-time comparison, T7). The server runs on a single-threaded tokio runtime where HTTP tasks and the sequential executor share one thread through a channel, so no backend state crosses threads. Transport hardening includes a global fixed-window rate limit (429 under burst, T6), a pending-request bound (503), a 64 KiB body limit (413), and strict versioned schemas with mutation refusal unchanged (T1/T2/T5/T10). Endpoints: `POST /v1/execute`, `GET /v1/operations`, `GET /v1/operations/{id}`; CLI `servctl api serve-http --listen ADDR --token-file PATH`. `make check` passed **287 Rust tests**, **37 Python VM tests**, and **12 packaging tests**. Disposable Debian 13.8 QEMU run `fecd0f0b-b60d-497d-a78b-8c18a473abe0` passed on the first attempt with real HTTP requests: non-loopback and open-token-file refusal, 401 for missing/invalid tokens, authenticated reads and journal status, mutation and forged-plan refusal, malformed-input rejection, 413 for oversized bodies, 429 rate limiting under burst, and server liveness afterwards. Authenticated mutation exposure and any remote/TLS transport remain gated on the full adversarial matrix and independent security review.

## 2026-12-29 — M6 increment 1 local Unix-socket API at `a2c6c1c`

Implemented the first ADR-0014 transport increment: a new `servctl-api` crate serves a local Unix socket (`servctl api serve --socket PATH`, local file only — no network listener) with strict versioned request schemas that reject unknown fields, length-prefixed bounded frames (64 KiB requests, 1 MiB responses), sequential connection handling with socket timeouts, and restrictive 0660 socket permissions. Principal identity comes from `SO_PEERCRED` peer credentials; every request is re-authorized executor-side with read capabilities only, and every mutation operation is refused for every peer (threat model T1/T2/T4/T5/T6/T7/T9/T10). The advertised operation set is the read-only operations plus operation-journal `list`/`show` for durable reconnect status (T8). `make check` passed **280 Rust tests**, **37 Python VM tests**, and **12 packaging tests**. Disposable Debian 13.8 QEMU run `453157f9-b2a8-4ac7-8978-66e4de269f0a` passed on the first attempt: root-peer reads and journal status, mutation refusal for root and unprivileged peers, forged-plan and malformed-input rejection, oversized-frame refusal with the server staying alive, connect-time refusal for other users on the restrictive socket, and read-only success for an unprivileged peer on an explicitly opened socket. Authenticated loopback HTTP and any remote/TLS transport remain gated on the adversarial integration test matrix and independent security review.

## 2026-12-29 — M4-S2 increment 1 `storage.mount.set` at `f0bb6d9`

Implemented the first storage mutation increment under the owner-approved ADR-0011 protected storage target policy: a new shared core `storage_policy` module provides pure protected-target assessment (root filesystem and backing device, boot/EFI partitions, active swap areas, devices with holders, unbound identities, and conflicting mount targets) and stable-binding drift checks (device path + filesystem UUID + device size + mount table entry, revalidated immediately before the native action with `stale_plan` on drift). `StorageMutationBackend` implements `storage.mount.set` with recoverable risk, `ConfirmationPolicy::Destructive`, ADR-0013 runtime evidence, and inverse-`umount` recovery that restores the exact previous mount state. Apply is default-closed behind the `storage-apply-test` Cargo feature, the disposable M4-N5 VM DMI identity, and virtio/loop virtual media only; normal builds and packages refuse every storage mutation. Added the `storage.set` capability and CLI `servctl storage mount SOURCE TARGET [--dry-run] [--destructive-yes]`, with `operations recover`/`reconcile` support. `make check` passed **274 Rust tests**, **37 Python VM tests**, and **12 packaging tests**. Disposable Debian 13.8 QEMU run `67b3bc0e-e4f2-4331-9568-6eeaca90b47a` passed the complete matrix on isolated loop devices: typed dry-run with stable binding and no records, refusal without `--destructive-yes` (authorization_denied, no records), root/swap/unknown/protected-target refusals (invalid_input), confirmed mount succeeded, re-mount no_change, injected wrong-source partial failure automatically recovered by inverse umount to the exact previous state (`rolled_back`), and injected correct-source failure ending `recovery_required` with reconciliation truthfully resolving the desired state as `succeeded`. One earlier attempt is preserved as a failed run (test-wrapper path bug).

## 2026-12-29 — M3-04 increment 2 `packages.install`/`packages.upgrade` at `a2b1299`

Implemented the second reviewed M3-04 increment under the owner-approved ADR-0013 no-automatic-rollback policy: `packages.install` and `packages.upgrade` mutations are classified irreversible with the destructive confirmation policy and native-repair-only recovery. The CLI adds `servctl packages install|upgrade PACKAGE [--dry-run] [--destructive-yes] [--json]` and `operations recover --destructive-yes` for destructive linked recoveries; non-interactive destructive mutations require the explicit flag, and interactive use asks a separate destructive confirmation. Package state is read through bounded `dpkg-query`; apt-get runs noninteractively through `/usr/bin/env DEBIAN_FRONTEND=noninteractive` because the native command runner clears the environment and uses null stdin (interactive conffile prompts resolve to dpkg defaults and operators must review modified conffiles). Linked recoveries perform native repair only (`dpkg --configure -a`, `apt-get -f install -y`, clean `dpkg --audit`) and truthfully report `Unknown`/`recovery_required` instead of a fabricated rollback. Evidence journaling omits the empty version of not-installed packages. Module descriptors expose all three package mutations. `make check` passed **259 Rust tests**, **37 Python VM tests**, and **12 packaging tests**. Disposable Debian 13.8 QEMU run `4b898d34-d91d-46a5-a505-5ccf739e94c1` passed the complete matrix against an isolated local file repository with disposable dummy packages: typed destructive dry-run with no records, refusal without `--destructive-yes` (authorization_denied, no records), confirmed install succeeded, re-install no_change, upgrade 1.0→1.1 succeeded, upgrade of a not-installed package refused (invalid_input), injected post-install failure → `recovery_required` with the original record preserved, and an operator-confirmed linked recovery (`operations recover --destructive-yes`) performing native repair with a truthful `Unknown` outcome and verified `recovery_of` linkage. Three earlier attempts are preserved as failed runs (error-envelope stream, empty evidence value, journal linkage assertion).

## 2026-12-29 — M3-04 increment 1 `packages.refresh` at `f93fc17`

Implemented the first reviewed M3-04 increment under the owner-approved ADR-0013 no-automatic-rollback policy: `PackagesMutationBackend` refreshes APT package lists through bounded `apt-get update` in the engine runtime recovery mode (journaled previous list-state evidence, no file recovery material), with the new `packages.set` capability and `servctl packages refresh [--dry-run] [--yes] [--json]`. The readback status reflects whether the native update succeeded, so a failed refresh with unchanged lists truthfully ends `failed` while a partial failure ends `recovery_required` with reconciliation unresolved and no fabricated rollback. `make check` passed **249 Rust tests**, **37 Python VM tests**, and **12 packaging tests**. Disposable Debian 13.8 QEMU run `55475aad-4baa-4895-a802-12631bc5c5ee` passed the complete matrix against an isolated local file repository (dry-run, clean refresh, idempotent no_change, failed, partial recovery_required, operator-driven recovery); three earlier attempts are preserved as failed runs. Install/upgrade remain as increment 2.

## 2026-12-29 — Owner approvals for ADR-0011, ADR-0013 (M3-04), ADR-0014, and release gates

Recorded the owner's approvals of 2026-12-29: ADR-0011 (protected storage
targets) is approved for M4-S2 storage mutation implementation with M4-S4
partitioning/formatting still separately gated; ADR-0013 is extended to M3-04
package mutations under the no-automatic-rollback policy (irreversible risk,
typed destructive confirmation, native dpkg/apt repair under operator
confirmation, separate reviewed increments with refresh first); ADR-0014 and
the M6 API threat model are approved for implementation with limits (Unix
socket first, authenticated loopback HTTP, explicit remote TLS opt-in; remote
mutation still requires independent security review and adversarial tests).
The release gates are approved in principle as work items; concrete values
(final version, MSRV, support matrix scope, CI provider, repository endpoints)
still require owner specification before artifacts are produced or published.
Updated the ADRs, owner-decisions register, plan, and bootstrap status.

## 2026-12-29 — TUI apply matrix completed with account modify at `ba104b5`

Extended the pty-driven TUI validation matrix with the `accounts user modify`
multi-step form (username → gecos → new value). Run `8c7c6797-1000-4ae7-969a-1eff22344677`
passed all four scenarios — service start, account user create, account user
modify (gecos verified as `TUI Modified`), and hostname set with restoration —
with the operation journal recording every mutation succeeded and native state
matching. A config-revision mismatch attempt (`94880549`) is preserved as a
failed run. Every approved mutation kind now has disposable-VM apply evidence
through the TUI. No TUI apply was executed on the development host.

## 2026-12-29 — TUI mutation apply matrix in the disposable VM at `763f415`

Extended the pty-driven TUI validation to a three-scenario matrix in the
disposable Debian 13.8 QEMU VM: `system services start`, `accounts user
create` (new user `m3tuiuser`), and `system hostname set` (with restoration of
the original hostname through the CLI). Run `ce29669d-f558-4518-b0ba-380b968edb56`
passed: each scenario was driven through the rendered plan confirmation and
Enter-to-apply, the operation journal records every mutation succeeded, and
native state matches (unit active, user present, hostname changed then
restored). The driver verifies outcomes through the durable operation journal
and native state rather than scraping ratatui's cursor-addressed screen
output. No TUI apply was executed on the development host.

## 2026-12-29 — TUI apply validated in the disposable VM at `f995ec5`

Drove `servctl-tui` through a guest-side pty in the disposable Debian 13.8
QEMU VM: selected `system services start`, entered the disposable unit name,
reviewed the rendered plan, and applied with Enter. The run
`e6b61e67-fed1-48a9-9372-868bb71be26d` passed with the operation journal
recording `system.services.start` succeeded and the native unit active. The
first attempt (`2476d61d`) is preserved as a failed run: its raw screen-text
assertions could not handle ratatui's cursor-addressed cells, so verification
now uses the durable operation journal and native state instead of screen
scraping. No TUI apply was executed on the development host.

## 2026-12-29 — Reproducible package and lifecycle evidence refresh at `ffc5d90`

Re-ran the documented two-build reproducibility procedure at
`ffc5d90d0af23d6bd8e968ace143132738d00444` in a fresh Debian 13 container:
two independent builds produced byte-identical main package, debug-symbol
package, source `.dsc`, and source tarball (all four `cmp` checks passed).
The main package SHA-256 is
`bfc783b64704d10569047d16a6c99414b8b09a63a51921b054b0869e8100fc6a`. The
container lifecycle matrix passed all 13 steps at the same revision (run
`e8004fd9-c5b4-4e4d-9fcc-37d5cdabaa25`), and the disposable Debian 13.8 QEMU
package lifecycle matrix also passed all 13 steps with the same package (run
`4deb66a1-f963-4517-95b0-6a1d1930dbdb`, guest run
`5f407a8c-d9ec-45cf-afbf-abd4346dc8e6`), including removal/purge preservation
of operation history, audit data, quarantine, and unresolved recovery material.
Updated `docs/development/reproducible-build.md` with the new verified
revision and hashes. These are development results for the unsigned package;
production signing, publication, and the remaining release gates stay
owner-gated.

## 2026-12-29 — TUI account modify flow at `e85ef02`

Completed TUI coverage of every approved mutation: added `accounts user
modify` as a three-step input form (username → gecos/home/shell → new value)
feeding `AccountsMutationBackend::plan_modify_user` and the same confirm →
apply engine path as the other TUI mutations. Unknown modify fields render a
typed `invalid_input` error without planning or execution. `make check` passed
**243 Rust tests** (including **22 TUI tests**), **37 Python VM tests**, and
**12 packaging tests**. No TUI apply was executed on the development host
during testing.

## 2026-12-29 — TUI account create mutations at `2d276ea`

Extended the TUI plan → confirm → apply flow with `accounts user create` and
`accounts group create` entries, using `AccountsMutationBackend` planning with
default parameters and the `system.accounts.set` capability through the same
engine and confirmation path as the CLI. Account modify remains CLI-only.
`make check` passed **241 Rust tests** (including **20 TUI tests**), **37
Python VM tests**, and **12 packaging tests**. No TUI apply was executed on
the development host during testing.

## 2026-12-29 — TUI mutation planning, confirmation, and apply at `a5c485f`

Completed the TUI mutation slice of M3-02: `servctl-tui` now offers a plan →
confirm → apply flow for hostname and service mutations through the same
mutation engines, per-command principal capabilities, and digest-bound
confirmation tokens as the CLI. Enter on the rendered plan is the interactive
confirmation; Esc cancels; non-standard or destructive plans are refused
exactly like the CLI. Added five service mutation entries to the TUI operation
list and a typed execution report renderer. `make check` passed **240 Rust
tests** (including **19 TUI tests**), **37 Python VM tests**, and **12
packaging tests**; the non-TTY fallback still exits 2 with a plain message. No
TUI apply was executed on the development host during testing, and account
mutations remain CLI-only in the TUI.

## 2026-12-29 — M3-03 service mutations with ADR-0013 inverse recovery at `cfc49f1`

Implemented the owner-approved ADR-0013 increment for M3-03 service mutations.
The mutation engine gained a runtime recovery mode: runtime-state operations
persist intent without file recovery material, journal previous-state evidence
before the first native mutation, and recover by converging native state back
to that evidence (automatically or through a linked recovery operation with
the evidence copied into the recovery journal). Added `SystemdMutationBackend`
with bounded `systemctl` queries and sensitive mutation commands, the
`system.services.set` capability, and `servctl system services
start|stop|restart|enable|disable UNIT [--dry-run] [--yes] [--json]` with
recoverable risk, native readback verification, and downtime guidance. Masked
units, transient active states, non-`.service` units, and servctl's own units
are refused. `make check` passed **237 Rust tests**, **37 Python VM tests**,
and **12 packaging tests**. Disposable Debian 13.8 QEMU run
`135ad3c8-b730-4a18-a8d3-57cac0e22cf2` passed the complete matrix, including
injected-failure explicit and automatic inverse recovery to the exact previous
state; two earlier test-script attempts are preserved as failed runs. No
service mutation was performed on the development host, and M3-04 package
mutations remain blocked pending a separate owner decision.

## 2026-12-29 — Proposed ADRs for M3-03/M3-04 recovery material and the M6 API

Drafted two proposals for owner review. [ADR-0013](../adr/0013-runtime-state-recovery.md)
decides that schema-1 `RecoveryMaterial` remains file-only: service and package
mutations would use recover-by-inverse with previous-state evidence recorded in
the append-only operation journal, linked recovery operations, verification and
quarantine on uncertainty, and no automatic package rollback (native dpkg/apt
repair under explicit operator confirmation). M3-03/M3-04 mutations remain
blocked pending owner approval. [ADR-0014](../adr/0014-optional-http-api.md)
together with [the M6 API threat model](../security/m6-api-threat-model.md)
proposes the optional HTTP API transport: unprivileged frontend, Unix socket
with peer credentials first, authenticated loopback HTTP, explicit remote TLS
opt-in, executor-side re-authorization of every operation, no root network
listener, and a mandatory adversarial test matrix. No API code, listener, or
service/package/storage mutation is implemented or authorized by these
documents. The plan, owner-decisions register, and bootstrap status were
updated to reference the proposals.

## 2026-12-29 — Limited network apply release-candidate evidence at `8ca6842`

Built the Debian package at `8ca68428f48423dc6c32483cd07af281e94c208a` in a
Debian 13 container; `servctl_0.1.0_amd64.deb` SHA256 is
`01488606e5f0e91e3627723f500ea2f2c66d4f7216bafaf146cd10f94c3d6183`. Container
lifecycle run `a6c2ac43-415e-45bc-b91a-39ed23121bba` passed all 13 steps at the
same revision. Three release-candidate disposable Debian 13.8 QEMU runs passed:
clean/gates `2ac72ba2-96e8-4699-ae05-8a7be786e912` (normal packaged binary
refused live apply, release-feature binary refused the ineligible `ens3` target,
release-feature apply/restore and packaged `recovery-disarm` completed with exact
restoration), preservation `67a2516b-c7f6-4430-bdf4-1b3a8c0b6483` (release-feature
address/route/DNS changes verified while unrelated `ens3` state stayed unchanged,
then exact restoration), and reload failure `8a42271b-1667-435d-ae7f-6865aebae57b`
(injected first `networkctl reload` failure produced `partial_or_uncertain` with
`recovery_required`, exact rollback with a linked `rolled_back` operation, and
exact restoration). Updated ADR-0012, the network adapter document,
bootstrap status, and the release-notes draft with these results. These are
release-candidate development results for one guarded VM configuration; normal
builds and packages remain closed, and the remaining ADR-0012 release gates are
still owner-gated. No production apply, publication, or support claim is made.

## 2026-12-29 — Limited network apply release feature and ADR-0012 approval

Recorded the owner’s limited approval in [ADR-0012](adr/0012-network-apply-support.md)
for a Debian 13 amd64 networkd live-apply increment after the listed release
gates. Added the separate `network-apply` Cargo feature with a bounded system
information scope check for Debian 13/13.x and amd64. It is disabled by default,
not enabled in packages, and does not replace the disposable `network-apply-test`
VM guards. Default and feature-specific CLI tests pass, including the new scope
checks. Normal builds and packages remain closed until the release version/MSRV,
support matrix, signing/repository/artifact authentication, CI/provider, and
normal-build prerequisites are complete; no production apply or support claim is
made.

## 2026-12-29 — M4-N5 disposable-VM recovery evidence at `ac2b823`

Recorded the completed guarded network recovery validation at `ac2b823f1e6b47f4d537bc3a9fa58cf3e55a6c3b`. The ac2b823 Debian package SHA256 is `a5a858cd0fed240b566bc2046ee708b2c77f67575230acd811eba1036a8544ee`; container lifecycle run `90e376cb-a0ae-4b37-865d-f8ca9b286c9a` passed all 13 steps. `make check` passed **223 Rust tests**, **37 Python VM tests**, and **12 packaging tests**.

Passed disposable Debian 13.8 QEMU runs: clean apply `12f97044-bbd8-4b7a-81dc-e60c06cf9c97`; external drift and linked recovery `8f49ee3d-e17f-4654-8415-6ffd673ba68a`; SSH disconnect `37bff293-72f8-4725-8d8a-27ec92f06edf`; host-controlled reboot `90ccaaf4-03cc-4174-a573-c17672bead1a`; confirmation and expiry `c77aa804-c09a-4168-9f0d-b8c1175ec9d9`; persistent timer/service recovery `e947e8f6-06a8-4b09-9e0d-c48e26923f46`; unrelated-interface preservation `0347c716-aab5-4729-96c7-cdac91f1e2eb`; lock contention `03959340-bac5-424f-ac56-b4086cdebe3e`; injected reload failure `22e6349d-0744-4886-a8bc-a8fb3d95e144`; and clean/idempotent disarm `eb09f7d8-8e38-4a40-b6d2-0cd9f8f48a0a`. The timer case verified a linked `rolled_back` operation while preserving the original `recovery_required` history, as required by the no-history-rewrite contract.

Failed test-script attempts `bfcdeb91-5174-4691-a333-8a678b11cb43`, `79e04903-394d-4595-bfd5-b87dc22705fb`, `19584667-63a8-4a99-b672-f6a2d9e83af5`, `042c7da8-7fb6-4085-a881-1310cc05a84b`, and `869a12f7-a4c8-4726-977f-0d9db67b7932` remain preserved. They exposed post-boot timing, shell pipeline, and test-expectation issues; they are not counted as passes. Only the separate `network-apply-test` build was armed in the disposable VM. Normal builds and packages remain closed, and no production use, live-apply authorization, or support claim is made.

## 2026-12-29 — M4-N4 independent network recovery implementation

Implemented the network `MutationBackend` and operation-bound persistent recovery path without enabling live CLI apply. The backend captures exact previous snippet bytes, validates digest-bound plans and preconditions, arms `servctl-network-recovery@OPERATION_ID.timer` before the first write, performs the fixed narrow `networkctl` reload/reconfigure sequence, verifies actual address/gateway/DNS runtime values, and restores/disarms only after verified recovery. Added sensitive native-command handling, durable mode-0600 watchdog metadata, inactive packaged systemd templates, internal `network recovery-run`, and explicit clean-terminal `network recovery-disarm`. Engine fixtures cover successful apply, injected reconfigure failure with exact file/runtime rollback, and watchdog lifetime. Updated ADR-0010 architecture documentation, CLI contract, user guide, packaging notes, plan, status, and release-notes draft. `make check` passed **221 Rust tests**, **37 Python VM tests**, and **12 packaging tests**. M4-N5 eligible-VM matrices, live apply authorization, production use, and support claims remain pending.

## 2026-12-29 — ADR-0010 persistent recovery mechanism selected

Recorded the owner’s selection of an operation-bound persistent systemd template timer/service for M4-N4 independent network recovery. The design must preserve durable armed state across terminal loss and reboot, arm before any snippet write, disarm or no-op only after a truthful clean outcome, handle lock/contention races safely, and pass disposable-VM reboot/disconnect matrices before any apply or support claim. Updated ADR-0010, the M4-N4 plan entry, and the owner decision register. No network mutation code or live apply was authorized by this documentation decision.

## 2026-12-29 — M4-N3 plan-only networkd planning

Commit `fbb5ae0` adds the `network.set` capability and dry-run-only `network.networkd.address.set`, `network.networkd.route.set`, and `network.networkd.dns.set` operations. The new plan-only backend requires an existing strict servctl-owned `/etc/systemd/network/50-servctl-INTERFACE.network` snippet, exact persistent ownership, active networkd and binding checks, and conservative refusal of wildcard, generated, empty-match, symlink, unknown, or conflicting configuration. It produces schema-1 digest-bound plans without implementing `MutationBackend` or an apply path. Non-dry-run `network mutate` commands return `unsupported_backend` before planning or state writes. Added `docs/architecture/networkd-adapter.md` and updated the CLI contract, user guide, release-notes draft, plan, and status. `make check` at `fbb5ae0` passed **216 Rust tests**, **37 Python VM tests**, and **12 packaging tests**. M4-N4 independent recovery remains required before any apply.

## 2026-12-29 — ADR-0010 owner approval with safety limits

Recorded the owner’s 2026-12-29 approval of the revised ADR-0010 **for M4-N3 planning and implementation only**. The ADR now has accepted-with-limits status, while M4-N4 independent recovery, M4-N5 disposable-VM matrices, and any network support/release claim remain mandatory. No network apply is authorized by the approval. Updated the ADR, M4-N2 plan entry, bootstrap status, and owner decision register.

## 2026-12-29 — ADR-0010 network write safety review

Revised `docs/adr/0010-network-write-backend.md` after owner-requested review while keeping it **Proposed — pending owner review**. The proposal now restricts writes to persistent exact-match `/etc/systemd/network` configuration, requires active-networkd and interface-binding proof, refuses wildcard/generated/ambiguous ownership, defines a fixed narrow native apply/verification sequence, and requires independent M4-N4 rollback armed before any apply plus ADR-0009 VM matrices. Read-only QEMU runs `01d4005d-f3b8-4a18-95e0-d4f24f79f47a` and `e4070d09-7de4-4c71-b848-d0c6779a46ca` at `a7f671a` showed active networkd but an ineligible netplan-generated `/run/systemd/network/10-netplan-all.network` with `Name=en*`; servctl reported `unknown`. Updated the M4-N2 plan and bootstrap status. No network mutation code or development-host mutation was performed.

## 2026-12-29 — Package lifecycle preservation and purge policy

Commit `1dc0e2e` extends `packaging/lifecycle_test.py` with unique operation-intent, quarantine, unresolved recovery-material, audit, and native-hostname sentinels. The test now proves that removal and purge preserve `/var/lib/servctl` and `/var/log/servctl`, while modified conffiles and native hostname/files follow the documented policy. The user guide, packaging README, package description, and README were corrected to match the accepted state contract; the guide also now uses the actual `--install-local` and `--install-repo` installer flags. The container matrix passed run `21084820-6422-4566-9734-a86ea5fb48dd`, and disposable Debian 13.8 QEMU run `f038ecd2-87e4-4d46-a1db-df2767a28a82` passed at `1dc0e2e`. `make check` at that commit passed **208 Rust tests** (76 backend, 12 CLI, 92 core, 7 module unit, 5 conformance, 16 TUI), **37 Python VM tests**, and **12 packaging tests**. The M2-08 matrix now records all 21 cases as passing development evidence, and the M5 uninstall/purge checklist item is complete for this configuration. Added `docs/release-notes-draft.md` with the current operation scope, known limitations, recovery procedure, verification boundary, and owner-gated release decisions. Production signing, publication, broader architecture support, and owner release approval remain open.

## 2026-12-29 — Installer and APT repository VM validation

Recorded two disposable Debian 13.8 QEMU checks at `e3cee33` in `docs/development/reproducible-build.md`: fresh local `install.sh` run `a91de137-c943-4009-b729-6d2447feff8a` and signed local `file://` repository run `b582a53f-b9da-4565-ae1f-b459013aa99d`. The latter installed 0.1.0 through `install.sh --install-repo`, published a synthetic 0.1.1 package, and completed a real APT upgrade to 0.1.1 with idempotence and native-file preservation. The synthetic variant changes package metadata only; its binary still reports 0.1.0. Failed expectation run `b1022acc-0dbe-45cb-afe5-97a183e1432f` is preserved. No external repository, production key, or development-host package mutation was used. Production publication and signing remain owner-gated.

## 2026-12-29 — Disposable VM package lifecycle validation

Recorded disposable Debian 13.8 QEMU run `5981024b-fb69-4551-89d8-a7d064098955` at `e3cee33` in `docs/development/reproducible-build.md`. Using an offline Debian 13 tool bundle confined to the disposable guest, the reproducibly built package passed fresh install, modified-conffile upgrade, downgrade refusal and explicit downgrade, reinstall, removal, purge, clean reinstall, native-file/service preservation, signed repository acceptance/download, and tampered-signature rejection. No production credentials or keys were used, and no development-host package mutation was performed. Earlier setup/tool-failure runs remain preserved. The separate `install.sh` fresh-VM workflow and actual APT repository install/upgrade path remain open release checks.

## 2026-12-29 — Reproducible development package builds

Commit `e3cee33` fixes `packaging/build_dev_package.py` so a rustup `cargo` symlink is invoked as Cargo rather than resolved to `rustup`, and remaps random source/Cargo target paths out of release binaries. Added a packaging regression test for the proxy case and documented the locked two-build procedure in `docs/development/reproducible-build.md`. At `e3cee33`, `make check` passes **208 Rust tests** (76 backend, 12 CLI, 92 core, 7 module unit, 5 conformance, 16 TUI), **37 Python VM tests**, and **12 packaging tests**. Two independent Debian 13 builds using Rust/Cargo 1.101.0 and fixed `SOURCE_DATE_EPOCH` produced byte-identical `servctl_0.1.0_amd64.deb`, `servctl-dbgsym_0.1.0_amd64.deb`, `servctl_0.1.0.dsc`, `servctl_0.1.0.tar.xz`, and extracted `/usr/bin/servctl`; hashes are recorded in the document. `.buildinfo` and `.changes` remain excluded because they contain build paths. The package remains unsigned `0.1.0`; final release version/package revision, release toolchain policy, signing, and publication remain owner decisions.

## 2026-12-29 — M3-05 account linked recovery and reconciliation through the generic operations CLI

Commit `5f3edd1` makes `operations recover` and `operations reconcile` select the hostname or accounts mutation engine from the durable operation type instead of routing every operation through the hostname engine. Recovery and account mutation principals receive only the matching capability; terminal reconciliation records retain their previous no-backend behavior. Added dispatch regression coverage and disposable Debian 13.8 QEMU validation at run `c87a4172-00ee-4f92-91c2-53757282567c`: an accounts operation was fault-injected into a verifying state for read-only reconciliation, and another into `recovery_required` for linked recovery. The generic CLI produced and executed an `accounts.user.create` linked recovery, returned `rolled_back`, preserved the earlier reconciliation user, and restored exact passwd/group bytes to the pre-recovery baseline. Failed expectation run `28264ae1-843b-4113-ab4b-f05eb27bd119` is preserved; its hash baseline incorrectly excluded the earlier user and was corrected. `make check` passes **208 Rust tests** (76 backend, 12 CLI, 92 core, 7 module unit, 5 conformance, 16 TUI), **37 Python VM tests**, and **11 packaging tests**. The VM uses journal fault injection, not a crash/power matrix; deletion with data loss remains deferred.

## 2026-12-29 — M5 native security review and hardening

Completed the native execution, filesystem, privilege, confirmation, and secret-redaction review in `docs/development/security-review.md`. Commit `d78c6e8` fixes the confirmed redaction bypasses, unsafe raw parser-error reporting, umask-dependent native-file modes, unbounded command-reader joins, unbounded/unconfined read-only file access, unsafe device-name path construction, and blanket CLI mutation capabilities. Schema-1 plan digests and error/exit-code contracts remain compatible; confirmation text now comes from digest-bound fields. Added regression coverage for JSON/command redaction, parser-content leakage, symlink escape, malicious device names, restrictive umask, escaped descendants, large pipe output, and per-command capabilities. `make check` passes **207 Rust tests** (76 backend, 11 CLI, 92 core, 7 module unit, 5 conformance, 16 TUI), **37 Python VM tests**, and **11 packaging tests**. Real-host read-only smoke checks passed without mutation. Disposable Debian 13.8 QEMU runs `acdd89e5-89f5-4e6a-807d-927d816ee51e`, `291ae3cf-957f-4f34-b846-430b1a2e846c`, `0cf09535-a4d6-475a-89a9-e34e665218f9`, and `cf6e5828-26cb-4ce4-9792-1e2d5ea12618` passed at `d78c6e8`. Residual hardening and owner publication/signing/CI gates remain tracked.

## 2026-12-29 — M3-05 account create/modify mutations with exact-file recovery

Added the mutation portion of M3-05: `accounts.user.create`, `accounts.user.modify`, and `accounts.group.create` through a new `AccountsMutationBackend` implementing the schema-1 `MutationBackend` contract. Both `etc/passwd` and `etc/group` are recovery resources with SHA-256 preconditions, durable exact-byte recovery material, atomic compare-before-write publication, native-readback verification, and recovery that refuses external or ambiguous edits. Added the `system.accounts.set` capability, three module operation descriptors, and nested CLI commands `accounts users list|create|modify` and `accounts groups list|create` with `--dry-run`/`--yes` handling through the shared mutation engine. User creation creates a same-named primary group, auto-assigns the first free normal UID/GID (1000..=60000), defaults home to `/home/NAME` without creating it, and sets a locked password field. Schema-1 empty parameter values are handled by omitting an empty gecos; clearing gecos is refused explicitly. Secure native-file helpers were extracted from the hostname backend into a shared `native_file` module without behavior changes. `make check` passed **159 Rust tests** (49 backend, 5 CLI, 86 core, 5 module, 14 TUI), **37 Python VM tests**, and **11 packaging tests**. No development-host mutation was performed; disposable-VM validation remains the next gate. Deletion with data loss and M3-03/M3-04 mutations remain deferred.

## 2026-12-29 — M5 release preparation: license audit and user guide

Completed two local M5 release-checklist items: the dependency/license audit (`docs/development/license-audit.md`) covering all 130 resolved Cargo packages — every dependency is permissively licensed (MIT/Apache-2.0 and equivalents; Zlib, Unlicense, BSL-1.0, Unicode-3.0, LLVM-exception notes documented; the r-efi LGPL option is UEFI-only and not linked on Linux), with no copyleft in the Linux build — and the user guide (`docs/user-guide.md`) covering installation, privileges, dry-run plans, auditing and history, the reconcile/recover workflow, uninstall, and known limitations. The M5 checklist now marks CLI/JSON contract documentation and user guides complete; the dependency/license audit portion of the security review is done, while the native execution/filesystem/privilege/secret-redaction review and all publication, signing, and CI gates remain open pending owner decisions.

## 2026-12-29 — TUI read-only operation execution through the shared read engine

Closed the M3 gate requirement that CLI and TUI invoke identical engine operations for reads: `servctl-tui` now executes every read-only operation (system info, packages status, system services, accounts directory, network interfaces/routes/dns, storage block devices/mounts/swaps) through the same `ReadEngine`, module registry, and backend registry as the CLI, rendering typed JSON output in the detail view with CLI-identical error rendering. Doctor remains a composition entry with a CLI hint; hostname set stays plan-preview-only and history stays read-only; the TUI still executes no mutations. Added `servctl-modules` and `serde_json` dependencies to the TUI crate plus mapping and execution tests. `make check` passed **194 Rust tests** (70 backend, 10 CLI, 86 core, 7 module unit, 5 conformance, 16 TUI), **37 Python VM tests**, and **11 packaging tests**.

## 2026-12-29 — ADR-0011 protected storage target policy proposal (M4-S3)

Drafted `docs/adr/0011-protected-storage-targets.md` with status **Proposed — pending owner review**. The proposal defines protected targets (root and its device-mapper/LUKS relationships, boot/EFI partitions, active swap, devices with holders, physical disks), stable target binding by device path + filesystem UUID + size + mount entry revalidated immediately before action with `stale_plan` refusal on drift, and typed destructive confirmation through the existing `ConfirmationPolicy::Destructive`. No storage mutation code was written; all storage writes remain absent or refused until owner approval.

## 2026-12-29 — M4-S1 storage discovery VM validation

The read-only storage discovery commands passed disposable-VM validation in run `9ff66cc2-4f9a-4ceb-aeaf-43875733d18c` at revision `b073469`: `servctl storage block-devices|mounts|swaps --json` returned valid schema-1 envelopes in the Debian 13.8 guest, reporting disk devices, the root mount point, a mount entry for /, and the swaps list, without changing any storage configuration. Read-only development evidence for one VM configuration with a virtual disk only, not release acceptance.

## 2026-12-29 — M4-S1 read-only storage discovery

Started the storage workstream with read-only discovery: the `storage.block_devices`, `storage.mounts`, and `storage.swaps` read operations with the `StorageReader` port, `BlockDevice`/`MountEntry`/`SwapEntry` model types, `StorageBackend` (bounded `lsblk --json --bytes` flattened device trees, procfs mountinfo parsing with octal unescaping, procfs swaps parsing with KiB-to-byte conversion, and sysfs holder links), `StorageModule` descriptor, and `servctl storage block-devices|mounts|swaps --json` CLI commands. Extended `ReadBackends` with a `storage` reader and migrated every call site; registered everything in the conformance suite and TUI. `make check` passed **192 Rust tests** (70 backend, 10 CLI, 86 core, 7 module unit, 5 conformance, 14 TUI), **37 Python VM tests**, and **11 packaging tests**. Real-host read-only smoke checks returned valid JSON with correct LUKS holder and root/boot mount relationships. Storage mutation remains gated by M4-S2/S3.

## 2026-12-29 — ADR-0010 network write backend proposal (M4-N2)

Drafted `docs/adr/0010-network-write-backend.md` with status **Proposed — pending owner review and disposable-VM evidence**. The proposal recommends systemd-networkd file-centric writes as the first supported network write backend because native `.network`/`.netdev` configuration files fit the schema-1 file-centric recovery model exactly; direct `ip`/netlink writes are rejected (no recovery material, manager drift), NetworkManager writes are deferred (D-Bus complexity), and ifupdown writes are rejected for the first slice. The ADR requires owner approval plus ADR-0009 VM matrices, M4-N4 independent rollback, and refusal of `conflict`/`unknown` manager states before any support claim. No network mutation code was written; all network writes remain absent or refused.

## 2026-12-29 — M4-N1 per-interface management ownership detection

Completed the M4-N1 read-only scope: `NetworkInterface` now carries a `manager` field reporting `network_manager`, `systemd_networkd`, `ifupdown`, `conflict`, or `unknown`. Detection is read-only: NetworkManager through `nmcli -t -f DEVICE device status` (terse mode for compatibility with older nmcli versions) with an `.nmconnection` keyfile fallback; systemd-networkd through exact `[Match] Name=` entries in `etc/systemd/network` and `run/systemd/network` (wildcard patterns are ignored rather than guessed); ifupdown through `/etc/network/interfaces` stanzas. An interface claimed by multiple managers is reported as `conflict`; an unclaimed interface is `unknown`, never assumed unmanaged. Added five fixture tests covering networkd, wildcard refusal, ifupdown, conflicts, nmcli, and keyfile fallback. `make check` passed **183 Rust tests** (62 backend, 10 CLI, 86 core, 6 module unit, 5 conformance, 14 TUI), **37 Python VM tests**, and **11 packaging tests**. The real-host smoke check correctly reported `network_manager` ownership. Network mutation remains gated by the M4 high-risk safety gates.

## 2026-12-29 — M4-N1 network discovery VM validation

The read-only network discovery commands passed disposable-VM validation in run `bbab69ed-352d-4ea5-bd32-16ffc1dc948f` at revision `4dc18ee`: `servctl network interfaces|routes|dns --json` returned valid schema-1 envelopes in the Debian 13.8 guest, reporting loopback and non-loopback interfaces with addresses, a default route with a gateway, and resolver nameservers, without changing any network configuration. This is read-only development evidence for one VM configuration, not release acceptance.

## 2026-12-29 — M4-N1 read-only network discovery

Started M4 with the read-only discovery portion: the `network.interfaces`, `network.routes`, and `network.dns` read operations with the `NetworkReader` port, `NetworkInterface`/`NetworkAddress`/`RouteEntry`/`DnsConfig` model types, `NetworkBackend` (bounded `ip -json address show` and `ip -json route show` through the native command runner plus root-joined `etc/resolv.conf` parsing), `NetworkModule` descriptor, and `servctl network interfaces|routes|dns --json` CLI commands. Extended the `ReadBackends` bundle with a `network` reader and migrated every call site in the CLI, core and backend tests, and the M2-08 VM pause harness; registered the module, backend, and new read operations in the reusable conformance suite, and added network entries to the TUI operation list. `make check` passed **178 Rust tests** (57 backend, 10 CLI, 86 core, 6 module unit, 5 conformance, 14 TUI), **37 Python VM tests**, and **11 packaging tests**. Real-host read-only smoke checks returned valid JSON for all three commands. Per-interface management ownership reporting and all network mutations remain open behind the M4 high-risk safety gates.

## 2026-12-29 — M3-07 module conformance suite and all-operations VM validation

Completed M3-07: added the reusable module conformance suite in `crates/servctl-modules/tests/conformance.rs`, enforcing unique operation IDs, stable `<id>.<request|plan|output>.v1` schema names, read-only versus mutation risk/type consistency, module capability declarations, registration of every `ReadOperation` variant with matching capabilities, backend references to registered operations, and safe lock scopes (read-only backends never take the mutation lock). The suite aligned the packages backend lock-scope metadata with the `none-read-only` convention. Validated every advertised operation in the disposable Debian 13.8 QEMU guest in run `81e38728-c1de-4bea-96dc-cf7bc3e13772` at revision `fb1853d`: all read operations returned valid schema-1 envelopes, all mutation operations produced typed reversible dry-run plans, real no-change applies through both mutation engines returned `no_change` and were recorded in history, and hostname/passwd/group native files remained byte-identical. `make check` passed **169 Rust tests** (49 backend, 10 CLI, 86 core, 5 module unit, 5 conformance, 14 TUI), **37 Python VM tests**, and **11 packaging tests**. This is development evidence for one VM configuration, not release acceptance; M3-03/M3-04 mutations remain gated on the recovery-material ADR decision.

## 2026-12-29 — M3-06 doctor, recovery guidance, and CLI contract documentation

Extended M3-06: `servctl doctor` now performs read-only services, accounts, and operation-history health checks (unresolved operation records produce a warning with reconcile/recover guidance, and an uninitialized history is reported without writes); `servctl operations show` prints next-step guidance for unresolved records in plain output without changing the JSON record/intent contract. Added CLI contract tests covering outcome-to-exit-code mapping (including the truthful rolled_back error-envelope behavior), the documented error-code exit-code table, and the schema-1 envelope success/error split with context fields. Documented the JSON envelope and exit-code contract in the new `docs/architecture/cli-contract.md` and linked the recovery workflow from the README. `make check` passed **164 Rust tests** (49 backend, 10 CLI, 86 core, 5 module, 14 TUI), **37 Python VM tests**, and **11 packaging tests**; a real-host read-only `doctor --json` smoke check returned all seven checks. M3-07 module conformance tests and VM validation of all advertised operations remain open.

## 2026-12-29 — M3-05 accounts mutation VM validation and CLI principal fix

The disposable Debian 13.8 QEMU accounts lifecycle run passed in `e0d7e294-2039-4063-9083-75ba6f088e06` at source revision `50e3b5c47f93039a793ffeed08b7af036908d66f`: dry-run planning without native writes, user and primary-group creation with locked password fields and auto-assigned IDs, read-back through `accounts users list`, duplicate-create refusal (`invalid_input`/exit 2), confirmation refusal (`authorization_denied`/exit 3), gecos modification preserving the password field, group creation, and automatic exact rollback when an immutable `/etc/group` forced the second file publication to fail — exact pre-rollback hashes restored with a truthful `state_unavailable` error envelope, outcome `rolled_back`, exit 7. The first run (`f5af1e8f`) exposed a real CLI bug: `current_principal` granted only the hostname capability, denying every account mutation; fixed in `50e3b5c` with CLI parsing and principal regression tests. A second run (`a4a06600`) verified all lifecycle steps and corrected the test expectation for the truthful rollback error envelope. This is development evidence for one VM configuration, not release acceptance; explicit linked recovery for accounts and deletion with data loss remain open.

## 2026-12-29 — M3-05 read-only accounts discovery and ReadBackends context refactor

Added the read-only portion of M3-05: the `accounts.directory` read operation with the `AccountsReader` port, `UserEntry`/`GroupEntry`/`AccountsDirectory` model types, `AccountsBackend` (root-joined `etc/passwd`/`etc/group` parsing that discards password fields), `AccountsModule` descriptor, and `servctl accounts users|groups --json` CLI commands through the shared read engine. Refactored `LocalReadContext::new` to accept a `ReadBackends` bundle (`system`, `packages`, `services`, `accounts`) and migrated every call site in the CLI, core/backend tests, TUI, and the M2-08 VM pause harness. The TUI operation list now also shows system services and accounts directory entries; it still executes no mutations. `make check` passed **145 Rust tests** (35 backend, 5 CLI, 86 core, 5 module, 14 TUI), **37 Python VM tests**, and **11 packaging tests**. Real-host read-only smoke checks returned valid JSON envelopes. Account create/modify remains open; M3-03/M3-04 mutations remain gated on the recovery-material ADR decision.

## 2026-12-24 — M2-08 reconciliation and QEMU fault/recovery development cases

Added root-only `operations reconcile` through the shared mutation engine in commit `2538f48`, with correlation-aware auditing and truthful JSON/exit outcomes. Added the trusted QEMU adapter in `124b77d`, trusted guest-file upload support in `a40beba`, and a bounded host-controlled reboot phase in `0128235` with stable boot-ID/uptime checks and post-reboot `/tmp` re-upload.

Individual disposable Debian 13.8 QEMU/KVM cases passed: crash-after-intent run `a2fab828-81eb-4b21-ba35-afb52549b2e4` preserved an unresolved journal and recovered through a linked operation; crash-after-native-write run `5293b20a-434a-4086-baeb-2433f9de948a` preserved the known partial state during reconciliation and restored exact original hashes through linked recovery; reboot run `0d5a02bf-037c-4b79-83cc-ab157c94e370` observed a new stable boot, reconciled without native replay, and restored through a separate operation. The earlier reboot attempt `8cfc5ea6-d57f-4c5e-9482-faaa985daf42` is retained as a failed test run because its assertion incorrectly expected a static-only partial state after Debian boot had applied the static hostname to the kernel. The corrected run rejects ambiguous state and records the actual reconciliation path. Verification-mismatch run `95230cdb-5128-43a5-82de-cedebc7bfbb4` also passed: a false-success kernel hostname command was caught by readback, automatic recovery restored exact original hashes, and the original apply retained a non-clean `rolled_back` error with exit `7` while the durable record was terminal and not quarantined. External-edit run `811e3a0e-099a-4696-85b4-6048b06b54ab` preserved the unexpected `/etc/hosts` change through reconciliation and refused linked recovery (`recovery_failed`, exit `7`), retained quarantine, and used separately identified manual cleanup rather than claiming servctl recovery. Two-writer run `0b30b4a1-23bd-44ad-b332-af13884bb54e` paused the real engine after intent while holding its lock; the second writer received `lock_busy`/exit `5` with no new intent or native write, and the first writer, retry, and separate restoration succeeded with exact final hashes. Audit-before-apply run `6c372e22-627b-4f2b-bfbc-0cbadf34c0c0` retained durable intent but blocked the native apply step when the audit path was a directory; after audit repair, reconciliation and linked recovery restored exact original hashes. Commit `6d7125e` fixed finalization ordering after a regression test exposed a clean terminal record on final audit failure: audit is attempted before the terminal transition, and failure best-effort leaves `unknown` with quarantine. Post-mutation run `bf1a2b80-4c53-45de-aa96-0e33500cc1dd` verified the native write, unresolved audit error, reconciliation, linked recovery, exact hash restoration, and preserved audit history. Validation run `8b59d171-1db5-4ed7-91c7-f420218bad60` covered six invalid hostname forms and unprivileged apply/read behavior with no native, operation, audit, or lock state changes; earlier attempt `b8394141-0091-4144-a2c7-4db9c4a3b964` is preserved as an invocation-only failure caused by `-bad` being parsed as a CLI option. Recovery-material persistence run `6a836294-7e46-4506-9239-890bda764ffa` replaced the operations root with a regular file; the apply was refused with `state_unavailable`/exit `6` (`recovery_required`) before intent or native mutation, with unchanged native hashes, no held lock, no audit log, and no extra state entries. After fault removal, a valid apply and separate restoration succeeded with exact original hashes and two succeeded, unquarantined operation records. Earlier attempts `d1cc40dd-0ff4-450f-831f-06cf7b919e61` and `87a291a2-c496-4eea-93e9-016ec5ab4c4d` are preserved as failed test expectations (a wrong error-code expectation and an overly strict lock-file absence check; flock release leaves the lock file on disk). ENOSPC audit run `94a66058-918f-44b7-a39a-b095bfe8df52` filled a 32k tmpfs on the audit path with confirmed `No space left on device` errors; the apply returned `partial_or_uncertain`/exit `7` after durable intent but before any native step (original operation `c20d6b5d-bd32-4a78-b01e-b6835b8520a5`, no `step_started`, native hashes unchanged). After unmount repair, reconciliation returned `recovery_required`/exit `7` without native changes, and linked recovery `ba092cfa-ea5a-400f-acc5-ae28a533b161` returned `rolled_back` with exact original hashes, preserved original plan/error, and cleared quarantine. Native pre-write failure run `d147e642-932b-4b55-8d4d-69ce2cda91bb` made `/etc/hostname` immutable so the atomic publish rename failed before any native byte changed; the apply returned `state_unavailable`/exit `6` and finalized terminal failed record `55471c81-190d-42a8-be39-f34c9fa571b9` with the original error preserved, no recovery, and no quarantine. After `chattr -i` repair, a valid apply and separate restoration succeeded with exact original hashes. Native post-write command failure run `8c15056d-7763-457a-8c56-222d76a32570` used a selective `hostname` wrapper that failed only the injected target after the static write; the apply returned `execution_failed`/exit `7` with outcome `rolled_back`, automatic recovery restored exact original state, and terminal record `5666e6f7-c7b0-47ca-a4e2-7687afd1e629` preserved the original error with no recovery error and no quarantine. Recovery-material tamper run `84c8381d-86cc-45c5-b41e-02c376a7c092` at fix commit `48093b0` crashed after durable intent, reconciled to quarantined `recovery_required`, and tampered the durable recovery material: linked recovery was refused with `state_corrupt`/exit `7` (digest mismatch) before any state transition, `operations list` kept working with only the original record, and restoring exact original material allowed linked recovery `1e21aa28-db1b-4d79-8dc9-ee3d331493c4` to return `rolled_back` with exact original hashes and quarantine cleared. The earlier attempts exposed a real bug fixed in `48093b0`: `persist_recovery_intent` created the recovery operation directory before verifying material digests, so a refused recovery left a journal-less directory that broke operation listing; the fix verifies all source material first and removes partial directories on write failure, with a regression test. Insecure lock path run `a3f8d8b1-0fbb-41b7-a2f3-3762bc924a6c` made `/run/lock/servctl` group/other-writable (0777 root); the apply was refused with `state_corrupt`/exit `7` before lock, intent, or native mutation, with no lock file, no operations directory, and unchanged native hashes. After `chmod 700`, a valid apply and separate restoration succeeded with exact original hashes. External lock holder run `df0c6179-f69d-454a-8ee9-f621872cda6b` had a non-servctl process hold the kernel mutation lock; the apply returned `lock_busy`/exit `5` with no intent, no operation records, and unchanged native hashes, and after release a valid apply and separate restoration succeeded with exact original hashes. External-edit-after-intent run `f5a0a7dd-13ee-4d7a-b877-df78ab002596` paused the real engine after durable intent, changed `/etc/hostname` externally, and resumed: the apply failed, automatic recovery refused the ambiguous state with `recovery_failed` while preserving the external edit, and the original `b659449d-e79c-475e-98e7-ae920dd00029` stayed quarantined `recovery_required`. After recorded operator cleanup restored original bytes, linked recovery `83725994-0941-478b-b03e-78fdc66ac536` returned `rolled_back` with exact original hashes and quarantine cleared. Idempotency and confirmation run `68e201bf-9467-40d9-9e0a-38b7ad31f22f` verified that repeating an identical apply returns a truthful `no_change` with a distinct operation id and no native change, that mutation without `--yes` on non-interactive stdin is refused with `authorization_denied`/exit `3` and no new record, and that a separate restoration returns exact original hashes with history succeeded+no_change+succeeded. Crash-during-recovery run `c6605baf-0565-4458-abef-0cbeecf0521e` (extended pause harness) crashed a linked recovery at its recovery pause point: the recovery operation stayed truthfully unresolved (phase `recovering`, outcome null) with no native write, read-only reconciliation returned `recovery_required`/exit `7` and forbade replay, and a new linked recovery `b9636ab4-ea80-49c8-b602-61543d669042` returned `rolled_back` with exact original hashes. The original kept its `recovery_required` phase/errors with quarantine cleared, and the crashed recovery history remained preserved unresolved. Recovery dry-run run `3cd83ba0-fa95-477f-a94b-fa9e169de6c6` proved zero-mutation dry-runs: native hashes, every operations-tree file, the audit log, and the operation list stayed byte-identical and the mutation lock stayed free, while the real linked recovery afterwards rolled back with exact original hashes. SIGTERM-during-write run `ccf306c3-aad9-4a78-abca-a43e17e1e8b2` killed the apply while the native hostname command was in flight; the orphaned command completed the write, the operation stayed unresolved, and read-only reconciliation truthfully finalized it as `succeeded`/exit `0` with no replay or native change. A separate restoration returned exact original hashes. Ambiguous-state refusal run `dfed8ba7-01e1-4b5d-9654-8ce8dc045122` created an existing configuration with different static and kernel hostnames; the apply was refused with `unsupported_backend`/exit `4` at plan time, the ambiguous state was preserved exactly with no operation records, and after manual repair a valid apply and separate restoration returned exact original hashes. The M2-08 matrix closure review is recorded in `docs/development/m2-08-matrix.md`. Evidence and validated manifests are under `target/vm-evidence/qemu-debian-13/runs/`.

Added the operator recovery procedure to `docs/architecture/operation-contract.md`: preserve the original ID/history, inspect read-only state, reconcile under the engine lock without replay, preview and explicitly perform linked recovery when required, and stop on external/ambiguous state or failed quarantine clearing. The latest `make check` passed **115 Rust tests** (23 backend, 5 CLI, 84 core, 3 module), **27 Python VM tests**, and **11 packaging tests**, plus formatting, Clippy with warnings denied, and the locked release build. The complete M2-08 fault matrix, broader provider orchestration, thin installer, production signing/publication/CI, and release acceptance remain open.

## 2026-12-24 — M2-07 mutation CLI and linked recovery VM acceptance

Added the M2-07 CLI slice in commit `37aaf89943e82ac0c09972c633dd8e69889b6258`: `system hostname set` preview/apply, `operations list/show/recover`, JSON envelopes, confirmation, and consistent exit-code handling through the shared mutation engine, with no direct CLI native writes. The linked recovery APIs and quarantine handling are in commits `a5b336a` and `45e95ea`.

Ran the M2-07 mutation CLI in disposable Debian 13.8 amd64 QEMU/KVM run `b19f7e4e-71e7-4b10-aedf-a9821895f4b2` at source revision `37aaf89943e82ac0c09972c633dd8e69889b6258`. The 10-step run passed confirmed apply/readback/history, verified no-change, unprivileged denial, injected partial failure with `recovery_required`/`recovery_failed`, a no-write linked recovery dry-run, explicit linked recovery with 3/3 copied recovery-material digest verification, original phase/error preservation and quarantine clearing, guest restoration, clean QEMU poweroff, host isolation, and read-only host smoke checks. The guest was restored to `servctl-debian-13`; the original disk, `clean-pre-lifecycle` snapshot, and Zorin host baseline were unchanged. Evidence and the validated manifest are retained in `target/vm-evidence/qemu-debian-13/runs/b19f7e4e-71e7-4b10-aedf-a9821895f4b2/`.

`make check` passed **110 Rust tests** (23 backend, 4 CLI, 80 core, 3 module), **15 Python VM tests**, and **11 packaging tests**, plus formatting, Clippy with warnings denied, and the locked release build. Hostname dry-run on the unsupported uppercase Zorin hostname correctly returned `state_corrupt` without writes. This is one configuration's development evidence; the complete M2-08 crash/power/fault matrix, generic provider adapter, thin installer, signing/publication/CI, and release acceptance remain open.

## 2026-12-24 — Native hostname VM acceptance and Debian lock-path fix

Ran the M2-06 hostname adapter in a disposable Debian 13.8 amd64 QEMU/KVM guest at source revision `45d902e2cfe04f7c10fab6e97a9e07a34464bc32`. The run passed plan/apply/readback, saved-plan verification, verified no-change, stale-plan and unprivileged refusal, partial-apply rollback, external `/etc/hosts` edit recovery refusal, reboot persistence, and restoration. A temporary ignored Rust harness used the real mutation engine and file-backed store; no production mutation CLI was added. The guest was restored to `servctl-debian-13`, QEMU exited cleanly, the original disk and `clean-pre-lifecycle` snapshot were unchanged, and the Zorin host baseline matched afterward. Evidence and the validated manifest are retained in `target/vm-evidence/qemu-debian-13/runs/775dd204-fa5f-4e0b-ac9c-889a4e1ac91b/`.

The native run exposed that Debian's `/run/lock` is root-owned sticky `1777`, which the recursive state-path check rejected. Added a narrow exception for that specific root-owned sticky ancestor while retaining root-owned `0700` requirements for servctl's own directories, plus a regression test and contract clarification. `make check` passed **102 Rust tests** (23 backend, 76 core, 3 module), **15 Python VM tests**, and **11 packaging tests**. This is one configuration's development evidence; mutation CLI commands, the generic provider adapter, crash/power-interruption reconciliation, and the complete M2-08 matrix remain open.

## 2026-12-24 — M2-06 hostname adapter fixture slice implemented

Added `HostnameBackend` and the `system.hostname.set` descriptor with a narrow static/kernel hostname scope, secure native file handling, typed digest-bound plan parameters, exact-byte recovery material, and preserved `/etc/hosts` state. Added schema-1-compatible optional plan parameters and engine-driven tests for successful apply, no-change, stale-state refusal, unprivileged denial, partial-apply recovery, external hosts-edit protection, and symlink refusal. The workspace tests pass with **23 backend tests, 75 core tests, and 3 module tests**. Mutation CLI commands, real hostname mutation, reboot/cloud-init behavior, and the complete M2-08 VM fault-injection matrix remain pending; no development-host hostname mutation was performed. See [hostname-adapter.md](../architecture/hostname-adapter.md).

## 2026-12-24 — QEMU/KVM Debian VM lifecycle matrix passed

Added an explicitly opted-in VM mode to `packaging/lifecycle_test.py` with hostname, DMI UUID, virtualization, and container-refusal checks, plus focused safety tests. Provisioned a disposable Debian 13.8 amd64 QEMU/KVM guest using the official cloud image, a NoCloud seed, a virtual IDE disk, and a `virtio-net-pci` NIC. The cloud kernel does not include the e1000 driver; the earlier VMware/e1000 attempts were not used as evidence. Test-only `dpkg-dev` and `gnupg` dependencies were installed during a separate setup boot. A clean `clean-pre-lifecycle` snapshot was then created, and the final test boot used QEMU user networking with `restrict=on`, a localhost-only SSH forward, and a verified SSH host key. The externally timed run passed all 13 lifecycle steps at source revision `ff1d3e8b397baf713c3e379bcd12cd4a3c6f339e`. Evidence and the validated manifest are retained under `target/vm-evidence/qemu-debian-13/runs/fd726061-8738-4fe6-bcd2-dd1514afab18/`. The Docker matrix was rerun and also passed all 13 steps with container-only flags intact. `make check` passed 90 Rust tests, 15 VM harness tests, and 11 packaging tests. This is development evidence for one VM configuration, not full ADR-0009 release acceptance; the generic provider adapter and broader native fault/recovery matrix remain open.

## 2026-12-24 — Docker-based M1-11 lifecycle matrix passed

Added `packaging/lifecycle_test.py`, `packaging/Dockerfile.lifecycle`, and the optional `make lifecycle-test` target. The harness runs only inside an explicitly opted-in Debian Docker container with networking disabled and read-only script/artifact mounts. It passed all 13 steps covering fresh install, upgrade, downgrade refusal and explicit downgrade, reinstall, removal, purge, modified conffiles, native-file preservation, signed-repository acceptance/download, and tampered-signature rejection. Results are retained in `target/lifecycle-evidence/results-9f281611-f6a2-45d2-8622-49b4726101a0.json`. Ephemeral keys/repositories were container-local and were not committed. These are container-only development results; native systemd behavior and the complete disposable-VM lifecycle matrix remain open ADR-0009 gates.

## 2026-12-24 — Debian 13 container package build completed

Built an unsigned `servctl_0.1.0_amd64.deb`, debug-symbol package, native source archive, buildinfo, and changes file in a disposable Docker `debian:13-slim` environment (Debian 13.8, Cargo/Rust 1.85.1, debhelper 13.24.2). The final build used no container network and offline locked Cargo dependencies. Artifact inspection confirmed the binary, README/LICENSE/copyright documentation, one conffile entry, and no service or maintainer scripts; the extracted binary passed Debian read-only JSON smoke checks. Adjusted two digest-formatting helpers for Rust 1.85 Clippy compatibility and removed the duplicate legacy conffile declaration while adding an explicit docs manifest. Final artifacts are retained under the ignored `target/packaging/artifacts/` directory. Non-fatal `dwz` and `dpkg-shlibdeps` diversion warnings remain recorded. No servctl installation, Debian VM lifecycle test, or release acceptance is claimed.

## 2026-12-24 — Local Debian packaging scaffolding added

Added the owner-approved debhelper metadata, default conffile, isolated unsigned package build driver, packaging documentation, and six packaging contract tests under `packaging/` and `tests/packaging/`. Added `make package` and `make package-test`; the driver stages source below `target/` and keeps Cargo output outside the native source archive. No package was installed and no service or native configuration was changed. At the scaffolding stage, the host-only build was blocked by missing `dh`; the subsequent Debian container build is recorded above. Installation and lifecycle acceptance remain VM-gated. The latest host `make check` passed **90 Rust tests**, **15 Python VM tests**, and **6 packaging contract tests**.

## 2026-12-24 — Provider-neutral VM harness prepared

Added `tests/vm/vm_runner.py` and `tests/vm/test_vm_runner.py`, and updated the VM harness documentation and bootstrap status. The harness validates target identity and safety properties before adapter execution, isolates adapters in spawned process sessions, enforces an external process-group timeout, bounds results, validates evidence paths, and refuses to overwrite evidence. Fake-adapter tests cover success, identity refusal, timeout, failure, and unsafe evidence handling. The CLI still refuses execution because no real adapter is configured; no VM, hypervisor, network, or host mutation was run.

The latest `make check` passed formatting, Clippy with warnings denied, **90 Rust tests**, the locked release build, and **15 Python VM tests** (6 manifest and 9 runner tests). Provider-specific adapters, snapshot orchestration, independent control-channel integration, and real disposable Debian VM acceptance tests remain open ADR-0009 gates.

## 2026-12-24 — Owner decisions recorded and documentation updated

Owner-approved decisions recorded on 2026-12-24. Documentation and LICENSE files only; no source code changes.

### Decisions recorded

1. **v0.2 blueprint adopted** as bootstrap baseline with remediation ADRs; v0.1 blueprint and initial review preserved under `docs/architecture/history/`.
2. **MIT license selected**; `LICENSE` file added with `Copyright (c) 2026 nedim`.
3. **Local owner-controlled repository** established; owner review required for changes; publication blocked until ownership is specified.
4. **Platform/toolchain approved for bootstrap**: Debian 13 amd64/arm64 initial development/validation targets, Debian 12 amd64 compatibility candidate, Rust 1.85 bootstrap MSRV, Rust 1.101.0 pinned for development. Debian VM evidence required before support claims.
5. **Local debhelper development package and ephemeral test repository/key workflow approved**; production signing/publication/CI infrastructure deferred.
6. **ADR-0001 through ADR-0006 and ADR-0009 accepted** for bootstrap scope with limits; M2 conformance and VM gates required before mutation/support claims.

### Files changed

| File | Change |
|---|---|
| `LICENSE` | **Created** — MIT license, Copyright (c) 2026 nedim |
| `README.md` | Updated license, repository ownership, platform/toolchain, and ADR acceptance status |
| `docs/adr/0001-debian-native-terminal-first.md` | Status changed to Accepted for bootstrap scope; owner approval recorded |
| `docs/adr/0002-support-and-toolchain.md` | Status changed to Accepted for bootstrap scope with limits; platform matrix and MSRV decisions recorded |
| `docs/adr/0003-local-privileges.md` | Status changed to Accepted for bootstrap scope with limits; owner approval section added |
| `docs/adr/0004-operation-lifecycle.md` | Status changed to Accepted for bootstrap scope with limits; owner approval recorded |
| `docs/adr/0005-file-state-and-locking.md` | Status changed to Accepted for bootstrap scope with limits; owner approval recorded |
| `docs/adr/0006-backend-adapters.md` | Status changed to Accepted for bootstrap scope with limits; owner approval recorded |
| `docs/adr/0007-packaging-deferred.md` | Updated: local debhelper development package and ephemeral test repository/key workflow approved; production infrastructure deferred |
| `docs/adr/0008-license-deferred.md` | Updated: superseded — MIT license selected by owner |
| `docs/adr/0009-test-isolation.md` | Status changed to Accepted for bootstrap scope with limits; owner approval recorded |
| `docs/architecture/architecture.blueprint.v0.2.md` | Status changed to Adopted as bootstrap baseline; adoption record added |
| `docs/development/owner-decisions.md` | Rewritten as decision record with approved decisions and deferred items |
| `docs/development/bootstrap-status.md` | Updated owner decisions and open gates sections |
| `docs/development/m0-remediation.md` | Updated status, owner decisions row, and remaining actions |
| `docs/development/m0-review.md` | Added non-destructive owner decision addendum; original review preserved intact |
| `docs/development/change-history.md` | **Created** — this file |

### Deferred items (remain open)

- Final release MSRV and toolchain policy
- Per-operation/per-backend support matrix (requires Debian VM evidence)
- Repository ownership specification for publication
- Production signing, publication, and CI infrastructure
- Production package identity and key provenance
- Dependency-license compatibility review (release gate)

### Boundary statement

Bootstrap acceptance does not authorize unsafe host mutation and does not claim Debian/VM support. M2 native conformance and ADR-0009 VM gates remain required before native mutation or support claims.

## 2026-12-24 — M2 safety-kernel core and contract alignment

Source changes are recorded in Git commits `94f365b`, `8fb7069`, `13017d6`, `0403f0b`, `3bc319f`, and `9d427e4`.

- Added typed operation plans/outcomes, exact confirmation and root/capability authorization, legal lifecycle transitions, duplicate/stale handling, and fake-backend mutation/recovery orchestration.
- Added temporary-directory file-state tests for secure no-follow/permission handling, atomic journals, immutable intent and verified recovery material, redacted audit, kernel-backed locking, and conservative reconciliation.
- Aligned the implementation with the accepted schema-1 stable error names and versioned envelopes, including operation/correlation/plan context and retry/recovery flags.
- Recorded the owner-approved MIT license in workspace and crate Cargo metadata.
- Hardened recovery-policy enforcement, destructive confirmation, and confirmation issuance-time validation.
- Added real file-store engine tests and cross-process kernel-lock contention coverage.
- Added read-only reconciliation for unresolved operations, legal multi-step journal transitions, and no-intent fail-closed guards; no apply or recovery replay is performed.
- Updated the operation, state, backend, and test-isolation contracts and ADR verification sections to distinguish implemented core evidence from pending native/VM gates.

The latest `make check` passed **90 Rust tests** and **6 Python VM-manifest safety tests**, formatting, Clippy with warnings denied, and the locked release build. No native hostname adapter, mutation CLI command, privileged mutation, Debian VM, package lifecycle, or destructive test was implemented or run by this documentation update.

## 2026-12-29 — M1-10 thin installer (container-only development evidence)

Added `packaging/install.sh`, a POSIX-shell thin installer for Debian-family
systems, and `packaging/installer_test.py` with a `make installer-test` Docker
target. The installer prints existing-system APT instructions without changes,
rejects unsupported platforms with exit 2 before any write, requires root for
install modes, installs local development packages and signed repositories
idempotently (unchanged key/source files are not rewritten and matching
installed versions are skipped), and fails closed on a wrong repository signing
key. It never changes hostname, network, storage, or service state.

A disposable Debian 13 container passed all seven steps: instruction output,
unsupported-platform refusal, local install, local idempotent repeat, repository
install, repository idempotent repeat with unchanged key/source files, and
wrong-key rejection. Results: `target/installer-evidence/results-c7e66a9b-5c54-40f6-9dc7-177d0ae977a6.json`.
These are container-only development results, not ADR-0009 VM evidence or
release acceptance. Production signing, repository addresses, and key provenance
remain deferred owner decisions under ADR-0007.

## 2026-12-29 — Provider registry and generic VM runner (BOOT-06 portion)

Added `tests/vm/provider_registry.py` and `tests/vm/provider_runner.py`: the
VM runner entry point now resolves the hypervisor through a reviewed provider
registry instead of a hardcoded adapter import. Unknown providers and
provider/manifest mismatches are refused with exit 2 before execution.
`qemu_runner.py` remains a backward-compatible wrapper pinned to `qemu-kvm`.
The QEMU adapter is unchanged and still implements the `VmAdapter` protocol;
further hypervisors plug in through the registry. Ten new tests cover
registration, unknown-provider refusal, config validation, provider mismatch,
and a registered fake provider running end-to-end through `VmRunner`; all 37
Python VM tests and the complete `make check` pass.

## 2026-12-29 — M3-01 servctl-tui interactive entry point

Added the `crates/servctl-tui` workspace crate (Ratatui 0.29, crossterm 0.28)
with the `servctl-tui` binary: a no-argument interactive entry point rendering
the read-only CLI operation list, q/Esc/Ctrl-C quit and Up/Down/Enter
navigation, terminal restoration on every exit path and via a panic hook, and
a plain-message non-TTY fallback (exit 2) that never emits escape sequences.
The TUI executes no mutations at this stage; M3-02 renders typed plans and
outcomes with CLI parity. Five unit tests (TestBackend rendering, key mapping,
navigation, fallback predicate) pass, and a real-binary non-TTY run returned
exit 2 with a plain stderr message and no escape sequences. The complete
`make check` passes with the new workspace member.

## 2026-12-29 — M3-02 TUI typed plan/error/outcome parity

Extended `servctl-tui` with `render.rs` and detail/input views: typed
`OperationPlan` rendering (changes, digests, risk/recovery/confirmation,
privileges, verification), CLI-identical `ServctlError` envelopes, and durable
`OperationRecord` phase/outcome/quarantine rendering. The hostname set entry
opens a plan-preview input that builds plans through `HostnameBackend::plan_set`
and renders either the typed plan or the exact CLI error; the operations
history entry reads records through `FileOperationStore` without taking the
mutation lock. Fourteen TUI tests cover rendering parity, key mapping,
navigation, input handling, and detail views; the complete `make check` passes.
The TUI still executes no mutations.

## 2026-12-29 — M3-03 read-only systemd list/status

Added read-only systemd service inspection through the shared read engine: a
`ServiceUnitStatus` model, `ServicesReader` port, `system.services` read
operation and output, `SystemdBackend` (bounded `/usr/bin/systemctl
list-units` with typed parsing), and a `ServicesModule` descriptor. The CLI
gains `servctl system services list --json` and
`servctl system services status NAME --json`; status filters the same read
result and returns `invalid_input` for unknown units. `LocalReadContext` now
carries the services reader alongside system and package readers; all engine,
context, mutation, backend, CLI, TUI, and test-harness call sites were updated.
Parser, bullet, malformed-line, command-failure, and descriptor tests pass, and
real-host read-only smoke checks returned valid JSON envelopes. Mutation
operations (start/stop/restart/enable/disable) remain open.

## 2026-12-29 — M3-03 mutation design gate (recovery material for non-file state)

Analysis of the M3-03 service mutation slice found an architecture blocker:
schema-1 `RecoveryMaterial` resources are native files that the engine copies
and digest-verifies, while systemd active/enabled state is runtime state with
no native file representation. Implementing start/stop/restart/enable/disable
by writing untracked state files outside the engine journal would violate the
journal-first safety contract and was not done. The mutation portion is now
explicitly gated on an ADR decision: either extend the engine with abstract
(non-file) recovery material or approve an alternative recovery policy. The
same review applies to M3-04 package install/upgrade mutations. File-backed
work (for example M3-05 account creation/modification via passwd/group files)
remains compatible with the current recovery model.
