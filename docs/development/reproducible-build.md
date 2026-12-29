# Reproducible development package builds

Date: 2026-12-29  
Verified source revision: `e3cee33258a1935a9d34115a6cc4800e6f2bc497`  
Re-verified source revision: `ffc5d90d0af23d6bd8e968ace143132738d00444` (2026-12-29)

## Scope

This is a development reproducibility check for the unsigned `0.1.0` package.
It does **not** select a final release version or package revision, approve a
release MSRV, sign an artifact, or authorize publication. Those remain owner
decisions under ADR-0002 and ADR-0007.

The build uses the repository-pinned Rust/Cargo `1.101.0`, `Cargo.lock` with
`--locked`, Debian 13 amd64, `SOURCE_DATE_EPOCH=1798153200` (the development
changelog timestamp), `TZ=UTC`, and `LC_ALL=C`.

## Build changes

`packaging/build_dev_package.py` now:

- preserves the executable name of a rustup `cargo` symlink instead of
  resolving it to `rustup` and accidentally invoking `rustup build`;
- remaps the random source staging directory and Cargo target directory with
  Rust `--remap-path-prefix`, preventing random paths from entering panic and
  source strings in release binaries; and
- retains the existing isolated source staging, locked release build, and
  no-overwrite artifact behavior.

A packaging regression test covers the rustup proxy case. The two-build check
below covers the path-remapping behavior end to end.

## Procedure

Use a fresh output/work directory for each build; artifact copying deliberately
refuses to overwrite an existing file. In the verified Debian 13 environment the
required build/test tools were `debhelper`, `python3`, `curl`, `ca-certificates`,
`qemu-utils`, `qemu-system-x86`, and `openssh-client`, plus rustup toolchain
`1.101.0` with `rustfmt` and `clippy`.

```sh
export SOURCE_DATE_EPOCH=1798153200
export TZ=UTC LC_ALL=C

python3 packaging/build_dev_package.py \
  --output-dir target/repro/artifacts1 --work-dir target/repro/work1 \
  --skip-builddeps
python3 packaging/build_dev_package.py \
  --output-dir target/repro/artifacts2 --work-dir target/repro/work2 \
  --skip-builddeps

for name in \
  servctl_0.1.0_amd64.deb \
  servctl-dbgsym_0.1.0_amd64.deb \
  servctl_0.1.0.dsc \
  servctl_0.1.0.tar.xz
do
  cmp "target/repro/artifacts1/$name" "target/repro/artifacts2/$name"
  sha256sum "target/repro/artifacts1/$name"
done
```

The same procedure was run in two independent staging directories in a
Disposable Debian 13 container. The main package, debug-symbol package, source
`.dsc`, and source tarball were byte-identical. Extracted `/usr/bin/servctl`
binaries were also identical.

## Verified hashes

| Artifact | SHA-256 |
| --- | --- |
| `servctl_0.1.0_amd64.deb` | `367074688b474e4833e1359fb7415889c109a9c5cd91c82a45634a9c60039c00` |
| `servctl-dbgsym_0.1.0_amd64.deb` | `355266f5f4c7374569ae0b7adc9614f1e655c64f7dd5a6f24798a1fe9e078e0d` |
| `servctl_0.1.0.dsc` | `9257491eeeea4488465f1552ff9f1403668585e998740a85e4df071d30937be5` |
| `servctl_0.1.0.tar.xz` | `e5c3688d5acc08774c439cc399802a8d200d9bf0df2b9535495ab0eb2b064697` |
| extracted `/usr/bin/servctl` | `6d3a7f19d452f681b5bf0596cfb0f4c72e249e5dd8ac505b177314a22366ec9a` |

Local comparison output is in `target/repro-build/comparison.txt` (ignored build
artifact, not committed evidence). `.buildinfo` and `.changes` files are not
part of this comparison because they contain independent build paths; they are
not the binary/source artifacts being promoted here. A future release process
must define their normalization or exclude them explicitly.

## Re-verification at `ffc5d90`

The two-build procedure above was run again at
`ffc5d90d0af23d6bd8e968ace143132738d00444` in a fresh Debian 13 container with
two independent staging directories. All four compared artifacts were
byte-identical between builds (`cmp` passed for each; the build log records
`REPRO MATCH` for all four):

| Artifact | SHA-256 |
| --- | --- |
| `servctl_0.1.0_amd64.deb` | `bfc783b64704d10569047d16a6c99414b8b09a63a51921b054b0869e8100fc6a` |
| `servctl-dbgsym_0.1.0_amd64.deb` | `cdf5e14efbfdd05b25120c17d66dbcfb227f5b777b6e6011706ee530f568b8e5` |
| `servctl_0.1.0.dsc` | `802e80ac732b30901949b130d4623270fa92b06d95874751b49a3e89c53b0b9c` |
| `servctl_0.1.0.tar.xz` | `0ad5b541e119b237c36dba33c93757bea60911b4330f6b0058fbc49e3ca1b523` |

The container package lifecycle matrix also passed all 13 steps at the same
revision with this package: run `e8004fd9-c5b4-4e4d-9fcc-37d5cdabaa25`
(results under `target/lifecycle-evidence-ffc5d90/`). The disposable Debian
13.8 QEMU package lifecycle matrix also passed all 13 steps at the same
revision with the same package hash: provider run
`4deb66a1-f963-4517-95b0-6a1d1930dbdb` (guest lifecycle run
`5f407a8c-d9ec-45cf-afbf-abd4346dc8e6`, evidence under
`target/vm-evidence/qemu-debian-13/runs/4deb66a1-f963-4517-95b0-6a1d1930dbdb/`),
using the offline tool-debs bundle inside the disposable VM only. These are
development results for the unsigned package, not production signing or
publication approval.

## Disposable VM package lifecycle evidence

Run `5981024b-fb69-4551-89d8-a7d064098955` passed at `e3cee33` in the
Debian 13.8 QEMU guest. The guest used an offline Debian 13 tool bundle only
inside the disposable VM to supply `dpkg-scanpackages` and GnuPG; no production
credentials or keys were used. The matrix passed fresh install, upgrade with a
modified conffile, downgrade refusal, explicit downgrade, reinstall, removal,
reinstall after removal, purge, clean reinstall, native-file/service
preservation, signed repository acceptance/download, and tampered-signature
rejection. The package under test was the reproducibly built
`servctl_0.1.0_amd64.deb` hash listed above. Earlier setup/tool-failure runs
are preserved under `target/vm-evidence/qemu-debian-13/runs/`.

Two additional runs completed the installer checks:

- `a91de137-c943-4009-b729-6d2447feff8a`: `install.sh --install-local`
  installed the package in a fresh VM, was idempotent on reinstall, ran the
  packaged binary, purged cleanly, and preserved native files.
- `b582a53f-b9da-4565-ae1f-b459013aa99d`: `install.sh --install-repo`
  configured a local signed `file://` repository and installed 0.1.0; after
  publishing 0.1.1, a real `apt-get install --only-upgrade servctl` selected
  0.1.1. The synthetic variant changes package metadata only, so its binary
  still reports 0.1.0. No external repository or production key was used.
  Failed expectation run `b1022acc-0dbe-45cb-afe5-97a183e1432f` is preserved.

These are development VM results for the named local package/repository, not
production publication approval.

## Operation-state and purge preservation validation

Commit `1dc0e2e65d4ab4e9721f4cddb593c892f0d6d785` extended the lifecycle
harness with unique operation-intent, quarantine, recovery-material, audit, and
native-hostname sentinels. The container matrix passed run
`21084820-6422-4566-9734-a86ea5fb48dd` (results under
`target/purge-policy/container-evidence/`). A separate disposable Debian 13.8
QEMU run, `f038ecd2-87e4-4d46-a1db-df2767a28a82`, passed at the same source
revision. It covered fresh install, modified-conffile upgrade and reinstall,
removal, purge, clean reinstall, signed repository acceptance/download, and
tampered-signature rejection while proving that:

- the native hostname and native files remain unchanged;
- operation intent, quarantine, unresolved recovery material, and audit data
  survive removal and purge; and
- no servctl service or maintainer script is introduced.

The package used for this run was built in Debian 13 from `1dc0e2e` with the
same pinned Rust/Cargo `1.101.0` and reproducible-build environment. Its main
package SHA-256 is
`4a6a8c7589744e10fe27ccab57434742da000145dadda6fdf7198b6a40123620`.
This is development evidence for the named package and VM configuration, not
production publication approval or a new reproducibility claim; the earlier
two-build hashes above apply to `e3cee33`.

## Remaining release gates

Final release version/package revision, release MSRV/toolchain approval,
supported-platform matrix, signing keys and provenance, repository metadata,
and owner publication approval remain open. This development check is not a
signed release or a same-version replacement authorization.
