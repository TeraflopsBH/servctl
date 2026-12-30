#!/bin/bash
# Build an APT repository layout from Debian packages.
#
# Usage: build_repo.sh REPO_DIR SUITE DEB [DEB...]
#
# Creates REPO_DIR/pool/main/ with the packages and one
# dists/SUITE/main/binary-ARCH/Packages{,.gz} index per architecture plus a
# Release hash manifest over the suite tree (apt-ftparchive).
#
# Architectures: SERCTL_REPO_ARCH is a space-separated list (default: amd64),
# e.g. SERCTL_REPO_ARCH="amd64 arm64". Each per-architecture index is built
# with dpkg-scanpackages --arch, which selects packages by the standard deb
# filename pattern name_version_ARCH.deb and always includes Architecture: all
# packages.
#
# Requires: dpkg-scanpackages, dpkg-deb (Debian 13: dpkg-dev), apt-ftparchive
# (apt-utils).
set -euo pipefail

repo_dir="${1:?usage: build_repo.sh REPO_DIR SUITE DEB [DEB...]}"
suite="${2:?usage: build_repo.sh REPO_DIR SUITE DEB [DEB...]}"
shift 2
test "$#" -ge 1
read -r -a arches <<< "${SERCTL_REPO_ARCH:-amd64}"
test "${#arches[@]}" -ge 1

for deb in "$@"; do
    test -f "$deb"
done

pool="$repo_dir/pool/main"
mkdir -p "$pool"

for deb in "$@"; do
    cp "$deb" "$pool/"
done

# Per-architecture package indexes over the pool.
for arch in "${arches[@]}"; do
    binary_dir="$repo_dir/dists/$suite/main/binary-$arch"
    mkdir -p "$binary_dir"
    (
        cd "$repo_dir"
        dpkg-scanpackages --arch "$arch" pool/main \
            > "dists/$suite/main/binary-$arch/Packages"
    )
    gzip -9kf "$binary_dir/Packages"
done

# Release file over the suite tree. Drop stale signature outputs first so a
# rebuild does not hash them into the new Release, and write the Release to a
# temporary file OUTSIDE the scanned tree: redirecting into dists/SUITE/Release
# directly makes apt-ftparchive hash its own partially-written output.
rm -f "$repo_dir/dists/$suite/Release" "$repo_dir/dists/$suite/Release.gpg" "$repo_dir/dists/$suite/InRelease"
tmp_release="$(mktemp)"
trap 'rm -f "$tmp_release"' EXIT
(
    cd "$repo_dir"
    apt-ftparchive -o APT::FTPArchive::Release::Suite="$suite" \
        -o APT::FTPArchive::Release::Architectures="${arches[*]}" \
        -o APT::FTPArchive::Release::Component=main \
        release "dists/$suite" > "$tmp_release"
)
mv "$tmp_release" "$repo_dir/dists/$suite/Release"
trap - EXIT
echo "repository built: $repo_dir (suite $suite, arches: ${arches[*]})"
echo "next: packaging/release/sign_repo.sh $repo_dir $suite"
