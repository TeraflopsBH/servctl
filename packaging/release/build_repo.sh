#!/bin/bash
# Build an APT repository layout from Debian packages.
#
# Usage: build_repo.sh REPO_DIR SUITE DEB [DEB...]
#
# Creates REPO_DIR/pool/main/ with the packages and
# REPO_DIR/dists/SUITE/main/binary-ARCH/Packages{,.gz} plus a Release file
# (apt-ftparchive). ARCH defaults to amd64; override with SERCTL_REPO_ARCH.
#
# Requires: apt-ftparchive, dpkg-deb (Debian 13: apt-utils, dpkg-dev).
set -euo pipefail

repo_dir="${1:?usage: build_repo.sh REPO_DIR SUITE DEB [DEB...]}"
suite="${2:?usage: build_repo.sh REPO_DIR SUITE DEB [DEB...]}"
shift 2
test "$#" -ge 1
arch="${SERCTL_REPO_ARCH:-amd64}"

for deb in "$@"; do
    test -f "$deb"
done

pool="$repo_dir/pool/main"
binary_dir="$repo_dir/dists/$suite/main/binary-$arch"
mkdir -p "$pool" "$binary_dir"

for deb in "$@"; do
    cp "$deb" "$pool/"
done

# Packages indexes over the pool.
(
    cd "$repo_dir"
    apt-ftparchive packages pool/main > "dists/$suite/main/binary-$arch/Packages"
)
gzip -9kf "$binary_dir/Packages"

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
        -o APT::FTPArchive::Release::Architectures="$arch" \
        -o APT::FTPArchive::Release::Component=main \
        release "dists/$suite" > "$tmp_release"
)
mv "$tmp_release" "$repo_dir/dists/$suite/Release"
trap - EXIT
echo "repository built: $repo_dir (suite $suite, arch $arch)"
echo "next: packaging/release/sign_repo.sh $repo_dir $suite"
