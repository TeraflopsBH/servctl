#!/bin/bash
# Verify an APT repository's signatures against a GnuPG public key.
#
# Usage: verify_repo.sh REPO_DIR SUITE [PUBLIC_KEY_ASC]
# Default public key: packaging/release/public-key.asc (committed).
set -euo pipefail

repo_dir="${1:?usage: verify_repo.sh REPO_DIR SUITE [PUBLIC_KEY_ASC]}"
suite="${2:?usage: verify_repo.sh REPO_DIR SUITE [PUBLIC_KEY_ASC]}"
script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
public_key="${3:-$script_dir/public-key.asc}"
release="$repo_dir/dists/$suite/Release"
test -f "$release"
test -f "$release.gpg"
test -f "$repo_dir/dists/$suite/InRelease"
test -f "$public_key"

TEMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TEMP_DIR"' EXIT
export GNUPGHOME="$TEMP_DIR/gnupg"
mkdir -p "$GNUPGHOME"
chmod 700 "$GNUPGHOME"

gpg --batch --quiet --import "$public_key"
gpg --batch --verify "$release.gpg" "$release"
gpg --batch --verify "$repo_dir/dists/$suite/InRelease"
echo "repository verified: $repo_dir (suite $suite)"
