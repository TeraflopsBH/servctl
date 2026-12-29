#!/bin/bash
# Verify a release artifact's detached signature against the servctl release
# public key committed in this repository.
#
# Usage: verify_artifact.sh ARTIFACT [SIGNATURE]
# Default signature path: ARTIFACT.sig
set -euo pipefail

artifact="${1:?usage: verify_artifact.sh ARTIFACT [SIGNATURE]}"
signature="${2:-${artifact}.sig}"
test -f "$artifact"
test -f "$signature"

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TEMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TEMP_DIR"' EXIT
export GNUPGHOME="$TEMP_DIR/gnupg"
mkdir -p "$GNUPGHOME"
chmod 700 "$GNUPGHOME"

gpg --batch --quiet --import "$script_dir/public-key.asc"
gpg --batch --verify "$signature" "$artifact"
echo "verified: $artifact"
