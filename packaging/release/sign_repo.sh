#!/bin/bash
# Sign an APT repository: produce Release.gpg (detached) and InRelease
# (clearsigned) for dists/SUITE/Release.
#
# Usage: sign_repo.sh REPO_DIR SUITE
#
# Requires dists/SUITE/Release to exist (build_repo.sh generates it).
#
# Environment (same custody pattern as sign_artifact.sh):
#   SERCTL_RELEASE_SECRET_ASC      Armored secret key (CI secret). When set, it
#                                  is imported into a temporary keyring.
#   SERCTL_RELEASE_PASSPHRASE      Passphrase for the secret key (CI secret).
#   SERCTL_RELEASE_PASSPHRASE_FILE Passphrase file (local signing).
#   SERCTL_RELEASE_KEY_ID          Optional key ID to select (default: the only
#                                  secret key in the keyring).
#   GNUPGHOME                      Existing keyring containing the key (local).
set -euo pipefail

repo_dir="${1:?usage: sign_repo.sh REPO_DIR SUITE}"
suite="${2:?usage: sign_repo.sh REPO_DIR SUITE}"
release="$repo_dir/dists/$suite/Release"
test -f "$release"

TEMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TEMP_DIR"' EXIT

if [[ -n "${SERCTL_RELEASE_SECRET_ASC:-}" ]]; then
    export GNUPGHOME="$TEMP_DIR/gnupg"
    mkdir -p "$GNUPGHOME"
    chmod 700 "$GNUPGHOME"
    printf '%s' "$SERCTL_RELEASE_SECRET_ASC" | gpg --batch --quiet --import
fi

passphrase_args=()
if [[ -n "${SERCTL_RELEASE_PASSPHRASE:-}" ]]; then
    printf '%s' "$SERCTL_RELEASE_PASSPHRASE" > "$TEMP_DIR/passphrase"
    chmod 600 "$TEMP_DIR/passphrase"
    passphrase_args=(--pinentry-mode loopback --passphrase-file "$TEMP_DIR/passphrase")
elif [[ -n "${SERCTL_RELEASE_PASSPHRASE_FILE:-}" ]]; then
    passphrase_args=(--pinentry-mode loopback --passphrase-file "$SERCTL_RELEASE_PASSPHRASE_FILE")
fi

key_args=()
if [[ -n "${SERCTL_RELEASE_KEY_ID:-}" ]]; then
    key_args=(--local-user "$SERCTL_RELEASE_KEY_ID")
fi

gpg --batch --yes "${passphrase_args[@]}" "${key_args[@]}" \
    --detach-sign --armor --output "$release.gpg" "$release"
gpg --batch --yes "${passphrase_args[@]}" "${key_args[@]}" \
    --clearsign --output "$repo_dir/dists/$suite/InRelease" "$release"
echo "signed repository: $repo_dir (suite $suite)"
echo "  $release.gpg"
echo "  $repo_dir/dists/$suite/InRelease"
