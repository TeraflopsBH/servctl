#!/bin/bash
# Sign one release artifact with the servctl release key (ed25519/GnuPG).
#
# Usage: sign_artifact.sh ARTIFACT
# Produces ARTIFACT.sig (armored detached signature).
#
# Environment:
#   SERCTL_RELEASE_SECRET_ASC      Armored secret key (CI secret). When set, it
#                                  is imported into a temporary keyring.
#   SERCTL_RELEASE_PASSPHRASE      Passphrase for the secret key (CI secret).
#   SERCTL_RELEASE_PASSPHRASE_FILE Passphrase file (local signing).
#   SERCTL_RELEASE_KEY_ID          Optional key ID to select (default: the only
#                                  secret key in the keyring).
#   GNUPGHOME                      Existing keyring containing the key (local).
set -euo pipefail

artifact="${1:?usage: sign_artifact.sh ARTIFACT}"
test -f "$artifact"
signature="${artifact}.sig"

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
    --detach-sign --armor --output "$signature" "$artifact"
echo "signed: $signature"
