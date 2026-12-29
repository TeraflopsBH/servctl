#!/bin/sh
# Thin servctl installer for Debian-family systems (M1-10).
#
# Modes:
#   install.sh                          Print existing-system APT instructions (no changes)
#   install.sh --install-local FILE.deb Install a local development package (root)
#   install.sh --install-repo URL [KEY_URL]
#                                       Configure APT trust/source idempotently and install (root)
#
# The installer never changes hostname, network, storage, or service state and
# starts no services. Unsupported platforms are rejected before any write.
set -eu

PROG=servctl-install
KEYRING=/usr/share/keyrings/servctl-archive-keyring.gpg
SOURCE_LIST=/etc/apt/sources.list.d/servctl.list

usage() {
    cat <<'EOF'
usage:
  servctl-install                          print existing-system APT instructions
  servctl-install --install-local FILE.deb install a local development package (root)
  servctl-install --install-repo URL [KEY_URL]
                                           configure APT trust and install from a repository (root)
EOF
}

fail() {
    printf '%s: %s\n' "$PROG" "$1" >&2
    exit "$2"
}

require_root() {
    if [ "$(id -u)" -ne 0 ]; then
        fail "this mode requires root; rerun with sudo" 3
    fi
}

require_debian_platform() {
    if [ ! -r /etc/os-release ]; then
        fail "unsupported platform: /etc/os-release is missing; servctl supports Debian-family systems only" 2
    fi
    # /etc/os-release is root-controlled key=value data; sourcing is the
    # standard platform-detection mechanism.
    . /etc/os-release
    case " ${ID:-} ${ID_LIKE:-} " in
        *debian*|*ubuntu*) ;;
        *)
            fail "unsupported platform: ${PRETTY_NAME:-unknown}; servctl supports Debian-family systems only" 2
            ;;
    esac
}

installed_version() {
    dpkg-query -W -f='${Version}' servctl 2>/dev/null || true
}

print_instructions() {
    cat <<'EOF'
servctl existing-system installation instructions:

  1. Place the servctl archive signing key at:
       /usr/share/keyrings/servctl-archive-keyring.gpg
  2. Add an APT source list entry:
       deb [signed-by=/usr/share/keyrings/servctl-archive-keyring.gpg] REPOSITORY_URL stable main
  3. Install with:
       sudo apt-get update
       sudo apt-get install servctl

To install a local development package instead:
  sudo sh install.sh --install-local /path/to/servctl_0.1.0_amd64.deb
To configure a repository automatically (root):
  sudo sh install.sh --install-repo REPOSITORY_URL KEY_URL
EOF
}

download() {
    url=$1
    destination=$2
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL "$url" -o "$destination"
    elif command -v wget >/dev/null 2>&1; then
        wget -qO "$destination" "$url"
    else
        fail "neither curl nor wget is available to download $url" 1
    fi
}

install_local() {
    package=$1
    require_root
    require_debian_platform
    [ -f "$package" ] || fail "package not found: $package" 2
    package_version=$(dpkg-deb -f "$package" Version)
    current=$(installed_version)
    if [ "$current" = "$package_version" ]; then
        printf 'servctl %s is already installed; nothing to do\n' "$package_version"
        exit 0
    fi
    if command -v apt-get >/dev/null 2>&1; then
        apt-get install -y --no-install-recommends "$package"
    else
        dpkg -i "$package"
    fi
}

install_repo() {
    repo_url=$1
    key_url=${2:-}
    require_root
    require_debian_platform
    if [ -n "$key_url" ]; then
        temporary=$(mktemp)
        trap 'rm -f "$temporary"' EXIT
        download "$key_url" "$temporary"
        if [ -f "$KEYRING" ] && cmp -s "$temporary" "$KEYRING"; then
            printf 'APT keyring %s is unchanged\n' "$KEYRING"
        else
            install -m 0644 "$temporary" "$KEYRING"
        fi
        rm -f "$temporary"
        trap - EXIT
    elif [ ! -f "$KEYRING" ]; then
        fail "no key provided and $KEYRING is missing; pass KEY_URL or follow the printed instructions" 2
    fi
    source_line="deb [signed-by=$KEYRING] $repo_url stable main"
    if [ -f "$SOURCE_LIST" ] && [ "$(cat "$SOURCE_LIST")" = "$source_line" ]; then
        printf 'APT source list %s is unchanged\n' "$SOURCE_LIST"
    else
        printf '%s\n' "$source_line" > "$SOURCE_LIST"
    fi
    apt-get update
    current=$(installed_version)
    if [ -n "$current" ]; then
        printf 'servctl %s is already installed; nothing to do\n' "$current"
        exit 0
    fi
    apt-get install -y --no-install-recommends servctl
}

case "${1:-}" in
    '')
        print_instructions
        ;;
    --install-local)
        [ "$#" -eq 2 ] || { usage >&2; exit 2; }
        install_local "$2"
        ;;
    --install-repo)
        [ "$#" -ge 2 ] && [ "$#" -le 3 ] || { usage >&2; exit 2; }
        install_repo "$2" "${3:-}"
        ;;
    -h|--help)
        usage
        ;;
    *)
        usage >&2
        exit 2
        ;;
esac
