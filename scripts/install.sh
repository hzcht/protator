#!/usr/bin/env bash
# install.sh - install a protator release binary with SHA-256 verification.
#
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/hzcht/protator/master/scripts/install.sh | bash
#   VERSION=v0.5.0 INSTALL_DIR="$HOME/.local/bin" ./scripts/install.sh
#
# Supported targets match the release workflow: linux/amd64, linux/arm64,
# linux/armv7, darwin/amd64, darwin/arm64. Windows users should download the
# .exe asset from the release page.
set -euo pipefail

REPO="${REPO:-hzcht/protator}"
VERSION="${VERSION:-}"
INSTALL_DIR="${INSTALL_DIR:-}"
if [ -z "$INSTALL_DIR" ]; then
    if [ -w /usr/local/bin ] 2>/dev/null; then
        INSTALL_DIR=/usr/local/bin
    else
        INSTALL_DIR="${HOME}/.local/bin"
    fi
fi

os="$(uname -s | tr '[:upper:]' '[:lower:]')"
arch="$(uname -m)"
case "$os/$arch" in
    linux/x86_64|linux/amd64) target="linux-amd64" ;;
    linux/aarch64|linux/arm64) target="linux-arm64" ;;
    linux/armv7l|linux/armv7) target="linux-armv7" ;;
    darwin/x86_64|darwin/amd64) target="darwin-amd64" ;;
    darwin/arm64) target="darwin-arm64" ;;
    *)
        echo "install.sh: unsupported platform $os/$arch; download an asset from https://github.com/$REPO/releases" >&2
        exit 1
        ;;
esac

if [ -z "$VERSION" ]; then
    # /releases/latest returns the latest stable (non-prerelease) release;
    # pass VERSION=vX.Y.Z to install a specific tag.
    VERSION="$(curl -fsSL "https://api.github.com/repos/$REPO/releases/latest" | grep -m1 '"tag_name"' | sed -E 's/.*"tag_name":[[:space:]]*"([^"]+)".*/\1/')"
    if [ -z "$VERSION" ]; then
        echo "install.sh: could not resolve latest stable release" >&2
        exit 1
    fi
fi

asset="protator-${VERSION}-${target}"
base="https://github.com/$REPO/releases/download/${VERSION}"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

echo "install.sh: downloading $asset ($VERSION)"
curl -fsSL "$base/$asset" -o "$tmp/$asset"
curl -fsSL "$base/SHA256SUMS" -o "$tmp/SHA256SUMS"

expected="$(awk -v a="$asset" '$2 == a || $2 == "*"a {print $1}' "$tmp/SHA256SUMS" | head -n1)"
if [ -z "$expected" ]; then
    echo "install.sh: $asset missing from SHA256SUMS" >&2
    exit 1
fi
actual="$(sha256sum "$tmp/$asset" | awk '{print $1}')"
if [ "$actual" != "$expected" ]; then
    echo "install.sh: checksum mismatch for $asset" >&2
    exit 1
fi
echo "install.sh: checksum OK"

mkdir -p "$INSTALL_DIR"
install -m 0755 "$tmp/$asset" "$INSTALL_DIR/protator"
echo "install.sh: installed $INSTALL_DIR/protator"
echo "install.sh: try '$INSTALL_DIR/protator -check' in a workspace directory"
