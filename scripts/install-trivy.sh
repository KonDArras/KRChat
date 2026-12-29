#!/usr/bin/env bash
# Installs a pinned trivy to ~/.local/bin (WSL, linux amd64). The SHA-256 comes from the official release
# checksums file (trivy_0.77.0_checksums.txt) and is verified before anything is installed.
set -euo pipefail
VERSION=0.77.0
SHA256=c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6 # trivy_0.77.0_Linux-64bit.tar.gz
DEST="${TRIVY_DEST:-$HOME/.local/bin}"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
tgz="$tmp/trivy.tar.gz"
curl --proto '=https' --tlsv1.2 -fsSL -o "$tgz" "https://github.com/aquasecurity/trivy/releases/download/v${VERSION}/trivy_${VERSION}_Linux-64bit.tar.gz"
got=$(sha256sum "$tgz" | cut -d' ' -f1)
if [ "$got" != "$SHA256" ]; then
  echo "install-trivy: SHA-256 mismatch (expected $SHA256, got $got)" >&2
  exit 1
fi
mkdir -p "$tmp/x" "$DEST"
tar -xzf "$tgz" -C "$tmp/x" trivy
install -m 0755 "$tmp/x/trivy" "$DEST/trivy"
"$DEST/trivy" --version | head -1
