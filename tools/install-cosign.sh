#!/usr/bin/env bash
# Installs the stock cosign release CI signs a test kind pack with (internal/kinds TestAPackSignedWithStockCosignLoads,
# ADR 0012) into DEST, verified against the sha256 checksums pinned here. Bump the version and both checksums together
# (from the release's cosign_checksums.txt).
#
#   tools/install-cosign.sh DEST         # then put DEST on PATH
#   tools/install-cosign.sh -version     # prints the pinned version
set -euo pipefail
COSIGN_VERSION=v3.1.7
if [ "${1:-}" = "-version" ]; then echo "$COSIGN_VERSION"; exit 0; fi
# shellcheck source=tools/retry.sh
. "$(dirname "$0")/retry.sh"
dest="${1:?usage: tools/install-cosign.sh DEST}"
case "$(uname -s)-$(uname -m)" in
  Linux-x86_64) arch=amd64; sha=51c91de4d1a42872db0067b48518175e8cb08f6c1d53c21bdc8cb1c552f53afe;;
  Linux-aarch64 | Linux-arm64) arch=arm64; sha=c84ae4e7cf6e53144927a255cc74f160d737d916332d2e78eec681ec33b90977;;
  *) echo "unsupported platform (linux checksums only) $(uname -s)-$(uname -m)"; exit 1;;
esac
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
mkdir -p "$dest"
retry curl -fsSL -o "$tmp/cosign" "https://github.com/sigstore/cosign/releases/download/${COSIGN_VERSION}/cosign-linux-${arch}"
echo "${sha}  $tmp/cosign" | sha256sum -c -
install -m 0755 "$tmp/cosign" "$dest/cosign"
echo "installed cosign $COSIGN_VERSION into $dest"
