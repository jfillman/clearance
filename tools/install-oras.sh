#!/usr/bin/env bash
# Installs oras into DEST for a CI job, verified against the sha256 checksums pinned here. Bump the version and both checksums
# together (from the release's oras_X.Y.Z_checksums.txt).
#
#   tools/install-oras.sh DEST         # then put DEST on PATH
set -euo pipefail
ORAS_VERSION=1.5.0
# shellcheck source=tools/retry.sh
. "$(dirname "$0")/retry.sh"
dest="${1:?usage: tools/install-oras.sh DEST}"
case "$(uname -s)-$(uname -m)" in
  Linux-x86_64) arch=amd64; sha=a3f9600ede822fa0eacc1160cb27243c1253f62cf2ddada7bebe203c551e6bb6;;
  Linux-aarch64 | Linux-arm64) arch=arm64; sha=26a0cc897d9237b828c997b767d096798cdb46184183e20765d623edaf3eba95;;
  *) echo "unsupported platform (linux checksums only) $(uname -s)-$(uname -m)"; exit 1;;
esac
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
mkdir -p "$dest"
retry curl -fsSL -o "$tmp/oras.tar.gz" "https://github.com/oras-project/oras/releases/download/v${ORAS_VERSION}/oras_${ORAS_VERSION}_linux_${arch}.tar.gz"
echo "${sha}  $tmp/oras.tar.gz" | sha256sum -c -
tar -xzf "$tmp/oras.tar.gz" -C "$tmp" oras
install -m 0755 "$tmp/oras" "$dest/oras"
echo "installed oras v$ORAS_VERSION into $dest"
