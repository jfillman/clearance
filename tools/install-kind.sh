#!/usr/bin/env bash
# Installs kind into /usr/local/bin for a CI job: a retried download checked against a sha256 pinned here (per
# architecture), instead of helm/kind-action, which downloads kind and its checksum file without a retry and has
# failed on an empty checksum file. Only the pinned version can be installed; bump the hashes with the version.
#
#   tools/install-kind.sh VERSION      # e.g. v0.33.0
set -euo pipefail
version="${1:?usage: tools/install-kind.sh VERSION}"
root="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=tools/retry.sh
. "$root/tools/retry.sh"
case "$(uname -m)" in
  x86_64|amd64) arch=amd64;;
  aarch64|arm64) arch=arm64;;
  *) echo "install-kind: unsupported machine $(uname -m)" >&2; exit 1;;
esac
[ "$version" = v0.33.0 ] || { echo "install-kind: no sha256 is pinned for kind $version" >&2; exit 1; }
case "$arch" in
  amd64) sha=aee6151561422756b764a4ae28e7f44cda5af5a9eead3cc9985112b1de8d8e0d;;
  arm64) sha=20022bee6cfcd5086cb7234d218e3454e6090022f2a8f55d1fa7fcf42c3867a2;;
esac
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
retry curl -fsSL -o "$tmp/kind" "https://github.com/kubernetes-sigs/kind/releases/download/${version}/kind-linux-${arch}"
echo "${sha}  $tmp/kind" | sha256sum -c -
sudo install -m 0755 "$tmp/kind" /usr/local/bin/kind
kind version
