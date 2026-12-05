#!/usr/bin/env bash
# Tests for check.sh: a pinned file passes; a tag, a short SHA and a missing version comment fail; local and docker
# references are ignored.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
sha=3d3c42e5aac5ba805825da76410c181273ba90b1
expect() { # expect <pass|fail> <name> <content>
  printf '%s\n' "$3" > "$tmp/$2.yaml"
  if "$here/check.sh" "$tmp/$2.yaml" >/dev/null 2>&1; then got=pass; else got=fail; fi
  if [ "$got" != "$1" ]; then echo "FAIL $2: expected $1, got $got"; exit 1; fi
  echo "ok   $2 ($1)"
}
expect pass pinned "      - uses: actions/checkout@$sha # v7"
expect pass local-and-docker "$(printf '      - uses: ./register\n      - uses: docker://alpine:3.22')"
expect pass no-dash "        uses: docker/build-push-action@$sha # v7.4.0"
expect fail tag "      - uses: actions/checkout@v7"
expect fail short-sha "      - uses: actions/checkout@3d3c42e # v7"
expect fail no-comment "      - uses: actions/checkout@$sha"
echo "all check.sh tests passed"
