#!/usr/bin/env bash
# Installs the Flyway command line (Community edition, with its own Java runtime) into DEST for the CI job
# .github/workflows/db-migration-gate.yaml: a retried download checked against the sha256 pinned here. Bump the version
# and the checksum together.
#
#   examples/gates/db-migration/ci/install-flyway.sh DEST      # then put DEST on PATH
set -euo pipefail
FLYWAY_VERSION=10.20.1
FLYWAY_SHA256=488ae8aae20951af1dd92ea5a37b789dbc26edd22ec56648d8c14cf9eb52623b # flyway-commandline-10.20.1-linux-x64.tar.gz
root="$(cd "$(dirname "$0")/../../../.." && pwd)"
# shellcheck source=tools/retry.sh
. "$root/tools/retry.sh"
dest="${1:?usage: install-flyway.sh DEST}"
[ "$(uname -s)-$(uname -m)" = Linux-x86_64 ] || { echo "install-flyway: the pinned checksum is for linux-x64 only" >&2; exit 1; }
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
retry curl -fsSL -o "$tmp/flyway.tgz" "https://repo1.maven.org/maven2/org/flywaydb/flyway-commandline/${FLYWAY_VERSION}/flyway-commandline-${FLYWAY_VERSION}-linux-x64.tar.gz"
echo "${FLYWAY_SHA256}  $tmp/flyway.tgz" | sha256sum -c -
mkdir -p "$dest"
tar -xzf "$tmp/flyway.tgz" -C "$dest" --strip-components=1
"$dest/flyway" -v
