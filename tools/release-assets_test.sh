#!/usr/bin/env bash
# Tests for release-assets.sh: against a scratch dist/ holding stand-ins for the wheel, SBOM and compat.json, every
# contract document and schema is copied under its own name and SHA256SUMS covers every file and verifies.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/.." && pwd)"
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
dist="$tmp/dist"; mkdir -p "$dist"
echo dash > "$dist/-dash.txt"
echo wheel > "$dist/clearance-0.0.0-py3-none-any.whl"; echo sbom > "$dist/clearance.spdx.json"; echo '{}' > "$dist/compat.json"
"$here/release-assets.sh" "$dist" "$root"
want=(clearance-core.json clearance-api.json sync.schema.json agent-definition.schema.json clearance-0.0.0-py3-none-any.whl clearance.spdx.json compat.json -dash.txt golden-corpus.jsonl golden-subjects.jsonl)
for f in "$root"/schemas/*.schema.json; do want+=("$(basename "$f")"); done
for f in "${want[@]}"; do
  [ -f "$dist/./$f" ] || { echo "FAIL: $f not in dist/"; exit 1; }
  grep -q -- "  $f\$" "$dist/SHA256SUMS" || { echo "FAIL: $f not in SHA256SUMS"; exit 1; }
done
for p in corpus:golden-corpus subjects:golden-subjects; do
  cmp -s "$root/testdata/golden/${p%%:*}.jsonl" "$dist/${p##*:}.jsonl" || { echo "FAIL: ${p##*:}.jsonl differs from its source"; exit 1; }
done
n=$(find "$dist" -maxdepth 1 -type f ! -name SHA256SUMS | wc -l | tr -d ' ')
[ "$n" = "$(wc -l < "$dist/SHA256SUMS" | tr -d ' ')" ] || { echo "FAIL: SHA256SUMS does not cover every file"; exit 1; }
grep -q SHA256SUMS "$dist/SHA256SUMS" && { echo "FAIL: SHA256SUMS lists itself"; exit 1; }
(cd "$dist" && if command -v sha256sum >/dev/null; then sha256sum -c SHA256SUMS; else shasum -a 256 -c SHA256SUMS; fi) >/dev/null
echo "all release-assets tests passed"
