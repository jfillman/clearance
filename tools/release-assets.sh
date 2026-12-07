#!/usr/bin/env bash
# Release assets (PC-2): copies the contract documents, schemas and golden corpus into the release's dist/ directory, each under its own
# file name, then writes dist/SHA256SUMS over every file there. The release job calls it just before `gh release create`;
# it can be dry-run against a scratch directory:
#   tools/release-assets.sh <dist-dir> [repo-root]
# Verify with: (cd <dist-dir> && shasum -a 256 -c SHA256SUMS)
set -euo pipefail
dist="${1:?usage: release-assets.sh <dist-dir> [repo-root]}"
root="${2:-$(cd "$(dirname "$0")/.." && pwd)}"
mkdir -p "$dist"

files=(
  contract/clearance-core.json
  contract/clearance-api.json
  contract/sync.schema.json
  internal/profile/agent-definition.schema.json # beta
)
for f in "$root"/schemas/*.schema.json; do files+=("${f#"$root"/}"); done

for f in "${files[@]}"; do
  [ -f "$root/$f" ] || { echo "release-assets: missing $f" >&2; exit 1; }
  cp "$root/$f" "$dist/$(basename "$f")"
done

# The golden decision corpus (PC-6, beta), published under a golden- prefix so the names say what they are.
cp "$root/testdata/golden/corpus.jsonl" "$dist/golden-corpus.jsonl"
cp "$root/testdata/golden/subjects.jsonl" "$dist/golden-subjects.jsonl"

if command -v sha256sum >/dev/null 2>&1; then sum=(sha256sum); else sum=(shasum -a 256); fi
rm -f "$dist/SHA256SUMS"
tmp="$(mktemp)"
(
  cd "$dist"
  # every regular file in dist/, sorted, by bare name; SHA256SUMS itself is not listed
  find . -maxdepth 1 -type f -print | sed 's|^\./||' | LC_ALL=C sort | while IFS= read -r name; do
    "${sum[@]}" -- "$name"
  done > "$tmp"
  mv "$tmp" SHA256SUMS
)
echo "release-assets: $(wc -l < "$dist/SHA256SUMS" | tr -d ' ') files in $dist/SHA256SUMS"
