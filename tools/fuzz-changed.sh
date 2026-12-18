#!/usr/bin/env bash
# Fuzzes, for $2 (default 10s) each, the fuzz targets a pull request can affect: those in a package whose own files, or
# whose dependencies' files (tests included), changed since the merge base with $1. The go job runs it on pull requests;
# pushes, release calls and the nightly run (fuzz-nightly.yaml) fuzz every target with tools/fuzz-all.sh (A-98).
# A change to go.mod or go.sum fuzzes everything. A change that reaches no fuzz target fuzzes nothing and passes; the
# seed corpora still run as ordinary tests in `go test ./...`.
#
#   tools/fuzz-changed.sh BASE_REF [FUZZTIME]
#
# FUZZ_CHANGED_LIST=1 prints the packages it would fuzz and exits (tools/fuzz-changed_test.sh).
set -euo pipefail
base="${1:?usage: tools/fuzz-changed.sh BASE_REF [FUZZTIME]}"
fuzztime="${2:-10s}"
module=$(go list -m)
root=$(git rev-parse --show-toplevel)
changed=$(git diff --name-only "$(git merge-base "$base" HEAD)" HEAD)
if grep -qxE 'go\.(mod|sum)' <<<"$changed"; then
  echo "fuzz-changed: go.mod or go.sum changed; fuzzing every target"
  if [ -n "${FUZZ_CHANGED_LIST:-}" ]; then echo ALL; exit 0; fi
  exec "$root/tools/fuzz-all.sh" "$fuzztime"
fi
# The packages the change touched: the directory of every changed file that is a package in this module (a file in a
# package's testdata/ counts for that package).
touched=$(
  while IFS= read -r f; do
    [ -n "$f" ] || continue
    d=$(dirname "$f")
    d="${d%%/testdata*}"
    [ -d "$root/$d" ] || continue
    go list "./$d" 2>/dev/null || true
  done <<<"$changed" | sort -u
)
if [ -z "$touched" ]; then
  echo "fuzz-changed: no Go package changed; nothing to fuzz"
  exit 0
fi
# The packages with fuzz targets, after FUZZ_EXCLUDE, whose test build depends on a touched package.
targets=()
for pkg in $(grep -rlE '^func Fuzz[A-Za-z0-9_]*\(' --include='*_test.go' "$root" | xargs -n1 dirname | sort -u |
  sed "s|^$root|$module|"); do
  if [ -n "${FUZZ_EXCLUDE:-}" ] && grep -qE "$FUZZ_EXCLUDE" <<<"$pkg"; then continue; fi
  if go list -test -deps "$pkg" | sed 's/ \[.*//' | grep -qxF -f <(echo "$touched"); then targets+=("$pkg"); fi
done
if [ "${#targets[@]}" -eq 0 ]; then
  echo "fuzz-changed: the change reaches no fuzz target; nothing to fuzz"
  exit 0
fi
echo "fuzz-changed: fuzzing ${targets[*]}"
if [ -n "${FUZZ_CHANGED_LIST:-}" ]; then printf '%s\n' "${targets[@]}"; exit 0; fi
exec "$root/tools/fuzz-all.sh" "$fuzztime" "${targets[@]}"
