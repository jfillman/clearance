#!/usr/bin/env bash
# Runs every Go fuzz target in the module for $1 (default 10s) each, one target per `go test -fuzz` as Go requires.
# Targets are found with `go test -list`, so a new Fuzz* function runs in CI without editing the workflow.
#
#   tools/fuzz-all.sh [FUZZTIME] [PACKAGE...]
#
# With packages, only their targets run (the cmp-fuzz job: the plugin's path and parameter handling, longer). FUZZ_EXCLUDE
# is an extended regexp of import paths to leave out (the go job leaves out what cmp-fuzz runs). FUZZ_KEEP_GOING=1 runs
# every target and fails at the end, naming each target that failed (the nightly run, so one find hides no other).
set -euo pipefail
fuzztime="${1:-10s}"
shift $(($# > 0 ? 1 : 0))
# Minimizing a new interesting input may take up to Go's default 60s, past a short -fuzztime: the run then ends
# "context deadline exceeded" with nothing found. Cap it; a crasher is still written (minimized as far as it got).
minimize="${FUZZ_MINIMIZE_TIME:-5s}"
count=0
failed=()
# deadline_only OUT NAME: the run's only failure is NAME's, and its only message is "context deadline exceeded".
deadline_only() {
  local fails msgs
  ! grep -q 'Failing input written to' "$1" || return 1
  fails=$(grep -E '^--- FAIL: ' "$1" | sed -E 's/ \(.*//') || true
  [ "$fails" = "--- FAIL: $2" ] || return 1
  # the lines between "--- FAIL" and the closing "FAIL" are the failure's message
  msgs=$(awk '/^--- FAIL: /{on=1; next} /^FAIL$/{on=0} on' "$1")
  [ "$(sed -E 's/^[[:space:]]+//' <<<"$msgs")" = "context deadline exceeded" ]
}
# new_corpus DIR MARK: files in DIR newer than MARK (a crasher the run wrote).
new_corpus() {
  if [ -d "$1" ]; then find "$1" -type f -newer "$2"; fi
}
pkgs=$(go list "${@:-./...}")
if [ -n "${FUZZ_EXCLUDE:-}" ]; then pkgs=$(grep -Ev "$FUZZ_EXCLUDE" <<<"$pkgs" || true); fi
for pkg in $pkgs; do
  names=$(go test -list '^Fuzz' "$pkg" | grep -E '^Fuzz' | sort -u || true)
  for name in $names; do
    echo "== $pkg $name ($fuzztime)"
    # A clean run can still end "--- FAIL: <name>" with only "context deadline exceeded": when -fuzztime runs out, the
    # coordinator (internal/fuzz) reads the run's expired context and compares its error with that of the workers'
    # child context, which context cancels a moment later (Err() is an atomic load in current Go releases, so it does not
    # waits for the children); the comparison misses and the deadline itself is reported as the failure. It is a race
    # at the very end of every time-limited run, so a retry can lose it again. That exact ending is no finding and is
    # read as a pass: nothing else in the output may fail, no input may be written, and testdata/fuzz must gain no
    # file. Any other failure, or a saved crasher, fails the job.
    out=$(mktemp)
    mark=$(mktemp)
    dir=$(go list -f '{{.Dir}}' "$pkg")
    if ! go test -run '^$' -fuzz "^${name}\$" -fuzztime "$fuzztime" -fuzzminimizetime "$minimize" "$pkg" 2>&1 | tee "$out"; then
      if deadline_only "$out" "$name" && [ -z "$(new_corpus "$dir/testdata/fuzz/$name" "$mark")" ]; then
        echo "fuzz-all: $name ended on -fuzztime with only the fuzzer's own deadline error (no finding); passing"
      else
        rm -f "$out" "$mark"
        if [ -z "${FUZZ_KEEP_GOING:-}" ]; then exit 1; fi
        failed+=("$pkg $name")
        count=$((count + 1))
        continue
      fi
    fi
    rm -f "$out" "$mark"
    count=$((count + 1))
  done
done
if [ "$count" -eq 0 ]; then
  echo "fuzz-all: no fuzz targets found" >&2
  exit 1
fi
echo "fuzz-all: $count targets"
if [ "${#failed[@]}" -gt 0 ]; then
  printf 'fuzz-all: FAILED %s\n' "${failed[@]}"
  exit 1
fi
