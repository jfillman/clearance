#!/usr/bin/env bash
# Measures the memory `clearance packet` needs at 100,000 records, for the packet-memory job of record-load.yaml:
#
#   CLEARANCE_PACKET_MEM=1 CLEARANCE_TEST_DSN=postgres://... tools/packet-memory.sh OUT [BASE]
#
# It writes OUT/report.md, the logs and the heap profiles. BASE is a commit to measure beside this one: its command as a
# process, and its heap when it has the harness (cmd/clearance/packet_memprofile_test.go). It has no target.
set -euo pipefail
out="${1:?usage: tools/packet-memory.sh OUT [BASE]}"
base="${2:-}"
cd "$(dirname "$0")/.."
mkdir -p "$out"
out="$(cd "$out" && pwd)"
report="$out/report.md"
records=100000

# process NAME BINARY: the most memory the system gave the command, run as a process of its own.
process() {
  CLEARANCE_PACKET_MEM_BIN="$2" go test -count=1 -v -timeout 30m -run '^TestPacketProcessMemory$' ./cmd/clearance | tee "$out/$1-process.log"
  if grep -q -- '--- SKIP' "$out/$1-process.log"; then echo "a measurement was skipped" >&2; exit 1; fi
  sed -nE "s/.*: ([0-9]+) records on ([^:]*): the process had ([0-9]+) MiB at most, in (.*)/| $1 | \\1 | \\2 | \\3 | \\4 |/p" "$out/$1-process.log" >"$out/$1-process.rows"
  # in the order the test runs them
  paste -d ' ' <(printf '| --file |\n| PostgreSQL, with a checkpoint |\n') "$out/$1-process.rows" | sed 's/| |/|/' >>"$report"
}

# heap NAME DIR: the largest gain of the Go heap over the start, from the harness of the checkout DIR.
heap() {
  mkdir -p "$out/$1-profiles"
  (cd "$2" && CLEARANCE_PACKET_MEM_DIR="$out/$1-profiles" CLEARANCE_PACKET_MEM_N="$records" \
    go test -count=1 -v -timeout 60m -run '^TestPacketMemoryProfile$' ./cmd/clearance) | tee "$out/$1-heap.log"
  awk -v name="$1" '/HeapAlloc=/ {
      line = $0; sub(/.*\(/, "", line); sub(/\).*/, "", line); gain = line + 0
      if (!($1 in most)) order[++n] = $1
      if (!($1 in most) || gain > most[$1]) { most[$1] = gain; at[$1] = $2 }
    }
    END { if (!n) exit 1; for (i = 1; i <= n; i++) printf "| %s | %s | %.1f | %s |\n", order[i], name, most[order[i]], at[order[i]] }' \
    "$out/$1-heap.log" >>"$report"
}

go build -o "$out/clearance-new" ./cmd/clearance
if [ -n "$base" ]; then
  git worktree add --detach "$out/base" "$base^{commit}"
  trap 'git worktree remove --force "$out/base"' EXIT
  (cd "$out/base" && go build -o "$out/clearance-base" ./cmd/clearance)
fi
{
  echo "# Memory of clearance packet at $records records"
  echo
  echo "new is $(git rev-parse HEAD)${base:+, base is $(git -C "$out/base" rev-parse HEAD)}. $(date -u +%Y-%m-%d), $(go version | cut -d' ' -f3-4)."
  echo
  echo "## The process: its peak resident memory"
  echo
  echo "| source | code | records | platform | MiB | time |"
  echo "|---|---|---|---|---|---|"
} >"$report"
process new "$out/clearance-new"
if [ -n "$base" ]; then process base "$out/clearance-base"; fi
{
  echo
  echo "## The Go heap: the most held at a measured point, over the start"
  echo
  echo "| run | code | MiB | at |"
  echo "|---|---|---|---|"
} >>"$report"
heap new .
if [ -n "$base" ]; then
  if [ -f "$out/base/cmd/clearance/packet_memprofile_test.go" ]; then heap base "$out/base"; else echo "| - | base | no harness | - |" >>"$report"; fi
fi
rm -f "$out/clearance-new" "$out/clearance-base"
cat "$report"
