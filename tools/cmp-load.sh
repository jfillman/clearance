#!/usr/bin/env bash
# Load harness of the clearance-cmp plugin: N Argo CD Applications rendered by the plugin, one process per render as the
# cmp-server starts them, at a set concurrency, on one shared cache directory, against a real core on an in-memory store
# (`clearance core --memory`). One machine, no cluster. Test tooling: run it by hand or from the manual workflow
# .github/workflows/cmp-load.yaml (workflow_dispatch only); it is not part of pull-request CI and is not a required check.
#
#   tools/cmp-load.sh [OUT.md]            # OUT.md defaults to cmp-load-results.md
#
# Environment:
#   COUNTS        Application counts, space or comma separated (default "50 500 5000")
#   CONCURRENCY   renders at once (default 20: the application controller's default of 20 status processors)
#   PLUGIN        a clearance-cmp binary to use (default: built from this checkout)
#   KEEP=1        keep the work directory
#
# Every Application has its own name and inputs, so no render is a pre-render cache hit and each one registers with the
# core; the three chart tags are cycled, so the chart cache serves all but the first fetch of each. Each count gets a
# fresh core and a fresh cache directory. helm and git must be on PATH; with kustomize on PATH the render also runs the
# kustomize step (tools/install-cmp-tools.sh installs both on Linux). The results file gets one section per count: renders
# per second, render and registration latency percentiles (the registration is timed by a recording proxy between the
# plugin and the core), the peak resident size of the core and of the largest plugin process, the cache size on disk and
# the failed renders by plugin error code. The script exits non-zero only when the harness cannot run or a render
# fails; it never judges the numbers. Do not read the numbers as a sizing guide: they are one machine on one day.
set -uo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
out="${1:-cmp-load-results.md}"
case "$out" in /*) ;; *) out="$PWD/$out";; esac
counts="${COUNTS:-50 500 5000}"; counts="${counts//,/ }"
conc="${CONCURRENCY:-20}"
. "$root/tools/cmp-fixture.sh"

for t in helm git go python3; do command -v "$t" >/dev/null || { echo "cmp-load: $t is not on PATH"; exit 2; }; done
for c in $counts; do case "$c" in '' | *[!0-9]*) echo "cmp-load: bad count '$c'"; exit 2;; esac; done
case "$conc" in '' | *[!0-9]* | 0) echo "cmp-load: bad CONCURRENCY '$conc'"; exit 2;; esac

work="$(mktemp -d)"
cpid=""
cleanup() {
  if [ -n "$cpid" ]; then kill "$cpid" 2>/dev/null; fi
  fixture_down
  if [ "${KEEP:-}" = 1 ]; then echo "kept $work"; else rm -rf "$work"; fi
}
trap cleanup EXIT

fixture_up "$work" || exit 2
printf 'user:loadtest' > "$fx_token"
plugin="${PLUGIN:-$work/clearance-cmp}"
(cd "$root" && go build -o "$work/clearance" ./cmd/clearance && go build -o "$work/cmpload" ./tools/cmpload \
  && { [ -n "${PLUGIN:-}" ] || go build -o "$plugin" ./providers/argocd/cmp; }) || { echo "cmp-load: build failed"; exit 2; }
kflag=(); kust=no
if command -v kustomize >/dev/null; then kflag=(-kustomize); kust=yes; fi

machine() {
  local os cpu mem
  os="$(uname -sr) $(uname -m)"
  if [ "$(uname -s)" = Darwin ]; then
    cpu="$(sysctl -n machdep.cpu.brand_string 2>/dev/null), $(sysctl -n hw.ncpu) logical cores"
    mem="$(( $(sysctl -n hw.memsize) / 1073741824 )) GiB"
  else
    cpu="$(sed -n 's/^model name[^:]*: //p' /proc/cpuinfo | head -1), $(nproc) logical cores"
    mem="$(( $(awk '/^MemTotal:/{print $2}' /proc/meminfo) / 1048576 )) GiB"
  fi
  echo "- machine: $os; $cpu; $mem"
}
{
  echo "# clearance-cmp load run"
  echo
  echo "- date: $(date -u +%Y-%m-%dT%H:%M:%SZ); commit: $(git -C "$root" rev-parse --short HEAD)"
  machine
  echo "- go $(go env GOVERSION), $(helm version --short 2>/dev/null), kustomize step: $kust"
  echo "- Application counts: $counts; concurrency: $conc; core: clearance core --memory; one cache directory for all renders of a count"
  echo "- the render's file-system sandbox and network namespace are Linux-only; on other systems the renders run without them"
  echo
} > "$out"

rc=0
for n in $counts; do
  echo "== $n Applications at concurrency $conc"
  cport="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')"
  CLEARANCE_VERIFIERS='user:loadtest' CLEARANCE_PRODUCT_DOMAIN=clearancehq.dev "$work/clearance" core --memory --insecure-dev-auth --listen "127.0.0.1:$cport" 2>"$work/core.log" &
  cpid=$!
  for _ in $(seq 100); do curl -fsS "http://127.0.0.1:$cport/healthz" >/dev/null 2>&1 && break; sleep 0.1; done
  curl -fsS "http://127.0.0.1:$cport/healthz" >/dev/null 2>&1 || { echo "cmp-load: the core did not start"; cat "$work/core.log"; exit 2; }
  rm -rf "$work/cache-$n" "$work/tmp-$n"; mkdir -p "$work/cache-$n" "$work/tmp-$n"
  start=$(date +%s)
  "$work/cmpload" -plugin "$plugin" -core "http://127.0.0.1:$cport" -core-pid "$cpid" -n "$n" -concurrency "$conc" \
    -checkout "$fx_checkout" -rev "$fx_rev" -chart-url "$fx_chart_url" -home "$fx_work/home" -token-file "$fx_token" \
    -cache "$work/cache-$n" -tmp "$work/tmp-$n" -out "$out" ${kflag[@]+"${kflag[@]}"} || rc=1
  echo "     took $(( $(date +%s) - start ))s"
  kill "$cpid" 2>/dev/null; wait "$cpid" 2>/dev/null; cpid=""
done
echo "results: $out"
[ "$rc" = 0 ] && echo "cmp-load: done" || echo "cmp-load: FAILED renders or harness errors"
exit "$rc"
