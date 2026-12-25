#!/usr/bin/env bash
# Connects this computer to Clearance in the cluster, in the background. Run it again when a connection is refused: a
# connection ends when the pod behind it restarts.
#
#   clearance/connect.sh          connect
#   clearance/connect.sh stop     disconnect
set -euo pipefail
pids="${TMPDIR:-/tmp}/clearance-follow-along-$(id -u).pids"

if [ -f "$pids" ]; then
  while read -r pid; do # only a process that is still one of ours
    case "$(ps -o command= -p "$pid" 2> /dev/null || true)" in *kubectl*port-forward*) kill "$pid" || true ;; esac
  done < "$pids"
fi
: > "$pids"
if [ "${1:-}" = stop ]; then exit 0; fi

# A pod that is being replaced still answers for a few seconds, with the old settings: wait until it is gone.
for _ in $(seq 1 60); do
  old=$(kubectl -n clearance get pods -o jsonpath='{.items[?(@.metadata.deletionTimestamp)].metadata.name}')
  if [ -z "$old" ]; then break; fi
  sleep 2
done

log=$(mktemp)
trap 'rm -f "$log"' EXIT
connect() { # NAMESPACE SERVICE LOCAL-PORT PORT
  : > "$log"
  kubectl -n "$1" port-forward --address 127.0.0.1 "svc/$2" "$3:$4" >> "$log" 2>&1 < /dev/null &
  echo $! >> "$pids"
  for _ in $(seq 1 30); do
    # kubectl says this when it has the port itself; another program can already answer on it
    if grep -q '^Forwarding from ' "$log"; then echo "$2: localhost:$3"; return; fi
    kill -0 $! 2> /dev/null || break
    sleep 1
  done
  cat "$log" >&2
  echo "$2: no connection on localhost:$3; is its pod running, and is the port free?" >&2
  return 1
}
connect sign-in dex 5556 5556
connect clearance clearance-core 18080 8080
connect clearance clearance-api 18081 8080
connect clearance postgres 15432 5432
