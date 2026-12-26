#!/usr/bin/env bash
# The agent quickstart (docs/quickstart-agent.md) on a throwaway kind cluster: the Clearance core with its evidence
# ledger and a witness, agentgateway in front of a sample MCP server, one tool call allowed and one refused, both records
# read back with the CLI and verified offline with `clearance verify`. CI runs this script (`all`) in the gateway
# conformance job, so the page cannot rot.
#
#   hack/quickstart-agent.sh up        build from this checkout, create the cluster and install; safe to run again
#   hack/quickstart-agent.sh call      one allowed tool call and one refused one, through agentgateway
#   hack/quickstart-agent.sh records   read the two records back with `clearance evidence`
#   hack/quickstart-agent.sh verify    make an evidence packet and check it with `clearance verify`
#   hack/quickstart-agent.sh all       the four above, in order
#   hack/quickstart-agent.sh cleanup   delete the cluster and the scratch directory
#
# Needs Docker or Podman, kind, kubectl, helm (3.14 or later), Go (the version go.mod names, or a newer go that may
# download it) and curl. Every kubectl and helm call names the kind cluster's context, so no other context is touched.
#
# Environment (optional):
#   CONTAINER_ENGINE   docker or podman (default: docker if it is on PATH, else podman)
#   KIND_NODE_IMAGE    the kind node image (default: kind's own)
set -euo pipefail

cluster=clearance-agent-quickstart
ctx="kind-$cluster"
root="$(cd "$(dirname "$0")/.." && pwd)"
gw="$root/tools/gateway-conformance" # agentgateway, the sample MCP server and the agent: the conformance test's own files
work="${XDG_STATE_HOME:-$HOME/.local/state}/clearance-quickstart-agent" # keys, the CLI and the packet (mode 700)
ns=clearance
ns_witness=clearance-witness
ns_demo=agent-demo
tag=quickstart
# shellcheck source=tools/retry.sh
. "$root/tools/retry.sh"
cli="$work/clearance"
origin=quickstart.clearance.example/log
started=$SECONDS
pids=()

k() { kubectl --context "$ctx" "$@"; }
h() { helm --kube-context "$ctx" "$@"; }
step() { printf '\n== [%3ds] %s\n' $((SECONDS - started)) "$*"; }
die() { echo "quickstart: $*" >&2; exit 1; }
show() { printf '$ %s\n' "$*"; } # the command as you would type it

finish() {
  local rc=$?
  if [ ${#pids[@]} -gt 0 ]; then kill "${pids[@]}" 2> /dev/null || true; fi
  if [ $rc -ne 0 ] && [ -n "${GITHUB_ACTIONS:-}" ]; then
    k get pods,svc,networkpolicy -A -o wide || true
    for d in "$ns/clearance-core" "$ns/clearance-api" "$ns/clearance-extauthz" "$ns_witness/clearance-witness" \
      "$ns_demo/agentgateway" "$ns_demo/sample-mcp"; do
      echo "--- $d"; k -n "${d%/*}" logs "deploy/${d#*/}" --tail=60 || true
    done
  fi
}
trap finish EXIT

# forward NAMESPACE SERVICE PORT VAR: a port-forward on a free local port, whose number is left in VAR.
forward() {
  local log="$work/forward-$2.log" local_port=""
  : > "$log"
  kubectl --context "$ctx" -n "$1" port-forward "svc/$2" ":$3" > "$log" 2>&1 &
  pids+=($!)
  for _ in $(seq 1 100); do
    local_port=$(sed -n 's/^Forwarding from 127\.0\.0\.1:\([0-9]*\) .*/\1/p' "$log" | head -1)
    [ -z "$local_port" ] || break
    sleep 0.2
  done
  [ -n "$local_port" ] || { cat "$log" >&2; die "no port-forward to $1/$2"; }
  printf -v "$4" '%s' "$local_port"
}

workdir() {
  [ ! -L "$work" ] || die "$work is a symbolic link: remove it first"
  mkdir -p "$(dirname "$work")"
  [ -d "$work" ] || mkdir -m 700 "$work"
  [ -O "$work" ] || die "$work is not owned by you"
  chmod 700 "$work"
}

installed() {
  workdir
  { [ -x "$cli" ] && [ -s "$work/witness-policy.txt" ] && k -n "$ns_demo" get deploy agentgateway > /dev/null 2>&1; } ||
    die "nothing is installed: run 'hack/quickstart-agent.sh up' first"
}

up() {
  local engine="${CONTAINER_ENGINE:-}" t log_vkey witness_cosig pw image existing=""
  step "checking the tools"
  if [ -z "$engine" ]; then if command -v docker > /dev/null; then engine=docker; else engine=podman; fi; fi
  for t in "$engine" kind kubectl helm go curl; do command -v "$t" > /dev/null || die "$t is not on PATH"; done
  "$engine" info > /dev/null 2>&1 || die "$engine is not running"
  # kind drives Docker unless told otherwise.
  if "$engine" --version 2> /dev/null | grep -qi podman; then export KIND_EXPERIMENTAL_PROVIDER=podman; fi
  workdir

  step "the kind cluster $cluster"
  if [ -n "$(kind get nodes --name "$cluster" 2> /dev/null)" ]; then
    echo "it exists: reusing it"
    existing=1
  else
    rm -f "$work/seen.json" # checkpoints of an earlier cluster's log are not this one's
    kubectl config current-context > "$work/previous-context" 2> /dev/null || : > "$work/previous-context"
    retry kind create cluster --name "$cluster" --wait 120s ${KIND_NODE_IMAGE:+--image "$KIND_NODE_IMAGE"}
  fi

  step "building the CLI and three images from this checkout (the slow part of a first run)"
  (cd "$root" && CGO_ENABLED=0 go build -o "$cli" ./cmd/clearance)
  "$engine" build -q -t "localhost/clearance:$tag" --build-arg VERSION="$tag" "$root"
  "$engine" build -q -t "localhost/clearance-extauthz:$tag" --build-arg VERSION="$tag" -f "$root/extauthz/Dockerfile" "$root"
  "$engine" build -q -t "localhost/clearance-witness:$tag" -f "$root/cmd/clearance-witness/Dockerfile" "$root"
  for image in clearance clearance-extauthz clearance-witness; do
    rm -f "$work/image.tar"
    "$engine" save -o "$work/image.tar" "localhost/$image:$tag"
    kind load image-archive "$work/image.tar" --name "$cluster"
  done
  rm -f "$work/image.tar"

  step "keys for the evidence log and its witness"
  # keygen never writes over a key; it prints the public half, kept beside it.
  if [ ! -s "$work/log-keys.txt" ]; then
    rm -f "$work/log.key"
    log_vkey=$("$cli" ledger keygen --name "$origin" --out "$work/log.key" 2> /dev/null)
    echo "$log_vkey" > "$work/log-keys.txt"
  fi
  if [ ! -s "$work/witness-policy.txt" ]; then
    rm -f "$work/witness.key"
    witness_cosig=$("$cli" ledger keygen --witness --name quickstart.clearance.example/witness --out "$work/witness.key" 2> /dev/null)
    printf 'witness w1 %s http://clearance-witness.%s.svc:8080\nquorum w1\n' "$witness_cosig" "$ns_witness" > "$work/witness-policy.txt"
  fi

  step "Postgres, the witness and the Clearance core"
  for t in "$ns" "$ns_witness" "$ns_demo"; do k create namespace "$t" --dry-run=client -o yaml | k apply -f - > /dev/null; done
  if ! k -n "$ns" get secret clearance-db > /dev/null 2>&1; then
    # A random password, never printed.
    pw=$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')
    k -n "$ns" create secret generic clearance-db-password --from-literal=password="$pw" --dry-run=client -o yaml | k apply -f - > /dev/null
    k -n "$ns" create secret generic clearance-db \
      --from-literal=uri="postgres://clearance:${pw}@postgres.${ns}.svc:5432/clearance?sslmode=disable" > /dev/null
    unset pw
  fi
  k -n "$ns" apply -f "$root/tools/chart-install-test/postgres.yaml" > /dev/null
  k -n "$ns" rollout status deploy/postgres --timeout=180s
  k -n "$ns_witness" create secret generic witness-key --from-file=witness-key="$work/witness.key" \
    --dry-run=client -o yaml | k apply -f - > /dev/null
  h upgrade --install clearance-witness "$root/charts/clearance-witness" -n "$ns_witness" \
    --set fullnameOverride=clearance-witness --set existingSecret=witness-key --set-file logs="$work/log-keys.txt" \
    --set image.repository=localhost/clearance-witness --set image.tag="$tag" --set image.pullPolicy=Never \
    --wait --timeout 3m > /dev/null
  k -n "$ns" create secret generic ledger-key --from-file=ledger-key="$work/log.key" \
    --dry-run=client -o yaml | k apply -f - > /dev/null
  k -n "$ns" create configmap agents --from-file=demo-agent.yaml="$gw/agent.yaml" --dry-run=client -o yaml | k apply -f - > /dev/null
  cat > "$work/values.yaml" << Y
productDomain: clearance.example
database:
  existingSecret: clearance-db
# The agent agentgateway names: it may call the tool catalog.read and nothing else.
agentDefinitions:
  configMap: agents
# Who may read the evidence: you, with a token of the ServiceAccount $ns_demo/auditor.
api:
  auditors: ["$ns_demo/auditor"]
extauthz:
  enabled: true
  subjects: ["spiffe://cluster.local/ns/agents/sa/*"]
# The evidence ledger: a checkpoint every two seconds, countersigned by the witness.
ledger:
  enabled: true
  key: {existingSecret: ledger-key}
  checkpointInterval: 2s
  egress:
    - to: [{namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: $ns_witness}}}]
      ports: [{protocol: TCP, port: 8080}]
networkPolicy:
  extauthz:
    from:
      - namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: $ns_demo}}
        podSelector: {matchLabels: {app: agentgateway}}
  postgres:
    to:
      - podSelector: {matchLabels: {app: postgres}}
Y
  h upgrade --install clearance "$root/charts/clearance" -n "$ns" -f "$work/values.yaml" \
    --set-file ledger.witnessPolicy="$work/witness-policy.txt" \
    --set image.repository=localhost/clearance --set image.tag="$tag" --set image.pullPolicy=Never \
    --set extauthz.image.repository=localhost/clearance-extauthz --set extauthz.image.tag="$tag" \
    --wait --timeout 5m > /dev/null

  if [ -n "$existing" ]; then
    # The images were built again under the same tag, so the charts changed nothing in the pods: start them again.
    for t in "$ns/clearance-core" "$ns/clearance-api" "$ns/clearance-extauthz" "$ns_witness/clearance-witness"; do
      k -n "${t%/*}" rollout restart "deploy/${t#*/}" > /dev/null
    done
    for t in "$ns/clearance-core" "$ns/clearance-api" "$ns/clearance-extauthz" "$ns_witness/clearance-witness"; do
      k -n "${t%/*}" rollout status "deploy/${t#*/}" --timeout=300s
    done
  fi

  step "agentgateway in front of a sample MCP server"
  k -n "$ns_demo" create serviceaccount auditor --dry-run=client -o yaml | k apply -f - > /dev/null
  k -n "$ns_demo" create configmap scripts --from-file="$gw/mcp_server.py" --dry-run=client -o yaml | k apply -f - > /dev/null
  sed -e "s|\${EXTAUTHZ}|clearance-extauthz.${ns}.svc:9191|" -e "s|\${TEST_NS}|${ns_demo}|" "$gw/agentgateway.yaml" > "$work/agentgateway.yaml"
  k -n "$ns_demo" create configmap agentgateway --from-file=config.yaml="$work/agentgateway.yaml" \
    --dry-run=client -o yaml | k apply -f - > /dev/null
  k -n "$ns_demo" apply -f "$gw/workloads.yaml" > /dev/null
  k -n "$ns_demo" rollout status deploy/sample-mcp --timeout=180s
  k -n "$ns_demo" rollout status deploy/agentgateway --timeout=180s
  printf '\nready. Next: hack/quickstart-agent.sh call\n'
}

# mcp PORT BODY [SESSION]: one MCP message through agentgateway. Leaves the status in $status, the answer in $answer, and
# the clearance-record and mcp-session-id headers in $record and $session_id.
mcp() {
  local headers=(-H 'Content-Type: application/json' -H 'Accept: application/json, text/event-stream')
  [ -z "${3:-}" ] || headers+=(-H "Mcp-Session-Id: $3" -H 'Mcp-Protocol-Version: 2025-06-18')
  status=$(curl -sS --max-time 20 -D "$work/headers" -o "$work/body" -w '%{http_code}' "${headers[@]}" -d "$2" "http://127.0.0.1:$1/mcp")
  answer=$(sed -n -e '/^{/{p;d;}' -e 's/^data: *//p' "$work/body")
  record=$(tr -d '\r' < "$work/headers" | sed -n 's/^[Cc]learance-[Rr]ecord: *//p')
  session_id=$(tr -d '\r' < "$work/headers" | sed -n 's/^[Mm]cp-[Ss]ession-[Ii]d: *//p')
}

tool_call() { # PORT SESSION TOOL
  local body='{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"'"$3"'","arguments":{"query":"kind=component"}}}'
  echo "POST /mcp (to agentgateway) $body"
  mcp "$1" "$body" "$2"
  echo "HTTP $status, record ${record:-none}"
  echo "$answer"
}

call() {
  local port session attempt wait
  installed
  forward "$ns_demo" agentgateway 3000 port
  step "an MCP session with agentgateway (each message is decided and recorded too)"
  # Just after `up` the gateway may not reach the MCP server's Service yet. That one answer, a 500 with "failed to send
  # message", is tried again, at most six times with a doubling wait, and each retry is logged.
  for attempt in 1 2 3 4 5 6; do
    mcp "$port" '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"quickstart","version":"1"}}}'
    { [ "$status" = 500 ] && grep -q '"message": *"failed to send message"' <<< "$answer"; } || break
    [ "$attempt" -lt 6 ] || break
    wait=$((1 << (attempt - 1)))
    echo "RETRY initialize: 500 failed to send message (try $attempt of 6), again in ${wait}s"
    sleep "$wait"
  done
  [ "$status" = 200 ] || die "initialize: HTTP $status $answer"
  session=$session_id
  mcp "$port" '{"jsonrpc":"2.0","method":"notifications/initialized"}' "$session"
  case "$status" in 200 | 202) ;; *) die "notifications/initialized: HTTP $status $answer" ;; esac
  echo "session open"

  step "a tool the agent may call: catalog.read"
  tool_call "$port" "$session" catalog.read
  { [ "$status" = 200 ] && [ -n "$record" ] && grep -q 'ran catalog.read' <<< "$answer"; } || die "the call was not allowed"
  echo "$record" > "$work/allowed.seq"

  step "a tool it may not: metrics.query"
  tool_call "$port" "$session" metrics.query
  { [ "$status" = 403 ] && [ -n "$record" ] && grep -q '"rule":"R006"' <<< "$answer"; } || die "the call was not refused by R006"
  echo "$record" > "$work/refused.seq"
  printf '\nnext: hack/quickstart-agent.sh records\n'
}

# evidence PORT ARGS...: `clearance evidence` as the auditor. The token lives ten minutes and goes in on standard input.
# A clearance configuration of your own (~/.config/clearance, CLEARANCE_URL) is left out: it names another Clearance.
evidence() {
  local port=$1
  shift
  kubectl --context "$ctx" -n "$ns_demo" create token auditor --audience clearance --duration 10m |
    env -u CLEARANCE_URL -u CLEARANCE_TOKEN XDG_CONFIG_HOME="$work/config" \
    "$cli" evidence --api "http://localhost:$port" --token-stdin "$@"
}

records() {
  local port tool out
  installed
  [ -s "$work/allowed.seq" ] && [ -s "$work/refused.seq" ] || die "no calls yet: run 'hack/quickstart-agent.sh call' first"
  forward "$ns" clearance-api 8080 port
  step "the two records, read back with the CLI"
  for tool in catalog.read metrics.query; do
    show "clearance evidence --tool $tool --agent demo-agent"
    out=$(evidence "$port" --tool "$tool" --agent demo-agent -o table)
    printf '%s\n\n' "$out"
  done
  # The same, as the API's own JSON: it must hold the two records the calls named, one allowed and one refused.
  out=$(evidence "$port" --agent demo-agent -o jsonl)
  grep -E "\"seq\": *$(cat "$work/allowed.seq")[,}]" <<< "$out" | grep -q '"allow"' || die "the allowed call's record is missing"
  grep -E "\"seq\": *$(cat "$work/refused.seq")[,}]" <<< "$out" | grep -q '"deny"' || die "the refused call's record is missing"
  echo "record $(cat "$work/allowed.seq") is the allowed call, record $(cat "$work/refused.seq") the refused one"
  printf '\nnext: hack/quickstart-agent.sh verify\n'
}

verify() {
  local db_port core_port seq last witnessed="" ready
  installed
  [ -s "$work/allowed.seq" ] && [ -s "$work/refused.seq" ] || die "no calls yet: run 'hack/quickstart-agent.sh call' first"
  last=$(cat "$work/refused.seq")
  forward "$ns" clearance-core 8080 core_port
  step "waiting for a witnessed checkpoint over record $last"
  for _ in $(seq 1 60); do
    ready=$(curl -sS --max-time 10 "http://127.0.0.1:$core_port/readyz" || true)
    witnessed=$(sed -n 's/.*"witnessed": *\([0-9]*\).*/\1/p' <<< "$ready" | head -1)
    [ "${witnessed:-0}" -le "$last" ] || break # witnessed counts records from seq 0
    sleep 1
  done
  [ "${witnessed:-0}" -gt "$last" ] || die "record $last is not under a witnessed checkpoint: $ready"
  echo "the witness has countersigned $witnessed records"

  step "an evidence packet, built from the chain"
  forward "$ns" postgres 5432 db_port
  rm -rf "$work/packet"
  # The scope is named although nothing observes it here: the packet then says it was not watched, instead of saying nothing.
  show "clearance packet --out $work/packet --scope kind:$cluster --ledger-log-keys $work/log-keys.txt --ledger-witness-policy $work/witness-policy.txt"
  CLEARANCE_DSN="postgres://clearance:$(k -n "$ns" get secret clearance-db-password -o go-template='{{.data.password | base64decode}}')@127.0.0.1:$db_port/clearance?sslmode=disable" \
    "$cli" packet --out "$work/packet" --scope "kind:$cluster" --ledger-log-keys "$work/log-keys.txt" --ledger-witness-policy "$work/witness-policy.txt"
  for seq in "$(cat "$work/allowed.seq")" "$last"; do
    grep -qE "\"seq\": *${seq}[,}]" "$work/packet/evidence/records.jsonl" || die "record $seq is not in the packet"
  done

  step "checked offline, against the keys you made"
  # Printed in full, so that you can run it again: this CLI is not on your PATH, and --seen-file keeps the verifier's
  # note of checkpoints in the scratch directory, where `cleanup` removes it.
  local cmd=("$cli" verify "$work/packet" --log-keys "$work/log-keys.txt" --witness-policy "$work/witness-policy.txt"
    --seen-file "$work/seen.json")
  show "$(printf '%q ' "${cmd[@]}")"
  # Exit 0 only when every check passed; 1 is a failure and 2 something that could not be established.
  "${cmd[@]}"
  printf '\ndone. Remove it all with: hack/quickstart-agent.sh cleanup\n'
}

cleanup() {
  local previous=""
  if [ -z "${KIND_EXPERIMENTAL_PROVIDER:-}" ] && { [ "${CONTAINER_ENGINE:-}" = podman ] ||
    ! command -v docker > /dev/null || docker --version 2> /dev/null | grep -qi podman; }; then
    export KIND_EXPERIMENTAL_PROVIDER=podman
  fi
  kind delete cluster --name "$cluster"
  if [ -d "$work" ] && [ ! -L "$work" ] && [ -O "$work" ]; then
    [ ! -s "$work/previous-context" ] || previous="$(cat "$work/previous-context")"
    rm -rf "$work"
  elif [ -e "$work" ]; then die "$work is not a directory of yours: not removing it"; fi
  # kind unsets the current context when it deletes its cluster: put yours back, if it is still there.
  if [ -n "$previous" ] && [ -z "$(kubectl config current-context 2> /dev/null)" ] &&
    kubectl config get-contexts -o name | grep -qxF -- "$previous"; then
    kubectl config use-context "$previous" > /dev/null
  fi
  echo "cleaned up: the cluster $cluster and its scratch directory are gone"
}

case "${1:-}" in
  up) up ;;
  call) call ;;
  records) records ;;
  verify) verify ;;
  all) up; call; records; verify ;; # not an && list, which would switch set -e off inside each step
  cleanup) cleanup ;;
  *) die "usage: hack/quickstart-agent.sh up|call|records|verify|all|cleanup" ;;
esac
