#!/usr/bin/env bash
# The gateway conformance test (GW-4, ADR 0009): the core, clearance-extauthz and agentgateway in front of a sample MCP
# server, on a kind cluster that kubectl already points at (.github/workflows/gateway-conformance.yaml makes one). It
# proves that an MCP handshake completes, that an allowed tools/call runs and is recorded, that a refused one is denied
# with the rule id and recorded, that a call is denied while the core (or the adapter) is scaled to zero, and that no call
# is denied while the adapter's two pods are restarted one after the other; and it
# measures the decision latency: it warns when the core's p99 is above 50 ms and fails above 250 ms, or, with
# LATENCY_STRICT set, fails at 50 ms. docs/core/extauthz.md says how to run it locally.
#
# The images clearance:ci and clearance-extauthz:ci (IMAGE_TAG) must already be loaded into the cluster.
# Prints PASS/FAIL lines; writes a Markdown summary to $GITHUB_STEP_SUMMARY and core_p99_ms to $GITHUB_OUTPUT when set.
# Exits non-zero on a failure.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
root=$here/../..
ns=clearance
test_ns=clearance-gw4
IMAGE_TAG=${IMAGE_TAG:-ci}
summary=${GITHUB_STEP_SUMMARY:-/dev/null}
fail=0
out=$(mktemp)

dump() {
  echo "::group::diagnostics"
  kubectl get pods,svc,networkpolicy -A -o wide || true
  kubectl -n "$ns" describe pods || true
  kubectl -n "$ns" logs deploy/clearance-core --tail=100 || true
  kubectl -n "$ns" logs deploy/clearance-api --tail=50 || true
  kubectl -n "$ns" logs -l app.kubernetes.io/component=extauthz --prefix --timestamps --tail=100 || true # every adapter pod still there
  kubectl -n "$test_ns" describe pods || true
  kubectl -n "$test_ns" logs deploy/agentgateway --tail=100 || true
  kubectl -n "$test_ns" logs deploy/sample-mcp --tail=50 || true
  echo "::endgroup::"
}
trap 'rc=$?; rm -f "$out"; if [ $rc -ne 0 ]; then dump; fi' EXIT

kubectl create namespace "$ns"
kubectl create namespace "$test_ns"
# A random password, never printed.
pw=$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')
kubectl -n "$ns" create secret generic clearance-db-password --from-literal=password="$pw" >/dev/null
kubectl -n "$ns" create secret generic clearance-db \
  --from-literal=uri="postgres://clearance:${pw}@postgres.${ns}.svc:5432/clearance?sslmode=disable" >/dev/null
unset pw
kubectl -n "$ns" create configmap clearance-gw4-agents --from-file=demo-agent.yaml="$here/agent.yaml"
kubectl -n "$ns" apply -f "$root/tools/chart-install-test/postgres.yaml"
kubectl -n "$ns" rollout status deploy/postgres --timeout=180s

helm install clearance "$root/charts/clearance" -n "$ns" -f "$here/values.yaml" \
  --set image.repository=clearance --set image.tag="$IMAGE_TAG" --set image.pullPolicy=Never \
  --set extauthz.image.repository=clearance-extauthz --set extauthz.image.tag="$IMAGE_TAG" \
  --wait --timeout 5m

kubectl -n "$test_ns" create configmap scripts --from-file="$here/client.py" --from-file="$here/mcp_server.py" --from-file="$here/probe.py"
config=$(sed -e "s|\${EXTAUTHZ}|clearance-extauthz.${ns}.svc:9191|" -e "s|\${TEST_NS}|${test_ns}|" "$here/agentgateway.yaml")
kubectl -n "$test_ns" create configmap agentgateway --from-literal=config.yaml="$config"
kubectl -n "$test_ns" apply -f "$here/workloads.yaml" -f "$here/client.yaml"
kubectl -n "$test_ns" rollout status deploy/sample-mcp --timeout=180s
kubectl -n "$test_ns" rollout status deploy/agentgateway --timeout=180s
kubectl -n "$test_ns" wait --for=condition=Ready pod/client --timeout=180s

phase() {
  echo "== $1"
  kubectl -n "$test_ns" exec client -- python3 /scripts/client.py "$@" | tee -a "$out" || fail=1
}

# scale <component> <replicas>: and wait until that many of its pods exist.
scale() {
  kubectl -n "$ns" scale "deploy/clearance-$1" --replicas="$2"
  if [ "$2" = 0 ]; then
    kubectl -n "$ns" wait --for=delete pod -l "app.kubernetes.io/component=$1" --timeout=120s
  else
    kubectl -n "$ns" rollout status "deploy/clearance-$1" --timeout=180s
  fi
}

# rolling_restart: three rolling restarts of the adapter, as an upgrade does one, under steady calls.
rolling_restart() {
  local pid i pods
  echo "== rolling-restart"
  kubectl -n "$test_ns" exec client -- rm -f /state/rolling /state/rolling-stop
  (set -o pipefail; kubectl -n "$test_ns" exec client -- python3 /scripts/client.py rolling-restart | tee -a "$out") &
  pid=$!
  if kubectl -n "$test_ns" exec client -- timeout 60 sh -c 'until [ -e /state/rolling ]; do sleep 0.2; done'; then
    for _ in 1 2 3; do
      kubectl -n "$ns" rollout restart deploy/clearance-extauthz
      kubectl -n "$ns" rollout status deploy/clearance-extauthz --timeout=180s
      # The old pods answer their last calls after the rollout is done: wait until only the two new ones are left.
      for i in $(seq 60); do
        # A list that failed is not "none left": try again.
        if pods=$(kubectl -n "$ns" get pods -l app.kubernetes.io/component=extauthz -o name) &&
          [ "$(grep -c . <<< "$pods")" -le 2 ]; then break; fi
        [ "$i" -lt 60 ] || { echo "FAIL rolling restart: the old pods are still there" | tee -a "$out"; fail=1; }
        sleep 1
      done
    done
    sleep 3
  else
    echo "FAIL rolling restart: no steady calls within 60 s" | tee -a "$out"
    fail=1
  fi
  kubectl -n "$test_ns" exec client -- touch /state/rolling-stop
  wait "$pid" || fail=1
}

# ---- clearance#694: a probe, not the conformance test ----
kubectl -n "$ns" apply -f - <<Y
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: probe}
spec:
  podSelector: {matchLabels: {app.kubernetes.io/component: extauthz}}
  policyTypes: [Ingress]
  ingress: [{from: [{namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: $test_ns}}, podSelector: {matchLabels: {app: client}}}]}]
Y
stamp() { while IFS= read -r l; do echo "$1 $(date -u +%T.%3N) $l"; done; }
slices() { # prints the adapter's endpoints whenever they change
  local last="" now
  while :; do
    now=$(kubectl -n "$ns" get endpointslices -l kubernetes.io/service-name=clearance-extauthz -o jsonpath='{range .items[*].endpoints[*]}{.addresses[0]} ready={.conditions.ready} serving={.conditions.serving} terminating={.conditions.terminating}; {end}') || now="?"
    [ "$now" = "$last" ] || { echo "$1 $(date -u +%T.%3N) endpoints ${now:-none}"; last=$now; }
    sleep 0.2
  done
}
ips() { kubectl -n "$ns" get pods -l app.kubernetes.io/component=extauthz -o jsonpath='{.items[*].status.podIP}'; }
run() { # LABEL DOWN_SECONDS
  local a b c hosts
  hosts=$(ips); echo "== $1: pods $hosts"
  slices "$1" & a=$!
  kubectl -n "$ns" get pods -l app.kubernetes.io/component=extauthz -w --output-watch-events --no-headers 2>&1 | stamp "$1 pods" & b=$!
  # shellcheck disable=SC2086
  kubectl -n "$test_ns" exec client -- python3 /scripts/probe.py $(($2 + 35)) "$1" clearance-extauthz."$ns".svc $hosts & c=$!
  sleep 5
  echo "$1 $(date -u +%T.%3N) SCALE to 0"; kubectl -n "$ns" scale deploy/clearance-extauthz --replicas=0
  sleep "$2"
  echo "$1 $(date -u +%T.%3N) SCALE to 2"; kubectl -n "$ns" scale deploy/clearance-extauthz --replicas=2
  wait "$c" || true; kill "$a" "$b" 2>/dev/null || true
  kubectl -n "$ns" rollout status deploy/clearance-extauthz --timeout=120s
  echo "== $1: gateway log"
  kubectl -n "$test_ns" logs deploy/agentgateway --timestamps --since=$(($2 + 45))s | grep -iE 'ext_?authz|:9191|connect|timeout|timed out|error|refused' | cut -c1-420 | tail -150 || true
}
kubectl -n "$test_ns" set env deploy/agentgateway RUST_LOG=info,hyper_util=debug,agentgateway=debug,h2=info
kubectl -n "$test_ns" rollout status deploy/agentgateway --timeout=180s
phase handshake
phase allowed
run service 60
ip=$(ips); ip=${ip%% *}
kubectl -n "$test_ns" create configmap agentgateway --from-literal=config.yaml="${config//clearance-extauthz.${ns}.svc:9191/$ip:9191}" --dry-run=client -o yaml | kubectl apply -f -
kubectl -n "$test_ns" rollout restart deploy/agentgateway
kubectl -n "$test_ns" rollout status deploy/agentgateway --timeout=180s
phase handshake
run podip 30
exit 0

phase handshake
phase allowed
phase refused
scale core 0
phase core-down
scale core 1
phase recovered
scale extauthz 0
phase adapter-down
scale extauthz 2
phase adapter-back
rolling_restart
phase latency ${LATENCY_STRICT:+--strict}
phase verify

{
  echo "### Gateway conformance (agentgateway)"
  echo
  # The latency table the client printed after its SUMMARY line, then every check.
  awk '/^SUMMARY$/ {t=1; next} t && /^\|/ {print; next} {t=0}' "$out"
  echo
  echo '```'
  grep -E '^(PASS|FAIL) ' "$out" || true
  echo '```'
} >> "$summary"

# The core's p99, for the scheduled run's report (report.sh). Empty when the latency phase did not get that far.
echo "core_p99_ms=$(awk -F'|' '/^\| core decision/ {gsub(/ /, "", $5); print $5}' "$out")" >> "${GITHUB_OUTPUT:-/dev/null}"

# Nothing passed means nothing ran.
grep -q '^PASS ' "$out" || fail=1
exit "$fail"
