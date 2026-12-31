#!/usr/bin/env bash
# The chart's install test, on a kind cluster that kubectl already points at (.github/workflows/chart.yaml makes
# one; release.yaml reruns it on the published chart and image). Nothing from Airframe, Glidepath or Autopilot is
# installed: a plain Postgres, the chart, and a fake provider pod.
#
#   CHART              the chart: a path (charts/clearance) or oci://ghcr.io/jfillman/charts/clearance
#   CHART_VERSION      with an oci:// chart, its version
#   IMAGE_REPO, IMAGE_TAG   the clearance image, already loaded into kind (pullPolicy Never)
#   INSTALLTEST_IMAGE  the installtest image (Dockerfile target installtest), already loaded into kind
#   API                true: the chart's api Deployment is on and checked (needs `clearance api` in the image)
#   AGENT_CHART, AGENT_IMAGE_REPO, AGENT_IMAGE_TAG   optional: the agent chart and its image (loaded into kind) are
#                      installed beside the core with the same product domain, at domainMigration.step 3, and the
#                      cluster must then hold that domain's ClearanceGrant CRD and no other (SEP-5)
#   (a second pod, outsider, outside networkPolicy.core.from, must not reach the core at all)
#   MAX_IMAGE_BYTES (50000000: 50 MB, unpacked), MAX_IDLE_BYTES (67108864: 64 MiB), IDLE_SECONDS (60)
#
# Prints PASS/FAIL lines; writes a Markdown summary to $GITHUB_STEP_SUMMARY when set. Exits non-zero on a failure, and then
# prints the FAIL lines again, after the diagnostics.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=tools/node-images.sh
. "$here/../../tools/node-images.sh"
ns=clearance
values=$here/../../charts/clearance/ci/install-values.yaml
# The product domain the test values name (a new install's line, docs/product-domain.md).
domain=$(sed -n 's/^productDomain: *//p' "$values")
: "${domain:?charts/clearance/ci/install-values.yaml names no productDomain}"
: "${CHART:?}" "${IMAGE_REPO:?}" "${IMAGE_TAG:?}" "${INSTALLTEST_IMAGE:?}"
API=${API:-false}
MAX_IMAGE_BYTES=${MAX_IMAGE_BYTES:-50000000}
MAX_IDLE_BYTES=${MAX_IDLE_BYTES:-67108864}
IDLE_SECONDS=${IDLE_SECONDS:-60}
summary=${GITHUB_STEP_SUMMARY:-/dev/null}
fail=0
fails=()
failed() { echo "FAIL $1"; fails+=("$1"); fail=1; }

dump() {
  echo "::group::diagnostics"
  kubectl get pods,svc,networkpolicy -A -o wide || true
  kubectl -n "$ns" describe pods || true
  kubectl -n "$ns" logs deploy/clearance-core --tail=200 || true
  kubectl -n "$ns" logs deploy/clearance-api --tail=100 || true
  kubectl -n clearance-test logs installtest || true
  kubectl -n clearance-test logs outsider || true
  kubectl -n clearance-system logs deploy/clearance-argocd-agent --tail=100 || true
  echo "::endgroup::"
}
# What failed is the last thing in the log: the diagnostics hold errors of their own (a namespace this run never made).
verdict() {
  if [ ${#fails[@]} -eq 0 ]; then echo "install test: a command stopped the script (exit $1); no check had failed"; return; fi
  echo "install test: ${#fails[@]} failed"
  printf 'FAIL %s\n' "${fails[@]}"
}
trap 'rc=$?; if [ $rc -ne 0 ]; then dump; verdict $rc; fi' EXIT

kubectl create namespace "$ns"
# A random password, never printed: the Secrets are created from stdin-free literals in this shell only.
pw=$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')
kubectl -n "$ns" create secret generic clearance-db-password --from-literal=password="$pw" >/dev/null
kubectl -n "$ns" create secret generic clearance-db \
  --from-literal=uri="postgres://clearance:${pw}@postgres.${ns}.svc:5432/clearance?sslmode=disable" >/dev/null
unset pw
# The core's change-attestation key (attestation.existingSecret, the static backend): a throwaway P-256 key made here.
keyfile=$(mktemp)
openssl ecparam -name prime256v1 -genkey -noout -out "$keyfile" 2>/dev/null
kubectl -n "$ns" create secret generic clearance-attest-key --from-file=attest-key.pem="$keyfile" >/dev/null
rm -f "$keyfile"
node_manifest "$here/postgres.yaml" | kubectl -n "$ns" apply -f -
kubectl -n "$ns" rollout status deploy/postgres --timeout=180s

version_args=()
if [ -n "${CHART_VERSION:-}" ]; then version_args=(--version "$CHART_VERSION"); fi
helm install clearance "$CHART" "${version_args[@]}" -n "$ns" \
  -f "$values" --set attestation.existingSecret=clearance-attest-key \
  --set image.repository="$IMAGE_REPO" --set image.tag="$IMAGE_TAG" --set image.pullPolicy=Never \
  --set api.enabled="$API" --wait --timeout 5m

api_url=""
if [ "$API" = true ]; then api_url="http://clearance-api.${ns}.svc:8080"; fi
INSTALLTEST_IMAGE="$INSTALLTEST_IMAGE" API_URL="$api_url" envsubst '${INSTALLTEST_IMAGE} ${API_URL}' \
  < "$here/installtest-pod.yaml" | kubectl apply -f -
# Wait for each pod to finish (Succeeded or Failed), then read its verdict.
echo "### Install test" >> "$summary"
for p in installtest outsider; do
  phase=""
  for _ in $(seq 1 150); do
    phase=$(kubectl -n clearance-test get pod "$p" -o jsonpath='{.status.phase}')
    case "$phase" in Succeeded|Failed) break ;; esac
    sleep 2
  done
  kubectl -n clearance-test logs "$p" | tee "$p.log"
  { echo; echo '```'; cat "$p.log"; echo '```'; } >> "$summary"
  if [ "$phase" != Succeeded ]; then failed "$p pod: $phase"; fi
done

# The evidence chain verifies from genesis, read-only (helm test).
if helm test clearance -n "$ns" --logs | tee helmtest.log; then
  echo "PASS helm test (chain verify)"
else
  failed "helm test (chain verify)"
fi
{ echo; echo '```'; cat helmtest.log; echo '```'; } >> "$summary"

# `clearance packet --reason-file` on the container's termination message, as a user that is not root: the pod's status holds the
# code and nothing else (docs/packet.md).
PACKET_IMAGE="${IMAGE_REPO}:${IMAGE_TAG}" envsubst '${PACKET_IMAGE}' < "$here/packet-pod.yaml" | kubectl -n "$ns" apply -f -
got=""
for _ in $(seq 1 60); do
  got=$(kubectl -n "$ns" get pod packet-reason \
    -o jsonpath='{range .status.containerStatuses[*]}{.state.terminated.exitCode} {.state.terminated.message}{end}')
  case "$got" in [0-9]*) break ;; esac
  sleep 2
done
if [ "$got" = "1 stream_not_registered" ]; then
  echo "PASS the pod's status holds the reason of clearance packet"
else
  failed "the pod of clearance packet ended with '${got}' (exit code and termination message), want '1 stream_not_registered'"
  kubectl -n "$ns" logs packet-reason || true
fi
echo "- clearance packet, exit code and termination message: ${got:-none}" >> "$summary"

# The change the fake provider reported applied is attested, with the product domain's predicate type (SEP-5).
want="https://${domain}/change-attestation/v1"
got=""
for _ in $(seq 1 30); do
  got=$(kubectl -n "$ns" exec deploy/postgres -- psql -U clearance -d clearance -At \
    -c "SELECT bundle->'dsseEnvelope'->>'payload' FROM clearance_attestations ORDER BY record_seq DESC LIMIT 1" 2>/dev/null |
    python3 -c 'import base64, json, sys
p = sys.stdin.read().strip()
print(json.loads(base64.b64decode(p))["predicateType"] if p else "")' 2>/dev/null || true)
  if [ -n "$got" ]; then break; fi
  sleep 2
done
if [ "$got" = "$want" ]; then
  echo "PASS the core signed the change attestation with $want"
else
  failed "the change attestation's predicate type is '${got:-<none signed>}', want $want"
fi
echo "- attestation predicate type: ${got:-none} (want $want)" >> "$summary"

# The agent chart with the same domain, as a new install (step 3): the cluster holds clearancegrants.<domain> and no other
# ClearanceGrant CRD, once the agent has run its passes (at step 3 it retires a legacy CRD; there must be none to retire).
if [ -n "${AGENT_CHART:-}" ]; then
  kubectl create namespace argocd
  helm install clearance-argocd-agent "$AGENT_CHART" -n clearance-system --create-namespace -f "$here/agent-values.yaml" \
    --set productDomain="$domain" --set image.repository="${AGENT_IMAGE_REPO:?}" --set image.tag="${AGENT_IMAGE_TAG:?}" \
    --wait --timeout 3m
  kubectl -n clearance-system rollout status deploy/clearance-argocd-agent --timeout=120s
  sleep 70 # the agent's product-domain pass runs every scanInterval (1m)
  crds=$(kubectl get crd -o name | sed -n 's|^customresourcedefinition.apiextensions.k8s.io/||p' | grep '^clearancegrants\.' | sort | tr '\n' ' ' || true)
  if [ "$crds" = "clearancegrants.${domain} " ]; then
    echo "PASS the agent chart created clearancegrants.${domain} and no other ClearanceGrant CRD"
  else
    failed "the ClearanceGrant CRDs on the cluster are '${crds}', want clearancegrants.${domain} only"
  fi
  if kubectl -n clearance-system get deploy clearance-argocd-agent -o jsonpath='{.spec.template.spec.containers[0].args}' |
      grep -- "--product-domain=${domain}" >/dev/null; then
    echo "PASS the agent runs with --product-domain=${domain}"
  else
    failed "the agent does not run with --product-domain=${domain}"
  fi
  echo "- ClearanceGrant CRDs: ${crds:-none}" >> "$summary"
  kubectl -n clearance-system logs deploy/clearance-argocd-agent --tail=20 || true
fi

# Image size (unpacked, of the single-arch image the runner built or pulled) and the core's idle memory (the kubelet's working set).
# The size is counted from the exported file system: what `docker image inspect` calls Size depends on docker's image store.
node=$(kubectl -n "$ns" get pod -l app.kubernetes.io/component=core -o jsonpath='{.items[0].spec.nodeName}')
img_bytes=0
if cid=$(docker create "${IMAGE_REPO}:${IMAGE_TAG}"); then
  img_bytes=$(docker export "$cid" | wc -c | tr -d ' ') || img_bytes=0
  docker rm "$cid" >/dev/null || true
fi
inspect_bytes=$(docker image inspect -f '{{.Size}}' "${IMAGE_REPO}:${IMAGE_TAG}" 2>/dev/null || echo 0)
echo "waiting ${IDLE_SECONDS}s idle"
sleep "$IDLE_SECONDS"
pod=$(kubectl -n "$ns" get pod -l app.kubernetes.io/component=core -o jsonpath='{.items[0].metadata.name}')
mem_bytes=$(kubectl get --raw "/api/v1/nodes/${node}/proxy/stats/summary" | python3 -c '
import sys, json
pod = sys.argv[1]
for p in json.load(sys.stdin)["pods"]:
    if p["podRef"]["name"] == pod:
        for c in p["containers"]:
            if c["name"] == "core":
                print(c["memory"]["workingSetBytes"]); sys.exit(0)
print(0)' "$pod")
mib() { python3 -c "print(f'{$1/1048576:.1f} MiB')"; }
mb() { python3 -c "print(f'{$1/1e6:.1f} MB')"; }
line_img="image ${IMAGE_REPO}:${IMAGE_TAG}: $(mb "$img_bytes") unpacked (budget $(mb "$MAX_IMAGE_BYTES"); docker image inspect says $(mb "$inspect_bytes"))"
line_mem="core idle working set after ${IDLE_SECONDS}s: $(mib "$mem_bytes") (budget $(mib "$MAX_IDLE_BYTES"))"
if [ "$img_bytes" -gt 0 ] && [ "$img_bytes" -lt "$MAX_IMAGE_BYTES" ]; then echo "PASS $line_img"; else failed "$line_img"; fi
if [ "$mem_bytes" -gt 0 ] && [ "$mem_bytes" -lt "$MAX_IDLE_BYTES" ]; then echo "PASS $line_mem"; else failed "$line_mem"; fi
{ echo; echo "- $line_img"; echo "- $line_mem"; } >> "$summary"

# One writer: the core is one replica and upgrades with Recreate.
kubectl -n "$ns" get deploy clearance-core -o jsonpath='{.spec.replicas} {.spec.strategy.type}{"\n"}' | grep -qx '1 Recreate' &&
  echo "PASS core is one replica, Recreate" || { failed "core replicas/strategy"; }

exit "$fail"
