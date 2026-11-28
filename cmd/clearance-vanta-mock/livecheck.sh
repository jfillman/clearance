#!/usr/bin/env bash
# The W6 gate's Vanta item, live, against the Vanta TEST DOUBLE (docs/grc-push.md, "Testing against the mock").
# Read-only on the cluster except one `rollout restart` of clearance-grc, which makes it run a push cycle at once.
#
#   CONTEXT=<kube context> GRC_NS=clearance MOCK_NS=vanta-mock \
#   EVIDENCE_RESOURCE_ID=<the grc.vanta.evidenceResourceId> LINK_BASE=<the grc.linkBase> \
#   [CHANGE_ID=<a recent cleared change's id>] cmd/clearance-vanta-mock/livecheck.sh
#
# Needs kubectl, curl and jq. Prints the evidence item(s) and the link back; exits non-zero if there is none, the link
# is not under LINK_BASE/changes/, the answer is not marked X-Mock, or CHANGE_ID is not among the items.
set -euo pipefail
: "${CONTEXT:?kube context}" "${EVIDENCE_RESOURCE_ID:?}" "${LINK_BASE:?}"
GRC_NS=${GRC_NS:-clearance}
MOCK_NS=${MOCK_NS:-vanta-mock}
GRC_DEPLOY=${GRC_DEPLOY:-clearance-grc}
MOCK_SVC=${MOCK_SVC:-vanta-mock}
PORT=${PORT:-18443}
k() { kubectl --context "$CONTEXT" "$@"; }

echo "== the mock is the mock"
k -n "$MOCK_NS" get deploy "$MOCK_SVC" -o jsonpath='{.spec.template.spec.containers[0].image}{"\n"}'

k -n "$MOCK_NS" port-forward "svc/$MOCK_SVC" "$PORT:8443" >/dev/null &
pf=$!
hdr=$(mktemp)
trap 'kill $pf 2>/dev/null || true; rm -f "$hdr"' EXIT
for _ in $(seq 1 30); do curl -ks -o /dev/null "https://127.0.0.1:$PORT/healthz" && break; sleep 1; done
# -k only because the port-forward address is not in the certificate; the in-cluster path verifies it against the CA.
fetch() { curl -ks -D "$hdr" -G --data-urlencode "resourceId=$EVIDENCE_RESOURCE_ID" "https://127.0.0.1:$PORT/mock/resources"; }
# PUTs that replaced the evidence resource's set (a refused PUT, or a PUT of the report resource, does not count).
accepted() { jq -r --arg r "$EVIDENCE_RESOURCE_ID" '.accepted[$r] // 0' <<<"$1"; }
count() { jq -r --arg r "$EVIDENCE_RESOURCE_ID" '.resources[$r] // {} | length' <<<"$1"; }

before=$(accepted "$(fetch)")
before=${before:-0}
echo "== the mock has accepted $before PUT(s) of the evidence resource so far"

echo "== trigger a sync: restart $GRC_DEPLOY (its first cycle runs at start)"
k -n "$GRC_NS" rollout restart "deploy/$GRC_DEPLOY"
k -n "$GRC_NS" rollout status "deploy/$GRC_DEPLOY" --timeout=180s

echo "== wait for a push of this run (accepted PUTs of the evidence resource rise above $before), and for CHANGE_ID when given"
out=""
for _ in $(seq 1 36); do
  out=$(fetch)
  if [ "$(accepted "$out")" -gt "$before" ]; then
    [ -z "${CHANGE_ID:-}" ] && break
    jq -e --arg r "$EVIDENCE_RESOURCE_ID" --arg u "${LINK_BASE%/}/changes/$CHANGE_ID" '[.resources[$r] // {} | .[] | select(.externalUrl == $u)] | length > 0' <<<"$out" >/dev/null && break
  fi
  sleep 5
done
grep -qi '^x-mock: clearance-vanta-mock' "$hdr" || { echo "FAIL: the answer is not marked X-Mock"; exit 1; }
[ "$(accepted "$out")" -gt "$before" ] || { echo "FAIL: no accepted push of the evidence resource within 3 minutes; see: kubectl -n $GRC_NS logs deploy/$GRC_DEPLOY"; exit 1; }
n=$(count "$out")
[ "$n" -gt 0 ] || { echo "FAIL: the push left no evidence item (is grc.envs the environment of a recent change?); see: kubectl -n $GRC_NS logs deploy/$GRC_DEPLOY"; exit 1; }
echo "== the evidence the mock holds (resource $EVIDENCE_RESOURCE_ID)"
jq -r --arg r "$EVIDENCE_RESOURCE_ID" '"mock: \(.mock) puts=\(.puts) tokenMints=\(.tokenMints) items=\(.resources[$r] | length)",
  (.resources[$r] | to_entries[] | "\(.key)  \(.value.displayName)\n  link back: \(.value.externalUrl)\n  state=\(.value.customProperties.state // "?") env=\(.value.customProperties.env // "?")")' <<<"$out"

bad=$(jq -r --arg r "$EVIDENCE_RESOURCE_ID" --arg b "${LINK_BASE%/}/changes/" '[.resources[$r][] | select(.externalUrl | startswith($b) | not)] | length' <<<"$out")
[ "$bad" -eq 0 ] || { echo "FAIL: $bad item(s) whose link is not under ${LINK_BASE%/}/changes/"; exit 1; }
if [ -n "${CHANGE_ID:-}" ]; then
  jq -e --arg r "$EVIDENCE_RESOURCE_ID" --arg u "${LINK_BASE%/}/changes/$CHANGE_ID" '[.resources[$r][] | select(.externalUrl == $u)] | length > 0' <<<"$out" >/dev/null \
    || { echo "FAIL: change $CHANGE_ID is not among the items (outside grc.window, or not in grc.envs?)"; exit 1; }
  echo "change $CHANGE_ID: present, linked to ${LINK_BASE%/}/changes/$CHANGE_ID"
fi
echo "PASS (against a TEST DOUBLE of Vanta, not Vanta)"
