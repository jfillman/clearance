#!/usr/bin/env bash
# shellcheck disable=SC1091,SC2016,SC2329
# The self-gate (docs/self-gate.md): Clearance's own core, built from the checkout this script is in (the base branch:
# the workflow checks out nothing else), installed in a throwaway kind cluster the way chart.yaml's install job does it,
# registers one pull request as a change, and writes what the core decided as a check and an evidence bundle.
#
# The pull request is data. It is read through the GitHub API (collect.sh) and parsed by tools/selfgate; nothing it
# contains is checked out, built or run. The script never exits non-zero for a decision or for a stage that failed: it
# writes a check that says so (conclusion neutral), because the gate warns and never blocks.
#
#   REPO         owner/name                       PR_NUMBER  the pull request's number
#   HEAD_SHA     the pull request's head commit   WORK       an empty directory for the outputs
#   RUN_URL      the workflow run's URL (optional)
#   FACTS_DIR    optional: use these fetched files instead of calling the API (local runs)
#   KIND_CLUSTER (default selfgate), KEEP_CLUSTER=1 leaves the cluster up
#   IMAGE_REPO   the name the image is loaded into kind under (default clearance; podman names it localhost/clearance)
#
# Outputs in WORK: check.json (the body of POST /repos/{repo}/check-runs), summary.md, and bundle/ (request.json,
# response.json, author.json, summary.md, verify.txt and packet/, the evidence packet `clearance verify` reads offline).
set -uo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
: "${REPO:?}" "${PR_NUMBER:?}" "${HEAD_SHA:?}" "${WORK:?}"
cluster=${KIND_CLUSTER:-selfgate}
ns=clearance
mkdir -p "$WORK/bundle" "$WORK/bin" "$WORK/facts"
facts=${FACTS_DIR:-$WORK/facts}
bundle=$WORK/bundle
artifact=${ARTIFACT_NAME:-self-gate-evidence-$PR_NUMBER}
pf_pids=()

cleanup() {
  for p in "${pf_pids[@]:-}"; do
    if [ -n "$p" ]; then kill "$p" 2>/dev/null; wait "$p" 2>/dev/null; fi
  done
  if [ -z "${KEEP_CLUSTER:-}" ]; then kind delete cluster --name "$cluster" >/dev/null 2>&1; fi
}
trap cleanup EXIT

undecided() {
  echo "self-gate: no decision: $1" >&2
  "$WORK/bin/selfgate" report -out "$bundle" -head "$HEAD_SHA" -details-url "${RUN_URL:-}" -undecided "$1" 2>/dev/null ||
    "$root/tools/selfgate/fallback.sh" "$bundle" "$HEAD_SHA" "$1"
  cp "$bundle/check.json" "$bundle/summary.md" "$WORK/" 2>/dev/null
  exit 0
}
# stage NAME CMD...: run it; a failure ends the run with a check that names the stage.
stage() {
  local name=$1; shift
  echo "::group::$name"
  "$@"; local rc=$?
  echo "::endgroup::"
  [ "$rc" -eq 0 ] || undecided "the stage \"$name\" failed (exit $rc); see the run's log"
}

cd "$root" || exit 1
. tools/retry.sh

stage "build the gate's tools" bash -c "CGO_ENABLED=0 go build -trimpath -o '$WORK/bin/selfgate' ./tools/selfgate && CGO_ENABLED=0 go build -trimpath -o '$WORK/bin/clearance' ./cmd/clearance"
if [ -z "${FACTS_DIR:-}" ]; then
  stage "read the pull request" env REPO="$REPO" PR_NUMBER="$PR_NUMBER" tools/selfgate/collect.sh "$facts"
fi
stage "build the request" "$WORK/bin/selfgate" request -facts "$facts" -policy .github/clearance/policy.yaml -repo "$REPO" -out "$bundle" -ignore-checks "self-gate,self-gate-job"

stage "build the core image" docker build --build-arg VERSION=selfgate -t clearance:selfgate .
stage "install kind" bash -c 'command -v kind >/dev/null || tools/install-kind.sh "${KIND_VERSION:-v0.33.0}"'
stage "create the kind cluster" bash -c ". tools/retry.sh; retry kind create cluster --name '$cluster' --image '${KIND_NODE_IMAGE:-kindest/node:v1.35.8@sha256:07b2536e30b803ed61d1677a79df6115f798ce64c80f9e22f6ed45afd09323c0}' --wait 120s"
stage "load the image" kind load docker-image clearance:selfgate --name "$cluster"

# A random password, never printed. The DSN reaches `clearance packet` through the environment, not its arguments.
pw=$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')
stage "install postgres and the core" bash -c '
  set -euo pipefail
  kubectl create namespace '"$ns"'
  kubectl -n '"$ns"' create secret generic clearance-db-password --from-literal=password="$1" >/dev/null
  kubectl -n '"$ns"' create secret generic clearance-db \
    --from-literal=uri="postgres://clearance:$1@postgres.'"$ns"'.svc:5432/clearance?sslmode=disable" >/dev/null
  kubectl -n '"$ns"' apply -f tools/chart-install-test/postgres.yaml
  kubectl -n '"$ns"' rollout status deploy/postgres --timeout=180s
  helm install clearance charts/clearance -n '"$ns"' -f tools/selfgate/values.yaml \
    --set image.repository='"${IMAGE_REPO:-clearance}"' --set image.tag=selfgate --set image.pullPolicy=Never \
    --set api.enabled=false --wait --timeout 5m
' _ "$pw"

# The registrar: a service account the core's authenticator accepts (TokenReview) and values.yaml lists as a verifier.
stage "mint the registrar's token" bash -c '
  set -euo pipefail
  kubectl create namespace selfgate
  kubectl -n selfgate create serviceaccount registrar
  kubectl -n selfgate create token registrar --audience clearance --duration 600s > "$1/token"
  chmod 600 "$1/token"
' _ "$WORK"

kubectl -n "$ns" port-forward svc/clearance-core 18080:8080 >"$WORK/pf-core.log" 2>&1 &
pf_pids+=($!)
kubectl -n "$ns" port-forward svc/postgres 15432:5432 >"$WORK/pf-pg.log" 2>&1 &
pf_pids+=($!)
for _ in $(seq 1 30); do
  curl -fsS http://127.0.0.1:18080/readyz >/dev/null 2>&1 && break
  sleep 1
done
curl -fsS http://127.0.0.1:18080/readyz >/dev/null 2>&1 || undecided "the core did not answer /readyz"

register() {
  code=$(curl -sS -o "$bundle/response.json" -w '%{http_code}' -X POST http://127.0.0.1:18080/v1/clearances \
    -H "Authorization: Bearer $(cat "$WORK/token")" -H 'Content-Type: application/json' --data-binary @"$bundle/request.json") || return 1
  if [ "$code" != 200 ] && [ "$code" != 201 ]; then
    echo "register: HTTP $code: $(head -c 600 "$bundle/response.json")" >&2
    return 1
  fi
}
stage "register the pull request as a change" register
echo "the core's decision: tier $(jq -r '.tier // "?"' "$bundle/response.json" 2>/dev/null || echo "?")"

# `clearance packet` ends its window at now: Params.normalize (internal/packet/build.go) clamps --to to now (a later --to
# does nothing), truncates it to the whole second, and the end is exclusive. The core stamps records in whole seconds too,
# so a packet built in the second the change registered leaves its record out (AN-4: an empty packet). The core runs in
# kind on this host, so the clocks agree: wait (at most about 5 s) until the clock is past the second the registration
# finished in.
reg_second=$(date -u +%s)
for _ in $(seq 1 50); do
  [ "$(date -u +%s)" -gt "$reg_second" ] && break
  sleep 0.1
done
stage "build the evidence packet" env CLEARANCE_DSN="postgres://clearance:$pw@127.0.0.1:15432/clearance?sslmode=disable" \
  "$WORK/bin/clearance" packet --out "$bundle/packet" --days 2 --format json,csv
unset pw

# `clearance verify` reads the packet offline: no database, no core, no network. Exit 0 and 2 are not failures (2: nothing
# failed, but a packet with no witnessed ledger cannot show a checkpoint); 1 is.
"$WORK/bin/clearance" verify "$bundle/packet" --no-seen > "$bundle/verify.txt" 2>&1
verify_exit=$?
tail -n 12 "$bundle/verify.txt"
echo "clearance verify exit: $verify_exit"

"$WORK/bin/selfgate" report -out "$bundle" -head "$HEAD_SHA" -details-url "${RUN_URL:-}" \
  -response "$bundle/response.json" -packet "$bundle/packet" -verify-exit "$verify_exit" -artifact "$artifact" ||
  undecided "the report could not be written"
cp "$bundle/check.json" "$bundle/summary.md" "$WORK/"
exit 0
