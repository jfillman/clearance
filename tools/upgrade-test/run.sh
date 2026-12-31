#!/usr/bin/env bash
# The whole-install upgrade test (N-6f), on a kind cluster that kubectl already points at (.github/workflows/upgrade.yaml
# makes one). Nothing from Airframe, Glidepath or Autopilot is installed: a plain Postgres, the previous release's chart and
# image, the candidate's, and the install test's fake provider (tools/installtest) as the traffic.
#
#   PREV_CHART      the previous release's chart directory (a checkout of its tag)
#   PREV_TAG        its image tag, already loaded into kind (repository clearance)
#   NEW_CHART       the candidate's chart directory
#   NEW_TAG         the candidate's image tag, already loaded into kind
#   INSTALLTEST_IMAGE   the installtest image, already loaded into kind
#   COMPAT          the candidate's internal/compat/compat.json
#   VERSION         the candidate's release (X.Y.Z), whose compat row says expand-only or no-rollback
#
# 1. install the previous release, run traffic, verify the chain (helm test), take the pre-upgrade backup (pg_dump);
# 2. upgrade to the candidate with no product domain named: helm upgrade fails and nothing changes (SEP-5); then upgrade
#    to the candidate naming the legacy domain (its migrations run at core start), run traffic, verify the chain;
#    all with a limit on the sign-in's age, and with gate.freshAuthTokenTime: accept set as the upgrade note of 0.82.0 says
#    (sign-in-time-refused): it reaches the upgraded core, and without it that core warns at its start and runs;
# 3. expand-only release: roll back to the previous core on the upgraded schema, run traffic (a write), verify again;
#    no-rollback release: the previous core refuses the schema (its log names schema_requires_newer_core), then the restore:
#    stop the core, restore the backup, start the previous core, run traffic, verify the chain.
#
# NOT covered: that the restore's gap (what was written after the backup) is recorded as an exception. That is
# `clearance restore verify` (N-11), which does not exist yet; this test checks the chain verifies and continues.
set -euo pipefail

: "${PREV_CHART:?}" "${PREV_TAG:?}" "${NEW_CHART:?}" "${NEW_TAG:?}" "${INSTALLTEST_IMAGE:?}" "${COMPAT:?}" "${VERSION:?}"
here=$(cd "$(dirname "$0")" && pwd)
ci=$here/../chart-install-test
# shellcheck source=tools/node-images.sh
. "$here/../../tools/node-images.sh"
ns=clearance
summary=${GITHUB_STEP_SUMMARY:-/dev/null}
fail=0
note() { echo "$*"; echo "- $*" >> "$summary"; }

dump() {
  echo "::group::diagnostics"
  kubectl get pods,svc -A -o wide || true
  kubectl -n "$ns" describe pods || true
  kubectl -n "$ns" logs deploy/clearance-core --tail=200 --all-containers || true
  kubectl -n clearance-test logs installtest || true
  echo "::endgroup::"
}
trap 'rc=$?; if [ $rc -ne 0 ]; then dump; fi' EXIT

# no_rollback: does the candidate's compat row (the newest at or below VERSION) mark it no-rollback?
no_rollback=$(python3 - "$COMPAT" "$VERSION" <<'PY'
import json, sys
t = json.load(open(sys.argv[1]))
v = lambda s: tuple(int(x) for x in s.split("-")[0].lstrip("v").split("."))
rows = [r for r in t["releases"] if v(r["core"]) <= v(sys.argv[2])]
print("true" if rows and rows[-1]["core"] == sys.argv[2] and rows[-1]["no_rollback"] else "false")
PY
)
note "candidate $VERSION: no_rollback=$no_rollback"

kubectl create namespace "$ns"
pw=$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')
kubectl -n "$ns" create secret generic clearance-db-password --from-literal=password="$pw" >/dev/null
kubectl -n "$ns" create secret generic clearance-db \
  --from-literal=uri="postgres://clearance:${pw}@postgres.${ns}.svc:5432/clearance?sslmode=disable" >/dev/null
unset pw
node_manifest "$ci/postgres.yaml" | kubectl -n "$ns" apply -f -
kubectl -n "$ns" rollout status deploy/postgres --timeout=180s

# The upgrade keeps the names it already has: every install here names the legacy product domain, as docs/upgrade.md
# tells an existing install to (SEP-5), taken from the line the candidate chart gives when none is named. The chart's ci
# values name clearancehq.dev, the new-install line; --set wins.
legacy_domain=$(helm template clearance "$NEW_CHART" -f "$NEW_CHART/ci/install-values.yaml" --set productDomain= 2>&1 | sed -n 's/.*an existing install: *productDomain: \([^ ]*\).*/\1/p' || true)
if [ -z "$legacy_domain" ]; then echo "the candidate chart does not give the existing-install line when no product domain is named"; exit 1; fi
note "existing-install product domain: $legacy_domain"
install() { # CHART TAG [ARGS...]: install or upgrade the release with that chart and image
  local chart=$1 tag=$2; shift 2
  helm upgrade --install clearance "$chart" -n "$ns" -f "$chart/ci/install-values.yaml" --set productDomain="$legacy_domain" \
    --set image.repository=clearance --set image.tag="$tag" --set image.pullPolicy=Never --set api.enabled=false --wait --timeout 5m "$@"
}

snapshot() { # what an upgrade that fails must leave alone: the running pods, their images, the objects and their versions
  kubectl -n "$ns" get pods -o jsonpath='{range .items[*]}{.metadata.name} {.metadata.uid} {range .spec.containers[*]}{.image} {end}{"\n"}{end}' | sort
  kubectl -n "$ns" get deploy,sts,svc,cm,secret,sa,role,rolebinding,networkpolicy,pdb -o jsonpath='{range .items[*]}{.kind}/{.metadata.name} {.metadata.resourceVersion}{"\n"}{end}' | sort
  helm history clearance -n "$ns" -o json | python3 -c 'import json,sys; print("helm revisions", len(json.load(sys.stdin)))'
}

core_domain() { # the product domain the running core was started with (its predicate type is https://<domain>/...)
  kubectl -n "$ns" get deploy clearance-core -o jsonpath='{.spec.template.spec.containers[0].env[?(@.name=="CLEARANCE_PRODUCT_DOMAIN")].value}'
}

token_time() { # CLEARANCE_FRESH_AUTH_TOKEN_TIME of the running core, empty when it is not set
  kubectl -n "$ns" get deploy clearance-core -o jsonpath='{.spec.template.spec.containers[0].env[?(@.name=="CLEARANCE_FRESH_AUTH_TOKEN_TIME")].value}'
}

start_warnings() { # how many times the newest core pod warned at its start that a missing sign-in time is refused
  local pod
  pod=$(kubectl -n "$ns" get pods -o json | python3 -c '
import json, sys
pods = [p["metadata"] for p in json.load(sys.stdin)["items"] if p["metadata"]["name"].startswith("clearance-core-")]
print(max(pods, key=lambda m: m["creationTimestamp"])["name"])')
  kubectl -n "$ns" logs "$pod" | awk '/sign-in-time-check/ {n++} END {print n+0}'
}

traffic() { # LABEL: the fake provider decides, records and clears; then the chain verifies from genesis
  kubectl delete pod installtest outsider -n clearance-test --ignore-not-found --wait=true >/dev/null
  INSTALLTEST_IMAGE="$INSTALLTEST_IMAGE" API_URL="" envsubst '${INSTALLTEST_IMAGE} ${API_URL}' < "$ci/installtest-pod.yaml" | kubectl apply -f -
  local phase=""
  for _ in $(seq 1 150); do
    phase=$(kubectl -n clearance-test get pod installtest -o jsonpath='{.status.phase}')
    case "$phase" in Succeeded|Failed) break ;; esac
    sleep 2
  done
  kubectl -n clearance-test logs installtest | tail -n 5
  if [ "$phase" != Succeeded ]; then note "FAIL $1: traffic (installtest pod $phase)"; fail=1; return; fi
  if helm test clearance -n "$ns" --logs >/dev/null; then note "PASS $1: traffic recorded and the chain verifies (helm test)"; else note "FAIL $1: chain verify"; fail=1; fi
}

limits=(--set gate.freshAuthTier2=8h --set gate.freshAuthTier3Breakglass=15m)
accept=(--set gate.freshAuthTokenTime=accept)

echo "### Upgrade test" >> "$summary"
install "$PREV_CHART" "$PREV_TAG" "${limits[@]}"
traffic "previous release ($PREV_TAG)"
kubectl -n "$ns" exec deploy/postgres -- pg_dump -U clearance -Fc clearance > "$PWD/pre-upgrade.dump"
test -s pre-upgrade.dump && note "PASS pre-upgrade backup taken ($(wc -c < pre-upgrade.dump) bytes)"

# The upgrade note: accept is set before the upgrade. A chart before 0.81.0 refuses the setting; from there it goes with the upgrade.
if grep -q '^  freshAuthTokenTime:' "$PREV_CHART/values.yaml"; then
  install "$PREV_CHART" "$PREV_TAG" "${limits[@]}" "${accept[@]}"
  if [ "$(token_time)" = accept ]; then note "PASS the previous release takes gate.freshAuthTokenTime: accept"; else note "FAIL the previous core has token time '$(token_time)', not accept"; fail=1; fi
fi

# The candidate with no product domain named: helm upgrade fails before it changes anything, and the error gives the line.
before=$(snapshot)
if out=$(helm upgrade clearance "$NEW_CHART" -n "$ns" -f "$NEW_CHART/ci/install-values.yaml" --set productDomain= \
    --set image.repository=clearance --set image.tag="$NEW_TAG" --set image.pullPolicy=Never --set api.enabled=false --wait --timeout 2m 2>&1); then
  note "FAIL the candidate upgraded with no product domain named"; fail=1
elif ! grep -q "productDomain: $legacy_domain" <<<"$out" || ! grep -q "productDomain: clearancehq.dev" <<<"$out"; then
  echo "$out"; note "FAIL the upgrade with no product domain failed, but its message does not give both lines"; fail=1
else
  after=$(snapshot)
  if [ "$before" = "$after" ] && [ -n "$before" ]; then
    note "PASS the upgrade with no product domain failed in helm upgrade and changed nothing (pods, images, objects)"
  else
    diff <(echo "$before") <(echo "$after") || true
    note "FAIL the upgrade with no product domain changed the install"; fail=1
  fi
fi

install "$NEW_CHART" "$NEW_TAG" "${limits[@]}" "${accept[@]}"
warned=$(start_warnings)
if [ "$(token_time)" = accept ] && [ "$warned" = 0 ]; then
  note "PASS gate.freshAuthTokenTime: accept reaches the upgraded core, which does not warn"
else
  note "FAIL the upgraded core has token time '$(token_time)' and warned $warned times, want accept and 0"; fail=1
fi
if [ "$(core_domain)" = "$legacy_domain" ]; then
  note "PASS the upgrade that names $legacy_domain keeps the legacy names (predicate type https://$legacy_domain/change-attestation/v1)"
else
  note "FAIL the upgraded core runs with product domain '$(core_domain)', not $legacy_domain"; fail=1
fi
traffic "candidate ($VERSION) after the upgrade"
kubectl -n "$ns" logs deploy/clearance-core --tail=400 | grep -i "clearance schema migrated\|clearance store open" | tail -n 5 || true

# Without the setting: the core refuses such a person, says so once at its start, and runs (install waits for it).
install "$NEW_CHART" "$NEW_TAG" "${limits[@]}"
warned=$(start_warnings)
if [ -z "$(token_time)" ] && [ "$warned" = 1 ]; then
  note "PASS with a limit and no gate.freshAuthTokenTime the upgraded core starts and warns once"
else
  note "FAIL with no gate.freshAuthTokenTime the core has token time '$(token_time)' and warned $warned times, want none and 1"; fail=1
fi

if [ "$no_rollback" = false ]; then
  install "$PREV_CHART" "$PREV_TAG" "${limits[@]}"
  traffic "previous core on the upgraded schema ($PREV_TAG, expand-only rollback)"
else
  # The previous core must refuse the schema, with the named code.
  if helm upgrade clearance "$PREV_CHART" -n "$ns" -f "$PREV_CHART/ci/install-values.yaml" --set productDomain="$legacy_domain" \
      --set image.repository=clearance --set image.tag="$PREV_TAG" --set image.pullPolicy=Never --set api.enabled=false --wait --timeout 90s; then
    note "FAIL the previous core started on a no-rollback schema"; fail=1
  else
    sleep 5
    if kubectl -n "$ns" logs deploy/clearance-core --all-containers --previous 2>/dev/null | grep -q schema_requires_newer_core ||
       kubectl -n "$ns" logs deploy/clearance-core --all-containers 2>/dev/null | grep -q schema_requires_newer_core; then
      note "PASS the previous core refused the no-rollback schema (schema_requires_newer_core)"
    else
      note "FAIL the previous core did not start, but its log does not name schema_requires_newer_core"; fail=1
    fi
  fi
  # The restore path: stop the core, restore the pre-upgrade backup into a fresh database, start the previous core.
  kubectl -n "$ns" scale deploy/clearance-core --replicas=0
  kubectl -n "$ns" exec deploy/postgres -- psql -U clearance -d postgres -c "DROP DATABASE clearance WITH (FORCE)" -c "CREATE DATABASE clearance"
  kubectl -n "$ns" exec -i deploy/postgres -- pg_restore -U clearance -d clearance --no-owner < pre-upgrade.dump
  note "restored the pre-upgrade backup"
  install "$PREV_CHART" "$PREV_TAG"
  kubectl -n "$ns" scale deploy/clearance-core --replicas=1
  kubectl -n "$ns" rollout status deploy/clearance-core --timeout=180s
  traffic "previous core on the restored backup"
fi
exit "$fail"
