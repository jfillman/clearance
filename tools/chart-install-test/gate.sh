#!/usr/bin/env bash
# The gate's install test (SEP-5), on a kind cluster that kubectl already points at (.github/workflows/chart.yaml, job
# gate): the core and the agent chart as a new install with Clearance's product domain (productDomain from
# charts/clearance/ci/install-values.yaml, domainMigration.step 3), the admission policy on and the gate enforcing.
# No Argo CD is installed: its application controller is a service account this script impersonates.
#
#   1. the protected namespace app-a holds a write of an app object that no clearance covers (refused at admission);
#   2. the change is registered and cleared by policy; the agent reads the signed grant feed and writes the namespace's
#      ClearanceGrant (clearancegrants.<domain>), active and valid;
#   3. the same write is admitted;
#   4. (SEP-18) a namespace labelled only under the legacy key is still protected (fail closed: the policy's second
#      binding), and the agent logs that deprecated read once;
#   5. (SDK-19) the Terraform gate pins the core's token key: `clearance release --require-token` with a wrong pin
#      refuses (exit 1) and with the right pin, as a key file or a thumbprint, releases. The CLI runs from the image;
#   6. (SDK-19) the CLI gate does the same for a change of a signed pack's kind (examples/gates/helm): `clearance gate
#      release`, and `clearance gate run`, which starts the apply only with the right pin;
#   7. the agent with a trusted key (trustedKeys): with another key's thumbprint it writes no grant for a newly cleared change and
#      its metrics say why; with the core's key it writes the grant.
#
#   CHART, IMAGE_REPO, IMAGE_TAG          the clearance chart and image (loaded into kind, pullPolicy Never)
#   AGENT_CHART, AGENT_IMAGE_REPO, AGENT_IMAGE_TAG   the agent chart and image (loaded into kind)
#   cosign on PATH (tools/install-cosign.sh) signs step 6's kind pack.
#
# Prints PASS/FAIL lines; writes a Markdown summary to $GITHUB_STEP_SUMMARY when set. Exits non-zero on a failure.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
ns=clearance
app=app-a
controller=argocd:argocd-application-controller
: "${CHART:?}" "${IMAGE_REPO:?}" "${IMAGE_TAG:?}" "${AGENT_CHART:?}" "${AGENT_IMAGE_REPO:?}" "${AGENT_IMAGE_TAG:?}"
values=$here/../../charts/clearance/ci/install-values.yaml
domain=$(sed -n 's/^productDomain: *//p' "$values")
: "${domain:?charts/clearance/ci/install-values.yaml names no productDomain}"
summary=${GITHUB_STEP_SUMMARY:-/dev/null}
fail=0
pf=""
note() { echo "$*"; echo "- $*" >> "$summary"; }

dump() {
  echo "::group::diagnostics"
  kubectl get pods,svc -A -o wide || true
  kubectl get clearancegrants."$domain" -A -o yaml || true
  kubectl -n "$ns" logs deploy/clearance-core --tail=200 || true
  kubectl -n "$ns" logs deploy/clearance-api --tail=100 || true
  kubectl -n clearance-system logs deploy/clearance-argocd-agent --tail=200 || true
  echo "::endgroup::"
}
cleanup() {
  rc=$?
  if [ -n "$pf" ]; then kill "$pf" 2>/dev/null || true; fi
  if [ $rc -ne 0 ]; then dump; fi
}
trap cleanup EXIT

echo "### Gate test (product domain $domain)" >> "$summary"
kubectl create namespace "$ns"
pw=$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')
kubectl -n "$ns" create secret generic clearance-db-password --from-literal=password="$pw" >/dev/null
kubectl -n "$ns" create secret generic clearance-db \
  --from-literal=uri="postgres://clearance:${pw}@postgres.${ns}.svc:5432/clearance?sslmode=disable" >/dev/null
unset pw
# The clearance token key (token.signingKey.existingSecret): a cleared change gets a token, the token goes in the signed grant
# feed, and the agent writes a grant only from that feed. A throwaway P-256 key made here.
keyfile=$(mktemp)
openssl ecparam -name prime256v1 -genkey -noout -out "$keyfile" 2>/dev/null
kubectl -n "$ns" create secret generic clearance-signing-key --from-file=signing-key.pem="$keyfile" >/dev/null
# Step 5's pins: the public half of the core's key (the right pin) and of another key (the wrong one).
tfwork=$(mktemp -d)
openssl ec -in "$keyfile" -pubout -out "$tfwork/core-key.pem" 2>/dev/null
openssl ecparam -name prime256v1 -genkey -noout 2>/dev/null | openssl ec -pubout -out "$tfwork/other-key.pem" 2>/dev/null
rm -f "$keyfile"
# Step 6's kind pack, signed as docs/change-description.md says (Signing a pack), with a throwaway key.
packs=$(mktemp -d)
cp "$here/../../examples/gates/helm/pack.json" "$packs/pack.json"
printf '{"_type": "https://in-toto.io/Statement/v1", "subject": [{"name": "pack.json", "digest": {"sha256": "%s"}}], "predicateType": "https://clearancehq.dev/kind-pack/v1", "predicate": {}}' \
  "$(sha256sum "$packs/pack.json" | cut -d' ' -f1)" > "$packs/statement.json"
(
  cd "$packs"
  export COSIGN_PASSWORD=""
  cosign generate-key-pair
  cosign attest-blob --key cosign.key --statement statement.json --bundle pack.json.sigstore.json \
    --use-signing-config=false --tlog-upload=false --yes
)
kubectl -n "$ns" create configmap clearance-test-packs --from-file="$packs/pack.json" \
  --from-file="$packs/pack.json.sigstore.json" --from-file="$packs/cosign.pub" >/dev/null
rm -rf "$packs"
kubectl -n "$ns" apply -f "$here/postgres.yaml"
kubectl -n "$ns" rollout status deploy/postgres --timeout=180s

helm install clearance "$CHART" -n "$ns" -f "$values" -f "$here/gate-core-values.yaml" \
  --set token.signingKey.existingSecret=clearance-signing-key \
  --set image.repository="$IMAGE_REPO" --set image.tag="$IMAGE_TAG" --set image.pullPolicy=Never \
  --set api.enabled=true --wait --timeout 5m

# Argo CD's namespace and its application controller (a service account with write access to ConfigMaps in app-a, as
# Argo CD's own RBAC would give it), the protected namespace, and the fake provider that registers changes.
kubectl create namespace argocd
kubectl -n argocd create serviceaccount argocd-application-controller
kubectl create namespace "$app"
kubectl -n "$app" create role app-writer --verb=get,list,create,update,patch --resource=configmaps
kubectl -n "$app" create rolebinding app-writer --role=app-writer --serviceaccount="$controller"
kubectl create namespace clearance-test
kubectl -n clearance-test create serviceaccount fake-provider

helm install clearance-argocd-agent "$AGENT_CHART" -n clearance-system --create-namespace -f "$here/gate-agent-values.yaml" \
  --set productDomain="$domain" --set image.repository="$AGENT_IMAGE_REPO" --set image.tag="$AGENT_IMAGE_TAG" \
  --wait --timeout 3m
kubectl -n clearance-system rollout status deploy/clearance-argocd-agent --timeout=120s

policy=clearance-protected-writes.$domain
if kubectl get validatingadmissionpolicybinding "$policy" -o jsonpath='{.spec.validationActions}' | grep Deny >/dev/null; then
  note "PASS the gate is on: binding $policy denies"
else
  note "FAIL binding $policy does not deny"; fail=1
fi
# The namespace label each binding selects on, read from the bindings (SEP-18: one binding per key; a new install at
# step 3 labels under the domain only, and the legacy key alone is still protected, fail closed).
selkey() {
  kubectl get validatingadmissionpolicybinding "$1" -o jsonpath='{.spec.matchResources.namespaceSelector.matchLabels}' |
    python3 -c 'import json, sys; print(next(iter(json.load(sys.stdin))))'
}
label=$(selkey "$policy")
legacy_label=$(selkey "clearance-protected-writes-legacy-label.$domain")
case "$label" in
  "$domain"/*) note "PASS the gate's binding selects the domain's label $label" ;;
  *) note "FAIL the gate's binding selects $label, not a $domain/ label"; fail=1 ;;
esac
kubectl label namespace "$app" "$label=true"

# The app's one object, as the plugin renders it: stamped with its rendered hash under the domain's annotation.
rendered="sha256:$(printf 'gate-demo rendered v1' | sha256sum | cut -d' ' -f1)"
manifest=$(mktemp)
cat > "$manifest" <<EOF
apiVersion: v1
kind: ConfigMap
metadata:
  name: gate-demo
  namespace: $app
  annotations:
    $domain/rendered: "$rendered"
data:
  greeting: hello
EOF
write() { kubectl apply --as="system:serviceaccount:$controller" -f "$manifest" 2>&1; }

# 1. Held: no clearance covers it, so the namespace has no grant and the controller's write is refused. The policy can
# take a few seconds to be enforced after it is created, so the write is retried until it is refused. Only a denial by
# this policy counts as held; any other error (the API server, RBAC) is retried and, if it lasts, is a failure.
held=""
out=""
for _ in $(seq 1 30); do
  if out=$(write); then
    kubectl -n "$app" delete configmap gate-demo --ignore-not-found >/dev/null
  elif grep -F "ValidatingAdmissionPolicy '$policy'" <<<"$out" | grep -F "denied request" >/dev/null; then
    held=$out
    break
  fi
  sleep 2
done
if [ -n "$held" ]; then
  note "PASS held: $policy refused the controller's write of ConfigMap $app/gate-demo before any clearance ($(echo "$held" | tail -n 1 | cut -c1-200))"
else
  echo "$out"; note "FAIL $policy never refused the controller's write of ConfigMap $app/gate-demo with no clearance"; fail=1
fi

# 2. The change is registered and cleared: a metadata-only change of the object (tier 0) at that rendered hash.
kubectl -n "$ns" port-forward svc/clearance-core 18080:8080 >/dev/null 2>&1 &
pf=$!
for _ in $(seq 1 30); do curl -fsS -o /dev/null http://127.0.0.1:18080/healthz && break; sleep 1; done
token=$(kubectl -n clearance-test create token fake-provider --audience clearance --duration 10m)
head=$(printf 'gate-demo head' | sha256sum | cut -c1-40)
tree="sha256:$(printf 'gate-demo tree' | sha256sum | cut -d' ' -f1)"
change=$(curl -sS -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
  -d @- http://127.0.0.1:18080/v1/clearances <<EOF
{"app": "gate-demo", "env": "prod", "cluster": "gate-kind", "repo": "example/gitops", "pr": 1, "head": "$head",
 "proposer": "user:gate-proposer", "proposerKind": "person", "owner": "group:default/gate-owners", "protected": true,
 "treeDigest": "$tree", "paths": ["$app/gate-demo.yaml"], "linesChanged": 1,
 "objects": [{"apiVersion": "v1", "kind": "ConfigMap", "namespace": "$app", "name": "gate-demo", "op": "changed",
              "fields": ["/metadata/labels/release"], "digest": "$rendered"}],
 "checks": {"ci": "pass", "provenance": "not-agent", "render": "ok"}}
EOF
)
unset token
read -r id state <<<"$(python3 -c 'import json, sys; c = json.loads(sys.argv[1]); print(c.get("id", "-"), c.get("state", "-"))' "$change" 2>/dev/null || echo "- -")"
if [ "$state" = cleared ]; then
  note "PASS change $id cleared by policy"
else
  echo "$change"; note "FAIL the change was not cleared (state $state)"; fail=1
fi

# The agent writes app-a's grant from the signed feed: active and valid, listing the object at that hash.
granted=""
for _ in $(seq 1 60); do
  granted=$(kubectl -n "$app" get clearancegrants."$domain" -o json | python3 -c '
import json, sys
key, want = sys.argv[1], sys.argv[2]
for g in json.load(sys.stdin)["items"]:
    if g.get("status", {}).get("valid") and g.get("spec", {}).get("objects", {}).get(key, {}).get("rendered") == want:
        print(g["metadata"]["name"]); break' "/ConfigMap/gate-demo" "$rendered" || true)
  if [ -n "$granted" ]; then break; fi
  sleep 3
done
if [ -n "$granted" ]; then
  note "PASS the agent wrote ClearanceGrant $app/$granted (clearancegrants.$domain), valid, listing ConfigMap gate-demo at its hash"
else
  note "FAIL no valid ClearanceGrant in $app lists ConfigMap gate-demo"; fail=1
fi

# 3. Admitted: the same write now goes through.
admitted=""
for _ in $(seq 1 30); do
  if out=$(write); then admitted=$out; break; fi
  sleep 2
done
if [ -n "$admitted" ]; then
  note "PASS admitted: the controller's write of ConfigMap $app/gate-demo went through once the change was cleared ($admitted)"
else
  echo "$out"; note "FAIL the controller's write of ConfigMap $app/gate-demo was still refused after the clearance"; fail=1
fi

# 4. Fail closed: a namespace labelled only under the legacy key is still protected at step 3 (the second binding), and
# the agent logs the deprecated read once (D-legacy-gate-keys).
kubectl create namespace app-legacy
kubectl -n app-legacy create role app-writer --verb=get,list,create,update,patch --resource=configmaps
kubectl -n app-legacy create rolebinding app-writer --role=app-writer --serviceaccount="$controller"
kubectl label namespace app-legacy "$legacy_label=true"
sed "s/namespace: $app/namespace: app-legacy/" "$manifest" > "$manifest.legacy"
legacy_held=""
for _ in $(seq 1 30); do
  if out=$(kubectl apply --as="system:serviceaccount:$controller" -f "$manifest.legacy" 2>&1); then
    kubectl -n app-legacy delete configmap gate-demo --ignore-not-found >/dev/null
  elif grep -F "denied request" <<<"$out" >/dev/null; then
    legacy_held=$out
    break
  fi
  sleep 2
done
if [ -n "$legacy_held" ]; then
  note "PASS fail closed: a namespace labelled only $legacy_label=true refused the controller's write"
else
  echo "$out"; note "FAIL a namespace labelled only $legacy_label=true admitted the controller's write"; fail=1
fi
warned=0
for _ in $(seq 1 60); do # the exception scan reads the protected namespaces once a minute
  warned=$(kubectl -n clearance-system logs deploy/clearance-argocd-agent | grep -c '"item":"D-legacy-gate-keys"' || true)
  [ "$warned" -ge 1 ] && break
  sleep 3
done
if [ "$warned" = 1 ]; then
  note "PASS the agent logged the deprecated legacy label once"
else
  note "FAIL the agent logged the deprecated legacy label $warned times, want 1"; fail=1
fi

# 5. The Terraform gate pins the core's key (SDK-19). A tag-only plan with green checks is cleared by policy (tier 1);
# `release --require-token` then refuses it with a pin of another key (the core serves its own key, which the gate does
# not pin) and releases it with the core's key pinned, as a key file and as a thumbprint. The CLI is the image's.
cp "$here/../../internal/tfplan/testdata/tag-only.json" "$tfwork/plan.json"
printf 'gate-tf saved plan' > "$tfwork/tfplan"
kubectl -n clearance-test create token fake-provider --audience clearance --duration 10m > "$tfwork/tok"
chmod 600 "$tfwork/tok"
cli() {
  docker run --rm --network host --user "$(id -u):$(id -g)" -v "$tfwork:/w" "$IMAGE_REPO:$IMAGE_TAG" "$@"
}
tfauth=(--url http://127.0.0.1:18080 --token-file /w/tok)
tfhead=$(printf 'gate-tf head' | sha256sum | cut -c1-40)
hold_out=""
if hold_out=$(cli hold "${tfauth[@]}" --plan /w/tfplan --json /w/plan.json --lock-file /w/none --backend s3 \
  --state-key lab/terraform.tfstate --app gate-tf --env prod --owner group:default/gate-owners --repo example/infra \
  --head "$tfhead" --pr 0 --proposer user:gate-proposer --check ci=pass --check provenance=not-agent 2>&1); then
  tfid=$(echo "$hold_out" | grep -E ' cleared tier ' | head -n 1 | cut -d' ' -f1 || true)
fi
if [ -n "${tfid:-}" ]; then
  note "PASS clearance hold: the Terraform plan's change $tfid cleared by policy"
  release() { cli release "${tfauth[@]}" --plan /w/tfplan --clearance "$tfid" "$@" 2>&1; }
  rc=0
  out=$(release --trusted-key-file /w/other-key.pem --require-token) || rc=$?
  if [ "$rc" -eq 0 ]; then
    echo "$out"; note "FAIL clearance release with a wrong pin and --require-token released the plan"; fail=1
  elif [ "$rc" -eq 1 ] && grep -F "not signed by a pinned key" <<<"$out" >/dev/null && ! grep -F " released" <<<"$out" >/dev/null; then
    note "PASS clearance release with a wrong pin and --require-token refused, exit 1 ($(echo "$out" | tail -n 1 | cut -c1-200))"
  else
    echo "$out"; note "FAIL clearance release with a wrong pin exited $rc for another reason"; fail=1
  fi
  tp=$(cli keys thumbprint --key-file /w/core-key.pem) || tp=""
  for pin in "--trusted-key-file /w/core-key.pem" "--trusted-key-thumbprint $tp"; do
    # shellcheck disable=SC2086 # the pin is two words on purpose
    if out=$(release $pin --require-token) && grep -F " released" <<<"$out" >/dev/null; then
      note "PASS clearance release with the right pin (${pin%% *}) and --require-token released the plan"
    else
      echo "$out"; note "FAIL clearance release with the right pin (${pin%% *}) did not release the plan"; fail=1
    fi
  done
else
  echo "$hold_out"; note "FAIL clearance hold: the Terraform plan's change was not cleared"; fail=1
fi

# 6. The CLI gate pins the core's key (SDK-19): the same checks for a change of a kind loaded from a signed pack. The
# example chart's ConfigMap alone is tier 1, cleared by policy. The binary is the image's, run here so that gate.yaml's
# `helm template` and the apply run on this machine. With a wrong pin `gate run` must never start the apply.
cid=$(docker create "$IMAGE_REPO:$IMAGE_TAG")
docker cp "$cid:/clearance" "$tfwork/clearance" >/dev/null
docker rm "$cid" >/dev/null
cp -R "$here/../../examples/gates/helm" "$tfwork/helm"
rm "$tfwork/helm/chart/templates/deployment.yaml"
kubectl -n clearance-test create token fake-provider --audience clearance --duration 10m > "$tfwork/tok"
gatehead=$(printf 'gate-cli head' | sha256sum | cut -c1-40)
gatecli() { # gatecli <step> <flags...>
  local step=$1
  shift
  "$tfwork/clearance" gate "$step" --config "$tfwork/helm/gate.yaml" --dir "$tfwork/gate" --url http://127.0.0.1:18080 \
    --token-file "$tfwork/tok" --app gate-cli --repo example/web --head "$gatehead" --pr 0 --proposer user:gate-proposer \
    --check ci=pass --check provenance=not-agent "$@" 2>&1
}
hold_out=""
gateid=""
if hold_out=$(gatecli hold --wait-timeout 60s --trusted-key-file "$tfwork/core-key.pem" --require-token); then
  gateid=$(echo "$hold_out" | grep -E ' cleared tier ' | head -n 1 | cut -d' ' -f1 || true)
fi
if [ -n "$gateid" ]; then
  note "PASS clearance gate hold with the right pin and --require-token: change $gateid of a pack's kind cleared by policy"
  for step in release run; do
    args=(--trusted-key-file "$tfwork/other-key.pem" --require-token)
    if [ "$step" = release ]; then args+=(--clearance "$gateid"); else args+=(--wait-timeout 60s -- touch "$tfwork/applied"); fi
    rc=0
    out=$(gatecli "$step" "${args[@]}") || rc=$?
    if [ "$rc" -eq 1 ] && grep -F "not signed by a pinned key" <<<"$out" >/dev/null &&
      ! grep -F " released" <<<"$out" >/dev/null && [ ! -e "$tfwork/applied" ]; then
      note "PASS clearance gate $step with a wrong pin and --require-token refused, exit 1, nothing applied ($(echo "$out" | tail -n 1 | cut -c1-200))"
    else
      echo "$out"; note "FAIL clearance gate $step with a wrong pin exited $rc, for another reason, or applied"; fail=1
    fi
  done
  gatetp=$("$tfwork/clearance" keys thumbprint --key-file "$tfwork/core-key.pem") || gatetp=""
  if out=$(gatecli release --trusted-key-thumbprint "$gatetp" --require-token --clearance "$gateid") &&
    grep -F " released" <<<"$out" >/dev/null; then
    note "PASS clearance gate release with the right thumbprint and --require-token released the change"
  else
    echo "$out"; note "FAIL clearance gate release with the right thumbprint did not release the change"; fail=1
  fi
  if out=$(gatecli run --wait-timeout 60s --trusted-key-file "$tfwork/core-key.pem" --require-token -- touch "$tfwork/applied") &&
    [ -e "$tfwork/applied" ]; then
    note "PASS clearance gate run with the right key file and --require-token applied and reported the change"
  else
    echo "$out"; note "FAIL clearance gate run with the right key file did not apply and report the change"; fail=1
  fi
else
  echo "$hold_out"; note "FAIL clearance gate hold: the change of the pack's kind was not cleared"; fail=1
fi

# 7. The agent trusts one key. The same object is cleared at a new hash; its grant is written only once the key is the core's.
rendered2="sha256:$(printf 'gate-demo rendered v2' | sha256sum | cut -d' ' -f1)"
head2=$(printf 'gate-demo head v2' | sha256sum | cut -c1-40)
tree2="sha256:$(printf 'gate-demo tree v2' | sha256sum | cut -d' ' -f1)"
trusts() { # THUMBPRINT: the agent with that trusted key
  helm upgrade clearance-argocd-agent "$AGENT_CHART" -n clearance-system -f "$here/gate-agent-values.yaml" \
    --set productDomain="$domain" --set image.repository="$AGENT_IMAGE_REPO" --set image.tag="$AGENT_IMAGE_TAG" \
    --set-json "trustedKeys.thumbprints=[\"$1\"]" --wait --timeout 3m >/dev/null
}
feed_reads() { # RESULT: the running agent's count of feed reads with that result (Recreate: there is one pod once the old is gone)
  local pod
  pod=$(kubectl -n clearance-system get pod --field-selector=status.phase=Running -o name | grep clearance-argocd-agent | head -n 1)
  kubectl get --raw "/api/v1/namespaces/clearance-system/${pod/pod/pods}:9103/proxy/metrics" 2>/dev/null |
    sed -n "s/^clearance_agent_feed_reads_total{result=\"$1\"} //p"
}
granted_at() { # HASH: a valid grant of the app lists the object at that hash
  kubectl -n "$app" get clearancegrants."$domain" -o json | python3 -c '
import json, sys
print(any(g.get("status", {}).get("valid") and g.get("spec", {}).get("objects", {}).get("/ConfigMap/gate-demo", {}).get("rendered") == sys.argv[1]
          for g in json.load(sys.stdin)["items"]))' "$1" | grep -qx True
}
core_tp=$(cli keys thumbprint --key-file /w/core-key.pem)
other_tp=$(cli keys thumbprint --key-file /w/other-key.pem)
trusts "$other_tp"
kubectl -n clearance-test create token fake-provider --audience clearance --duration 10m > "$tfwork/tok"
state2=$(curl -sS -H "Authorization: Bearer $(cat "$tfwork/tok")" -H 'Content-Type: application/json' -d @- http://127.0.0.1:18080/v1/clearances <<EOF |
{"app": "gate-demo", "env": "prod", "cluster": "gate-kind", "repo": "example/gitops", "pr": 2, "head": "$head2",
 "proposer": "user:gate-proposer", "proposerKind": "person", "owner": "group:default/gate-owners", "protected": true,
 "treeDigest": "$tree2", "paths": ["$app/gate-demo.yaml"], "linesChanged": 1,
 "objects": [{"apiVersion": "v1", "kind": "ConfigMap", "namespace": "$app", "name": "gate-demo", "op": "changed",
              "fields": ["/metadata/labels/release"], "digest": "$rendered2"}],
 "checks": {"ci": "pass", "provenance": "not-agent", "render": "ok"}}
EOF
  python3 -c 'import json, sys; print(json.load(sys.stdin).get("state", "-"))' || echo "-")
[ "$state2" = cleared ] || { note "FAIL the second change was not cleared (state $state2)"; fail=1; }
untrusted=0
for _ in $(seq 1 40); do # three passes (grantInterval 10s) after the change was cleared
  untrusted=$(feed_reads untrusted_key || true)
  [ "${untrusted:-0}" -ge 4 ] && break
  sleep 3
done
if [ "${untrusted:-0}" -ge 4 ] && [ "$(feed_reads verified)" = 0 ] && ! granted_at "$rendered2"; then
  note "PASS the agent with another key trusted wrote no grant for a cleared change, and counted $untrusted feeds of an untrusted key"
else
  note "FAIL the agent with another key trusted: ${untrusted:-no} feeds of an untrusted key counted, or a grant was written"; fail=1
fi
trusts "$core_tp"
granted2=""
for _ in $(seq 1 40); do
  if granted_at "$rendered2"; then granted2=1; break; fi
  sleep 3
done
if [ -n "$granted2" ] && [ "$(feed_reads untrusted_key)" = 0 ]; then
  note "PASS the agent with the core's key trusted wrote the grant"
else
  note "FAIL the agent with the core's key trusted wrote no grant, or refused a feed"; fail=1
fi
rm -rf "$tfwork"
rm -f "$manifest" "$manifest.legacy"
exit "$fail"
