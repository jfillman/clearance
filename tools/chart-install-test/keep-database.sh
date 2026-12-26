#!/usr/bin/env bash
# Nothing that removes or reconfigures the release deletes the database (issue 682): the chart's CloudNativePG Cluster and
# its volumes, on the kind cluster kubectl points at (.github/workflows/chart.yaml makes one). In this order:
#
#   control   the chart WITHOUT the keep annotations: `helm uninstall` deletes the Cluster and its volumes. This is the
#             fault, and it shows that the checks below can fail. Then the upgrade from that chart: to this one with
#             cnpg.enabled unchanged, after which an uninstall keeps the database; and, printed as OBSERVED, to this one
#             with cnpg.enabled false in the same step, which the docs warn against.
#   helm      cnpg.enabled back to false, on again, an uninstall, and an install with the same name and values.
#   argocd    the same with an Application that prunes and self-heals: cnpg.enabled false, on again, the Application
#             deleted with its resources, and created again.
#   probe     whether Argo CD honours Helm's `keep` alone, for a prune and for a delete. Printed as OBSERVED, not judged:
#             it is why the charts' volume claims have Argo CD's annotation too.
#   by name   deleting the Cluster on purpose, as docs/install/chart.md says, removes the volumes too.
#
# "Still there" is: the same Cluster and claim uids, not being deleted, the owner's Secret with the same password (a core
# with a copied DSN must still get in), and a row written before the step still read back. The helm half also has the api's
# reader role on a hand-made Secret, and logs in as that role after each install.
#
#   IMAGE_REPO, IMAGE_TAG   the clearance image, already loaded into kind (pullPolicy Never)
#   CNPG_MANIFEST, ARGOCD_MANIFEST   the two operators' install manifests, already downloaded and checked
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
: "${IMAGE_REPO:?}" "${IMAGE_TAG:?}" "${CNPG_MANIFEST:?}" "${ARGOCD_MANIFEST:?}"
summary=${GITHUB_STEP_SUMMARY:-/dev/null}
work=$(mktemp -d)
fail=0
started=$SECONDS
# busybox 1.37, by digest: serves the packaged chart to Argo CD.
busybox=busybox@sha256:5b0da975d434fb4475a57a353c505122dffbe8b066b7414a3a4391e20bc41028
mirror=public.ecr.aws/docker/library
# shellcheck source=tools/retry.sh
. "$root/tools/retry.sh"

say() { echo "$*"; echo "- $*" >> "$summary"; }
pass() { say "PASS $*"; }
bad() { say "FAIL $*"; fail=1; }
step() { echo "== [$((SECONDS - started))s] $*"; }
die() { say "FAIL $*"; exit 1; }

dump() {
  echo "::group::diagnostics"
  kubectl get pods,pvc,clusters.postgresql.cnpg.io -A -o wide || true
  kubectl get events -A --sort-by=.lastTimestamp | tail -60 || true
  kubectl -n cnpg-system logs deploy/cnpg-controller-manager --tail=80 || true
  kubectl -n argocd get applications -o yaml || true
  kubectl -n argocd logs statefulset/argocd-application-controller --tail=80 || true
  kubectl -n argocd logs deploy/argocd-repo-server --tail=40 || true
  echo "::endgroup::"
}
# shellcheck disable=SC2154 # rc is set in the trap itself
trap 'rc=$?; if [ $rc -ne 0 ]; then dump; fi; rm -rf "$work"' EXIT

# pull IMAGE: pulls an official image into the kind node, and prints the name it came under. The mirror refuses anonymous
# runners for minutes at a time (429, issue 711): take Docker Hub's copy then, as argocd.sh does.
pull() {
  local node from
  node=$(kubectl get nodes -o jsonpath='{.items[0].metadata.name}') || return 1
  for from in "$mirror" docker.io/library; do
    if RETRY_TRIES=3 retry docker exec "$node" crictl pull "$from/$1" >/dev/null </dev/null; then
      echo "image $1: from $from" >&2 # for the job's log
      echo "$from/$1"; return 0
    fi
  done
  echo "the registries refused the image $1: $mirror and docker.io" >&2
  return 1
}

# until_ok SECONDS WHAT CMD...: retry CMD until it succeeds; ends the test when it does not.
until_ok() {
  local limit=$1 what=$2 t=$SECONDS; shift 2
  until "$@" >/dev/null 2>&1; do
    [ $((SECONDS - t)) -lt "$limit" ] || die "$what: not within ${limit}s"
    sleep 3
  done
}
# Both are false when kubectl itself fails: an unreachable API server is not a deleted object.
gone() { local o; o=$(kubectl -n "$1" get "$2" --ignore-not-found -o name) && [ -z "$o" ]; }
no_volumes() { local o; o=$(kubectl -n "$1" get pvc -l cnpg.io/cluster=clearance-pg -o name) && [ -z "$o" ]; }

sql() { kubectl -n "$1" exec clearance-pg-1 -c postgres -- psql -d clearance -At -v ON_ERROR_STOP=1 -c "$2"; }
db_ready() { [ "$(kubectl -n "$1" get cluster.postgresql.cnpg.io clearance-pg -o jsonpath='{.status.readyInstances}')" = 1 ] && sql "$1" 'SELECT 1'; }

# mark NS: wait for the database, write the row, and remember the uids.
mark() {
  until_ok 420 "the database in $1 is ready" db_ready "$1"
  sql "$1" "SET ROLE clearance; CREATE TABLE keep_test (v text); INSERT INTO keep_test VALUES ('written before')" >/dev/null
  uids "$1" > "$work/$1.uids"
  [ "$(wc -l < "$work/$1.uids")" -ge 3 ] || die "$1: expected a Cluster, its Secret and at least one claim, got: $(cat "$work/$1.uids")"
}
uids() { # the Secret's line has a hash of the password, never the password
  local pw
  pw=$(kubectl -n "$1" get secret clearance-pg-app -o jsonpath='{.data.password}') && [ -n "$pw" ] || return 1
  echo "secret $(kubectl -n "$1" get secret clearance-pg-app -o jsonpath='{.metadata.uid}') $(printf %s "$pw" | sha256sum | cut -c1-16)"
  kubectl -n "$1" get cluster.postgresql.cnpg.io clearance-pg -o jsonpath='{.metadata.uid} {.metadata.deletionTimestamp}{"\n"}'
  kubectl -n "$1" get pvc -l cnpg.io/cluster=clearance-pg --sort-by=.metadata.name \
    -o jsonpath='{range .items[*]}{.metadata.uid} {.metadata.deletionTimestamp}{"\n"}{end}'
}
# still_there NS WHAT: call it once the step has visibly finished. The pause lets a deletion that was asked for start.
still_there() {
  sleep 20
  if uids "$1" 2>/dev/null | cmp -s - "$work/$1.uids" && [ "$(sql "$1" 'SELECT v FROM keep_test' 2>/dev/null)" = "written before" ]; then
    pass "$2: the database, its volume, its data and its owner's password are still there"
  else
    bad "$2: the database changed. Before: $(tr '\n' ';' < "$work/$1.uids") now: $(uids "$1" 2>&1 | tr '\n' ';')"
  fi
}

cat > "$work/on.yaml" <<Y
productDomain: clearancehq.dev
image: {repository: "$IMAGE_REPO", tag: "$IMAGE_TAG", pullPolicy: Never}
api: {enabled: false}
cnpg: {enabled: true, reader: {enabled: false}}
Y
# The operator's Secret stays with the Cluster, so the core can go on using the database the chart no longer renders.
cat > "$work/off.yaml" <<Y
productDomain: clearancehq.dev
image: {repository: "$IMAGE_REPO", tag: "$IMAGE_TAG", pullPolicy: Never}
api: {enabled: false}
cnpg: {enabled: false}
database: {existingSecret: clearance-pg-app}
networkPolicy: {postgres: {to: [{podSelector: {matchLabels: {cnpg.io/cluster: clearance-pg}}}]}}
Y
sed 's/reader: {enabled: false}/reader: {enabled: true, passwordSecret: hand-made-reader}/' "$work/on.yaml" > "$work/on-reader.yaml"
grep -q hand-made-reader "$work/on-reader.yaml" || die "the reader values were not made"
reader_pw=$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')
reader_reads() { # NS: log in over TCP as the api's role, with its password, and read the row
  [ "$(kubectl -n "$1" exec clearance-pg-1 -c postgres -- env PGPASSWORD="$reader_pw" \
    psql -h 127.0.0.1 -U clearance_reader -d clearance -At -c 'SELECT v FROM keep_test')" = "written before" ]
}
annotated() { # NS: the check docs/install/chart.md gives
  kubectl -n "$1" get cluster.postgresql.cnpg.io clearance-pg -o jsonpath='{.metadata.annotations}' | grep 'helm.sh/resource-policy' >/dev/null
}
webhook_tries=6
# operator_answers: until the API server reaches the operator's webhook. Just after the rollout its Service may not route to
# the pod yet. It asks with a server-side dry run, which stores nothing, and tries again only when the webhook was not
# reached: any other refusal ends the test.
operator_answers() {
  local try out wait
  for ((try = 1; ; try++)); do
    if out=$(kubectl create --dry-run=server -f - 2>&1 <<Y
apiVersion: postgresql.cnpg.io/v1
kind: Cluster
metadata: {name: webhook-probe, namespace: default}
spec: {instances: 1, storage: {size: 1Gi}}
Y
    ); then return 0; fi
    case $out in *"failed calling webhook"*) ;; *) die "the operator's webhook: $out" ;; esac
    [ "$try" -lt "$webhook_tries" ] || die "the operator's webhook: not reached in $webhook_tries tries: $out"
    wait=$((1 << (try - 1)))
    echo "RETRY the operator's webhook: not reached (try $try of $webhook_tries), again in ${wait}s: $out"
    sleep "$wait"
  done
}
chart=$root/charts/clearance

step "the operators"
kubectl apply --server-side -f "$CNPG_MANIFEST" >/dev/null
kubectl create namespace argocd
# Its redis is the one image from the mirror, and is always pulled again: name the copy that is in the node by now.
redis=$(sed -n "s#^ *image: $mirror/\\(redis:[^ ]*\\)\$#\\1#p" "$ARGOCD_MANIFEST")
[ -n "$redis" ] && [ "$(grep -c "$mirror/" "$ARGOCD_MANIFEST")" = 1 ] || die "the Argo CD manifest does not name one redis image from $mirror"
redis_from=$(pull "$redis") || die "no image for Argo CD's redis"
sed "/image: ${mirror//\//\\/}\\//{s#image: .*#image: $redis_from#;n;s/Always/IfNotPresent/;}" "$ARGOCD_MANIFEST" > "$work/argocd.yaml"
kubectl apply --server-side -n argocd -f "$work/argocd.yaml" >/dev/null
kubectl -n cnpg-system rollout status deploy/cnpg-controller-manager --timeout=240s
operator_answers

step "control: the chart without the annotations"
cp -R "$chart" "$work/unprotected"
sed -i.bak -e '/helm.sh\/resource-policy: keep/d' -e '/argocd.argoproj.io\/sync-options:/d' "$work/unprotected/templates/cnpg.yaml"
rm "$work/unprotected/templates/cnpg.yaml.bak"
if cmp -s "$chart/templates/cnpg.yaml" "$work/unprotected/templates/cnpg.yaml"; then die "the control chart is the chart: no annotation was removed"; fi
helm install clearance "$work/unprotected" -n keep-control --create-namespace -f "$work/on.yaml" >/dev/null
mark keep-control
helm uninstall clearance -n keep-control >/dev/null
until_ok 180 "control: the Cluster is deleted" gone keep-control cluster.postgresql.cnpg.io/clearance-pg
until_ok 180 "control: its volumes are deleted" no_volumes keep-control
pass "control: without the annotations an uninstall deletes the Cluster and its volumes"

step "upgrade: from the chart without the annotations"
ns=keep-upgrade
helm install clearance "$work/unprotected" -n $ns --create-namespace -f "$work/on.yaml" >/dev/null
mark $ns
if annotated $ns; then die "upgrade: the unprotected chart's Cluster has the annotation"; fi
helm upgrade clearance "$chart" -n $ns -f "$work/on.yaml" >/dev/null
if annotated $ns; then pass "upgrade: with cnpg.enabled unchanged the Cluster gets the annotations"; else bad "upgrade: the Cluster has no annotation after the upgrade"; fi
helm uninstall clearance -n $ns >/dev/null
until_ok 120 "upgrade: the uninstall removes the core" gone $ns deployment/clearance-core
still_there $ns "upgrade: an uninstall after it"
ns=keep-onestep
helm install clearance "$work/unprotected" -n $ns --create-namespace -f "$work/on.yaml" >/dev/null
mark $ns
helm upgrade clearance "$chart" -n $ns -f "$work/off.yaml" >/dev/null
sleep 45
if gone $ns cluster.postgresql.cnpg.io/clearance-pg; then one=deleted; else one=kept; fi
say "OBSERVED upgrade: to this chart with cnpg.enabled false in the same step, the Cluster is $one"

step "helm"
ns=keep-helm
kubectl create namespace $ns
kubectl -n $ns create secret generic hand-made-reader --type=kubernetes.io/basic-auth \
  --from-literal=username=clearance_reader --from-literal=password="$reader_pw" \
  --from-literal=uri="postgresql://clearance_reader:${reader_pw}@clearance-pg-rw.${ns}.svc:5432/clearance" >/dev/null
helm install clearance "$chart" -n $ns -f "$work/on-reader.yaml" >/dev/null
mark $ns
until_ok 120 "helm: the reader logs in and reads the row" reader_reads $ns
kubectl -n $ns rollout status deploy/clearance-core --timeout=300s
helm upgrade clearance "$chart" -n $ns -f "$work/off.yaml" >/dev/null
if helm get manifest clearance -n $ns | grep '^kind: Cluster$' >/dev/null; then die "helm: cnpg.enabled=false still renders the Cluster"; fi
still_there $ns "helm: cnpg.enabled back to false"
kubectl -n $ns rollout status deploy/clearance-core --timeout=300s
pass "helm: the core runs on the kept database through its Secret"
if helm upgrade clearance "$chart" -n $ns -f "$work/on-reader.yaml" > "$work/out" 2>&1; then
  still_there $ns "helm: cnpg.enabled on again takes the Cluster over"
else
  bad "helm: cnpg.enabled on again was refused: $(tail -3 "$work/out" | tr '\n' ' ')"
fi
helm uninstall clearance -n $ns >/dev/null
until_ok 120 "helm: the uninstall removes the core" gone $ns deployment/clearance-core
still_there $ns "helm: uninstall"
if helm install clearance "$chart" -n $ns -f "$work/on-reader.yaml" > "$work/out" 2>&1; then
  still_there $ns "helm: an install with the same name and values takes the Cluster over"
  kubectl -n $ns rollout status deploy/clearance-core --timeout=300s
  pass "helm: the core starts on the database it had before the uninstall"
  until_ok 120 "helm: the reader logs in after the install" reader_reads $ns
  pass "helm: the reader still logs in and reads the row"
else
  bad "helm: the install over the kept Cluster was refused: $(tail -3 "$work/out" | tr '\n' ' ')"
fi

step "argocd: a chart repository in the cluster"
mkdir -p "$work/repo" "$work/probe/templates"
cat > "$work/probe/Chart.yaml" <<'Y'
apiVersion: v2
name: probe
version: 0.0.1
Y
cat > "$work/probe/templates/all.yaml" <<'Y'
apiVersion: v1
kind: ConfigMap
metadata: {name: anchor}
{{- if .Values.both }}
---
apiVersion: v1
kind: ConfigMap
metadata: {name: plain}
---
apiVersion: v1
kind: ConfigMap
metadata: {name: helm-keep, annotations: {helm.sh/resource-policy: keep}}
{{- end }}
Y
echo 'both: true' > "$work/probe/values.yaml"
helm package "$chart" --version 0.0.1 -d "$work/repo" >/dev/null
helm package "$work/probe" -d "$work/repo" >/dev/null
helm repo index "$work/repo" --url http://charts.keep-charts.svc:8080
httpd=$(pull "$busybox") || die "no image for the chart repository"
kubectl create namespace keep-charts
kubectl -n keep-charts create configmap repo --from-file="$work/repo"
kubectl apply -f - <<Y
apiVersion: v1
kind: Pod
metadata: {name: charts, namespace: keep-charts, labels: {app: charts}}
spec:
  containers:
    - name: httpd
      image: $httpd
      command: [httpd, -f, -p, "8080", -h, /repo]
      readinessProbe: {httpGet: {path: /index.yaml, port: 8080}}
      volumeMounts: [{name: repo, mountPath: /repo}]
  volumes: [{name: repo, configMap: {name: repo}}]
---
apiVersion: v1
kind: Service
metadata: {name: charts, namespace: keep-charts}
spec: {selector: {app: charts}, ports: [{port: 8080}]}
---
# The core install has no API server, which is what makes this project elsewhere.
apiVersion: argoproj.io/v1alpha1
kind: AppProject
metadata: {name: default, namespace: argocd}
spec:
  sourceRepos: ["*"]
  destinations: [{server: "*", namespace: "*"}]
  clusterResourceWhitelist: [{group: "*", kind: "*"}]
Y
kubectl -n keep-charts wait --for=condition=Ready pod/charts --timeout=180s
kubectl -n argocd rollout status deploy/argocd-repo-server --timeout=300s
kubectl -n argocd rollout status statefulset/argocd-application-controller --timeout=300s

# app NAME CHART VALUES_FILE: an Application that prunes, self-heals and deletes its resources with it.
app() {
  python3 - "$@" <<'P' | kubectl apply -f - >/dev/null
import json, sys
name, chart, values = sys.argv[1:]
print(json.dumps({
    "apiVersion": "argoproj.io/v1alpha1", "kind": "Application",
    "metadata": {"name": name, "namespace": "argocd", "finalizers": ["resources-finalizer.argocd.argoproj.io"]},
    "spec": {
        "project": "default",
        "source": {"repoURL": "http://charts.keep-charts.svc:8080", "chart": chart, "targetRevision": "0.0.1",
                   "helm": {"releaseName": "clearance" if chart == "clearance" else chart, "values": open(values).read()}},
        "destination": {"server": "https://kubernetes.default.svc", "namespace": name},
        "syncPolicy": {"automated": {"prune": True, "selfHeal": True}, "syncOptions": ["CreateNamespace=true"]}}}))
P
}
sync_result() { # APP KIND: what the last sync says it did with that kind
  kubectl -n argocd get application "$1" -o jsonpath="{range .status.operationState.syncResult.resources[?(@.kind=='$2')]}{.name}={.status} {end}"
}
prune_skipped() { sync_result "$1" Cluster | grep -q 'clearance-pg=PruneSkipped'; }
synced() { [ "$(kubectl -n argocd get application "$1" -o jsonpath='{.status.sync.status}/{.status.operationState.phase}')" = Synced/Succeeded ]; }

step "argocd: an Application with prune: true"
ns=keep-argocd
app $ns clearance "$work/on.yaml"
until_ok 300 "argocd: the Application creates the Cluster" kubectl -n $ns get cluster.postgresql.cnpg.io clearance-pg
mark $ns
app $ns clearance "$work/off.yaml"
# Argo CD itself says that it wanted to prune the Cluster and did not.
until_ok 300 "argocd: a sync skips the prune of the Cluster" prune_skipped $ns
still_there $ns "argocd: cnpg.enabled back to false with prune: true"
app $ns clearance "$work/on.yaml"
until_ok 300 "argocd: the Application is Synced with the Cluster on again" synced $ns
still_there $ns "argocd: cnpg.enabled on again takes the Cluster over"
kubectl -n argocd delete application $ns --timeout=240s
until_ok 120 "argocd: deleting the Application removes the core" gone $ns deployment/clearance-core
still_there $ns "argocd: the Application deleted with its resources"
app $ns clearance "$work/on.yaml"
until_ok 300 "argocd: the new Application is Synced" synced $ns
still_there $ns "argocd: a new Application takes the Cluster over"
kubectl -n $ns rollout status deploy/clearance-core --timeout=300s
pass "argocd: the core starts on the database it had before"

step "probe: Helm's keep alone, under Argo CD"
ns=keep-probe
echo 'both: true' > "$work/probe-on.yaml"; echo 'both: false' > "$work/probe-off.yaml"
observe() { if gone $ns configmap/helm-keep; then echo "deleted"; else echo "kept"; fi; }
app $ns probe "$work/probe-on.yaml"
until_ok 180 "probe: created" kubectl -n $ns get configmap plain helm-keep
app $ns probe "$work/probe-off.yaml"
until_ok 180 "probe: a prune removes the plain object" gone $ns configmap/plain
sleep 15
say "OBSERVED Argo CD prune, an object with only helm.sh/resource-policy: keep is $(observe)"
app $ns probe "$work/probe-on.yaml"
until_ok 180 "probe: created again" kubectl -n $ns get configmap plain helm-keep
kubectl -n argocd delete application $ns --timeout=180s
until_ok 120 "probe: a delete removes the plain object" gone $ns configmap/plain
sleep 15
say "OBSERVED Argo CD delete, an object with only helm.sh/resource-policy: keep is $(observe)"

step "by name"
kubectl -n keep-helm delete cluster.postgresql.cnpg.io clearance-pg --timeout=120s
until_ok 180 "by name: the volumes are deleted" no_volumes keep-helm
pass "by name: deleting the Cluster deletes its volumes"

echo "keep-database: $((SECONDS - started))s, fail=$fail"
exit "$fail"
