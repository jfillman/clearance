#!/usr/bin/env bash
# The Argo CD install test (DOC-16; docs/install/argocd.md), on a kind cluster that kubectl already points at
# (.github/workflows/chart.yaml, job argocd-install). It installs docs/examples/argocd from a Git repository with a real
# Argo CD, upgrades it by a changed version in Git, and compares what Argo CD applied with a `helm install` of the same
# values. Nothing from Airframe, Glidepath or Autopilot is installed, and no External Secrets Operator: the database
# Secret is made by hand, as the page shows.
#
#   PREV_VERSION     a published release (X.Y.Z): its chart and image come from ghcr.io, as a reader's do
#   CHART            the candidate's chart directory (charts/clearance)
#   CANDIDATE        the version the candidate is packaged as (X.Y.Z-ci): never published
#   CANDIDATE_IMAGE  the candidate's image, in the local docker daemon
#   ARGOCD_CHART_VERSION, ARGOCD_VERSION   the argo-cd chart, and the Argo CD it must turn out to run
#   KIND_CLUSTER     the kind cluster's name (default clearance)
#   ARGOCD_CHART_CACHE   a directory that keeps the argo-cd chart tarball between runs
#
# What each part proves:
#   1. Helm, the second way: the page's `helm install` of PREV_VERSION from ghcr.io, the upgrade to the candidate, and
#      `helm test` on each. `helm get manifest` of both is what Argo CD's objects are compared with.
#   2. Argo CD, the published chart: the example folder with only its placeholders filled in, chart and image pulled
#      from ghcr.io. Synced and Healthy, the page's chain check, the objects equal Helm's. The chart in this checkout is
#      NOT tested by this part.
#   3. Argo CD, the chart in this checkout: it is not published, so it is served by a registry in the test. One commit
#      moves the example to that registry at the same version (the published chart's own bytes); the next commit changes
#      only targetRevision, and that is the upgrade. The chain still holds what was recorded before it.
#   4. The production prompt's folder (DOC-18): tools/chart-install-test/production/clearance, which an agent made from the
#      answers beside it, is pushed as it stands and installed at the release it names, chart and image from ghcr.io. The
#      test does what the folder's RUNBOOK.md asks of a person: the namespace, the database, the five Secrets (throwaway
#      values). It adds the two resource types of the Prometheus Operator, which the answers say the cluster has, and a
#      host name for the test's Git server. The identity provider and the witness in the answers do not exist: this part
#      shows that the folder installs and that its CI job's change is held, not that a person can sign in, that the author of
#      a change is refused, or that a witness confirms the log.
#   5. The operator's map (DOC-23; docs/run-clearance.md): stage 2, with the commands and the first values file that the map
#      shows (tools/docs/maps.py), on a cluster that has Argo CD and a database and nothing of Clearance. Stage 3 is NOT run.
# NOT covered: secrets/clearance-db.yaml (it needs the operator and a store), a rollback, and the other charts.
set -euo pipefail

: "${PREV_VERSION:?}" "${CHART:?}" "${CANDIDATE:?}" "${CANDIDATE_IMAGE:?}" "${ARGOCD_CHART_VERSION:?}" "${ARGOCD_VERSION:?}"
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
# shellcheck source=tools/retry.sh
. "$root/tools/retry.sh"
# shellcheck source=tools/node-images.sh
. "$root/tools/node-images.sh"
cluster=${KIND_CLUSTER:-clearance}
ns=clearance
published=ghcr.io/jfillman/charts
image=ghcr.io/jfillman/clearance
# The pods' addresses in a kind cluster (its default podSubnet): where the test's Postgres is.
pod_cidr=10.244.0.0/16
registry_image=registry:3.1.5@sha256:b16f50434f3fc0f545c4b340b166b0d80f229c027859729bff1407396d006586
summary=${GITHUB_STEP_SUMMARY:-/dev/null}
work=$(mktemp -d)
chmod 755 "$work" # the git host reads it as another user; nothing secret is written here
fail=0
note() { echo "$*"; echo "- $*" >> "$summary"; }
step() { echo "== [${SECONDS}s] $*"; }

dump() {
  echo "::group::diagnostics"
  kubectl -n argocd get applications -o yaml || true
  kubectl get pods,svc,networkpolicy -A -o wide || true
  kubectl get events -A --sort-by=.lastTimestamp | tail -n 60 || true
  kubectl -n "$ns" describe pods || true
  kubectl -n "$ns" logs deploy/clearance-core --tail=200 || true
  kubectl -n "$ns" logs deploy/clearance-api --tail=100 || true
  kubectl -n argocd logs deploy/argocd-repo-server -c repo-server --tail=100 || true
  kubectl -n argocd logs statefulset/argocd-application-controller --tail=100 || true
  docker logs --tail 50 clearance-registry || true
  docker logs --tail 50 clearance-git || true
  echo "::endgroup::"
}
finish() {
  local rc=$?
  if [ "$rc" -ne 0 ]; then dump; fi
  docker rm -f clearance-registry clearance-git > /dev/null 2>&1 || true
}
trap finish EXIT

echo "### Argo CD install test (Argo CD $ARGOCD_VERSION, $PREV_VERSION to the checkout as $CANDIDATE)" >> "$summary"
node=$(kind get nodes --name "$cluster" | head -1)
address() { docker inspect -f '{{.NetworkSettings.Networks.kind.IPAddress}}' "$1"; } # reachable from the pods and the runner

# ---- the charts: the published one as it is, and the checkout's, in a registry of the test's own ---------------------
step "the charts and the images"
retry docker pull -q "$registry_image"
docker run -d --name clearance-registry --network kind "$registry_image" > /dev/null
registry="$(address clearance-registry):5000"
retry curl -fsS -o /dev/null "http://$registry/v2/"
mkdir -p "$work/charts"
retry helm pull "oci://$published/clearance" --version "$PREV_VERSION" -d "$work/charts"
helm package "$CHART" --version "$CANDIDATE" --app-version "$CANDIDATE" -d "$work/charts"
for v in "$PREV_VERSION" "$CANDIDATE"; do
  helm push "$work/charts/clearance-$v.tgz" "oci://$registry/charts" --plain-http
done
# The candidate's image under the name the chart gives it, so no value of the example is overridden. No registry has that
# tag: a pod that runs it runs this checkout's image.
docker tag "$CANDIDATE_IMAGE" "$image:v$CANDIDATE"
kind load docker-image "$image:v$CANDIDATE" --name "$cluster"
node_image_as "$image:v$PREV_VERSION"

# ---- the example folder in a Git repository -------------------------------------------------------------------------
step "the Git repository"
mkdir -p "$work/host/repos" "$work/repos"
(cd "$root" && CGO_ENABLED=0 GOOS=linux go build -trimpath -o "$work/host/cmpsmoke" ./tools/cmpsmoke)
docker build -q -f "$root/tools/cmpsmoke/Dockerfile" -t clearance-git-host:ci "$work/host" > /dev/null
git init -q --bare -b main "$work/repos/gitops.git"
docker run -d --name clearance-git --network kind -v "$work/repos:/srv/git:ro" clearance-git-host:ci \
  -listen :8080 -log /tmp/register.log -port-file /tmp/port -token "" -git-root /srv/git > /dev/null
git_url="http://$(address clearance-git):8080/git/gitops.git"
gitops=$work/gitops
git init -q -b main "$gitops"
git -C "$gitops" remote add origin "$work/repos/gitops.git"
cp -R "$root/docs/examples/argocd" "$gitops/clearance"
# fill FILE OLD NEW: replace a placeholder that is there exactly once, as a reader does. Nothing else is changed.
fill() {
  python3 - "$gitops/clearance/$1" "$2" "$3" <<'PY'
import sys
path, old, new = sys.argv[1:]
text = open(path).read()
assert text.count(old) == 1, "%s: %r is there %d times, not once" % (path, old, text.count(old))
open(path, "w").write(text.replace(old, new))
PY
}
fill bootstrap.yaml https://git.example.com/platform/gitops.git "$git_url"
fill apps/clearance-app.yaml https://git.example.com/platform/gitops.git "$git_url"
fill apps/clearance-app.yaml "targetRevision: CLEARANCE_VERSION" "targetRevision: $PREV_VERSION"
fill values/clearance-values.yaml 10.0.12.0/24 "$pod_cidr"
values=$gitops/clearance/values/clearance-values.yaml
commit() { # MESSAGE: commit everything and push it, which is all that a change to the install is
  git -C "$gitops" add -A
  git -C "$gitops" -c user.name=ci -c user.email=ci@example.test -c commit.gpgsign=false commit -q -m "$1"
  git -C "$gitops" push -q origin main
}
commit "Clearance $PREV_VERSION"
retry git ls-remote "$git_url" main

# ---- what must exist first ------------------------------------------------------------------------------------------
prerequisites() { # the namespace, an empty Postgres and the database Secret, as the page has them
  kubectl create namespace "$ns"
  local pw
  pw=$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')
  printf %s "$pw" | kubectl -n "$ns" create secret generic clearance-db-password --from-file=password=/dev/stdin > /dev/null
  printf %s "postgres://clearance:${pw}@postgres.${ns}.svc:5432/clearance?sslmode=disable" |
    kubectl -n "$ns" create secret generic clearance-db --from-file=uri=/dev/stdin > /dev/null
  node_manifest "$here/postgres.yaml" | kubectl -n "$ns" apply -f -
  kubectl -n "$ns" rollout status deploy/postgres --timeout=180s
}

# ---- 1. Helm, the second way ----------------------------------------------------------------------------------------
step "Helm: install $PREV_VERSION, upgrade to the checkout"
prerequisites
helm_state() { # VERSION: the manifest and the test hook of the release as it is now, and helm test
  helm get manifest clearance -n "$ns" > "$work/helm-$1.yaml"
  helm get hooks clearance -n "$ns" > "$work/hooks-$1.yaml"
  grep -q 'name: clearance-chain-verify' "$work/hooks-$1.yaml" # so that its absence under Argo CD means something
  if helm test clearance -n "$ns" --logs; then note "PASS Helm: $1 is installed and helm test verifies the chain"
  else note "FAIL Helm: helm test of $1"; fail=1; fi
}
helm install clearance "oci://$published/clearance" --version "$PREV_VERSION" -n "$ns" -f "$values" --wait --timeout 5m
helm_state "$PREV_VERSION"
helm upgrade clearance "oci://$registry/charts/clearance" --plain-http --version "$CANDIDATE" -n "$ns" -f "$values" --wait --timeout 5m
helm_state "$CANDIDATE"
helm uninstall clearance -n "$ns" --wait
kubectl delete namespace "$ns" --wait --timeout=180s

# ---- Argo CD ----------------------------------------------------------------------------------------------------------
step "Argo CD $ARGOCD_VERSION"
argocd_chart=$("$root/tools/fetch-argocd-chart.sh" "$ARGOCD_CHART_VERSION" "${ARGOCD_CHART_CACHE:-$work/argocd-chart}")
# The host name is part 4's: the folder made with the production prompt names its Git server, and is not edited.
argocd_args=(argocd "$argocd_chart" -n argocd --set dex.enabled=false --set notifications.enabled=false
  --set "global.hostAliases[0].ip=$(address clearance-git)" --set "global.hostAliases[0].hostnames[0]=gitops.example.test")
# Pull its images first (tools/node-images.sh), under the names the chart gives them.
helm template "${argocd_args[@]}" | tr -d "\"'" | sed -n 's/^ *image: *\([^ ]*\) *$/\1/p' | sort -u > "$work/argocd-images"
test -s "$work/argocd-images"
while read -r img; do node_image_as "$img"; done < "$work/argocd-images"
helm install "${argocd_args[@]}" --create-namespace --wait --timeout 8m > /dev/null
running=$(kubectl -n argocd get deploy argocd-repo-server -o jsonpath='{.spec.template.spec.containers[?(@.name=="repo-server")].image}')
[ "${running##*:}" = "$ARGOCD_VERSION" ] || { echo "the repo-server runs $running, not Argo CD $ARGOCD_VERSION"; exit 1; }
# Only because the test's registry has no TLS. The published registry needs no entry.
kubectl apply -f - <<Y
apiVersion: v1
kind: Secret
metadata:
  name: test-registry
  namespace: argocd
  labels: {argocd.argoproj.io/secret-type: repository}
stringData: {type: helm, name: test-registry, url: "$registry/charts", enableOCI: "true", insecureOCIForceHttp: "true"}
Y

wait_synced() { # REPO VERSION: until Argo CD has synced the Application from that registry at that version, Healthy
  local state="" i
  # Argo CD polls Git every three minutes; ask it to look now.
  kubectl -n argocd annotate application clearance-apps argocd.argoproj.io/refresh=normal --overwrite > /dev/null
  for i in $(seq 1 120); do
    state=$(kubectl -n argocd get application clearance -o json 2>/dev/null | python3 -c '
import json, sys
try:
    app = json.load(sys.stdin)
except ValueError:
    print("no Application yet"); sys.exit()
s = app.get("status", {})
sync = s.get("sync", {})
chart = (sync.get("comparedTo", {}).get("sources") or [{}])[0]
print(sync.get("status"), s.get("health", {}).get("status"), (s.get("operationState") or {}).get("phase"),
      chart.get("repoURL"), (sync.get("revisions") or [None])[0])
for c in s.get("conditions", []):
    print(c["type"], c["message"][:400])') || state="unreadable"
    if [ "$state" = "Synced Healthy Succeeded $1 $2" ]; then
      kubectl -n "$ns" rollout status deploy/clearance-core --timeout=120s
      kubectl -n "$ns" rollout status deploy/clearance-api --timeout=120s
      note "PASS Argo CD: the Application is Synced and Healthy at $2 from $1"
      return 0
    fi
    if [ $((i % 10)) = 0 ]; then echo "waiting for $2 from $1: $state"; fi
    sleep 5
  done
  note "FAIL Argo CD: not Synced and Healthy at $2 from $1: $state"
  return 1
}

same_as_helm() { # VERSION: what Argo CD applied is what helm install applied, and the image is that version's
  if python3 - "$work/helm-$1.yaml" "$ns" <<'PY'
import difflib, json, subprocess, sys, yaml

def get(*args):
    return json.loads(subprocess.run(["kubectl", "get", "-o", "json", *args], check=True, stdout=subprocess.PIPE).stdout)

def clean(v):
    if isinstance(v, dict):
        return {k: clean(x) for k, x in v.items() if x is not None}
    return [clean(x) for x in v] if isinstance(v, list) else v

def normal(obj):
    """Without what the two tools add around the chart's own output: Argo CD's tracking id, and the release namespace."""
    obj = clean(obj)
    meta = obj["metadata"]
    if meta.get("namespace") == sys.argv[2]:
        del meta["namespace"]
    notes = {k: v for k, v in meta.get("annotations", {}).items() if k != "argocd.argoproj.io/tracking-id"}
    meta.pop("annotations", None)
    if notes:
        meta["annotations"] = notes
    return obj

def keyed(objs):
    return {"%s %s %s" % (o["apiVersion"], o["kind"], o["metadata"]["name"]): normal(o) for o in objs}

helm = keyed(d for d in yaml.safe_load_all(open(sys.argv[1])) if d)
applied = []
for r in get("application", "clearance", "-n", "argocd")["status"]["resources"]:
    kind = ".".join([r["kind"], r["version"], r["group"]]) if r.get("group") else r["kind"]
    live = get(kind, r["name"], *(["-n", r["namespace"]] if r.get("namespace") else []))
    # The object as Argo CD sent it, before the API server's defaults.
    applied.append(json.loads(live["metadata"]["annotations"]["kubectl.kubernetes.io/last-applied-configuration"]))
argo = keyed(applied)
text = lambda objs: json.dumps(objs, indent=1, sort_keys=True).splitlines()
print("%d objects from Helm, %d from Argo CD" % (len(helm), len(argo)))
for line in difflib.unified_diff(text(helm), text(argo), "helm", "argocd", lineterm=""):
    print(line)
sys.exit(0 if helm == argo and len(helm) >= 5 else 1)
PY
  then note "PASS Argo CD: the applied objects equal helm install's at $1"
  else note "FAIL Argo CD: the applied objects differ from helm install's at $1"; fail=1; fi
  local got
  got=$(kubectl -n "$ns" get deploy clearance-core -o jsonpath='{.spec.template.spec.containers[?(@.name=="core")].image}')
  if [ "$got" = "$image:v$1" ]; then note "PASS the core runs $got"; else note "FAIL the core runs $got, not $image:v$1"; fail=1; fi
  # Argo CD does not run the chart's test hook, which is why the page gives a command (Helm's release has the hook, above).
  if [ -z "$(kubectl -n "$ns" get pod clearance-chain-verify --ignore-not-found -o name)" ]; then
    note "PASS Argo CD did not create the chart's helm test pod"
  else note "FAIL Argo CD created the chart's helm test pod: docs/install/argocd.md says it does not"; fail=1; fi
}

chain() { # [ARGS]: the page's chain check; prints "<count>:<head>"
  local out
  out=$(kubectl -n "$ns" exec deploy/clearance-core -- /clearance chain verify "$@") || { echo "$out" >&2; return 1; }
  echo "$out" >&2
  sed -nE 's/^ok ([0-9]+) head ([0-9a-f]{64})$/\1:\2/p' <<< "$out" | grep .
}

# ---- 2. the published chart -------------------------------------------------------------------------------------------
step "Argo CD: the example folder at $PREV_VERSION, from ghcr.io"
prerequisites
kubectl apply -f "$gitops/clearance/bootstrap.yaml"
wait_synced "$published" "$PREV_VERSION"
same_as_helm "$PREV_VERSION"
before=$(chain)
note "PASS the page's chain check at $PREV_VERSION: ${before%%:*} records"

# The caller the example's values name (ci/deploy-gate) registers a change, so the upgrade has a record to carry. The
# answer, cleared or held, is the gate's business; that it was recorded is checked on the chain.
kubectl create namespace ci
kubectl -n ci create serviceaccount deploy-gate
kubectl apply -f - <<Y
apiVersion: v1
kind: ConfigMap
metadata: {name: rendered, namespace: ci}
data:
  app.yaml: |
    apiVersion: v1
    kind: ConfigMap
    metadata: {name: shop, namespace: shop}
    data: {greeting: hello}
---
apiVersion: v1
kind: Pod
metadata: {name: register, namespace: ci}
spec:
  serviceAccountName: deploy-gate
  automountServiceAccountToken: false
  restartPolicy: Never
  securityContext: {runAsNonRoot: true, runAsUser: 65532, fsGroup: 65532, seccompProfile: {type: RuntimeDefault}}
  containers:
    - name: register
      image: $image:v$PREV_VERSION
      args: [register, --url, "http://clearance-core.$ns.svc:8080", --token-file, /var/run/clearance/token, --app, shop,
             --env, prod, --cluster, example, --after, /rendered, --repo, example/shop, --head,
             "0123456789abcdef0123456789abcdef01234567", --pr, "1", --proposer, "user:example"]
      securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}
      volumeMounts:
        - {name: token, mountPath: /var/run/clearance, readOnly: true}
        - {name: rendered, mountPath: /rendered/app.yaml, subPath: app.yaml}
  volumes:
    - name: token
      projected: {sources: [{serviceAccountToken: {path: token, audience: clearance, expirationSeconds: 3600}}]}
    - {name: rendered, configMap: {name: rendered}}
Y
for _ in $(seq 1 60); do
  case "$(kubectl -n ci get pod register -o jsonpath='{.status.phase}')" in Succeeded | Failed) break ;; esac
  sleep 2
done
kubectl -n ci logs register || true
recorded=$(chain)
if [ "${recorded%%:*}" -gt "${before%%:*}" ]; then
  note "PASS the caller in the example's values registered a change: ${recorded%%:*} records"
else
  note "FAIL the caller in the example's values recorded nothing (${before%%:*} records before, ${recorded%%:*} after)"; fail=1
fi

# ---- 3. the upgrade to the chart in this checkout ---------------------------------------------------------------------
step "Argo CD: the same version from the test's registry"
fill apps/clearance-app.yaml "repoURL: $published " "repoURL: $registry/charts "
commit "Take the chart from the test's registry"
wait_synced "$registry/charts" "$PREV_VERSION"

step "Argo CD: the upgrade, by a changed version in Git"
fill apps/clearance-app.yaml "targetRevision: $PREV_VERSION" "targetRevision: $CANDIDATE"
commit "Clearance $CANDIDATE"
changed=$(git -C "$gitops" diff --numstat HEAD~1)
[ "$changed" = "$(printf '1\t1\tclearance/apps/clearance-app.yaml')" ] || { echo "the upgrade commit is more than one line: $changed"; exit 1; }
wait_synced "$registry/charts" "$CANDIDATE"
same_as_helm "$CANDIDATE"
after=$(chain --anchor "$recorded")
note "PASS the chain verifies after the upgrade (${after%%:*} records) and still holds the ${recorded%%:*} from before it"

# ---- 4. the folder that an agent made with the production prompt --------------------------------------------------------
step "Argo CD: the production prompt's folder, as it stands"
made=$here/production/clearance
version=$(sed -n 's/^ *targetRevision: *\([0-9][0-9.]*\) *\(#.*\)\{0,1\}$/\1/p' "$made/apps/clearance-app.yaml")
[ -n "$version" ] || { echo "no chart version in $made/apps/clearance-app.yaml"; exit 1; }
# The parent first, or it puts the other one back. Neither has a finalizer, so the namespace goes on its own.
kubectl -n argocd delete application clearance-apps --wait --timeout=60s
kubectl -n argocd delete application clearance --wait --timeout=60s
kubectl delete namespace "$ns" --wait --timeout=180s
node_image_as "$image:v$version"

# RUNBOOK.md, steps 2 and 3: the namespace and the five Secrets. prerequisites makes the namespace, clearance-db and the database.
prerequisites
keys=$work/keys
mkdir -m 700 "$keys"
openssl ecparam -name prime256v1 -genkey -noout -out "$keys/signing-key.pem"
kubectl -n "$ns" create secret generic clearance-signing-key --from-file="$keys/signing-key.pem"
(cd "$root" && go run ./cmd/clearance ledger keygen --name clearance-prod-1cee3487 --out "$keys/ledger.key")
kubectl -n "$ns" create secret generic clearance-ledger-key --from-file=ledger-key="$keys/ledger.key"
for c in core api; do
  openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=clearance-$c" \
    -addext "subjectAltName=DNS:clearance-$c.$ns.svc" -keyout "$keys/$c.key" -out "$keys/$c.crt" 2> /dev/null
  kubectl -n "$ns" create secret tls "clearance-$c-tls" --cert="$keys/$c.crt" --key="$keys/$c.key"
done
# "We have the Prometheus Operator" (answers.yaml, Q8): its two resource types, with no operator behind them.
for kind in PodMonitor:podmonitors PrometheusRule:prometheusrules; do
  singular=$(printf %s "${kind%%:*}" | tr '[:upper:]' '[:lower:]')
  kubectl apply -f - <<Y
apiVersion: apiextensions.k8s.io/v1
kind: CustomResourceDefinition
metadata: {name: ${kind#*:}.monitoring.coreos.com}
spec:
  group: monitoring.coreos.com
  scope: Namespaced
  names: {kind: ${kind%%:*}, plural: ${kind#*:}, singular: $singular}
  versions:
    - name: v1
      served: true
      storage: true
      schema: {openAPIV3Schema: {type: object, x-kubernetes-preserve-unknown-fields: true}}
Y
  kubectl wait --for=condition=Established "crd/${kind#*:}.monitoring.coreos.com" --timeout=60s
done

# RUNBOOK.md, steps 5 and 6: the folder is merged to main, then the parent is applied once.
git init -q --bare -b main "$work/repos/production.git"
git init -q -b main "$work/production"
cp -R "$made" "$work/production/clearance"
git -C "$work/production" add -A
git -C "$work/production" -c user.name=ci -c user.email=ci@example.test -c commit.gpgsign=false commit -q -m "The production install"
git -C "$work/production" push -q "$work/repos/production.git" main
git clone -q "$work/repos/production.git" "$work/served"
diff -r "$made" "$work/served/clearance" # what Argo CD reads is the committed folder, unedited
kubectl apply -f "$made/bootstrap.yaml"
wait_synced "$published" "$version"
production=$(chain)
note "PASS the production prompt's folder installs with no edit at $version: ${production%%:*} records on its chain"

# RUNBOOK.md, step 8a: the CI job's service account registers a change that alice wrote. It must be held for people. This
# needs the way to the API server that the folder opens (Q8), which says who the caller is: a wrong address is a 401 here.
# Part 2 made that account: the example's values name the same one.
mkdir -p "$work/change/before" "$work/change/after"
for d in before:1 after:2; do
  cat > "$work/change/${d%:*}/app.yaml" <<Y
apiVersion: apps/v1
kind: Deployment
metadata: {name: install-test, namespace: install-test}
spec:
  replicas: ${d#*:}
  selector: {matchLabels: {app: install-test}}
  template:
    metadata: {labels: {app: install-test}}
    spec: {containers: [{name: c, image: registry.k8s.io/pause:3.10}]}
Y
done
kubectl -n ci create token deploy-gate --audience clearance --duration 10m > "$keys/ci-token"
kubectl -n "$ns" port-forward deploy/clearance-core 18081:8080 > /dev/null 2>&1 &
forward=$!
retry curl -fsS -o /dev/null http://127.0.0.1:18081/healthz
held=0
(cd "$root" && go build -o "$work/clearance-cli" ./cmd/clearance)
GITHUB_ACTOR=alice "$work/clearance-cli" register --url http://127.0.0.1:18081 --app web --env install-test --cluster install-test \
  --repo install-test/install-test --head "$(git -C "$work/production" rev-parse HEAD)" --pr 0 --before "$work/change/before" \
  --after "$work/change/after" --token-file "$keys/ci-token" > "$work/held" 2>&1 || held=$?
kill "$forward"
cat "$work/held"
if [ "$held" = 3 ] && grep -q ' holding tier 2' "$work/held"; then note "PASS its CI job registers a change, and it is held for people"
else note "FAIL its CI job's change was not held (exit status $held)"; fail=1; fi

# ---- 5. stage 2 of the operator's map --------------------------------------------------------------------------------
step "The operator's map: stage 2, as the page shows it, at $PREV_VERSION"
kubectl -n argocd delete application clearance-apps --wait --timeout=60s
kubectl -n argocd delete application clearance --wait --timeout=60s
kubectl delete namespace "$ns" --wait --timeout=180s
# The reader's own database: in another namespace, because the map's first command makes Clearance's.
kubectl create namespace database
map_pw=$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')
printf %s "$map_pw" | kubectl -n database create secret generic clearance-db-password --from-file=password=/dev/stdin > /dev/null
node_manifest "$here/postgres.yaml" | kubectl -n database apply -f -
# That file's network policy lets in the release's pods of its own namespace. Here they are in another one.
kubectl -n database patch networkpolicy postgres --type json \
  -p "[{\"op\":\"add\",\"path\":\"/spec/ingress/0/from/0/namespaceSelector\",\"value\":{\"matchLabels\":{\"kubernetes.io/metadata.name\":\"$ns\"}}}]"
kubectl -n database rollout status deploy/postgres --timeout=180s
# The step "Commit the folder": the example folder, the two lines it names, and the map's own first file.
map_url="http://$(address clearance-git):8080/git/map.git"
git init -q --bare -b main "$work/repos/map.git"
git init -q -b main "$work/map"
cp -R "$root/docs/examples/argocd" "$work/map/clearance"
rm "$work/map/clearance/values/"*.yaml
python3 "$root/tools/docs/maps.py" files operate --answer "cidr=$pod_cidr" --out "$work/map-files"
cp "$work/map-files/clearance-values.yaml" "$work/map/clearance/values/"
sed -i "s|https://git.example.com/platform/gitops.git|$map_url|; s|CLEARANCE_VERSION\$|$PREV_VERSION|" \
  "$work/map/clearance/bootstrap.yaml" "$work/map/clearance/apps/clearance-app.yaml"
git -C "$work/map" add -A
git -C "$work/map" -c user.name=ci -c user.email=ci@example.test -c commit.gpgsign=false commit -q -m "Clearance $PREV_VERSION"
git -C "$work/map" push -q "$work/repos/map.git" main
python3 "$root/tools/docs/maps.py" script operate install-it > "$work/map.sh"
cat "$work/map.sh"
# Its second command waits for the connection string.
if (cd "$work/map" && bash "$work/map.sh" <<< "postgres://clearance:${map_pw}@postgres.database.svc:5432/clearance?sslmode=disable") | tee "$work/map.out" &&
  tail -n 1 "$work/map.out" | grep -Eq '^ok [0-9]+ head [0-9a-f]{64}$'; then
  note "PASS the operator's map: stage 2 ends with $(tail -n 1 "$work/map.out" | cut -c1-24)"
else note "FAIL the operator's map: stage 2 did not end with ok <count> head <hash>"; fail=1; fi

exit "$fail"
