#!/usr/bin/env bash
# Argo CD conformance of the BUILT clearance-cmp image (W-34 F3): the image as a Config Management Plugin sidecar of a
# real Argo CD, installed with the official argo-cd Helm chart and the documented values
# (docs/examples/argo-cd-repo-server-values.yaml), in a kind cluster, with Applications that use the plugin.
#
#   tools/cmp-conformance.sh IMAGE ARGO_CD_CHART_VERSION [ARGO_CD_VERSION]
#
# The cluster must exist and be the current kubectl context (the workflow creates it with kind); IMAGE must be in the
# local docker daemon. ARGO_CD_VERSION, when given, is the image tag the chart installs (global.image.tag), and the
# repo-server's is checked against it, so a matrix leg cannot silently test another Argo CD than it names. It creates, in the cluster:
#   - the test double (tools/cmpsmoke, image built from tools/cmpsmoke/Dockerfile): the plugin's core, which answers
#     "cleared", "denied" for the app `denied` and an unreadable answer for the app `fault`, and the git host (smart
#     HTTP) serving a gitops repository and a chart repository built here;
#   - Argo CD from the argo-cd chart, with the example values: the image as the clearance-cmp sidecar and the metrics
#     container, the double's URL as the core and its chart repository as the allow list;
#   - Applications that name the plugin: a Helm, a Kustomize and a plain directory source (the generic mode, the
#     `sources` parameter), the chart-parameter mode, and three that must fail: a denied change, a core answer the
#     plugin cannot read, and a chart repository that is not on the allow list.
# and asserts: each cleared Application syncs and is Healthy, with its objects stamped with the change; each failing
# one shows its stable error code in its ComparisonError (a refusal, a plugin fault and a render error, each its own
# class); `doctor` in the sidecar has no fail and no warn outside a named allow list; the metrics container serves /metrics with those runs counted.
#
# Then the sidecar is given the double's signing key to trust (CLEARANCE_TRUSTED_KEY_THUMBPRINTS; docs/gate/trust-model.md), and
# six more Applications show, with no admission policy installed, that a cleared answer syncs only with a token that key signed for
# the rendered tree: one that has it; three that do not (no token, another key's, another tree's), which apply nothing; and
# two held changes, whose real wait Job (providers/argocd/wait, built here) lets the sync go on after the change is cleared with the
# trusted key's token, and fails it on another key's.
#
# Last, the real core and the real agent of this checkout take the double's place (built here, installed with their charts, the
# admission policy in Deny), and two Applications show that a new change does not take the grant of the version that runs: one
# whose sync still runs when the next commit is registered, and one whose namespace gets the protected label just after its sync.
#
# Environment: KIND_CLUSTER (kind cluster name, default clearance), ARTIFACTS (a directory: the cluster's state and
# every log are written there when a check fails), TIMEOUT (seconds all the Applications together are given to settle,
# default 300), CMP_CHART_CACHE (a directory that keeps the downloaded argo-cd chart tarball between runs).
set -uo pipefail

image="${1:?usage: tools/cmp-conformance.sh IMAGE ARGO_CD_CHART_VERSION [ARGO_CD_VERSION]}"
chart_version="${2:?usage: tools/cmp-conformance.sh IMAGE ARGO_CD_CHART_VERSION [ARGO_CD_VERSION]}"
want_argocd="${3:-}"
cluster="${KIND_CLUSTER:-clearance}"
artifacts="${ARTIFACTS:-}"
timeout="${TIMEOUT:-300}"
root="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=tools/node-images.sh
. "$root/tools/node-images.sh"
git_id=(-c user.name=conformance -c user.email=conformance@example.test -c commit.gpgsign=false -c tag.gpgsign=false)
double_image=clearance-cmp-double:conformance
wait_image=registry.example.test/clearance-wait:conformance # built here and kind-loaded, never pulled
ns_double=clearance-conformance
ns_argo=argocd
core_image=clearance:conformance                  # the real core and agent, built here and kind-loaded
agent_image=clearance-argocd-agent:conformance
ns_core=clearance
ns_agent=clearance-system
base_url="http://cmp-double.$ns_double.svc.cluster.local"
gitops_url="$base_url/git/acme/gitops.git"
charts_url="$base_url/git/platform/charts.git"
unlisted_url="$base_url/git/other/charts.git"

work="$(mktemp -d)"
started=$SECONDS
fail=0
ok() { echo "ok   $*"; }
bad() { echo "FAIL $*"; fail=1; }
die() { echo "FAIL $*"; fail=1; finish; }
write() { mkdir -p "$(dirname "$1")"; cat > "$1"; }
step() { echo "== [$((SECONDS - started))s] $*"; }

collect() { # the cluster's state and every log, for the workflow's artifact
  [ -n "$artifacts" ] || return 0
  mkdir -p "$artifacts"
  echo "collecting the cluster's state and logs into $artifacts"
  kubectl get all,applications,events -A -o wide > "$artifacts/resources.txt" 2>&1
  kubectl -n "$ns_argo" get applications -o yaml > "$artifacts/applications.yaml" 2>&1
  kubectl -n "$ns_argo" describe pods > "$artifacts/argocd-pods.txt" 2>&1
  kubectl -n "$ns_double" describe pods > "$artifacts/double-pods.txt" 2>&1
  local p c
  for p in $(kubectl -n "$ns_argo" get pods -o name 2>/dev/null); do
    for c in $(kubectl -n "$ns_argo" get "$p" -o jsonpath='{.spec.initContainers[*].name} {.spec.containers[*].name}' 2>/dev/null); do
      kubectl -n "$ns_argo" logs "$p" -c "$c" > "$artifacts/${p#pod/}.$c.log" 2>&1
      kubectl -n "$ns_argo" logs "$p" -c "$c" --previous > "$artifacts/${p#pod/}.$c.previous.log" 2>/dev/null || rm -f "$artifacts/${p#pod/}.$c.previous.log"
    done
  done
  kubectl -n "$ns_double" logs deploy/cmp-double > "$artifacts/double.log" 2>&1
  if kubectl get namespace "$ns_core" > /dev/null 2>&1; then
    kubectl -n "$ns_core" logs deploy/clearance-core > "$artifacts/core.log" 2>&1
    kubectl -n "$ns_core" logs deploy/clearance-api > "$artifacts/api.log" 2>&1
    kubectl -n "$ns_agent" logs deploy/clearance-argocd-agent > "$artifacts/agent.log" 2>&1
    kubectl get clearancegrants.clearancehq.dev -A -o yaml > "$artifacts/grants.yaml" 2>&1
  fi
  kubectl -n "$ns_double" exec deploy/cmp-double -- cat /tmp/register.log > "$artifacts/register.log" 2>&1
  cp "$work/argocd-values.yaml" "$artifacts/" 2>/dev/null
}
finish() {
  echo "cmp-conformance: Argo CD chart $chart_version${want_argocd:+ ($want_argocd)}, $((SECONDS - started))s"
  if [ "$fail" = 0 ]; then
    echo "cmp-conformance: PASS"
  else
    collect
    echo "cmp-conformance: FAIL"
  fi
  [ -z "${forward:-}" ] || kill "$forward" 2>/dev/null
  rm -rf "$work"
  exit "$fail"
}

# ---- the fixture repositories ---------------------------------------------------------------------------------------
step "the fixture repositories"
mkrepo() { # SRC BARE [TAG]: commit SRC and clone it bare to BARE
  git -C "$1" init -q -b main && git -C "$1" add . && git -C "$1" "${git_id[@]}" commit -q -m fixture || return 1
  [ -z "${3:-}" ] || git -C "$1" "${git_id[@]}" tag "$3" || return 1
  git clone -q --bare "$1" "$2" && git -C "$2" update-server-info
}
chart_files() { # DIR: a chart that renders one ConfigMap
  write "$1/Chart.yaml" <<'Y'
apiVersion: v2
name: app
version: 0.0.1
Y
  write "$1/values.yaml" <<'Y'
greeting: unset
env: unset
Y
  write "$1/templates/configmap.yaml" <<'Y'
apiVersion: v1
kind: ConfigMap
metadata:
  name: {{ .Release.Name }}-config
data:
  greeting: {{ .Values.greeting | quote }}
  env: {{ .Values.env | quote }}
Y
}
src="$work/src"
# The chart repository on the allow list: one chart at the tag v0.0.1 (the chart-parameter mode).
chart_files "$src/charts/charts/app"
# The gitops repository: what the Application's own source is, and every generic-mode source's repository.
chart_files "$src/gitops/helm/app"
write "$src/gitops/helm/app/values-ci.yaml" <<'Y'
greeting: from-a-helm-source
Y
write "$src/gitops/kustomize/app/kustomization.yaml" <<'Y'
namePrefix: kz-
resources: [configmap.yaml]
Y
write "$src/gitops/kustomize/app/configmap.yaml" <<'Y'
apiVersion: v1
kind: ConfigMap
metadata: {name: config}
data: {greeting: from-a-kustomize-source}
Y
write "$src/gitops/directory/configmap.yaml" <<'Y'
apiVersion: v1
kind: ConfigMap
metadata: {name: directory-config}
data: {greeting: from-a-directory-source}
Y
write "$src/gitops/cluster-a/base.yaml" <<'Y'
greeting: from-the-chart-parameters
Y
write "$src/gitops/cluster-a/ci/values.yaml" <<'Y'
env: ci
Y
write "$src/gitops/cluster-a/ci/second.yaml" <<'Y'
greeting: from-the-second-change
Y
# A chart whose sync takes as long as the test wants: a ConfigMap, a Deployment that becomes ready when the test says so, and
# a ConfigMap after it. The branch `next` of the gitops repository is the next commit of what it renders. The last part of this test uses both.
write "$src/charts/charts/waves/Chart.yaml" <<'Y'
apiVersion: v2
name: waves
version: 0.0.1
Y
write "$src/charts/charts/waves/values.yaml" <<'Y'
greeting: unset
Y
for w in first:0 last:2; do
  write "$src/charts/charts/waves/templates/${w%:*}.yaml" <<Y
apiVersion: v1
kind: ConfigMap
metadata:
  name: ${w%:*}
  annotations: {argocd.argoproj.io/sync-wave: "${w#*:}"}
data:
  greeting: {{ .Values.greeting | quote }}
Y
done
write "$src/charts/charts/waves/templates/pause.yaml" <<Y
apiVersion: apps/v1
kind: Deployment
metadata:
  name: pause
  annotations: {argocd.argoproj.io/sync-wave: "1"}
spec:
  replicas: 1
  selector: {matchLabels: {app: pause}}
  template:
    metadata: {labels: {app: pause}}
    spec:
      automountServiceAccountToken: false
      terminationGracePeriodSeconds: 1
      containers:
        - name: pause
          image: $double_image
          imagePullPolicy: Never
          command: [sh, -c, "while :; do sleep 1; done"]
          readinessProbe: {exec: {command: [test, -e, /tmp/go]}, periodSeconds: 2}
          volumeMounts: [{name: tmp, mountPath: /tmp}]
      volumes: [{name: tmp, emptyDir: {}}]
Y
write "$src/gitops/cluster-a/waves.yaml" <<'Y'
greeting: one
Y
double="$work/double"
mkdir -p "$double/repos/platform" "$double/repos/acme" "$double/repos/other"
mkrepo "$src/charts" "$double/repos/platform/charts.git" v0.0.1 || die "cannot build the chart repository"
mkrepo "$src/gitops" "$double/repos/acme/gitops.git" || die "cannot build the gitops repository"
head_one="$(git -C "$src/gitops" rev-parse HEAD)"
git -C "$src/gitops" checkout -q -b next || die "cannot make the branch next"
write "$src/gitops/cluster-a/waves.yaml" <<'Y'
greeting: two
Y
git -C "$src/gitops" "${git_id[@]}" commit -q -a -m "the next commit" && git -C "$src/gitops" push -q "$double/repos/acme/gitops.git" next &&
  git -C "$double/repos/acme/gitops.git" update-server-info || die "cannot commit to the branch next"
head_two="$(git -C "$src/gitops" rev-parse HEAD)"
cp -R "$double/repos/platform/charts.git" "$double/repos/other/charts.git" # the same chart, from a repository not listed
chmod -R a+rX "$double/repos"

# ---- the test double ----------------------------------------------------------------------------------------------
step "the test double (core and git host)"
(cd "$root" && CGO_ENABLED=0 GOOS=linux go build -trimpath -o "$double/cmpsmoke" ./tools/cmpsmoke) || die "cannot build the stub"
docker build -q -f "$root/tools/cmpsmoke/Dockerfile" -t "$double_image" "$double" > /dev/null || die "cannot build the double's image"
docker build -q -f "$root/providers/argocd/wait/Dockerfile" --build-arg VERSION=conformance -t "$wait_image" "$root" > /dev/null || die "cannot build the wait image"
kind load docker-image "$image" "$double_image" "$wait_image" --name "$cluster" > /dev/null || die "kind load failed"
kubectl create namespace "$ns_double" > /dev/null
kubectl apply -f - > /dev/null <<Y || die "cannot create the double"
apiVersion: apps/v1
kind: Deployment
metadata: {name: cmp-double, namespace: $ns_double}
spec:
  replicas: 1
  selector: {matchLabels: {app: cmp-double}}
  template:
    metadata: {labels: {app: cmp-double}}
    spec:
      containers:
        - name: double
          image: $double_image
          imagePullPolicy: Never
          args: [-listen, ":8080", -log, /tmp/register.log, -port-file, /tmp/port, -token, "", -deny, denied, -garble, fault, -git-root, /srv/git,
                 -sign, -unsigned, no-token, -other-key, "other-key,held-other-key", -other-tree, other-tree, -hold, "held,held-other-key,gap-none,gap-normal,gap-hard,gap-next,gap-delete-app,gap-delete-ns,gap-again,gap-flush"]
          ports: [{containerPort: 8080}]
          readinessProbe: {httpGet: {path: /healthz, port: 8080}}
          securityContext: {runAsNonRoot: true, allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}
          volumeMounts: [{name: tmp, mountPath: /tmp}]
      volumes: [{name: tmp, emptyDir: {}}]
---
apiVersion: v1
kind: Service
metadata: {name: cmp-double, namespace: $ns_double}
spec:
  selector: {app: cmp-double}
  ports: [{port: 80, targetPort: 8080}]
Y
kubectl -n "$ns_double" rollout status deploy/cmp-double --timeout=120s || die "the double did not become ready"
ok "the double is ready"

# ---- Argo CD, with the documented values ----------------------------------------------------------------------------
step "Argo CD (argo-cd chart $chart_version) with docs/examples/argo-cd-repo-server-values.yaml"
# The example as it is, with its placeholders replaced: the images by the one under test, the core and the allow list
# by the double's. Nothing else in it changes.
python3 - "$root/docs/examples/argo-cd-repo-server-values.yaml" "$work/argocd-values.yaml" "$image" "$base_url" "$charts_url" "$wait_image" <<'PY' || die "cannot fill in the example values"
import sys, yaml
src, dst, image, core, charts, wait = sys.argv[1:]
v = yaml.safe_load(open(src))
set_env = {"CLEARANCE_URL": core, "CLEARANCE_CHART_REPOS": charts,
           "CLEARANCE_WAIT_IMAGE": wait}
names = []
for c in v["repoServer"]["extraContainers"]:
    names.append(c["name"])
    c["image"] = image
    c["imagePullPolicy"] = "Never"  # kind-loaded: a pull would mean the image under test is not the one running
    for e in c.get("env", []):
        if e["name"] in set_env:
            e["value"] = set_env[e["name"]]
assert names == ["clearance-cmp", "clearance-cmp-metrics"], names
out = yaml.safe_dump(v, sort_keys=False)
assert "<" not in out and "example.test/platform" not in out, "a placeholder is left in the values"
open(dst, "w").write(out)
PY
# The chart tarball comes from tools/fetch-argocd-chart.sh: retried, checked against the digest the argo-helm index
# publishes, and kept in CMP_CHART_CACHE (CI caches that directory by chart version) so a rerun downloads nothing.
chart_tgz="$("$root/tools/fetch-argocd-chart.sh" "$chart_version" "${CMP_CHART_CACHE:-$work/charts}")" || die "cannot fetch the argo-cd chart $chart_version"
# Only what Argo CD runs that this test does not use is turned off (dex, notifications); everything else is the
# chart's default.
chart_args=(argocd "$chart_tgz" -n "$ns_argo" -f "$work/argocd-values.yaml"
  --set dex.enabled=false --set notifications.enabled=false)
# The chart of an older minor stops at the patch that was current when the next minor came out: run the patch asked for.
[ -z "$want_argocd" ] || chart_args+=(--set "global.image.tag=$want_argocd")
# Every image the chart runs is pulled into the kind node first, with retries: a public registry's rate limit (a 429
# on the redis image) would otherwise leave a pod in ImagePullBackOff until helm's wait gives up. The pods then start
# from the node's copy (the chart's pullPolicy is IfNotPresent). The image under test is not pulled: it is kind-loaded.
node="$(kind get nodes --name "$cluster" | head -1)"
images="$(helm template "${chart_args[@]}" | sed -n 's/^ *image: *"\{0,1\}\([^" ]*\)"\{0,1\} *$/\1/p' | sort -u | grep -vxF "$image")"
[ -n "$images" ] || die "no image found in the argo-cd chart's render"
# Bounded: every pull 180 s at most, and no new try after 6 minutes, so this, helm's 8 minutes and the Applications' TIMEOUT
# fit in the job's 45 and leave time to collect the logs.
KIND_NODE=$node
NODE_PULL_DEADLINE=$((SECONDS + 360))
for img in $images; do
  node_image_as "$img" || die "cannot pull $img into the kind node"
  ok "pulled $img"
done
helm install "${chart_args[@]}" --create-namespace --wait --timeout 8m > /dev/null || die "helm install of argo-cd $chart_version failed"
repo_image="$(kubectl -n "$ns_argo" get deploy argocd-repo-server -o jsonpath='{.spec.template.spec.containers[?(@.name=="repo-server")].image}')"
echo "     repo-server image: $repo_image"
if [ -n "$want_argocd" ]; then
  [ "${repo_image##*:}" = "$want_argocd" ] && ok "the repo-server runs Argo CD $want_argocd" || die "the repo-server runs $repo_image, not Argo CD $want_argocd"
fi
kubectl -n "$ns_argo" rollout status deploy/argocd-repo-server --timeout=180s > /dev/null || die "the repo-server did not become ready"
ready="$(kubectl -n "$ns_argo" get pod -l app.kubernetes.io/name=argocd-repo-server -o jsonpath='{range .items[*].status.containerStatuses[*]}{.name}={.ready} {end}')"
echo "     containers: $ready"
for c in repo-server clearance-cmp clearance-cmp-metrics; do
  echo " $ready " | grep -q " $c=true " && ok "the repo-server pod's $c container is ready" || bad "the $c container is not ready"
done

# run_doctor ALLOWED_WARNS: doctor in the sidecar exits 0, with no fail line and no warn but the checks named.
run_doctor() {
  local allowed_warns="$1" code w unexpected=0
  doctor="$(kubectl -n "$ns_argo" exec deploy/argocd-repo-server -c clearance-cmp -- /usr/local/bin/clearance-cmp doctor 2>&1)"; code=$?
  echo "$doctor" | sed 's/^/     doctor: /'
  [ "$code" = 0 ] && ok "doctor exits 0" || bad "doctor exit $code"
  echo "$doctor" | grep -q '^fail' && bad "doctor has a fail line" || ok "doctor has no fail line"
  echo "$doctor" | grep -Eq '^doctor: [0-9]+ ok, [0-9]+ warn, [0-9]+ fail$' || bad "doctor printed no summary line"
  for w in $(echo "$doctor" | awk '$1 == "warn" {print $2}'); do
    case " $allowed_warns " in
      *" $w "*) ok "doctor: warn $w is expected in this test" ;;
      *) bad "doctor: unexpected warn $w (the documented values do not pass doctor)"; unexpected=1 ;;
    esac
  done
  [ "$unexpected" = 0 ] && ok "doctor has no warn outside the allow list ($allowed_warns)"
}
step "doctor in the sidecar"
# No warn either: the documented values must pass the plugin's own preflight. Only these checks may warn, each for a
# reason of this test's own, never of the example's:
#   netns        kind's nodes refuse the unshare a private network namespace needs under the RuntimeDefault seccomp profile
#                (the netns hardening is optional and needs a Localhost profile; the guide's own sample output shows it)
#   core-tls     the double serves the core over plain http inside the cluster; the example's own core URL is https
#   trusted-key  the example names no trusted key: whose key it is only the operator knows. The last part of this test sets one
run_doctor "netns core-tls trusted-key"
echo "$doctor" | grep -Eq '^warn +trusted-key' && ok "doctor warns that no trusted key is set" || bad "doctor does not warn that no trusted key is set"
echo "$doctor" | grep -Eq '^ok +core-auth' && ok "doctor: the core accepted the projected token" || bad "doctor: core-auth is not ok"

# ---- the Applications -----------------------------------------------------------------------------------------------
step "the Applications"
app() { # NAME PARAMS_YAML [RETRIES]: an Application whose only source is the plugin, over the gitops repository
  cat <<Y
---
apiVersion: argoproj.io/v1alpha1
kind: Application
metadata: {name: $1, namespace: $ns_argo}
spec:
  project: default
  destination: {server: https://kubernetes.default.svc, namespace: conf-$1}
  syncPolicy:
    automated: {}
    syncOptions: [CreateNamespace=true]${3:+
    retry:
      limit: $3}
  source:
    repoURL: $gitops_url
    targetRevision: main
    path: .
    plugin:
      name: clearance
      parameters:
        - {name: app, string: $1}
        - {name: env, string: ci}
        - {name: cluster, string: cluster-a}
$2
Y
}
chart_params() { # CHART_REPO
  cat <<Y
        - {name: chartRepo, string: "$1"}
        - {name: chartRevision, string: v0.0.1}
        - {name: chartPath, string: charts/app}
        - {name: valueFiles, string: "cluster-a/base.yaml,cluster-a/ci/values.yaml"}
Y
}
sources() { # JSON
  printf "        - name: sources\n          string: '%s'\n" "$1"
}
{
  app helm "$(sources '[{"repoURL":"'"$gitops_url"'","path":"helm/app","targetRevision":"main","helm":{"valueFiles":["values-ci.yaml"]}}]')"
  app kustomize "$(sources '[{"repoURL":"'"$gitops_url"'","path":"kustomize/app","targetRevision":"main"}]')"
  app directory "$(sources '[{"repoURL":"'"$gitops_url"'","path":"directory","targetRevision":"main"}]')"
  app chart "$(chart_params "$charts_url")"
  app denied "$(chart_params "$charts_url")"
  app fault "$(chart_params "$charts_url")"
  app unlisted "$(chart_params "$unlisted_url")"
} > "$work/applications.yaml"
kubectl apply -f "$work/applications.yaml" > /dev/null || die "cannot create the Applications"
ok "7 Applications created"

field() { kubectl -n "$ns_argo" get application "$1" -o jsonpath="$2" 2>/dev/null; }
conditions() { field "$1" '{range .status.conditions[*]}{.type}: {.message}{"\n"}{end}'; }

# condition_has APP REGEX: the Application's conditions carry REGEX. Argo CD rewrites the conditions on every refresh, so one
# read can land between two of them (or fail while the API server answers slowly); read again for up to 60 s before saying no,
# but never past the Applications' shared deadline (once it has passed, one read only).
condition_has() {
  local end=$((SECONDS + 60))
  [ "$apps_deadline" -lt "$end" ] && end=$apps_deadline
  while :; do
    conditions "$1" | grep -q "$2" && return 0
    [ "$SECONDS" -ge "$end" ] && return 1
    sleep 2
  done
}

# Synced and Healthy, with the rendered ConfigMap applied. Its objects carry the change the double cleared, or, when they
# were rendered while the change was held (HELD given), their hash and no change: only a cleared render names one.
cleared() { # APP CONFIGMAP GREETING [HELD]
  local a="$1" held="${4:-}" sync health
  while :; do
    sync="$(field "$a" '{.status.sync.status}')"; health="$(field "$a" '{.status.health.status}')"
    [ "$sync" = Synced ] && [ "$health" = Healthy ] && break
    [ "$SECONDS" -ge "$apps_deadline" ] && { bad "$a: sync=$sync health=$health when the Applications' ${timeout}s ran out"; conditions "$a" | sed 's/^/     /'; return; }
    sleep 3
  done
  ok "$a: Synced and Healthy ($((SECONDS - started))s)"
  local cm
  cm="$(kubectl -n "conf-$a" get configmap "$2" -o json 2>/dev/null)"
  echo "$cm" | grep -q "\"greeting\": \"$3\"" && ok "$a: ConfigMap $2 has greeting=$3" || bad "$a: ConfigMap $2 is missing or lacks greeting=$3"
  if [ -z "$held" ]; then
    echo "$cm" | grep -q '"chg-smoke"' && ok "$a: its objects are stamped with the cleared change" || bad "$a: the ConfigMap carries no stamp of the cleared change"
    return
  fi
  echo "$cm" | grep -Eq '"[a-z.-]+/rendered": "[0-9a-f]{64}"' && ok "$a: its objects are stamped with their hash" || bad "$a: the ConfigMap carries no hash"
  echo "$cm" | grep -Eq '"[a-z.-]+/grant": ' && bad "$a: rendered while held, but stamped with a change" || ok "$a: rendered while held, so stamped with no change"
}
# A failed render: its ComparisonError's message carries CODE, and no code of another class.
refused() { # APP CODE OTHER_CLASSES_REGEX
  local a="$1" msg
  while :; do
    msg="$(conditions "$a")"
    echo "$msg" | grep -q "$2" && break
    [ "$SECONDS" -ge "$apps_deadline" ] && { bad "$a: no condition carries $2 when the Applications' ${timeout}s ran out"; echo "$msg" | sed 's/^/     /'; return; }
    sleep 3
  done
  echo "$msg" | sed 's/^/     /'
  ok "$a: the Application's condition carries $2 ($((SECONDS - started))s)"
  echo "$msg" | grep -q '^ComparisonError: ' && ok "$a: as a ComparisonError" || bad "$a: the code is not in a ComparisonError"
  # Argo CD prefixes the plugin's stderr with its own text ("rpc error: ... plugin sidecar failed ..."); the plugin's part
  # starts at the first "clearance-cmp:", which must be the code line, with no warning before it.
  local first before
  first="$(echo "$msg" | grep -o 'clearance-cmp: .*' | head -n 1)"
  before="${msg%%clearance-cmp: *}"
  case "$first" in "clearance-cmp: $2: "*) ok "$a: the plugin's first line is \"clearance-cmp: <code>: <summary>\"" ;; *) bad "$a: the first clearance-cmp: line is not the $2 line: $first" ;; esac
  echo "$before" | grep -q 'WARNING' && bad "$a: a warning precedes the code line" || ok "$a: no warning before the code line"
  echo "$msg" | grep -Eq "$3" && bad "$a: the condition also carries another class's code" || ok "$a: and no code of another class"
  [ "$(field "$a" '{.status.sync.status}')" != Synced ] && ok "$a: not synced" || bad "$a: a failed render synced"
  kubectl get namespace "conf-$a" > /dev/null 2>&1 && bad "$a: its destination namespace was created" || ok "$a: nothing was applied"
}

# One deadline for every Application below, not one each: seven times TIMEOUT would outlast the job and lose the logs.
apps_deadline=$((SECONDS + timeout))
step "cleared renders"
cleared helm helm-config from-a-helm-source
cleared kustomize kz-config from-a-kustomize-source
cleared directory directory-config from-a-directory-source
cleared chart chart-config from-the-chart-parameters

step "a refusal, a plugin fault and a render error, each its own code"
refused denied CMP-REFUSED-DENIED 'CMP-(FAULT|DEP|RENDER)-'
condition_has denied 'hold: .*chg-denied' && ok "denied: the refusal links the change (hold:)" || bad "denied: no hold: line naming the change"
refused fault CMP-FAULT-CORE-RESPONSE 'CMP-(REFUSED|DEP|RENDER)-'
refused unlisted CMP-RENDER-REFUSED 'CMP-(REFUSED|DEP|FAULT)-'
condition_has unlisted 'CLEARANCE_CHART_REPOS' && ok "unlisted: the refusal names CLEARANCE_CHART_REPOS" || bad "unlisted: the refusal does not name the allow list"

step "what reached the core"
reg="$(kubectl -n "$ns_double" exec deploy/cmp-double -- cat /tmp/register.log 2>&1)"
for a in helm kustomize directory chart denied fault; do
  echo "$reg" | grep -q "\"app\":\"$a\"" && ok "$a was registered" || bad "$a never reached the core"
done
echo "$reg" | grep -q '"app":"unlisted"' && bad "an Application refused before its render was registered" || ok "unlisted was refused before anything was registered"
echo "$reg" | grep -q '"_authorization":false' && bad "a register call came without a bearer token" || ok "every register call carried a bearer token"

step "metrics: the metrics container serves /metrics"
metrics="$(kubectl -n "$ns_argo" exec deploy/argocd-repo-server -c clearance-cmp-metrics -- curl -fsS http://127.0.0.1:9464/metrics 2>&1)"
echo "$metrics" | grep -E '^clearance_cmp_(renders_total|render_errors_total|metrics_store_up)' | sed 's/^/     metrics: /'
# SERIES_AND_LABELS (a regex up to the closing brace): the series is served with a count of at least 1.
series() { echo "$metrics" | grep -Eq "^$1[^}]*\} [1-9][0-9]*$"; }
series 'clearance_cmp_renders_total\{[^}]*outcome="cleared"' && ok "cleared runs are counted" || bad "no cleared run is counted"
series 'clearance_cmp_render_errors_total\{[^}]*class="refusal",code="CMP-REFUSED-DENIED"' && ok "the refusal is counted as class refusal" || bad "the refusal is not counted"
series 'clearance_cmp_render_errors_total\{[^}]*class="fault",code="CMP-FAULT-CORE-RESPONSE"' && ok "the fault is counted as class fault" || bad "the fault is not counted"
series 'clearance_cmp_render_errors_total\{[^}]*class="render",code="CMP-RENDER-REFUSED"' && ok "the render error is counted as class render" || bad "the render error is not counted"
echo "$metrics" | grep -q '^clearance_cmp_metrics_store_up 1$' && ok "the store reads (store_up 1)" || bad "store_up is not 1"

# ---- with a trusted key ---------------------------------------------------------------------------------------------
step "the sidecar trusts the double's key"
in_double() { kubectl -n "$ns_double" exec deploy/cmp-double -- wget -qO- "$@"; }
pin="$(in_double http://127.0.0.1:8080/pin)"
[ "${#pin}" = 43 ] || die "the double gave no thumbprint: $pin"
kubectl -n "$ns_argo" set env deploy/argocd-repo-server -c clearance-cmp "CLEARANCE_TRUSTED_KEY_THUMBPRINTS=$pin" > /dev/null || die "cannot set the trusted key"
kubectl -n "$ns_argo" rollout status deploy/argocd-repo-server --timeout=180s > /dev/null || die "the repo-server did not become ready with a trusted key"
# The old pod may still be listed, and exec by the Deployment's name could reach it.
for _ in $(seq 1 60); do
  [ "$(kubectl -n "$ns_argo" get pod -l app.kubernetes.io/name=argocd-repo-server -o name | wc -l)" -eq 1 ] && break
  sleep 2
done
run_doctor "netns core-tls"
echo "$doctor" | grep -Eq '^ok +trusted-key' && ok "doctor: the core serves the trusted key" || bad "doctor: trusted-key is not ok"

trusted_apps="trusted no-token other-key other-tree held held-other-key"
# held-other-key's sync must end as failed: no retries, or Argo CD's automated sync tries five more times and stays Running.
for a in $trusted_apps; do
  retries=""; [ "$a" = held-other-key ] && retries=0
  app "$a" "$(chart_params "$charts_url")" "$retries"
done > "$work/trusted.yaml"
apps_deadline=$((SECONDS + timeout))
kubectl apply -f "$work/trusted.yaml" > /dev/null || die "cannot create the Applications"
ok "6 Applications created"

step "cleared: with the trusted key's token, and without"
cleared trusted trusted-config from-the-chart-parameters
for a in no-token other-key other-tree; do
  refused "$a" CMP-REFUSED-TOKEN 'CMP-(FAULT|DEP|RENDER)-'
done

step "held: the wait Job"
# waiting APP: the sync runs, its wait Job is there with the trusted key, and nothing of the app is applied.
waiting() {
  local a="$1" job
  while :; do
    job="$(kubectl -n "conf-$a" get jobs -o jsonpath='{range .items[?(@.status.active==1)]}{.spec.template.spec.containers[0].args}{end}' 2>/dev/null)"
    [ -n "$job" ] && [ "$(field "$a" '{.status.operationState.phase}')" = Running ] && break
    [ "$SECONDS" -ge "$apps_deadline" ] && { bad "$a: no wait Job was running when the Applications' ${timeout}s ran out"; conditions "$a" | sed 's/^/     /'; return; }
    sleep 3
  done
  echo "$job" | grep -qF -- "$pin" && ok "$a: its wait Job runs, with the trusted key" || bad "$a: its wait Job has no trusted key: $job"
  kubectl -n "conf-$a" get configmap "$a-config" > /dev/null 2>&1 && bad "$a: applied while the change is held" || ok "$a: nothing is applied while the change is held"
}
waiting held
waiting held-other-key
for a in held held-other-key; do
  in_double --post-data= "http://127.0.0.1:8080/release/$a" > /dev/null && ok "$a: its change is cleared" || bad "$a: the double did not clear its change"
done
cleared held held-config from-the-chart-parameters held
while :; do
  phase="$(field held-other-key '{.status.operationState.phase}')"
  case "$phase" in Failed|Error) ok "held-other-key: the sync failed"; break ;; esac
  [ "$SECONDS" -ge "$apps_deadline" ] && { bad "held-other-key: the sync is \"$phase\", not failed, when the Applications' ${timeout}s ran out"; break; }
  sleep 3
done
field held-other-key '{.status.operationState}' | sed 's/^/     /'; echo
kubectl -n conf-held-other-key get configmap held-other-key-config > /dev/null 2>&1 && bad "held-other-key: applied on another key's token" || ok "held-other-key: nothing was applied"

# ---- what a failed sync leaves in Argo CD's result --------------------------------------------------------------------
# The agent reads there which objects a failed sync wrote (internal/providers/argocd/agent, writtenBy): an object with the status
# Synced, and no other. So a sync that ended while it waited must list none of the app's objects, and a refused object must not
# be Synced.
step "a failed sync's result: what the agent reads"
results() { # APP: kind/name=status of every entry in the last sync's result
  kubectl -n "$ns_argo" get application "$1" -o json | python3 -c '
import json, sys
s = json.load(sys.stdin)["status"].get("operationState", {})
for r in (s.get("syncResult") or {}).get("resources") or []:
    print("%s/%s=%s" % (r["kind"], r["name"], r.get("status", "")))'
}
left="$(results held-other-key)"
echo "$left" | sed 's/^/     held-other-key: /'
echo "$left" | grep -q '^Job/' && ok "held-other-key: the result lists the wait Job" || bad "held-other-key: the result does not list the wait Job"
echo "$left" | grep -q '^ConfigMap/held-other-key-config=' && bad "held-other-key: the result lists an object that was never written" || ok "held-other-key: the result lists no object of the app"

# A policy of this test refuses the app's ConfigMap, as the gate's admission policy does with an object that no grant lists.
kubectl apply -f - > /dev/null <<'Y' || die "cannot create the refusing policy"
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicy
metadata: {name: conformance-refuses}
spec:
  failurePolicy: Fail
  matchConstraints:
    resourceRules:
      - {apiGroups: [""], apiVersions: [v1], operations: [CREATE, UPDATE], resources: [configmaps]}
  validations:
    - {expression: "object.metadata.name != 'refused-write-config'", message: refused by the conformance test}
---
apiVersion: admissionregistration.k8s.io/v1
kind: ValidatingAdmissionPolicyBinding
metadata: {name: conformance-refuses}
spec: {policyName: conformance-refuses, validationActions: [Deny]}
Y
sleep 10 # the API server starts to enforce a new policy a few seconds later
app refused-write "$(chart_params "$charts_url")" 0 > "$work/refused-write.yaml"
apps_deadline=$((SECONDS + timeout))
kubectl apply -f "$work/refused-write.yaml" > /dev/null || die "cannot create the Application"
while :; do
  phase="$(field refused-write '{.status.operationState.phase}')"
  case "$phase" in Failed|Error) ok "refused-write: the sync failed"; break ;; Succeeded) bad "refused-write: the sync succeeded"; break ;; esac
  [ "$SECONDS" -ge "$apps_deadline" ] && { bad "refused-write: the sync is \"$phase\", not failed, when the Application's ${timeout}s ran out"; break; }
  sleep 3
done
left="$(results refused-write)"
echo "$left" | sed 's/^/     refused-write: /'
echo "$left" | grep -q '^ConfigMap/refused-write-config=SyncFailed$' && ok "refused-write: the refused object is SyncFailed" || bad "refused-write: the refused object is not SyncFailed"
kubectl -n "$ns_argo" delete application refused-write --timeout=60s > /dev/null 2>&1 || bad "refused-write: cannot delete the Application"
kubectl delete validatingadmissionpolicybinding,validatingadmissionpolicy conformance-refuses > /dev/null || bad "cannot delete the refusing policy"

# ---- a render in the gap between the clear and the end of the wait Job (clearance#801) --------------------------------
# The sync must wait for the Job until it ends, and no Job may be left. A `seen` line says what was seen.
step "clearance#801: a render between the clear and the end of the wait Job"
found="$work/findings.txt"; : > "$found"
seen() { echo "seen $*" | tee -a "$found"; }
gap_apps="gap-none gap-normal gap-hard gap-next gap-delete-app gap-delete-ns gap-again gap-flush"
for a in $gap_apps; do app "$a" "$(chart_params "$charts_url")" 0; done > "$work/gap.yaml"
apps_deadline=$((SECONDS + timeout))
kubectl apply -f "$work/gap.yaml" > /dev/null || die "cannot create the Applications"
for a in $gap_apps; do waiting "$a"; done

renders() { in_register | grep -c "\"app\":\"$1\""; }
in_register() { kubectl -n "$ns_double" exec deploy/cmp-double -- cat /tmp/register.log 2>/dev/null; }
jobs_of() { # the wait Jobs left in the app's namespace, one line each
  kubectl -n "conf-$1" get jobs -o json 2>/dev/null | python3 -c '
import json, sys
for j in json.load(sys.stdin)["items"]:
    m, s = j["metadata"], j.get("status", {})
    print("uid=%s succeeded=%s active=%s finalizers=%s deleting=%s" % (m["uid"][:8], s.get("succeeded", 0), s.get("active", 0),
          ",".join(m.get("finalizers", [])) or "-", "yes" if m.get("deletionTimestamp") else "no"))'
}
until_done() { # APP SECONDS: the running operation has ended
  local end=$((SECONDS + $2))
  while [ "$SECONDS" -lt "$end" ]; do
    case "$(field "$1" '{.status.operationState.phase}')" in Succeeded|Failed|Error) return 0 ;; esac
    sleep 1
  done
  return 1
}
refresh() { # APP normal|hard: ask Argo CD for a refresh, and wait until it has done it (it takes the annotation off)
  local end=$((SECONDS + 90))
  kubectl -n "$ns_argo" annotate application "$1" "argocd.argoproj.io/refresh=$2" --overwrite > /dev/null || return 1
  while [ "$SECONDS" -lt "$end" ]; do
    [ -z "$(field "$1" '{.metadata.annotations.argocd\.argoproj\.io/refresh}')" ] && return 0
    sleep 1
  done
  return 1
}
gap() { # APP none|normal|hard: clear the change for renders, refresh, then let the wait Job read the clear
  local a="$1" before after left
  before="$(renders "$a")"
  in_double --post-data= "http://127.0.0.1:8080/clear-renders/$a" > /dev/null || { bad "$a: the double did not open the gap"; return; }
  if [ "$2" != none ]; then refresh "$a" "$2" || bad "$a: Argo CD did not do the $2 refresh in 90s"; fi
  after="$(renders "$a")"
  sleep 15 # time for the running sync to act on the new render
  [ "$(field "$a" '{.status.operationState.phase}')" = Running ] && ok "$a: the sync still waits for the Job" || bad "$a: the sync did not run any more before the Job ended"
  in_double --post-data= "http://127.0.0.1:8080/release/$a" > /dev/null || { bad "$a: the double did not clear its change"; return; }
  until_done "$a" 120 || bad "$a: the sync had not ended 120s after the clear"
  sleep 15
  left="$(jobs_of "$a")"
  seen "$a: refresh=$2, renders before the Job ended $before -> $after, sync=$(field "$a" '{.status.operationState.phase}'), Jobs left: ${left:-none}"
  [ -z "$left" ] && ok "$a: no Job is left" || bad "$a: a Job is left"
  [ "$(field "$a" '{.status.operationState.phase}')" = Succeeded ] && ok "$a: the sync succeeded" || bad "$a: the sync did not succeed: $(field "$a" '{.status.operationState.message}')"
  kubectl -n "conf-$a" get configmap "$a-config" > /dev/null 2>&1 && ok "$a: its ConfigMap is applied after the clear" || bad "$a: its ConfigMap is not applied"
}
gap gap-none none
# What was applied is the render that Argo CD kept from the hold: it has the tree and no change id. An ordinary refresh finds no difference,
# because that render is kept (24 hours by default, and no refresh or setting here shortens it). So nothing puts the id on the objects soon,
# and the agent's outcome takes it from the signed clearance (docs/gate/argo-agent.md, "Outcomes").
gate_stamps() { kubectl -n conf-gap-none get configmap gap-none-config -o json 2> /dev/null | python3 -c '
import json, sys
print(*sorted({k.rsplit("/", 1)[-1] for k in json.load(sys.stdin)["metadata"].get("annotations", {})} & {"tree", "rendered", "grant"}))'; }
kept="$(gate_stamps)" kept_sync="$(field gap-none '{.status.operationState.startedAt}')" kept_renders="$(renders gap-none)"
[ "$kept" = "rendered tree" ] && ok "gap-none: the applied render is the kept one, with no change id" || bad "gap-none: want the stamps rendered and tree alone, have: ${kept:-none}"
refresh gap-none normal || bad "gap-none: Argo CD did not do the refresh in 90s"
sleep 10
[ "$(field gap-none '{.status.sync.status}') $(field gap-none '{.status.operationState.startedAt}') $(gate_stamps)" = "Synced $kept_sync $kept" ] &&
  ok "gap-none: after an ordinary refresh it is in sync, with no new sync" || bad "gap-none: after an ordinary refresh: $(field gap-none '{.status.sync.status}'), a sync of $(field gap-none '{.status.operationState.startedAt}') (before: $kept_sync), stamps $(gate_stamps)"
seen "gap-none: after the clear, an ordinary refresh: renders $kept_renders -> $(renders gap-none), stamps $(gate_stamps)"
gap gap-normal normal
for a in gap-hard gap-next gap-delete-app gap-delete-ns gap-again; do gap "$a" hard; done

# Argo CD keeps the render with the Job: a later full sync runs the Job again, which ends at once.
step "clearance#801: a later full sync of the same revision from the kept render"
last_sync() { kubectl -n "$ns_argo" get application gap-again -o json | python3 -c '
import json, sys
s = json.load(sys.stdin)["status"].get("operationState", {})
hooks = [r for r in s.get("syncResult", {}).get("resources", []) if r["kind"] == "Job"]
print("%s started=%s hook=%s" % (s.get("phase"), s.get("startedAt"), ",".join(r.get("hookPhase", "?") for r in hooks) or "none"))'; }
later_sync() { # NAME: the next sync has ended and so has its Job, no Job is left and the ConfigMap is there
  local now="" left
  for _ in $(seq 1 60); do
    now="$(last_sync)"
    case "$now" in "$previous") ;; Succeeded*|Failed*|Error*) break ;; esac
    sleep 2
  done
  sleep 10
  left="$(jobs_of gap-again)"
  seen "gap-again, $1: $now; Jobs left: ${left:-none}"
  if [ "$now" = "$previous" ]; then bad "gap-again, $1: no sync in 120s"; else
    case "$now" in "Succeeded "*"hook=Succeeded") ok "gap-again, $1: succeeded, and its Job too" ;; *) bad "gap-again, $1: $now, want both to succeed" ;; esac; fi
  [ -z "$left" ] && ok "gap-again, $1: no Job is left" || bad "gap-again, $1: a Job is left"
  kubectl -n conf-gap-again get configmap gap-again-config > /dev/null 2>&1 && ok "gap-again, $1: its ConfigMap is there" || bad "gap-again, $1: its ConfigMap is not there"
}
previous="$(last_sync)"
kubectl -n "$ns_argo" patch application gap-again --type=merge -p '{"operation":{"initiatedBy":{"username":"conformance"},"sync":{"resources":null,"syncStrategy":{"hook":{}}}}}' > /dev/null || bad "gap-again: cannot start a sync"
later_sync "a full sync"

step "clearance#801: the next held change"
old="$(jobs_of gap-next)"
in_double --post-data= http://127.0.0.1:8080/hold/gap-next > /dev/null || bad "gap-next: the double does not hold again"
kubectl -n "$ns_argo" patch application gap-next --type=json -p '[
  {"op":"test","path":"/spec/source/plugin/parameters/6/name","value":"valueFiles"},
  {"op":"replace","path":"/spec/source/plugin/parameters/6/string","value":"cluster-a/base.yaml,cluster-a/ci/values.yaml,cluster-a/ci/second.yaml"}]' > /dev/null || bad "gap-next: cannot change the Application"
new=""
for _ in $(seq 1 60); do
  new="$(jobs_of gap-next)"
  case "$new" in *active=1*) break ;; esac
  sleep 2
done
seen "gap-next: before the next change: ${old:-none}; 120s at most after it: ${new:-none}; sync=$(field gap-next '{.status.operationState.phase}'): $(field gap-next '{.status.operationState.message}')"
in_double --post-data= http://127.0.0.1:8080/release/gap-next > /dev/null || bad "gap-next: the double did not clear the second change"
for _ in $(seq 1 45); do
  second="$(kubectl -n conf-gap-next get configmap gap-next-config -o jsonpath='{.data.greeting}' 2>/dev/null)"
  [ "$second" = from-the-second-change ] && break
  sleep 2
done
sleep 10
seen "gap-next: after the second clear: greeting=$second, sync=$(field gap-next '{.status.operationState.phase}'), Jobs left: $(jobs_of gap-next)"
[ "$second" = from-the-second-change ] && [ -z "$(jobs_of gap-next)" ] && ok "gap-next: the second change is applied and no Job is left" || bad "gap-next: the second change"

step "clearance#801: deleting the Application with its resources, and the namespace"
kubectl -n "$ns_argo" patch application gap-delete-app --type=merge -p '{"metadata":{"finalizers":["resources-finalizer.argocd.argoproj.io"]}}' > /dev/null || bad "gap-delete-app: cannot set the finalizer"
if kubectl -n "$ns_argo" delete application gap-delete-app --timeout=90s > /dev/null 2>&1; then gone="is gone"; else gone="is still there after 90s: $(conditions gap-delete-app)"; bad "gap-delete-app: not deleted in 90s"; fi
seen "gap-delete-app: the Application $gone; Jobs left: $(jobs_of gap-delete-app)"
kubectl -n "$ns_argo" delete application gap-delete-ns --timeout=60s > /dev/null 2>&1 || bad "gap-delete-ns: cannot delete the Application alone"
if kubectl delete namespace conf-gap-delete-ns --timeout=90s > /dev/null 2>&1; then gone="is gone"; else
  bad "gap-delete-ns: not deleted in 90s"; gone="is still there after 90s: $(kubectl get namespace conf-gap-delete-ns -o jsonpath='{range .status.conditions[?(@.status=="True")]}{.type}: {.message}; {end}')"; fi
seen "gap-delete-ns: the namespace $gone"
job="$(kubectl -n conf-gap-delete-ns get jobs -o name 2>/dev/null | head -1)"
if [ -n "$job" ]; then
  kubectl -n conf-gap-delete-ns patch "$job" --type=merge -p '{"metadata":{"finalizers":null}}' > /dev/null
  kubectl wait --for=delete namespace/conf-gap-delete-ns --timeout=60s > /dev/null 2>&1 && seen "gap-delete-ns: gone after the Job's finalizer was taken off" || seen "gap-delete-ns: still there without the Job's finalizer"
fi

# Last: it empties the manifest cache of every Application. An ordinary refresh then renders again.
step "clearance#801: an empty manifest cache and an ordinary refresh"
kubectl -n "$ns_argo" rollout restart deploy/argocd-redis > /dev/null && kubectl -n "$ns_argo" rollout status deploy/argocd-redis --timeout=120s > /dev/null || bad "cannot restart Argo CD's redis"
gap gap-flush normal

echo "== clearance#801: what was seen, Argo CD ${want_argocd:-$chart_version}"
cat "$found"
[ -z "${GITHUB_STEP_SUMMARY:-}" ] || { echo "### clearance#801, Argo CD ${want_argocd:-$chart_version}"; sed 's/^/- /' "$found"; } >> "$GITHUB_STEP_SUMMARY"
# ---- a new change does not take the grant of the version that runs, with the real core and agent -----------------------
# Every check below is one of `want_proved`: at the end each must have passed, so a step that did not run fails the test.
step "the real core and agent, with the admission policy in Deny"
[ -z "$artifacts" ] || { artifacts="$artifacts/double"; collect; artifacts="${artifacts%/double}"; } # the parts above
# Without their finalizer the Applications go alone. They would otherwise ask the real core about changes of the double.
kubectl -n "$ns_argo" delete applications --all --timeout=120s > /dev/null || die "cannot delete the Applications of the parts above"

core_url="http://clearance-core.$ns_core.svc:8080"
domain=clearancehq.dev # as in the example values: the plugin's
docker build -q -f "$root/Dockerfile" --build-arg VERSION=conformance -t "$core_image" "$root" > /dev/null || die "cannot build the core's image"
docker build -q -f "$root/providers/argocd/agent/Dockerfile" --build-arg VERSION=conformance -t "$agent_image" "$root" > /dev/null || die "cannot build the agent's image"
kind load docker-image "$core_image" "$agent_image" --name "$cluster" > /dev/null || die "kind load failed"

for ns in "$ns_core" "$ns_agent" conf-running conf-labelled; do kubectl create namespace "$ns" > /dev/null || die "cannot create the namespace $ns"; done
kubectl -n "$ns_double" create serviceaccount reviewer > /dev/null || die "cannot create the service account that clears changes"
# Throwaway: a database with no disk and a signing key, both of this cluster only.
pw="$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')"
openssl ecparam -name prime256v1 -genkey -noout -out "$work/signing-key.pem" 2> /dev/null &&
  kubectl -n "$ns_core" create secret generic clearance-db-password --from-literal=password="$pw" > /dev/null &&
  kubectl -n "$ns_core" create secret generic clearance-db --from-literal=uri="postgres://clearance:$pw@postgres.$ns_core.svc:5432/clearance?sslmode=disable" > /dev/null &&
  kubectl -n "$ns_core" create secret generic clearance-signing-key --from-file=signing-key.pem="$work/signing-key.pem" > /dev/null || die "cannot create the core's Secrets"
NODE_PULL_DEADLINE=$((SECONDS + 300))
node_manifest "$root/tools/chart-install-test/postgres.yaml" > "$work/postgres.yaml" || die "cannot pull the database's image"
kubectl -n "$ns_core" apply -f "$work/postgres.yaml" > /dev/null || die "cannot create the database"
kubectl -n "$ns_core" rollout status deploy/postgres --timeout=180s > /dev/null || die "the database did not become ready"

write "$work/core-values.yaml" <<Y
productDomain: $domain
image: {repository: "${core_image%:*}", tag: "${core_image#*:}", pullPolicy: Never}
database: {existingSecret: clearance-db}
token: {signingKey: {existingSecret: clearance-signing-key}}
verifiers: ["$ns_argo/argocd-repo-server", "$ns_double/reviewer"]
providers:
  - {name: argocd-cmp, version: conformance, principals: ["$ns_argo/argocd-repo-server"]}
  - {name: argocd-wait, version: conformance, principals: ["conf-running/default", "conf-labelled/default"]}
  - {name: reviewer, version: conformance, principals: ["$ns_double/reviewer"]}
  - name: argocd-agent
    version: conformance
    principals: ["$ns_agent/clearance-argocd-agent"]
    kinds: [deploy.outcome, deploy.exception, deploy.degraded]
    protection: ["$ns_agent/clearance-argocd-agent=cluster-a"]
api:
  enabled: true
  feedReaders: [{principal: $ns_agent/clearance-argocd-agent, cluster: cluster-a}]
networkPolicy:
  core:
    from:
      - namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: $ns_argo}}
        podSelector: {matchLabels: {app.kubernetes.io/name: argocd-repo-server}}
      - namespaceSelector: {}
        podSelector: {matchLabels: {app.kubernetes.io/managed-by: clearance-cmp}}
      - namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: $ns_agent}}
  api:
    from:
      - namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: $ns_agent}}
  postgres:
    to:
      - podSelector: {matchLabels: {app: postgres}}
Y
write "$work/agent-values.yaml" <<Y
productDomain: $domain
domainMigration: {step: 3}
image: {repository: "${agent_image%:*}", tag: "${agent_image#*:}", pullPolicy: Never}
cluster: cluster-a
apiURL: http://clearance-api.$ns_core.svc:8080
coreURL: $core_url
argocd:
  namespace: $ns_argo
  projects: [default]
  applicationControllerServiceAccount: $ns_argo/argocd-application-controller
protectedNamespaces: [conf-running, conf-labelled]
waitJob: {image: "$wait_image", url: "$core_url"}
admission: {enabled: true}
gate: {enforce: true}
grantExpiry: {acceptResidualRisk: true} # no webhook: it needs cert-manager, and nothing here waits for an expiry
grantInterval: 10s
Y
helm install clearance "$root/charts/clearance" -n "$ns_core" -f "$work/core-values.yaml" --wait --timeout 5m > /dev/null || die "helm install of the core failed"
helm install clearance-argocd-agent "$root/charts/clearance-argocd-agent" -n "$ns_agent" -f "$work/agent-values.yaml" --wait --timeout 3m > /dev/null || die "helm install of the agent failed"
kubectl -n "$ns_argo" set env deploy/argocd-repo-server -c clearance-cmp "CLEARANCE_URL=$core_url" CLEARANCE_TRUSTED_KEY_THUMBPRINTS- > /dev/null || die "cannot point the plugin at the core"
kubectl -n "$ns_argo" rollout status deploy/argocd-repo-server --timeout=180s > /dev/null || die "the repo-server did not become ready with the real core"
kubectl -n "$ns_core" port-forward svc/clearance-core 18080:8080 > /dev/null 2>&1 &
forward=$!

proved=" "
want_proved=""
prove() { proved="$proved$1 "; ok "$2"; }        # NAME TEXT
check() { # NAME SECONDS TEXT COMMAND...: the command succeeds within that time
  local name="$1" end=$((SECONDS + $2)) text="$3"
  shift 3
  until "$@"; do
    [ "$SECONDS" -lt "$end" ] || { bad "$name: not in time: $text"; return 1; }
    sleep 2
  done
  prove "$name" "$name: $text"
}
db() { kubectl -n "$ns_core" exec deploy/postgres -- psql -U clearance -d clearance -At -c "$1" 2> /dev/null; }
change_id() { db "SELECT id FROM clearance_changes WHERE app = '$1' AND head = '$2' AND pr = 0"; }              # APP HEAD
in_state() { [ "$(db "SELECT state FROM clearance_changes WHERE app = '$1' AND head = '$2' AND pr = 0")" = "$3" ]; } # APP HEAD STATE
phase_is() { [ "$(field "$1" '{.status.operationState.phase}')" = "$2" ]; }                                        # APPLICATION PHASE
greeting_is() { [ "$(kubectl -n "$1" get configmap "$2" -o jsonpath='{.data.greeting}' 2> /dev/null)" = "$3" ]; } # NAMESPACE CONFIGMAP TEXT
pause_runs() { [ -n "$(kubectl -n "$1" get pods -l app=pause --field-selector=status.phase=Running -o name 2> /dev/null)" ]; } # NAMESPACE
end_pause() { kubectl -n "$1" exec deploy/pause -- touch /tmp/go; }                                                   # NAMESPACE
has_grant() { # NAMESPACE CHANGE: the namespace's active, valid grant is the change's or carries it
  kubectl -n "$1" get "clearancegrants.$domain" -o json 2> /dev/null | python3 -c '
import json, sys
domain, change = sys.argv[1:]
sys.exit(not any(g["metadata"].get("labels", {}).get(domain + "/active") == "true" and g.get("status", {}).get("valid") and
                 (g["metadata"]["name"] == change or any(c["change"] == change for c in g["spec"].get("carried") or []))
                 for g in json.load(sys.stdin)["items"]))' "$domain" "$2"
}
gone() { # NAMESPACE CHANGE: the namespace can be read, and no grant in it is the change's or carries it
  kubectl -n "$1" get "clearancegrants.$domain" -o json 2> /dev/null | python3 -c '
import json, sys
sys.exit(any(g["metadata"]["name"] == sys.argv[1] or any(c["change"] == sys.argv[1] for c in g["spec"].get("carried") or [])
             for g in json.load(sys.stdin)["items"]))' "$2"
}
said_in_use() { # CHANGE: the agent told the core that the change is in use
  kubectl -n "$ns_agent" logs deploy/clearance-argocd-agent 2> /dev/null | python3 -c '
import json, sys
found = False
for line in sys.stdin:
    try:
        r = json.loads(line)
    except ValueError:
        continue
    found = found or (r.get("change") == sys.argv[1] and r.get("in_use") is True)
sys.exit(not found)' "$1"
}
refuses_unlisted() { # NAMESPACE: the policy refuses Argo CD's controller a write that no grant lists
  local out
  out="$(kubectl -n "$1" create configmap unlisted --from-literal=a=b --dry-run=server --as="system:serviceaccount:$ns_argo:argocd-application-controller" 2>&1)" && return 1
  grep -F "clearance-protected-writes" <<< "$out" | grep -qF "denied request"
}
records_of() { db "SELECT count(*) FROM clearance_evidence WHERE record->>'tool' = '$1' AND record->'change'->>'id' = '$2'"; } # TOOL CHANGE
late_outcome() { # CHANGE: its applied outcome came after the record that superseded it, and is attached
  [ "$(db "SELECT count(*) FROM clearance_evidence o WHERE o.record->>'tool' = 'deploy.outcome' AND o.record->'change'->>'id' = '$1'
    AND o.record->'outcome'->>'applied' = 'true' AND NOT o.record ? 'unattached' AND o.seq >
    (SELECT min(e.seq) FROM clearance_evidence e WHERE e.record->>'tool' = 'deploy.expire' AND e.record->'change'->>'id' = '$1')")" -gt 0 ] 2> /dev/null
}
revoked_once() { [ "$(records_of deploy.revoke "$1")" = 1 ]; }
waits_for() { # APPLICATION NAMESPACE CHANGE: the sync runs and waits in the wait Job of that change
  phase_is "$1" Running && kubectl -n "$2" get jobs -o jsonpath='{range .items[?(@.status.active==1)]}{.spec.template.spec.containers[0].args}{"\n"}{end}' 2> /dev/null | grep -qF -- "\"$3\""
}
clear_change() { # APP HEAD: a CI check registers the plugin's held change again, as a change of metadata alone with every check passed
  db "SELECT record FROM clearance_changes WHERE app = '$1' AND head = '$2' AND pr = 0" | python3 -c '
import json, sys
c = json.load(sys.stdin)
body = {"app": c["app"], "env": c["env"], "cluster": c["cluster"], "repo": c["repo"], "pr": c["pr"], "head": c["head"],
        "proposer": c["proposer"], "proposerKind": c["proposer_kind"], "protected": True, "treeDigest": c["tree_digest"], "paths": c["paths"],
        "linesChanged": 1, "checks": {"ci": "pass", "provenance": "not-agent", "render": "ok"},
        "objects": [{**o, "op": "changed", "fields": ["/metadata/labels/release"]} for o in c["objects"]]}
print(json.dumps(body))' > "$work/clear.json" || return 1
  curl -sS -H "Authorization: Bearer $(kubectl -n "$ns_double" create token reviewer --audience clearance --duration 10m)" \
    -H 'Content-Type: application/json' -d @"$work/clear.json" http://127.0.0.1:18080/v1/clearances > "$work/cleared.json" || return 1
  python3 -c 'import json, sys; c = json.load(sys.stdin); print("    ", c.get("id"), c.get("state"), c.get("error", "")); sys.exit(c.get("state") != "cleared")' < "$work/cleared.json"
}
versioned() { # NAME APP REVISION: an Application of the chart `waves`, for the app APP in conf-APP, that syncs only when it is told to
  cat <<Y
---
apiVersion: argoproj.io/v1alpha1
kind: Application
metadata: {name: $1, namespace: $ns_argo}
spec:
  project: default
  destination: {server: https://kubernetes.default.svc, namespace: conf-$2}
  source:
    repoURL: $gitops_url
    targetRevision: $3
    path: .
    plugin:
      name: clearance
      parameters:
        - {name: app, string: $2}
        - {name: env, string: prod}
        - {name: cluster, string: cluster-a}
        - {name: chartRepo, string: "$charts_url"}
        - {name: chartRevision, string: v0.0.1}
        - {name: chartPath, string: charts/waves}
        - {name: valueFiles, string: cluster-a/waves.yaml}
Y
}
# next_commit APP: Argo CD renders the next commit of the app, which registers it. A second Application does that, so that the
# app's own stays on the first commit and goes on correcting drift.
next_commit() { versioned "$1-next" "$1" next | kubectl apply -f - > /dev/null; }
# first_sync APP: the first commit is cleared, and its sync has come as far as the Deployment that waits for the test.
first_sync() {
  local a="$1"
  check "$a-sync-runs" 300 "the first commit's sync has written its first object and waits in its second wave" pause_runs "conf-$a" || return 1
  phase_is "$a" Running && greeting_is "conf-$a" first one && ! kubectl -n "conf-$a" get configmap last > /dev/null 2>&1 &&
    prove "$a-half-applied" "$a: the sync is half done" || { bad "$a: the sync is not half done"; return 1; }
}
start() { # APP: register and clear the first commit
  local a="$1"
  versioned "$a" "$a" main | kubectl apply -f - > /dev/null || { bad "$a: cannot create the Application"; return 1; }
  check "$a-registered" 180 "the first commit is registered and held" in_state "$a" "$head_one" holding || return 1
  check "$a-cleared" 60 "the first commit is cleared" clear_change "$a" "$head_one" || return 1
}
sync_on() { # APP: take the cleared render, and sync by itself from now on, also to correct drift
  refresh "$1" hard || { bad "$1: Argo CD did not do the refresh in 90s"; return 1; }
  kubectl -n "$ns_argo" patch application "$1" --type=merge -p '{"spec":{"syncPolicy":{"automated":{"selfHeal":true}}}}' > /dev/null || { bad "$1: cannot turn on its automated sync"; return 1; }
}
drift() { # APP: a change by hand of an object of the first commit is put back while the second commit is held
  local a="$1" was
  in_state "$a" "$head_two" holding || { bad "$a: the second commit is not held"; return 1; }
  was="$(kubectl -n "conf-$a" patch configmap last --type=merge -p '{"data":{"greeting":"by-hand"}}' -o jsonpath='{.data.greeting}')"
  [ "$was" = by-hand ] || { bad "$a: cannot change the ConfigMap by hand"; return 1; }
  check "$a-drift" 180 "Argo CD corrected a change by hand" greeting_is "conf-$a" last one || return 1
  in_state "$a" "$head_two" holding && prove "$a-drift-held" "$a: the second commit was held all that time" || bad "$a: the second commit is not held any more"
}
to_next() { # APP CHANGE: the app follows the second commit, whose wait Job runs
  kubectl -n "$ns_argo" patch application "$1" --type=merge -p '{"spec":{"source":{"targetRevision":"next"}}}' > /dev/null || { bad "$1: cannot move it to the next commit"; return 1; }
  check "$1-wait-job" 180 "the wait Job of the second commit runs" waits_for "$1" "conf-$1" "$2" || return 1
  greeting_is "conf-$1" last one && prove "$1-held" "$1: nothing of the held commit is applied" || bad "$1: the held commit was applied"
}

# The first way: the next commit is registered while the sync of the version before it still runs.
running_case() {
  local a=running one two
  want_proved="$want_proved $a-refuses $a-registered $a-cleared $a-granted $a-sync-runs $a-half-applied $a-superseded $a-still-runs $a-in-use $a-kept
    $a-sync-ends $a-last $a-late-outcome $a-drift $a-drift-held $a-still-refuses $a-wait-job $a-held $a-second-cleared $a-second-applied $a-ends $a-revoked-once"
  kubectl label namespace "conf-$a" "$domain/protected=true" > /dev/null || { bad "$a: cannot label the namespace"; return 1; }
  check "$a-refuses" 90 "the admission policy refuses Argo CD a write with no grant" refuses_unlisted "conf-$a" || return 1
  start "$a" || return 1
  one="$(change_id "$a" "$head_one")"
  check "$a-granted" 90 "the first commit has its grant" has_grant "conf-$a" "$one" || return 1
  sync_on "$a" && first_sync "$a" || return 1

  next_commit "$a" || { bad "$a: cannot create the second Application"; return 1; }
  check "$a-superseded" 180 "the next commit is registered, and the first one is superseded" in_state "$a" "$head_one" superseded || return 1
  two="$(change_id "$a" "$head_two")"
  kubectl -n "$ns_argo" delete application "$a-next" --timeout=60s > /dev/null || bad "$a: cannot delete the second Application"
  phase_is "$a" Running && pause_runs "conf-$a" && prove "$a-still-runs" "$a: the first commit's sync still runs" || { bad "$a: the first commit's sync does not run any more"; return 1; }
  check "$a-in-use" 90 "the agent said that the first commit is in use" said_in_use "$one"
  sleep 20 # two more grant passes: a grant that goes is gone by now
  has_grant "conf-$a" "$one" && prove "$a-kept" "$a: the first commit keeps its grant" || bad "$a: the first commit lost its grant"

  end_pause "conf-$a" || { bad "$a: cannot make the Deployment ready"; return 1; }
  check "$a-sync-ends" 120 "the first commit's sync succeeded" phase_is "$a" Succeeded || { field "$a" '{.status.operationState.message}'; return 1; }
  greeting_is "conf-$a" last one && prove "$a-last" "$a: its last object is applied" || bad "$a: its last object is not applied"
  check "$a-late-outcome" 180 "the outcome of the superseded commit is attached to it" late_outcome "$one"
  drift "$a" || return 1
  check "$a-still-refuses" 10 "the policy still refuses a write that the grant does not list" refuses_unlisted "conf-$a"
  to_next "$a" "$two" || return 1

  check "$a-second-cleared" 60 "the second commit is cleared" clear_change "$a" "$head_two" || return 1
  check "$a-second-applied" 240 "the second commit is applied" greeting_is "conf-$a" last two || return 1
  check "$a-ends" 180 "the first commit's grant is gone" gone "conf-$a" "$one"
  check "$a-revoked-once" 30 "one deploy.revoke names the first commit" revoked_once "$one"
}

# The second way: the namespace gets the protected label just after the sync, and the agent reported no outcome, as it does not
# for a namespace without the label. The next commit is registered before the label here: the agent could otherwise report the
# outcome first, and the test would then show nothing.
labelled_case() {
  local a=labelled one two
  want_proved="$want_proved $a-registered $a-cleared $a-sync-runs $a-half-applied $a-sync-ends $a-superseded $a-no-outcome $a-in-use $a-kept $a-refuses
    $a-drift $a-drift-held $a-wait-job $a-held"
  start "$a" && sync_on "$a" && first_sync "$a" || return 1
  one="$(change_id "$a" "$head_one")"
  end_pause "conf-$a" || { bad "$a: cannot make the Deployment ready"; return 1; }
  check "$a-sync-ends" 120 "the first commit's sync succeeded" phase_is "$a" Succeeded || return 1
  next_commit "$a" || { bad "$a: cannot create the second Application"; return 1; }
  check "$a-superseded" 180 "the next commit is registered, and the first one is superseded" in_state "$a" "$head_one" superseded || return 1
  [ "$(records_of deploy.outcome "$one")" = 0 ] && prove "$a-no-outcome" "$a: the core has no outcome of the first commit" || bad "$a: the core has an outcome already, so this case shows nothing"
  kubectl label namespace "conf-$a" "$domain/protected=true" > /dev/null || { bad "$a: cannot label the namespace"; return 1; }
  two="$(change_id "$a" "$head_two")"
  kubectl -n "$ns_argo" delete application "$a-next" --timeout=60s > /dev/null || bad "$a: cannot delete the second Application"
  check "$a-in-use" 90 "the agent said that the first commit is in use" said_in_use "$one"
  check "$a-kept" 120 "the first commit has its grant, after the label" has_grant "conf-$a" "$one" || return 1
  check "$a-refuses" 90 "the admission policy holds in the namespace" refuses_unlisted "conf-$a" || return 1
  drift "$a" && to_next "$a" "$two"
}

step "the next commit is registered while the first one's sync still runs"
running_case
step "the next commit is registered, and the namespace labelled, just after the first one's sync"
labelled_case
for name in $want_proved; do
  case "$proved" in *" $name "*) ;; *) bad "$name was not shown" ;; esac
done

collect

finish
