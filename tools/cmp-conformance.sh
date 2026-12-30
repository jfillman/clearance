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
# With the documented values the sidecar renders with the helm and kustomize of the Argo CD beside it. Three more checks belong to
# that (tools/cmp-conformance-tools.sh says how, and which Applications are left out):
#   - the two programs are the files of the repo-server's image, doctor names them, and a chart cannot write to them;
#   - for each kind of source, what the plugin gives Argo CD is what Argo CD renders for the same source as an ordinary Application;
#   - with NEXT_ARGOCD, the recipe of the docs shows before an upgrade which Application will render differently.
#
# Then the sidecar is given the double's signing key to trust (CLEARANCE_TRUSTED_KEY_THUMBPRINTS; docs/gate/trust-model.md), and
# six more Applications show, with no admission policy installed, that a cleared answer syncs only with a token that key signed for
# the rendered tree: one that has it; three that do not (no token, another key's, another tree's), which apply nothing; and
# two held changes, whose real wait Job (providers/argocd/wait, built here) lets the sync go on after the change is cleared with the
# trusted key's token, and fails it on another key's.
#
# Near the end the agent chart's admission policy is installed in Deny (AGENT_CHART: another copy of the chart, default this checkout's),
# with this test in the agent's place, for one Application that Argo CD applies and compares on the server's side: while its change is held,
# and after a denial, Argo CD must still compare it.
#
# Environment: KIND_CLUSTER (kind cluster name, default clearance), ARTIFACTS (a directory: the cluster's state and
# every log are written there when a check fails), TIMEOUT (seconds all the Applications together are given to settle,
# default 300), CMP_CHART_CACHE (a directory that keeps the downloaded argo-cd chart tarball between runs), TOOLS (argocd, the
# default: the documented values as they are; image: without CLEARANCE_CMP_TOOLS_DIR and what belongs to it, so the plugin renders
# with its image's own programs), NEXT_ARGOCD (an image tag of a newer Argo CD, for the recipe above; it needs sudo).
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
# shellcheck source=tools/retry.sh
. "$root/tools/retry.sh"
# shellcheck source=tools/cmp-conformance-tools.sh
. "$root/tools/cmp-conformance-tools.sh"
tools="${TOOLS:-argocd}"
next_argocd="${NEXT_ARGOCD:-}"
git_id=(-c user.name=conformance -c user.email=conformance@example.test -c commit.gpgsign=false -c tag.gpgsign=false)
double_image=clearance-cmp-double:conformance
wait_image=registry.example.test/clearance-wait:conformance # built here and kind-loaded, never pulled
ns_double=clearance-conformance
ns_argo=argocd
base_url="http://cmp-double.$ns_double.svc.cluster.local"
gitops_url="$base_url/git/acme/gitops.git"
charts_url="$base_url/git/platform/charts.git"
unlisted_url="$base_url/git/other/charts.git"
linked_url="$base_url/git/acme/linked.git"
helm_url="$base_url/charts"
domain=clearancehq.dev # CLEARANCE_PRODUCT_DOMAIN in the example
case "$tools" in argocd | image) ;; *) echo "TOOLS is argocd or image, not $tools"; exit 2 ;; esac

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
  kubectl -n "$ns_double" exec deploy/cmp-double -- cat /tmp/register.log > "$artifacts/register.log" 2>&1
  cp "$work/argocd-values.yaml" "$work"/*.argo.yaml "$work"/*.plugin.yaml "$work"/recipe*.out "$artifacts/" 2>/dev/null
}
finish() {
  echo "cmp-conformance: Argo CD chart $chart_version${want_argocd:+ ($want_argocd)}, tools: $tools, $((SECONDS - started))s"
  if [ "$fail" = 0 ]; then
    echo "cmp-conformance: PASS"
  else
    collect
    echo "cmp-conformance: FAIL"
  fi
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
# Two objects, of which only the first differs from version to version.
chart_files "$src/gitops/helm/pair"
write "$src/gitops/helm/pair/templates/other.yaml" <<'Y'
apiVersion: v1
kind: ConfigMap
metadata:
  name: {{ .Release.Name }}-other
data:
  same: in-every-version
Y
for v in one two three; do echo "greeting: $v" | write "$src/gitops/helm/pair/values-$v.yaml"; done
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
double="$work/double"
mkdir -p "$double/repos/platform" "$double/repos/acme" "$double/repos/other"
tools_fixtures "$src" "$double/repos" || die "cannot build the sources of the tools' cases"
mkrepo "$src/charts" "$double/repos/platform/charts.git" v0.0.1 || die "cannot build the chart repository"
mkrepo "$src/gitops" "$double/repos/acme/gitops.git" || die "cannot build the gitops repository"
mkrepo "$src/linked" "$double/repos/acme/linked.git" || die "cannot build the linked chart's repository"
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
          args: [-listen, ":8080", -log, /tmp/register.log, -port-file, /tmp/port, -token, "", -deny, denied, -garble, fault, -git-root, /srv/git, -chart-root, /srv/git/helm,
                 -sign, -unsigned, no-token, -other-key, "other-key,held-other-key", -other-tree, other-tree, -hold, "held,held-other-key,gap-none,gap-normal,gap-hard,gap-next,gap-delete-app,gap-delete-ns,gap-again,gap-flush,compare,compare-first"]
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
# by the double's. Nothing else in it changes, but for TOOLS=image, which takes the tools directory out again.
python3 - "$root/docs/examples/argo-cd-repo-server-values.yaml" "$work/argocd-values.yaml" "$image" "$base_url" "$charts_url,$helm_url,$linked_url" "$wait_image" "$tools" <<'PY' || die "cannot fill in the example values"
import sys, yaml
src, dst, image, core, charts, wait, tools = sys.argv[1:]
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
assert [c["name"] for c in v["repoServer"]["initContainers"]] == ["copy-argocd-tools"], "the example's init containers"
if tools == "image":
    del v["repoServer"]["initContainers"]
    sidecar = v["repoServer"]["extraContainers"][0]
    for entries, name in ((sidecar["env"], "CLEARANCE_CMP_TOOLS_DIR"), (sidecar["volumeMounts"], "argocd-tools"),
                          (v["repoServer"]["volumes"], "argocd-tools")):
        entries.remove(next(e for e in entries if e["name"] == name))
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
helm template "${chart_args[@]}" > "$work/argocd.yaml" || die "the argo-cd chart does not render with the example values"
if [ "$tools" = argocd ]; then
  python3 "$root/tools/cmp-tools-check.py" "$work/argocd.yaml" || die "the example values do not give the sidecar Argo CD's tools"
fi
images="$(tr -d "\"'" < "$work/argocd.yaml" | sed -n 's/^ *image: *\([^ ]*\) *$/\1/p' | sort -u | grep -vxF "$image")"
[ -n "$images" ] || die "no image found in the argo-cd chart's render"
# Bounded: every pull 180 s at most, and no new try after 6 minutes, so this, helm's 8 minutes and the Applications' TIMEOUT
# fit in the job's 30 and leave time to collect the logs.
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

step "the helm and kustomize the sidecar renders with (TOOLS=$tools)"
tools_come_from
if [ "$tools" = argocd ]; then
  step "a chart that writes into the tools directory"
  tools_read_only
fi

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
linked=linked # its link leads to the tools directory
[ "$tools" = argocd ] || linked=""
{
  for a in helm kustomize directory pull package build edit versions $linked; do app "$a" "$(sources "$(case_sources "$a")")"; done
  app chart "$(chart_params "$charts_url")"
  app denied "$(chart_params "$charts_url")"
  app fault "$(chart_params "$charts_url")"
  app unlisted "$(chart_params "$unlisted_url")"
} > "$work/applications.yaml"
kubectl apply -f "$work/applications.yaml" > /dev/null || die "cannot create the Applications"
ok "$(grep -c '^kind: Application$' "$work/applications.yaml") Applications created"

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

# One deadline for every Application below, not one each: a dozen times TIMEOUT would outlast the job and lose the logs.
apps_deadline=$((SECONDS + timeout))
step "cleared renders"
cleared helm helm-config from-a-helm-source
cleared kustomize kz-config from-a-kustomize-source
cleared directory directory-config from-a-directory-source
cleared chart chart-config from-the-chart-parameters
cleared pull pull-config from-a-pulled-chart
cleared package package-config from-the-package-chart
cleared build build-config from-the-build-chart
cleared edit config-edited from-the-edited-kustomization
cleared versions versions-config from-the-versions-chart

step "a refusal, a plugin fault and a render error, each its own code"
refused denied CMP-REFUSED-DENIED 'CMP-(FAULT|DEP|RENDER)-'
condition_has denied 'hold: .*chg-denied' && ok "denied: the refusal links the change (hold:)" || bad "denied: no hold: line naming the change"
refused fault CMP-FAULT-CORE-RESPONSE 'CMP-(REFUSED|DEP|RENDER)-'
refused unlisted CMP-RENDER-REFUSED 'CMP-(REFUSED|DEP|FAULT)-'
if [ -n "$linked" ]; then
  refused linked CMP-RENDER-SOURCES 'CMP-(REFUSED|DEP|FAULT)-'
  condition_has linked 'out-of-bounds symlink: chart/charts' && ok "linked: the refusal names the link" || bad "linked: the refusal does not name the link"
fi
condition_has unlisted 'CLEARANCE_CHART_REPOS' && ok "unlisted: the refusal names CLEARANCE_CHART_REPOS" || bad "unlisted: the refusal does not name the allow list"

step "what reached the core"
reg="$(kubectl -n "$ns_double" exec deploy/cmp-double -- cat /tmp/register.log 2>&1)"
for a in $compared denied fault; do
  echo "$reg" | grep -q "\"app\":\"$a\"" && ok "$a was registered" || bad "$a never reached the core"
done
echo "$reg" | grep -q '"app":"unlisted"' && bad "an Application refused before its render was registered" || ok "unlisted was refused before anything was registered"
echo "$reg" | grep -q '"app":"linked"' && bad "the linked chart was registered" || ok "the linked chart was never registered"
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

# ---- against Argo CD's own render -----------------------------------------------------------------------------------
[ -z "$linked" ] || kubectl -n "$ns_argo" delete application linked > /dev/null || bad "cannot delete the Application linked"
step "the plugin's render against Argo CD's own (TOOLS=$tools)"
compare_renders
if [ -n "$next_argocd" ]; then
  step "before an upgrade to Argo CD $next_argocd: the recipe in docs/install-argocd-plugin/operating.md"
  upgrade_recipe "$next_argocd"
fi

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

# ---- a comparison on the server's side, with the policy in Deny ---------------------------------------------------------
# With server-side diff Argo CD compares by a dry run of a server-side apply, as its own controller. While a change is held no grant lists its
# content, so a policy that refused the dry run would leave the Application Unknown: no sync, no wait Job, and no drift found either.
step "server-side diff in a protected namespace, the policy in Deny"
domain=clearancehq.dev # the example values' product domain, at step 3
agent_chart="${AGENT_CHART:-$root/charts/clearance-argocd-agent}"
as_agent=system:serviceaccount:clearance-system:clearance-argocd-agent
as_argocd="system:serviceaccount:$ns_argo:argocd-application-controller"
pair() { # VERSION: the plugin's sources, the chart with two objects at a version
  sources '[{"repoURL":"'"$gitops_url"'","path":"helm/pair","targetRevision":"main","helm":{"valueFiles":["values-'"$1"'.yaml"]}}]'
}
server_side() { # NAME: an Application at version one that Argo CD applies and compares on the server's side
  app "$1" "$(pair one)" 0 | sed -e 's/^metadata: {/&annotations: {argocd.argoproj.io\/compare-options: ServerSideDiff=true}, /' -e 's/CreateNamespace=true/&, ServerSideApply=true/'
}
policy() { # TEMPLATE...: templates of the agent chart, for this Argo CD, in Deny (with no grant-expiry webhook, which needs cert-manager)
  local t args=()
  for t in "$@"; do args+=(--show-only "templates/$t.yaml"); done
  helm template agent "$agent_chart" -n clearance-system -f "$root/internal/tools/charttest/testdata/admission-example-values.yaml" "${args[@]}" \
    --set "productDomain=$domain,domainMigration.step=3,gate.enforce=true,grantExpiry.acceptResidualRisk=true" \
    --set "argocd.namespace=$ns_argo,argocd.applicationControllerServiceAccount=$ns_argo/argocd-application-controller" \
    --set "waitJob.image=$wait_image,waitJob.url=$base_url,waitJob.previousImage=,waitJob.previousURL=,waitJob.caConfigMap="
}
give_grant() { # APP: what the agent does after a clear: the one active, valid grant lists what the app's newest render registered
  in_register | python3 -c '
import json, sys
app, domain = sys.argv[1:]
r = [x for x in map(json.loads, sys.stdin) if x.get("app") == app][-1]
objects = {"%s/%s/%s" % (o["apiVersion"].rpartition("/")[0], o["kind"], o["name"]): {"rendered": o["digest"], "changed": True} for o in r["objects"]}
assert len(objects) == 2, objects
print(json.dumps({"apiVersion": domain + "/v1", "kind": "ClearanceGrant",
  "metadata": {"name": "conformance", "namespace": "conf-" + app, "labels": {domain + "/active": "true"}},
  "spec": {"subject": {"commit": r["head"], "tree": r["treeDigest"]}, "expiresAt": "2099-01-01T00:00:00Z",
           "clearance": {"id": "chg-held-" + app, "tier": 2}, "objects": objects}}))' "$1" "$domain" > "$work/grant.json" &&
    kubectl apply --as="$as_agent" -f "$work/grant.json" > /dev/null &&
    kubectl -n "conf-$1" patch "clearancegrants.$domain" conformance --as="$as_agent" --subresource=status --type=merge -p '{"status":{"valid":true,"reason":"verified"}}' > /dev/null
}
by_argocd() { # NAME [ARG...]: a ConfigMap that nobody cleared, written as Argo CD's controller
  kubectl -n conf-compare create configmap "$@" --from-literal=a=b --as="$as_argocd" 2>&1
}
compared() { # APP: its state, and what its conditions say
  echo "sync=$(field "$1" '{.status.sync.status}') health=$(field "$1" '{.status.health.status}') operation=$(field "$1" '{.status.operationState.phase}') conditions: $(conditions "$1" | tr '\n' ' ' | cut -c1-600)"
}
still_compares() { # WHEN: after an ordinary refresh the held version still differs, with no error
  refresh compare normal || bad "compare, $1: Argo CD did not do the refresh in 90s"
  sleep 5
  if [ "$(field compare '{.status.sync.status}')" = OutOfSync ] && [[ "$(conditions compare)" != *ComparisonError* ]]; then ok "compare, $1: OutOfSync, with no error in the comparison"; else bad "compare, $1: not compared: $(compared compare)"; fi
}
ask() { # VERSION [manual]: Git asks for a version of compare; manual turns the automated syncs off
  kubectl -n "$ns_argo" get application compare -o json | python3 -c '
import json, sys
a = json.load(sys.stdin)
for p in a["spec"]["source"]["plugin"]["parameters"]:
    if p["name"] == "sources":
        p["string"] = sys.argv[1]
if sys.argv[2:] == ["manual"]:
    a["spec"]["syncPolicy"]["automated"] = None
print(json.dumps({"spec": a["spec"]}))' "$(pair "$1" | sed -n "s/^ *string: '\(.*\)'$/\1/p")" ${2:+"$2"} > "$work/move.json" &&
    kubectl -n "$ns_argo" patch application compare --type=merge --patch-file "$work/move.json" > /dev/null || bad "compare: cannot ask for version $1"
}
move() { # VERSION: Git asks for another version, whose change is held; it must be compared, and its wait Job must come
  local end=$((SECONDS + 150)) job="" was
  was="$(field compare '{.status.operationState.startedAt}')"
  in_double --post-data= http://127.0.0.1:8080/hold/compare > /dev/null || bad "compare: the double does not hold again"
  ask "$1"
  while [ "$SECONDS" -lt "$end" ]; do
    job="$(kubectl -n conf-compare get jobs -o jsonpath='{range .items[?(@.status.active==1)]}{.metadata.name}{end}' 2> /dev/null)"
    [ -n "$job" ] && [ "$(field compare '{.status.operationState.phase}')" = Running ] && [ "$(field compare '{.status.operationState.startedAt}')" != "$was" ] && break
    job=""
    sleep 3
  done
  seen "compare, version $1 held: wait Job ${job:-none}, $(compared compare)"
  [ -n "$job" ] && ok "compare, version $1: held, and its wait Job runs" || { bad "compare, version $1: no wait Job in 150s"; return 1; }
}
greeting() { kubectl -n conf-compare get configmap compare-config -o jsonpath='{.data.greeting}' 2> /dev/null; }
server_side_diff() {
  local i="" out="" end=""
  # As in an install: the version that runs was synced before the namespace was protected, and the label comes after the grant.
  server_side compare > "$work/compare.yaml"
  apps_deadline=$((SECONDS + timeout))
  kubectl apply -f "$work/compare.yaml" > /dev/null || { bad "compare: cannot create the Application"; return; }
  waiting compare
  in_double --post-data= http://127.0.0.1:8080/release/compare > /dev/null || bad "compare: the double did not clear version one"
  cleared compare compare-config one held
  policy crd-product | kubectl apply -f - > /dev/null && kubectl wait --for=condition=Established "crd/clearancegrants.$domain" --timeout=60s > /dev/null || { bad "cannot install the grants' CRD"; return; }
  kubectl create clusterrolebinding conformance-agent --clusterrole=cluster-admin --user="$as_agent" > /dev/null || bad "cannot give the agent's name its rights"
  policy admission > "$work/admission.yaml" && kubectl apply -f "$work/admission.yaml" > /dev/null || { bad "cannot install the admission policy"; return; }
  give_grant compare || { bad "compare: cannot write the grant of version one"; return; }
  kubectl label namespace conf-compare "$domain/protected=true" > /dev/null || bad "cannot protect the namespace"
  for i in $(seq 1 60); do
    out="$(by_argocd "by-argocd-$i")" || { echo "$out" | grep -q "clearance-protected-writes" && break; }
    sleep 1
  done
  echo "$out" | grep -q "clearance-protected-writes.*denied request" && ok "the policy denies a write of Argo CD that no grant lists" || { bad "the policy never denied: $out"; return; }

  if move two; then
    still_compares "version two held"
    by_argocd held-write > /dev/null && bad "compare: Argo CD wrote an object that no grant lists while the change is held" || ok "compare: a write that no grant lists is still denied"
    out="$(by_argocd held-dry --dry-run=server)" && ok "compare: the same as a dry run is let through" || bad "compare: a dry run is refused: $out"
    kubectl -n conf-compare get configmap held-dry > /dev/null 2>&1 && bad "compare: a dry run stored an object" || ok "compare: the dry run stored nothing"
    [ "$(greeting)" = one ] && ok "compare: version one still runs" || bad "compare: greeting=$(greeting) while version two is held"
    give_grant compare || bad "compare: cannot write the grant of version two"
    in_double --post-data= http://127.0.0.1:8080/release/compare > /dev/null || bad "compare: the double did not clear version two"
    until_done compare 120 || bad "compare: the sync had not ended 120s after the clear"
    [ "$(greeting) $(field compare '{.status.operationState.phase}')" = "two Succeeded" ] && ok "compare: version two is applied after the clear" || bad "compare: greeting=$(greeting), $(field compare '{.status.operationState}')"
    refresh compare normal && [ "$(field compare '{.status.sync.status} {.status.health.status}')" = "Synced Healthy" ] && ok "compare: then Synced and Healthy" || bad "compare: not in sync after version two: $(compared compare)"
  fi

  if move three; then
    in_double --post-data= http://127.0.0.1:8080/deny/compare > /dev/null || bad "compare: the double did not deny version three"
    until_done compare 120 || bad "compare: the sync had not ended 120s after the denial"
    [ "$(field compare '{.status.operationState.phase}')" != Succeeded ] && [ "$(greeting)" = two ] && ok "compare: version three is denied and not applied" || bad "compare: greeting=$(greeting), sync $(field compare '{.status.operationState.phase}') after a denial"
    still_compares "version three denied"
    # The denied version differs in both objects, since each names its tree. So for drift Git goes back to version two, with automated
    # syncs off, and one object is changed by hand.
    ask two manual
    end=$((SECONDS + 120)) # a refresh that Argo CD never does ends the loop, so that the job still collects what it saw
    while [ "$SECONDS" -lt "$end" ]; do refresh compare normal || break; [ "$(field compare '{.status.sync.status}')" = Synced ] && break; sleep 3; done
    [ "$(field compare '{.status.sync.status}')" = Synced ] && ok "compare: back at version two, in sync" || bad "compare: not in sync at version two: $(compared compare)"
    kubectl -n conf-compare patch configmap compare-other --type=merge -p '{"data":{"same":"by-hand"}}' > /dev/null || bad "compare: cannot change compare-other"
    sleep 3
    refresh compare normal || bad "compare: Argo CD did not do the refresh in 90s"
    sleep 3
    out="$(field compare '{range .status.resources[?(@.status=="OutOfSync")]}{.kind}/{.name} {end}')"
    [ "$out" = "ConfigMap/compare-other " ] && ok "compare: drift is found, in the changed object alone" || bad "compare: drift: want ConfigMap/compare-other alone, have: ${out:-none}; $(compared compare)"
  fi

  # What the API server does with no active grant: it looks for the grant before it reads the conditions, and a Deny binding then refuses.
  # So these two are what was seen, and no check.
  kubectl -n conf-compare label "clearancegrants.$domain" conformance "$domain/active-" --as="$as_agent" > /dev/null || bad "compare: cannot take the grant's label off"
  sleep 5
  refresh compare normal || true
  sleep 5
  seen "compare, no active grant any more: $(compared compare)"
  kubectl create namespace conf-compare-first > /dev/null && kubectl label namespace conf-compare-first "$domain/protected=true" > /dev/null || bad "cannot make the second protected namespace"
  server_side compare-first | kubectl apply -f - > /dev/null || bad "compare-first: cannot create the Application"
  for i in $(seq 1 20); do [ -n "$(field compare-first '{.status.operationState.phase}{.status.conditions[0].type}')" ] && break; sleep 3; done
  sleep 5
  seen "compare-first, its first sync with no active grant: $(compared compare-first)"
  seen "compare-first, the operation says: $(field compare-first '{.status.operationState.message}' | tr '\n' ' ' | cut -c1-400)"

  kubectl -n "$ns_argo" delete application compare compare-first --timeout=60s > /dev/null 2>&1 || bad "cannot delete the Applications compare and compare-first"
  kubectl delete -f "$work/admission.yaml" > /dev/null || bad "cannot remove the admission policy"
}
server_side_diff

# Last: it empties the manifest cache of every Application. An ordinary refresh then renders again.
step "clearance#801: an empty manifest cache and an ordinary refresh"
kubectl -n "$ns_argo" rollout restart deploy/argocd-redis > /dev/null && kubectl -n "$ns_argo" rollout status deploy/argocd-redis --timeout=120s > /dev/null || bad "cannot restart Argo CD's redis"
gap gap-flush normal

echo "== clearance#801: what was seen, Argo CD ${want_argocd:-$chart_version}"
cat "$found"
[ -z "${GITHUB_STEP_SUMMARY:-}" ] || { echo "### clearance#801, Argo CD ${want_argocd:-$chart_version}"; sed 's/^/- /' "$found"; } >> "$GITHUB_STEP_SUMMARY"
collect

finish
