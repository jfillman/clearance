#!/usr/bin/env bash
# A new application is held from its first version: an Application that is created on the plugin with the parameters `adopt` and
# `sources` renders nothing until the agent has adopted it, and applies nothing until its first change is cleared. On a kind cluster
# that kubectl already points at (.github/workflows/cmp.yaml, job adopt), with a real Argo CD, core, api and agent.
#
# No admission policy is installed for the cases, so only the form itself can hold the objects. Every Application has automated sync with
# self-heal and CreateNamespace. The core protects only listed environments, and none of this cluster's is on its list. The cases:
#
#   control  an ordinary Application, with the agent stopped: its object DOES appear, so the "no object" checks can fail
#   1        the form, with the agent stopped: the waiting code, no object, no change at the core
#   2        the agent runs and the core does not: still the form, and the status says that it waits for the core
#   3        the core runs: it holds the pair before the source is rewritten; the source is the one a normal switch writes; the change
#            is held. A second Application waited until Argo CD stopped asking the plugin (its pause after repeated render errors):
#            the rewritten source renders at once
#   4        the change is cleared: the Application syncs with no command, and its object is the change's
#   5 6 7    the same through an ApplicationSet, through an app-of-apps, and for one that only the gate rule selects
#   8        `adopt` beside app, env and cluster: refused, nothing registered, never rewritten
#   9        neither the annotation nor the rule: it stays, and the status has a line for it
#   10       an opt-out of the one from case 4: its real source is back
#   11       the form is put back over an adopted one: it is adopted again
#   12       `argocd app create`: refused without --validate=false, and with it the Application is there and waits
#
# "No object" is not one read: a watch logs every ConfigMap from before the first Application is created, and a check first makes a
# ConfigMap of its own and waits until the log has it, so a watch that does not run fails the check.
#
# Then, only with ADOPT_RECORDED=1, one leg that RECORDS and does not judge ("seen" lines, about 11 minutes): the policy on and
# denying, and a namespace that has the protected label before its first sync. The wait Job is refused there
# (providers/argocd/crd/test_admission.py) and the sync fails. Does Argo CD start again by itself after the clearance?
# docs/gate/annotation-opt-in.md says what was seen.
#
#   ARGOCD_CHART_VERSION, ARGOCD_VERSION   the argo-cd chart, and the Argo CD image tag it must run
#   IMAGE_TAG        the tag of the local images clearance, clearance-argocd-agent, clearance-cmp and
#                    registry.example.test/clearance-wait (default ci); this script loads them into kind
#   KIND_CLUSTER     the kind cluster's name (default clearance)
#   ARTIFACTS        a directory for the state and every log when a check fails
#   CMP_CHART_CACHE  a directory that keeps the argo-cd chart's tarball between runs
#   ADOPT_RECORDED   1: also run the leg that only records
#   ADOPT_LIMIT      seconds the whole script may take (default 2700): after it every wait ends, so the logs are still collected
#
# Prints PASS/FAIL lines and the time each case took; writes a Markdown summary to $GITHUB_STEP_SUMMARY when set. It removes nothing: the
# cluster and the scratch directory are the caller's to throw away.
# shellcheck disable=SC2329 # until_ok calls most of the small functions by name
set -uo pipefail

# What the product calls things. A FAIL that quotes one of these can mean that the name here is not the product's.
waiting_code=CMP-REFUSED-NOT-ADOPTED                                         # the plugin's error code while it waits for the agent
waiting_text="waiting for the Clearance agent to adopt this Application"     # the plugin's message
mixed_code=CMP-RENDER-PARAMS                                                 # its code for `adopt` beside app, env, cluster or switched
waiting_metric=clearance_agent_unadopted_applications                        # the agent's metric: forms not adopted yet, by reason
core_wait_status="waiting for the core to take its pair"                     # the agent's status while the core has not taken the pair
not_adopted_status="not adopted, so it renders nothing"                      # its status for a form that nothing selects

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
# shellcheck source=tools/node-images.sh
. "$root/tools/node-images.sh"
# shellcheck source=tools/chart-install-test/argocd-cmp-lib.sh
. "$here/argocd-cmp-lib.sh"
: "${ARGOCD_CHART_VERSION:?}" "${ARGOCD_VERSION:?}"
tag=${IMAGE_TAG:-ci}
cluster=${KIND_CLUSTER:-clearance}
artifacts=${ARTIFACTS:-}
limit=${ADOPT_LIMIT:-2700}
wait_image=registry.example.test/clearance-wait:$tag
core_url=http://clearance-core.clearance.svc:8080
base_values=$root/charts/clearance/ci/install-values.yaml
domain=$(sed -n 's/^productDomain: *//p' "$base_values")
: "${domain:?charts/clearance/ci/install-values.yaml names no productDomain}"
repo_url=http://git-host.adopt-git.svc.cluster.local/git/acme/gitops.git
controller=system:serviceaccount:argocd:argocd-application-controller
summary=${GITHUB_STEP_SUMMARY:-/dev/null}
work=$(mktemp -d)
cms=$work/configmaps.log
apps=$work/applications.log
fail=0
pids=()
current=""
since=0
times=""

note() { echo "$*"; echo "- $*" >> "$summary"; }
ok() { note "PASS $*"; }
bad() { note "FAIL $*"; fail=1; }
die() { bad "$*"; exit 1; }
begin() { # TITLE: the next case; says how long the last one took
  if [ -n "$current" ]; then
    echo "     took $((SECONDS - since))s"
    times="$times| $current | $((SECONDS - since)) |"$'\n'
  fi
  current=$1
  since=$SECONDS
  [ -z "$1" ] || echo "== [${SECONDS}s] $1"
}
k() { kubectl --request-timeout=20s "$@"; }
py() { python3 "$here/adopt.py" "$@"; }

collect() { # the cluster's state and every log, for the workflow's artifact
  [ -n "$artifacts" ] || return 0
  mkdir -p "$artifacts"
  k get all,events -A -o wide > "$artifacts/resources.txt" 2>&1
  k -n argocd get applications,applicationsets,appprojects -o yaml > "$artifacts/applications.yaml" 2>&1
  k get clearancegrants."$domain" -A -o yaml > "$artifacts/grants.yaml" 2>&1
  k -n clearance-system get configmap clearance-argocd-agent-state -o yaml > "$artifacts/agent-state.yaml" 2>&1
  ask api GET "/v1/clearances?limit=100" > "$artifacts/changes.json" 2>&1
  local ns p
  for ns in argocd clearance clearance-system adopt-git; do
    k -n "$ns" describe pods > "$artifacts/$ns-pods.txt" 2>&1
    for p in $(k -n "$ns" get pods -o name 2>/dev/null); do
      k -n "$ns" logs "$p" --all-containers --prefix > "$artifacts/$ns.${p#pod/}.log" 2>&1
      k -n "$ns" logs "$p" --all-containers --prefix --previous > "$artifacts/$ns.${p#pod/}.previous.log" 2>/dev/null
    done
  done
  cp "$cms" "$apps" "$work/argocd-values.yaml" "$artifacts/" 2>/dev/null
}
finish() {
  local rc=$? p
  trap - EXIT
  begin ""
  [ "$rc" = 0 ] || fail=1
  printf '\n| Case (Argo CD %s) | Seconds |\n| --- | --- |\n%s| all | %s |\n\n' "$ARGOCD_VERSION" "$times" "$SECONDS" | tee -a "$summary"
  [ "$fail" = 0 ] || collect
  # Only what this script started, by the PIDs it wrote down.
  for p in ${pids[@]+"${pids[@]}"} $(cat "$work"/pf-*.pid 2>/dev/null); do kill "$p" 2>/dev/null; done
  if [ "$fail" = 0 ]; then echo "adopt: PASS"; else echo "adopt: FAIL"; fi
  exit "$fail"
}
trap finish EXIT

# until_ok SECONDS COMMAND...: runs it every 3 seconds until it succeeds; 1 when the time is over.
until_ok() {
  local end=$((SECONDS + $1))
  shift
  while ! "$@" >/dev/null 2>&1; do
    [ "$SECONDS" -lt "$limit" ] || die "the script's own limit of ${limit}s is over (ADOPT_LIMIT)"
    [ "$SECONDS" -lt "$end" ] || return 1
    sleep 3
  done
}

# ---- the core and the api ------------------------------------------------------------------------------------------------
forward() { # core|api: a new port-forward (one ends when its pod does)
  local port=18080
  [ "$1" = core ] || port=18081
  if [ -s "$work/pf-$1.pid" ]; then kill "$(cat "$work/pf-$1.pid")" 2>/dev/null; fi
  kubectl -n clearance port-forward "svc/clearance-$1" "$port:8080" >/dev/null 2>&1 &
  echo $! > "$work/pf-$1.pid"
  sleep 2
}
ask() { # core|api METHOD PATH [curl's arguments]: prints the answer; fails on anything but a 2xx
  local port=18080 which=$1 method=$2 path=$3 rc=1
  shift 3
  [ "$which" = core ] || port=18081
  for _ in 1 2 3; do
    curl -sS --fail-with-body -m 15 -X "$method" -H "Authorization: Bearer $(cat "$work/token")" "$@" "http://127.0.0.1:$port$path"
    rc=$?
    # 22: the server answered, with an error. Anything else is the way to it.
    if [ "$rc" = 0 ] || [ "$rc" = 22 ]; then return "$rc"; fi
    forward "$which"
  done
  return "$rc"
}
changes() { # APP: how many changes the core has for it; fails when the api does not answer
  ask api GET "/v1/clearances?app=$1" > "$work/changes.json" || return 1
  python3 -c 'import json, sys; print(len(json.load(open(sys.argv[1]))["items"]))' "$work/changes.json"
}
no_changes() { # APP CASE
  local n
  n=$(changes "$1") || n="no answer from the api"
  if [ "$n" = 0 ]; then ok "case $2: the core has no change of $1"; else bad "case $2: the core's changes of $1: $n, want 0"; fi
}
change_in() { # APP STATE: the id of its change in that state
  ask api GET "/v1/clearances?app=$1&state=$2" > "$work/state.json" || return 1
  python3 -c 'import json, sys; i = json.load(open(sys.argv[1]))["items"]; print(i[0]["id"]) if i else sys.exit(1)' "$work/state.json"
}
clear_change() { ask core POST "/v1/clearances/$1/clear" -H "X-Clearance-On-Behalf-Of: user:alice"; }
pair_held() { # APP: the core protects the pair; since when goes to $work/held-at
  ask core GET /v1/protection > "$work/protection.json" && py held-since "$1" prod < "$work/protection.json" > "$work/held-at"
}

# ---- the Applications -----------------------------------------------------------------------------------------------------
sources_json() { printf '[{"repoURL":"%s","targetRevision":"main","path":"%s"}]' "$repo_url" "$1"; }
form() { # PATH [EXTRA_PARAMETERS]: the source of an Application that waits to be adopted, as YAML on one line
  printf '{repoURL: "%s", targetRevision: main, path: %s, plugin: {name: clearance, parameters: [{name: adopt, string: "true"}, {name: sources, string: '"'%s'"'}%s]}}' \
    "$repo_url" "$1" "$(sources_json "$1")" "${2:-}"
}
plain() { printf '{repoURL: "%s", targetRevision: main, path: %s}' "$repo_url" "$1"; }
auto='{automated: {selfHeal: true}, syncOptions: [CreateNamespace=true]}'
none='{}'
protect="{$domain/protect: \"true\"}"
application() { # NAME PROJECT SOURCE [ANNOTATIONS] [SYNC_POLICY]: its namespace is adopt-NAME
  cat <<Y
---
apiVersion: argoproj.io/v1alpha1
kind: Application
metadata: {name: $1, namespace: argocd, annotations: ${4:-$none}}
spec:
  project: $2
  destination: {server: https://kubernetes.default.svc, namespace: adopt-$1}
  syncPolicy: ${5:-$auto}
  source: $3
Y
}
apply() { k apply -f - >/dev/null; }
refresh() { k -n argocd annotate application "$1" argocd.argoproj.io/refresh=normal --overwrite >/dev/null; }
condition() { k -n argocd get application "$1" -o jsonpath='{range .status.conditions[?(@.type=="ComparisonError")]}{.message}{"\n"}{end}'; }
condition_has() { # APP TEXT: asks Argo CD to compare again until the error is there (it hides a new one for some time otherwise)
  condition "$1" | grep -F -- "$2" && return 0
  refresh "$1"
  return 1
}
status_of() { # APP: the agent's status line for it
  k -n clearance-system get configmap clearance-argocd-agent-state -o jsonpath='{.data.optin\.json}' |
    python3 -c 'import json, sys; s = json.loads(sys.stdin.read() or "{}").get("argocd/" + sys.argv[1]); print(s) if s else sys.exit(1)' "$1"
}
status_has() { status_of "$1" | grep -F -- "$2"; }
metric() { # the sum of the waiting metric over its reasons; fails when the agent does not answer or has no such metric
  local pod
  pod=$(k -n clearance-system get pod --field-selector=status.phase=Running -o name | head -n 1)
  [ -n "$pod" ] || return 1
  k get --raw "/api/v1/namespaces/clearance-system/${pod/pod/pods}:9103/proxy/metrics" > "$work/metrics" || return 1
  grep -q "$waiting_metric" "$work/metrics" || return 1
  awk -v m="$waiting_metric" '$1 == m || index($1, m "{") == 1 { n += $NF } END { print n + 0 }' "$work/metrics"
}
metric_above_zero() { [ "$(metric)" -gt 0 ]; }
metric_zero() { [ "$(metric)" = 0 ]; }
synced() { [ "$(k -n argocd get application "$1" -o jsonpath='{.status.sync.status} {.status.health.status}')" = "Synced Healthy" ]; }
has_object() { k -n "adopt-$1" get configmap "$2-config"; }
object_uid() { k -n "adopt-$1" get configmap "$1-config" -o jsonpath='{.metadata.uid}'; }
wait_job() { k -n "adopt-$1" get jobs -l app.kubernetes.io/managed-by=clearance-cmp -o name | grep .; }
no_namespace() { k get namespace "adopt-$1" --ignore-not-found -o name > "$work/ns" && [ ! -s "$work/ns" ]; }
no_pod() { k -n "$1" get pods -o name > "$work/pods" && ! grep -F "$2" "$work/pods"; } # NAMESPACE NAME
written() { py params "$apps" "$1" | wc -l | tr -d ' '; } # APP: how many different sources it had, one after the other

# barrier: the ConfigMap watch runs, and its log has everything that happened before now.
canary=0
logged() { grep -F " adopt-canary/canary-$1" "$cms"; }
barrier() {
  canary=$((canary + 1))
  k -n adopt-canary create configmap "canary-$canary" >/dev/null || return 1
  until_ok 60 logged "$canary"
}
no_object() { # APP CASE: no ConfigMap was in its namespace at any time until now
  local out
  if ! barrier; then bad "case $2: the watch of the ConfigMaps does not run, so nothing is known about $1"; return; fi
  if out=$(py seen "$cms" "adopt-$1"); then
    ok "case $2: no object of $1 was in the cluster at any time"
  else
    echo "$out"
    bad "case $2: an object of $1 was in the cluster before its change was cleared, or the watch missed a time (GAP), or the log could not be read"
  fi
}
expect_adopted_and_held() { # APP CASE SECONDS
  if until_ok "$3" py rewritten "$apps" "$1"; then ok "case $2: the agent adopted $1"; else
    bad "case $2: $1 was not adopted in ${3}s (status: $(status_of "$1"))"
    return 1
  fi
  if until_ok 180 change_in "$1" holding; then ok "case $2: the change of $1 is held"; else
    bad "case $2: no held change of $1 at the core ($(condition "$1" | cut -c1-300))"
    return 1
  fi
  if until_ok 120 wait_job "$1"; then ok "case $2: Argo CD started the sync of $1 by itself, and its wait Job is there"; else
    bad "case $2: the namespace of $1 has no wait Job"
    return 1
  fi
}
expect_synced_after_clear() { # APP CASE
  local id out
  no_object "$1" "$2"
  id=$(change_in "$1" holding) || { bad "case $2: $1 has no held change to clear"; return 1; }
  if ! out=$(clear_change "$id" 2>&1); then
    echo "$out"
    bad "case $2: the change of $1 could not be cleared"
    return 1
  fi
  if until_ok 180 has_object "$1" "$1" && until_ok 120 synced "$1"; then
    ok "case $2: $1 synced after the clearance, with no command"
  else
    bad "case $2: $1 did not sync after the clearance"
    return 1
  fi
  # The running sync applies the render it was held with, so the object has the change's digest (rendered) and not always its id.
  ask api GET "/v1/clearances/$id" > "$work/change.json"
  k -n "adopt-$1" get configmaps -o json > "$work/live.json"
  if out=$(py digests "$work/change.json" "$work/live.json" 2>&1); then ok "case $2: the object of $1 is the one of its change"; else
    echo "$out"
    bad "case $2: the object of $1 is not the one of its change"
  fi
}

# ---- the setup --------------------------------------------------------------------------------------------------------------
echo "### A new application is held from its first version (Argo CD $ARGOCD_VERSION)" >> "$summary"
begin "setup"
mkdir -p "$work/git/repos/acme" "$work/src/parent"
for a in control first slow child-set child-apps by-rule mixed lonely labelled; do # each app's one object
  mkdir -p "$work/src/apps/$a"
  printf 'apiVersion: v1\nkind: ConfigMap\nmetadata: {name: %s-config}\ndata: {greeting: hello}\n' "$a" > "$work/src/apps/$a/configmap.yaml"
done
application child-apps adopt "$(form apps/child-apps)" "$protect" > "$work/src/parent/child-apps.yaml"
mkrepo "$work/src" "$work/git/repos/acme/gitops.git" || die "cannot build the git repository"
kind load docker-image "clearance:$tag" "clearance-argocd-agent:$tag" "clearance-cmp:$tag" "$wait_image" --name "$cluster" >/dev/null ||
  die "kind load failed"
git_host adopt-git "$cluster" || die "the git host did not become ready"

k create namespace clearance >/dev/null || die "cannot create a namespace"
k create namespace clearance-test >/dev/null
k -n clearance-test create serviceaccount tester >/dev/null
k create namespace adopt-canary >/dev/null
pw=$(head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n')
k -n clearance create secret generic clearance-db-password --from-literal=password="$pw" >/dev/null
k -n clearance create secret generic clearance-db \
  --from-literal=uri="postgres://clearance:${pw}@postgres.clearance.svc:5432/clearance?sslmode=disable" >/dev/null
unset pw
# The key that signs the token of each cleared change: a throwaway one, never written to a file here.
openssl ecparam -name prime256v1 -genkey -noout 2>/dev/null |
  k -n clearance create secret generic clearance-signing-key --from-file=signing-key.pem=/dev/stdin >/dev/null || die "no signing key"
export NODE_PULL_DEADLINE=$((SECONDS + 180))
node_manifest "$here/postgres.yaml" > "$work/postgres.yaml" || die "no image for postgres"
k -n clearance apply -f "$work/postgres.yaml" >/dev/null
kubectl -n clearance rollout status deploy/postgres --timeout=180s || die "postgres did not become ready"
helm install clearance "$root/charts/clearance" -n clearance -f "$base_values" -f "$here/adopt-core-values.yaml" \
  --set token.signingKey.existingSecret=clearance-signing-key \
  --set image.repository=clearance --set image.tag="$tag" --set image.pullPolicy=Never \
  --set api.enabled=true --wait --timeout 5m >/dev/null || die "the core was not installed"

# No chart is fetched; the plugin wants an allow list, so it names the one repository there is.
argocd_values "clearance-cmp:$tag" "$core_url" "$repo_url" "$wait_image" "$work/argocd-values.yaml" || die "cannot fill in the example values"
NODE_PULL_DEADLINE=$((SECONDS + 360))
argocd_install "$ARGOCD_CHART_VERSION" "$ARGOCD_VERSION" "$work/argocd-values.yaml" "${CMP_CHART_CACHE:-$work/charts}" "clearance-cmp:$tag" ||
  die "Argo CD $ARGOCD_VERSION was not installed"
for p in adopt ruled; do
  apply <<Y || die "cannot create the project $p"
apiVersion: argoproj.io/v1alpha1
kind: AppProject
metadata: {name: $p, namespace: argocd}
spec:
  sourceRepos: ["*"]
  destinations: [{server: "*", namespace: "*"}]
  clusterResourceWhitelist: [{group: "*", kind: "*"}]
Y
done
agent() { # HELM_VERB [HELM_ARGUMENTS]
  local verb=$1
  shift
  helm "$verb" clearance-argocd-agent "$root/charts/clearance-argocd-agent" -n clearance-system -f "$here/adopt-agent-values.yaml" \
    --set productDomain="$domain" --set image.tag="$tag" --set waitJob.image="$wait_image" --wait --timeout 3m "$@" >/dev/null
}
agent install --create-namespace || die "the agent was not installed"
k -n clearance-system scale deploy/clearance-argocd-agent --replicas=0 >/dev/null
until_ok 90 no_pod clearance-system clearance-argocd-agent || die "the agent did not stop"
(umask 077 && k -n clearance-test create token tester --audience clearance --duration 2h > "$work/token") || die "no token"
ask core GET /v1/protection >/dev/null || die "the core does not answer this test"
changes first >/dev/null || die "the api does not answer this test"

py watch configmaps > "$cms" 2>"$work/watch.err" &
pids+=($!)
py watch applications > "$apps" 2>>"$work/watch.err" &
pids+=($!)
barrier || die "the watch of the ConfigMaps does not run"

# ---- the agent does not run ----------------------------------------------------------------------------------------------------
begin "control: an ordinary Application"
application control adopt "$(plain apps/control)" | apply || die "cannot create the control"
control_in_log() { # `seen` fails when it finds something: here that is the right answer
  py seen "$cms" adopt-control > "$work/control-seen"
  grep -F adopt-control/control-config "$work/control-seen"
}
if until_ok 180 has_object control control && barrier && control_in_log >/dev/null; then
  ok "control: the object of an ordinary Application appears, and the watch has it"
else
  bad "control: the object of an ordinary Application was not seen, so the \"no object\" checks below prove nothing"
fi

begin "case 1: the agent does not run"
{ application first adopt "$(form apps/first)" "$protect" && application slow adopt "$(form apps/slow)" "$protect"; } | apply ||
  die "case 1: cannot create the form"
if until_ok 180 condition_has first "$waiting_code"; then ok "case 1: the ComparisonError has $waiting_code"; else
  bad "case 1: no $waiting_code (waiting_code) in the ComparisonError: $(condition first | cut -c1-400)"
fi
if condition first | grep -F -- "$waiting_text" >/dev/null; then ok "case 1: it says what it waits for"; else
  bad "case 1: \"$waiting_text\" (waiting_text) is not in the ComparisonError"
fi
if no_namespace first; then ok "case 1: not even the namespace exists"; else bad "case 1: the namespace adopt-first exists, or could not be read"; fi
no_object first 1
no_changes first 1
# After three failures in a row Argo CD answers from its cache for 60 minutes (ARGOCD_PAUSE_GEN_AFTER_FAILED_ATTEMPTS and
# ARGOCD_PAUSE_GEN_MINUTES, read in 3.4 and 3.5), and says so in the error.
if until_ok 240 condition_has slow "Manifest generation error (cached)"; then
  ok "case 1: Argo CD has paused the renders of slow"
else
  bad "case 1: Argo CD did not pause the renders of slow: $(condition slow | cut -c1-300)"
fi

# ---- the agent runs, the core does not -----------------------------------------------------------------------------------------
begin "case 2: the core does not run"
k -n clearance scale deploy/clearance-core --replicas=0 >/dev/null
until_ok 90 no_pod clearance clearance-core || die "the core did not stop"
k -n clearance-system scale deploy/clearance-argocd-agent --replicas=1 >/dev/null
if until_ok 180 status_has first "$core_wait_status"; then ok "case 2: the status: $(status_of first)"; else
  bad "case 2: the status does not say \"$core_wait_status\" (core_wait_status): $(status_of first)"
fi
if until_ok 60 metric_above_zero; then ok "case 2: $waiting_metric is $(metric)"; else
  bad "case 2: the agent's metric $waiting_metric (waiting_metric) is not above 0: $(metric)"
fi
sleep 45 # more passes of the agent (every 10s)
if [ "$(py params "$apps" first)" = adopt,sources ]; then ok "case 2: the source was not touched"; else
  bad "case 2: the source was changed while the core did not run: $(py params "$apps" first | tr '\n' ' ')"
fi
no_object first 2

# ---- the core runs ------------------------------------------------------------------------------------------------------------
begin "case 3: the core runs"
k -n clearance scale deploy/clearance-core --replicas=1 >/dev/null
kubectl -n clearance rollout status deploy/clearance-core --timeout=120s >/dev/null || die "the core did not come back"
forward core
if until_ok 180 pair_held first; then
  held_at=$(cat "$work/held-at")
  expect_adopted_and_held first 3 180
  if written_at=$(py rewritten "$apps" first); then
    # Both clocks are this machine's: the kind node is a container. The API server gives whole seconds, so one second for the rounding.
    ahead=$(awk -v h="$held_at" -v w="$written_at" 'BEGIN { printf "%.1f", w - h }')
    if awk -v d="$ahead" 'BEGIN { exit !(d >= -1) }'; then
      ok "case 3: the core held the pair before the source was rewritten (${ahead}s)"
    else
      bad "case 3: the source was rewritten before the core held the pair (${ahead}s)"
    fi
  fi
else
  bad "case 3: the core never held the pair of first"
fi
no_object first 3
# The same source, switched the normal way. Without automated sync: it is only compared.
application switched adopt "$(plain apps/first)" "$protect" "$none" | apply
if until_ok 180 py rewritten "$apps" switched; then
  k -n argocd get application first -o json > "$work/first.json"
  k -n argocd get application switched -o json > "$work/switched.json"
  if out=$(py same-source "first:$work/first.json" "switched:$work/switched.json" 2>&1); then
    ok "case 3: the source and its mark are what a normal switch writes"
  else
    echo "$out"
    bad "case 3: the source is not what a normal switch writes"
  fi
else
  bad "case 3: an ordinary annotated Application was not switched, so there is nothing to compare with"
fi
if expect_adopted_and_held slow 3 120; then
  written_at=$(py rewritten "$apps" slow)
  ok "case 3: slow rendered although Argo CD had paused it (at most $(($(date +%s) - ${written_at%.*}))s after the rewrite)"
fi
no_object slow 3
if until_ok 90 metric_zero; then ok "case 3: $waiting_metric is back to 0"; else
  bad "case 3: $waiting_metric (waiting_metric) is not back to 0: $(metric)"
fi

begin "case 4: the change is cleared"
expect_synced_after_clear first 4

# ---- the parents and the rule ----------------------------------------------------------------------------------------------------
begin "cases 5, 6 and 7: an ApplicationSet, an app-of-apps, the gate rule"
apply <<Y || bad "case 5: cannot create the ApplicationSet"
apiVersion: argoproj.io/v1alpha1
kind: ApplicationSet
metadata: {name: set, namespace: argocd}
spec:
  generators: [{list: {elements: [{name: child-set}]}}]
  ignoreApplicationDifferences:
    - jsonPointers: [/spec/source, /spec/sources]
  preservedFields: {annotations: [$domain/switched]}
  template:
    metadata: {name: '{{name}}', annotations: $protect}
    spec:
      project: adopt
      destination: {server: https://kubernetes.default.svc, namespace: 'adopt-{{name}}'}
      syncPolicy: $auto
      source: $(form apps/child-set)
Y
apply <<Y || bad "case 6: cannot create the parent"
apiVersion: argoproj.io/v1alpha1
kind: Application
metadata: {name: parent, namespace: argocd}
spec:
  project: adopt
  destination: {server: https://kubernetes.default.svc, namespace: argocd}
  syncPolicy: {automated: {selfHeal: true}, syncOptions: [RespectIgnoreDifferences=true]}
  ignoreDifferences:
    - {group: argoproj.io, kind: Application, jsonPointers: [/spec/source, /spec/sources]}
  source: $(plain parent)
Y
application by-rule ruled "$(form apps/by-rule)" | apply || bad "case 7: cannot create the form"
for c in "child-set 5" "child-apps 6" "by-rule 7"; do
  read -r a n <<<"$c"
  if expect_adopted_and_held "$a" "$n" 240; then expect_synced_after_clear "$a" "$n"; fi
done
for c in "child-set 5" "child-apps 6"; do # the parent did not put the form back, and the agent did not write twice
  read -r a n <<<"$c"
  if [ "$(written "$a")" = 2 ]; then ok "case $n: the source of $a was written once"; else
    bad "case $n: the source of $a was not written exactly once: $(py params "$apps" "$a" | tr '\n' ' ')"
  fi
done

# ---- what is not adopted ----------------------------------------------------------------------------------------------------------
begin "cases 8 and 9: what is not adopted"
{
  application mixed adopt "$(form apps/mixed ', {name: app, string: mixed}, {name: env, string: prod}, {name: cluster, string: adopt-kind}')" "$protect" &&
    application lonely adopt "$(form apps/lonely)"
} | apply || bad "cases 8 and 9: cannot create the Applications"
if until_ok 180 condition_has mixed "$mixed_code"; then ok "case 8: refused with $mixed_code"; else
  bad "case 8: no $mixed_code (mixed_code) in the ComparisonError: $(condition mixed | cut -c1-400)"
fi
if until_ok 180 condition_has lonely "$waiting_code"; then ok "case 9: it waits, with $waiting_code"; else
  bad "case 9: no $waiting_code (waiting_code) in the ComparisonError: $(condition lonely | cut -c1-400)"
fi
if until_ok 60 status_of mixed; then ok "case 8: the status: $(status_of mixed)"; else bad "case 8: the agent's status has no line for mixed"; fi
if until_ok 60 status_has lonely "$not_adopted_status"; then ok "case 9: the status: $(status_of lonely)"; else
  bad "case 9: the status does not say \"$not_adopted_status\" (not_adopted_status): $(status_of lonely)"
fi
sleep 30 # more passes of the agent
for c in "mixed 8" "lonely 9"; do
  read -r a n <<<"$c"
  if [ "$(written "$a")" = 1 ] && ! py rewritten "$apps" "$a" >/dev/null; then ok "case $n: $a was never rewritten"; else
    bad "case $n: the source of $a: $(py params "$apps" "$a" | tr '\n' ' ')"
  fi
  no_changes "$a" "$n"
  no_object "$a" "$n"
done

# ---- after the adoption -------------------------------------------------------------------------------------------------------------
begin "case 10: an opt-out"
real_source_back() {
  [ "$(k -n argocd get application first -o jsonpath='{.spec.source.repoURL} {.spec.source.targetRevision} {.spec.source.path}[{.spec.source.plugin}]')" = \
    "$repo_url main apps/first[]" ]
}
uid=$(object_uid first)
k -n argocd annotate application first "$domain/protect-" >/dev/null
# The agent waits a minute before it reports a pair as removed.
if until_ok 300 real_source_back; then ok "case 10: the real source of first is back"; else
  bad "case 10: first is still on the plugin (status: $(status_of first))"
fi
if until_ok 120 synced first && [ -n "$uid" ] && [ "$(object_uid first)" = "$uid" ]; then ok "case 10: its object stayed"; else
  bad "case 10: first is not Synced and Healthy, or its object was replaced"
fi

begin "case 11: the form is put back over an adopted one"
# What a parent does that lost its ignore entry for one sync, done by hand here. The agent's annotation stays, as it does then.
readopted() { [ "$(written child-apps)" = 4 ] && py params "$apps" child-apps | tail -n 1 | grep switched; }
uid=$(object_uid child-apps)
patch=$(python3 -c 'import json, sys, yaml; print(json.dumps({"spec": {"source": yaml.safe_load(sys.argv[1])}}))' "$(form apps/child-apps)")
k -n argocd patch application child-apps --type=merge -p "$patch" >/dev/null || bad "case 11: cannot put the form back"
if until_ok 240 readopted; then ok "case 11: child-apps was adopted again"; else
  bad "case 11: child-apps was not adopted again: $(py params "$apps" child-apps | tr '\n' ' ') (status: $(status_of child-apps))"
fi
if until_ok 180 synced child-apps && [ -n "$uid" ] && [ "$(object_uid child-apps)" = "$uid" ]; then ok "case 11: its object stayed"; else
  bad "case 11: child-apps is not Synced and Healthy, or its object was replaced: $(condition child-apps | cut -c1-300)"
fi

begin "case 12: argocd app create"
# shellcheck disable=SC2016 # $p is the pod's
argocd_cli() { # COMMAND: runs it in the API server's pod, logged in; its stdin is the command's
  { k -n argocd get secret argocd-initial-admin-secret -o jsonpath='{.data.password}' | base64 -d && echo && cat; } |
    kubectl -n argocd exec -i deploy/argocd-server -- sh -c 'read -r p; export HOME=/tmp
      argocd login localhost:8080 --insecure --username admin --password "$p" >/dev/null || { echo "no login"; exit 1; }
      '"$1" 2>&1
}
create() { application cli adopt "$(form apps/lonely)" | argocd_cli "argocd app create -f - $1"; }
no_application() { k -n argocd get application "$1" --ignore-not-found -o name > "$work/app" && [ ! -s "$work/app" ]; }
if out=$(create ""); then bad "case 12: argocd app create took the form without --validate=false"
elif ! grep -F -- "$waiting_code" <<<"$out" >/dev/null; then bad "case 12: argocd app create failed, but not with $waiting_code: $(cut -c1-400 <<<"$out")"
elif no_application cli; then ok "case 12: argocd app create is refused with $waiting_code, and there is no Application"
else bad "case 12: argocd app create failed, but the Application is there, or could not be read"; fi
if ! out=$(create --validate=false); then bad "case 12: argocd app create --validate=false failed: $(cut -c1-400 <<<"$out")"
elif until_ok 180 condition_has cli "$waiting_code"; then ok "case 12: with --validate=false it is created, and waits with $waiting_code"
else bad "case 12: no $waiting_code (waiting_code) in the ComparisonError of cli: $(condition cli | cut -c1-400)"; fi
no_object cli 12

# ---- recorded, not judged --------------------------------------------------------------------------------------------------------------
[ "${ADOPT_RECORDED:-}" = 1 ] || exit 0
begin "recorded: a namespace labelled before its first sync, with the policy denying"
leg=$SECONDS
seen() { note "seen [$((SECONDS - leg))s] $*"; }
op_start() { k -n argocd get application labelled -o jsonpath='{.status.operationState.startedAt}'; }
op_state() {
  k -n argocd get application labelled -o jsonpath='{.status.operationState.startedAt} {.status.operationState.phase} retries={.status.operationState.retryCount} {.status.operationState.message}' |
    tr '\n' ' ' | cut -c1-400
}
refused_there() { # the policy is in force: the controller's write into the labelled namespace is refused
  ! k -n adopt-labelled create configmap probe --dry-run=server --as="$controller" >/dev/null 2>"$work/probe" &&
    grep -F "clearance-protected-writes" "$work/probe"
}
grant_there() { k -n adopt-labelled get clearancegrants."$domain" -l "$domain/active=true" -o name | grep .; }
watch_op() { # SECONDS end|object: notes every change of the sync's state, until the sync has failed or the object is there
  local end=$((SECONDS + $1)) last="" now
  while [ "$SECONDS" -lt "$end" ] && [ "$SECONDS" -lt "$limit" ]; do
    now=$(op_state)
    [ "$now" = "$last" ] || seen "the sync: ${now:-none}"
    last=$now
    case "$2 $now" in
      "end "*" Failed "* | "end "*" Error "*) return 0 ;;
      "object "*) if has_object labelled labelled >/dev/null 2>&1; then seen "the object is there"; return 0; fi ;;
    esac
    sleep 3
  done
  return 1
}
labelled_first() { # what the leg needs before there is anything to record
  agent upgrade --set admission.enabled=true --set gate.enforce=true --set grantExpiry.acceptResidualRisk=true || return 1
  k create namespace adopt-labelled >/dev/null && k label namespace adopt-labelled "$domain/protected=true" >/dev/null || return 1
  until_ok 120 refused_there || return 1
  application labelled adopt "$(form apps/labelled)" "$protect" | apply || return 1
  until_ok 240 change_in labelled holding
}
if labelled_first; then
  seen "adopted, and its change is held"
  if watch_op 420 end; then seen "the first sync ended without a clearance"; else seen "the first sync did not end in 420s without a clearance"; fi
  before=$(op_start)
  if clear_change "$(change_in labelled holding)" >/dev/null; then
    seen "the change is cleared"
    if until_ok 120 grant_there; then seen "the namespace has its active grant"; else seen "no active grant 120s after the clearance"; fi
    if watch_op 240 object; then
      if [ "$(op_start)" = "$before" ]; then seen "RESULT: the same sync went on by itself"; else seen "RESULT: Argo CD started a new sync by itself"; fi
    else
      if [ "$(op_start)" = "$before" ]; then seen "Argo CD started no new sync in 240s"; else seen "Argo CD started a new sync, which did not apply the object in 240s"; fi
      refresh labelled
      if watch_op 90 object; then seen "RESULT: it needed a refresh"; else
        k -n argocd patch application labelled --type=merge -p '{"operation": {"initiatedBy": {"username": "adopt-test"}, "sync": {}}}' >/dev/null
        if watch_op 150 object; then seen "RESULT: a refresh was not enough, it needed a sync by hand"; else seen "RESULT: not even a sync by hand applied it"; fi
      fi
    fi
  else
    bad "the recorded leg: the change could not be cleared"
  fi
else
  bad "the recorded leg was not set up: the policy does not refuse, or no change is held (status: $(status_of labelled); $(cat "$work/probe" 2>/dev/null))"
fi
exit 0
