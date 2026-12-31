#!/usr/bin/env bash
# The held-sync test, on a kind cluster that kubectl already points at (.github/workflows/chart.yaml, job held-sync): a real
# Argo CD with the plugin, a real core and a real agent, the admission policy in Deny, and a person who approves. It is about the
# syncs that run no hooks (docs/gate/second-wait-job.md). tools/cmp-conformance.sh has more of their cases, for each Argo CD
# version, with a double in place of the core and with no policy.
#
# Each application's gitops revision is first answered with a pull request's cleared change (same tree), as after an ordinary merge.
# Then its chart's branch moves: the same revision renders another tree, whose change is held. Self-heal syncs that without hooks.
#
#   1. with CLEARANCE_WAIT_SYNC_JOB=off the policy refuses the sync. `early` is approved while Argo CD still retries: a retry goes
#      through. `late` is approved after the last retry: Argo CD does nothing more until somebody syncs by hand;
#   2. with the second wait Job (the default) the same sync of `moved` waits, and is never refused: a person approves, the agent
#      grants, the version is applied;
#   3. `early` gets a new gitops revision: a full sync, held by the hook and let through by the second Job, in Deny. Then another one, which
#      replaces the finished Job and changes the ConfigMap;
#   4. `moved` for the ten minutes after its approval: the first render after it adds the approval's stamp in one sync, without a new
#      wait. The render has the second Job until the ten minutes are over and not after, and neither starts a sync;
#   5. `moved` once more at the same revision, whose own change is decided now: the core refuses the registration, nothing is applied;
#   6. a new plugin image that renders `image` differently: that waits too;
#   7. the agent reported neither the wait Jobs nor their ConfigMap as an exception, and `moved` can be deleted with both.
#
# Needs docker, kind, kubectl, helm, go, openssl, python3. Images in the local docker daemon: CORE_IMAGE, AGENT_IMAGE, CMP_IMAGE and
# WAIT_IMAGE (name:tag, each loaded into kind and never pulled). ARGOCD_VERSION and ARGOCD_CHART_VERSION are the Argo CD.
# KIND_CLUSTER (default clearance), ARTIFACTS (a directory for the state and the logs), CMP_CHART_CACHE (keeps the argo-cd chart).
set -uo pipefail

: "${CORE_IMAGE:?}" "${AGENT_IMAGE:?}" "${CMP_IMAGE:?}" "${WAIT_IMAGE:?}" "${ARGOCD_VERSION:?}" "${ARGOCD_CHART_VERSION:?}"
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
# shellcheck source=tools/node-images.sh
. "$root/tools/node-images.sh"
cluster=${KIND_CLUSTER:-clearance}
artifacts=${ARTIFACTS:-}
domain=clearancehq.dev
apps="early late moved image"
person=alice@example.test
idp_host=idp.held-sync.test
git_url=http://git.held-sync.svc.cluster.local/git
core_url=http://clearance-core.clearance.svc:8080
work=$(mktemp -d)
summary=${GITHUB_STEP_SUMMARY:-/dev/null}
fail=0
forward=""

ok() { echo "ok   $*"; }
bad() { echo "FAIL $*"; echo "- FAIL $*" >> "$summary"; fail=1; }
die() { bad "$*"; exit 1; }
step() { echo "== [${SECONDS}s] $*"; }
seen() { echo "seen $*"; echo "- $*" >> "$summary"; }

collect() {
  [ -n "$artifacts" ] || return 0
  mkdir -p "$artifacts"
  kubectl get all,applications,events -A -o wide > "$artifacts/resources.txt" 2>&1
  kubectl -n argocd get applications -o yaml > "$artifacts/applications.yaml" 2>&1
  kubectl get "clearancegrants.$domain" -A -o yaml > "$artifacts/grants.yaml" 2>&1
  kubectl get validatingadmissionpolicies,validatingadmissionpolicybindings -o yaml > "$artifacts/policy.yaml" 2>&1
  local a d
  for a in $apps; do kubectl -n "held-$a" get jobs,configmaps -o yaml > "$artifacts/held-$a.yaml" 2>&1; done
  for d in clearance/deploy/clearance-core clearance/deploy/clearance-api clearance-system/deploy/clearance-argocd-agent \
    argocd/deploy/argocd-repo-server argocd/statefulset/argocd-application-controller; do
    kubectl -n "${d%%/*}" logs "${d#*/}" --all-containers --tail=-1 > "$artifacts/${d##*/}.log" 2>&1
  done
}
# shellcheck disable=SC2317,SC2329 # the trap calls it
finish() {
  local rc=$?
  [ "$rc" = 0 ] || fail=1
  collect
  if [ -n "$forward" ]; then kill "$forward" 2> /dev/null; fi
  rm -rf "$work"
  if [ "$fail" = 0 ]; then echo "held-sync: PASS, ${SECONDS}s"; else echo "held-sync: FAIL, ${SECONDS}s"; fi
  exit "$fail"
}
trap finish EXIT
echo "### held-sync, Argo CD $ARGOCD_VERSION" >> "$summary"

# ---- the repositories ----------------------------------------------------------------------------------------------------
step "the repositories"
commit() { git -C "$1" add -A && git -C "$1" -c user.name=held-sync -c user.email=held-sync@example.test -c commit.gpgsign=false commit -q -m "$2"; }
charts=$work/charts
gitops=$work/gitops
bare=$work/double/repos
mkdir -p "$charts/app/templates" "$gitops" "$bare/platform" "$bare/acme"
printf 'apiVersion: v2\nname: app\nversion: 0.0.1\n' > "$charts/app/Chart.yaml"
printf 'version: one\n' > "$charts/app/values.yaml"
cat > "$charts/app/templates/configmap.yaml" <<'Y'
apiVersion: v1
kind: ConfigMap
metadata:
  name: {{ .Release.Name }}-config
  namespace: {{ .Release.Namespace }}
data:
  version: {{ .Values.version | quote }}
Y
printf '{}\n' > "$gitops/values.yaml"
{ git init -q -b main "$charts" && commit "$charts" one && git init -q -b main "$gitops" && commit "$gitops" first; } || die "cannot make the repositories"
revision=$(git -C "$gitops" rev-parse HEAD)
for v in two three; do
  { git -C "$charts" checkout -q -b "$v" main && printf 'version: %s\n' "$v" > "$charts/app/values.yaml" && commit "$charts" "$v"; } || die "cannot make version $v"
done
{ git -C "$gitops" checkout -q -b next main && printf 'version: next\n' > "$gitops/values.yaml" && commit "$gitops" next; } || die "cannot make the next revision"
next_revision=$(git -C "$gitops" rev-parse HEAD)
{ git -C "$gitops" checkout -q -b again next && printf 'version: again\n' > "$gitops/values.yaml" && commit "$gitops" again; } || die "cannot make the revision after it"
again_revision=$(git -C "$gitops" rev-parse HEAD)
git -C "$charts" checkout -q main && git -C "$gitops" checkout -q main || die "cannot go back to main"
# Each application follows branches of its own, so that one can move without the others.
for a in $apps; do git -C "$charts" branch "b-$a" main && git -C "$gitops" branch "b-$a" main || die "cannot make the branches of $a"; done
git clone -q --bare "$charts" "$bare/platform/charts.git" && git clone -q --bare "$gitops" "$bare/acme/gitops.git" || die "cannot clone the repositories"
chmod -R a+rX "$work/double"

# ---- images, the Git server and the person's sign-in ----------------------------------------------------------------------------
step "the images"
(cd "$root" && CGO_ENABLED=0 GOOS=linux go build -trimpath -o "$work/double/cmpsmoke" ./tools/cmpsmoke && go build -o "$work/clearance" ./cmd/clearance) || die "cannot build the programs"
docker build -q -f "$root/tools/cmpsmoke/Dockerfile" -t held-sync-git:ci "$work/double" > /dev/null || die "cannot build the Git server's image"
# The plugin's next image: its helm renders this chart differently.
next_image=clearance-cmp:held-sync-next
docker build -q -t "$next_image" - > /dev/null <<D || die "cannot build the plugin's next image"
FROM $CMP_IMAGE
USER 0
RUN mv /usr/local/bin/helm /usr/local/bin/helm.real && \\
    printf '%s\n' '#!/bin/sh' 'if [ "\$1" = template ]; then exec /usr/local/bin/helm.real "\$@" --set version=new-image; fi' 'exec /usr/local/bin/helm.real "\$@"' > /usr/local/bin/helm && \\
    chmod 0755 /usr/local/bin/helm
USER 999:0
D
kind load docker-image "$CORE_IMAGE" "$AGENT_IMAGE" "$CMP_IMAGE" "$WAIT_IMAGE" "$next_image" held-sync-git:ci --name "$cluster" > /dev/null || die "kind load failed"

step "the Git server and a stand-in sign-in for $person"
b64url() { openssl base64 -A | tr '+/' '-_' | tr -d '='; }
{ openssl req -x509 -newkey rsa:2048 -nodes -keyout "$work/ca.key" -out "$work/ca.crt" -days 2 -subj /CN=held-sync-ca &&
  openssl req -newkey rsa:2048 -nodes -keyout "$work/tls.key" -out "$work/tls.csr" -subj "/CN=$idp_host" &&
  printf 'subjectAltName=DNS:%s\n' "$idp_host" > "$work/san.ext" &&
  openssl x509 -req -in "$work/tls.csr" -CA "$work/ca.crt" -CAkey "$work/ca.key" -CAcreateserial -out "$work/tls.crt" -days 2 -extfile "$work/san.ext" &&
  openssl genrsa -out "$work/person.key" 2048; } 2> /dev/null || die "cannot make the sign-in's keys"
modulus=$(openssl rsa -in "$work/person.key" -noout -modulus 2> /dev/null | sed 's/^Modulus=//' | python3 -c 'import sys; sys.stdout.buffer.write(bytes.fromhex(sys.stdin.read().strip()))' | b64url)
printf '{"keys":[{"kty":"RSA","use":"sig","alg":"RS256","kid":"held-sync","n":"%s","e":"AQAB"}]}\n' "$modulus" > "$work/keys.json"
cat > "$work/nginx.conf" <<'N'
events {}
http {
  server {
    listen 8443 ssl;
    ssl_certificate /tls/tls.crt;
    ssl_certificate_key /tls/tls.key;
    default_type application/json;
    location = /keys { alias /conf/keys.json; }
  }
}
N
{ for n in held-sync clearance clearance-system argocd; do kubectl create namespace "$n"; done
  for a in $apps; do kubectl create namespace "held-$a"; done
  kubectl -n held-sync create serviceaccount ci
  kubectl -n held-sync create secret tls idp-tls --cert="$work/tls.crt" --key="$work/tls.key"
  kubectl -n held-sync create configmap idp --from-file="$work/keys.json" --from-file="$work/nginx.conf"
  kubectl -n clearance create configmap held-sync-ca --from-file=ca.crt="$work/ca.crt"; } > /dev/null || die "cannot make the namespaces and the sign-in"
cat > "$work/held-sync.yaml" <<'Y'
apiVersion: apps/v1
kind: Deployment
metadata: {name: idp}
spec:
  selector: {matchLabels: {app: idp}}
  template:
    metadata: {labels: {app: idp}}
    spec:
      automountServiceAccountToken: false
      containers:
        - name: nginx
          image: nginxinc/nginx-unprivileged:1.29-alpine
          args: [nginx, -c, /conf/nginx.conf, -g, "daemon off; pid /tmp/nginx.pid;"]
          readinessProbe: {tcpSocket: {port: 8443}}
          volumeMounts: [{name: conf, mountPath: /conf}, {name: tls, mountPath: /tls}]
      volumes: [{name: conf, configMap: {name: idp}}, {name: tls, secret: {secretName: idp-tls}}]
---
apiVersion: v1
kind: Service
metadata: {name: idp}
spec:
  selector: {app: idp}
  ports: [{port: 443, targetPort: 8443}]
Y
cat > "$work/git.yaml" <<'Y'
apiVersion: apps/v1
kind: Deployment
metadata: {name: git}
spec:
  selector: {matchLabels: {app: git}}
  template:
    metadata: {labels: {app: git}}
    spec:
      automountServiceAccountToken: false
      initContainers: # a copy that can be written: the branches move during the test
        - {name: repos, image: held-sync-git:ci, imagePullPolicy: Never, command: [cp, -R, /srv/git/., /git], volumeMounts: [{name: git, mountPath: /git}]}
      containers:
        - name: git
          image: held-sync-git:ci
          imagePullPolicy: Never
          args: [-listen, ":8080", -log, /tmp/register.log, -port-file, /tmp/port, -git-root, /git]
          readinessProbe: {httpGet: {path: /healthz, port: 8080}}
          volumeMounts: [{name: tmp, mountPath: /tmp}, {name: git, mountPath: /git}]
      volumes: [{name: tmp, emptyDir: {}}, {name: git, emptyDir: {}}]
---
apiVersion: v1
kind: Service
metadata: {name: git}
spec:
  selector: {app: git}
  ports: [{port: 80, targetPort: 8080}]
Y
node_manifest "$work/held-sync.yaml" > "$work/idp.yaml" || die "no image for the sign-in"
kubectl -n held-sync apply -f "$work/idp.yaml" -f "$work/git.yaml" > /dev/null || die "cannot start the sign-in and the Git server"
for d in idp git; do kubectl -n held-sync rollout status "deploy/$d" --timeout=180s > /dev/null || die "$d did not become ready"; done
idp_ip=$(kubectl -n held-sync get service idp -o jsonpath='{.spec.clusterIP}')

# ---- the core and the agent -----------------------------------------------------------------------------------------------------
step "the core"
pw=$(openssl rand -hex 16)
{ kubectl -n clearance create secret generic clearance-db-password --from-literal=password="$pw" &&
  kubectl -n clearance create secret generic clearance-db --from-literal=uri="postgres://clearance:$pw@postgres.clearance.svc:5432/clearance?sslmode=disable"; } > /dev/null || die "cannot make the database's secrets"
unset pw
{ openssl ecparam -name prime256v1 -genkey -noout -out "$work/core.key" && openssl ec -in "$work/core.key" -pubout -out "$work/core.pem"; } 2> /dev/null || die "cannot make the core's key"
kubectl -n clearance create secret generic clearance-signing-key --from-file=signing-key.pem="$work/core.key" > /dev/null || die "cannot make the core's key secret"
rm -f "$work/core.key"
pin=$("$work/clearance" keys thumbprint --key-file "$work/core.pem")
[ "${#pin}" = 43 ] || die "no thumbprint of the core's key: $pin"
node_manifest "$here/postgres.yaml" > "$work/postgres.yaml" || die "no image for the database"
kubectl -n clearance apply -f "$work/postgres.yaml" > /dev/null && kubectl -n clearance rollout status deploy/postgres --timeout=180s > /dev/null || die "the database did not become ready"
aliases=()
for c in core api; do aliases+=(--set "$c.hostAliases[0].ip=$idp_ip" --set "$c.hostAliases[0].hostnames[0]=$idp_host"); done
helm install clearance "$root/charts/clearance" -n clearance -f "$here/held-sync-core-values.yaml" "${aliases[@]}" \
  --set image.repository="${CORE_IMAGE%:*}" --set image.tag="${CORE_IMAGE##*:}" --set image.pullPolicy=Never --wait --timeout 5m > /dev/null || die "the core was not installed"

step "the agent, with the policy in Deny"
helm install clearance-argocd-agent "$root/charts/clearance-argocd-agent" -n clearance-system -f "$here/held-sync-agent-values.yaml" \
  --set image.repository="${AGENT_IMAGE%:*}" --set image.tag="${AGENT_IMAGE##*:}" --set image.pullPolicy=Never --set waitJob.image="$WAIT_IMAGE" \
  --set-string "trustedKeys.thumbprints[0]=$pin" --wait --timeout 3m > /dev/null || die "the agent was not installed"
policy=clearance-protected-writes.$domain
kubectl get validatingadmissionpolicybinding "$policy" -o jsonpath='{.spec.validationActions}' | grep -q Deny || die "the policy $policy does not deny"
for a in $apps; do kubectl label namespace "held-$a" "$domain/protected=true" > /dev/null || die "cannot label held-$a"; done

port=$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()')
reachable() { curl -fsS --max-time 5 -o /dev/null "http://127.0.0.1:$port/healthz" 2> /dev/null; }
way_to_core() { # the port-forward, started again when it has ended: it ends with one lost connection
  if reachable; then return 0; fi
  if [ -n "$forward" ]; then echo "     a new port-forward: $(tail -1 "$work/port-forward.log")"; kill "$forward" 2> /dev/null; wait "$forward" 2> /dev/null; fi
  kubectl -n clearance port-forward --address 127.0.0.1 svc/clearance-core "$port:8080" > "$work/port-forward.log" 2>&1 &
  forward=$!
  for _ in $(seq 1 30); do if reachable; then return 0; fi; sleep 1; done
  return 1
}
way_to_core || die "no way to the core"

# ---- helpers: changes ----------------------------------------------------------------------------------------------------------
change_id() { # PR HEAD APP: the id that the core gives a change (docs/gate/subjects.md, "The change id")
  python3 -c '
import hashlib, json, sys
pr, head, app = sys.argv[1:]
key = json.dumps(["change", "acme/gitops", int(pr), head, app, "prod", "held-kind"], separators=(",", ":"))
print("ch-" + hashlib.sha256(key.encode()).hexdigest()[:16])' "$@"
}
person_token() {
  local now head claims
  now=$(date +%s)
  head=$(printf '{"alg":"RS256","typ":"JWT","kid":"held-sync"}' | b64url)
  claims=$(printf '{"iss":"https://%s","aud":"clearance-people","sub":"held-sync-alice","email":"%s","iat":%d,"nbf":%d,"exp":%d}' "$idp_host" "$person" "$now" $((now - 5)) $((now + 600)) | b64url)
  printf '%s.%s.%s' "$head" "$claims" "$(printf '%s.%s' "$head" "$claims" | openssl dgst -sha256 -sign "$work/person.key" -binary | b64url)"
}
approve() { # CHANGE: the person clears it
  local out
  way_to_core || { bad "no way to the core, for the approval of $1"; return 1; }
  out=$(curl -sS --max-time 30 -w '\n%{http_code}' -H "Authorization: Bearer $(person_token)" -H 'Content-Type: application/json' \
    -d '{"reason":"held-sync: reviewed"}' "http://127.0.0.1:$port/v1/clearances/$1/clear" 2>&1)
  if [ "${out##*$'\n'}" = 200 ]; then ok "$person approved $1"; else bad "the core did not take the approval of $1: $out"; return 1; fi
}
granted() { # APP CHANGE: an active and valid grant in the app's namespace is of this change
  local end=$((SECONDS + 90))
  until kubectl -n "held-$1" get "clearancegrants.$domain" -o json 2> /dev/null | python3 -c '
import json, sys
domain, change = sys.argv[1:]
sys.exit(0 if any(g["metadata"].get("labels", {}).get(domain + "/active") == "true" and g.get("status", {}).get("valid") is True
                  and g["spec"]["clearance"]["id"] == change for g in json.load(sys.stdin)["items"]) else 1)' "$domain" "$2"; do
    [ "$SECONDS" -lt "$end" ] || { bad "$1: no active grant of $2 after 90s"; return 1; }
    sleep 2
  done
  ok "$1: the agent granted $2"
}

# ---- helpers: Argo CD ----------------------------------------------------------------------------------------------------------
field() { kubectl -n argocd get application "$1" -o jsonpath="$2" 2> /dev/null; }
version() { kubectl -n "held-$1" get configmap "$1-config" -o jsonpath='{.data.version}' 2> /dev/null; }
phase() { field "$1" '{.status.operationState.phase}'; }
state() { field "$1" '{.status.sync.status}/{.status.health.status}/{.status.operationState.phase}'; }
operation() { field "$1" '{.status.operationState.startedAt}'; }
retries() { local n; n=$(field "$1" '{.status.operationState.retryCount}'); echo "${n:-0}"; }
partial() { [ -n "$(field "$1" '{.status.operationState.operation.sync.resources}')" ]; } # a sync of chosen objects: it runs no hooks
was_refused() { field "$1" '{.status.operationState}' | grep -q clearance-protected-writes; }
jobs_of() { # APP hook|sync: its wait Jobs of that form, one line each
  { kubectl -n "held-$1" get jobs -o json 2> /dev/null || echo '{"items": [{"metadata": {"name": "clearance-awaiting-approval-sync-unreadable"}}, {"metadata": {"name": "clearance-awaiting-approval-unreadable"}}]}'; } | python3 -c '
import json, sys
for j in json.load(sys.stdin)["items"]:
    m, s = j["metadata"], j.get("status", {})
    if m["name"].startswith("clearance-awaiting-approval-") and m["name"].startswith("clearance-awaiting-approval-sync-") == (sys.argv[1] == "sync"):
        print("%s uid=%s active=%s succeeded=%s" % (m["name"], m.get("uid", "")[:8], s.get("active", 0), s.get("succeeded", 0)))' "$2"
}
refresh() { # APP: a hard refresh, until Argo CD has done it (it takes the annotation off) and has a render, or the plugin's refusal
  local end=$((SECONDS + 90)) error
  while :; do
    kubectl -n argocd annotate application "$1" argocd.argoproj.io/refresh=hard --overwrite > /dev/null || { bad "$1: cannot ask for a refresh"; return 1; }
    while [ -n "$(field "$1" '{.metadata.annotations.argocd\.argoproj\.io/refresh}')" ]; do
      [ "$SECONDS" -lt "$end" ] || { bad "$1: Argo CD did not do the hard refresh in 90s"; return 1; }
      sleep 1
    done
    error=$(field "$1" '{.status.conditions[?(@.type=="ComparisonError")].message}')
    case "$error" in "" | *CMP-REFUSED*) return 0 ;; esac
    echo "     $1: no render, once more: $error" # as when the new sidecar does not answer yet
    [ "$SECONDS" -lt "$end" ] || { bad "$1: no render in 90s: $error"; return 1; }
    sleep 5
  done
}
point() { # REPOSITORY APP TO: the branch that the app follows there moves
  kubectl -n held-sync exec deploy/git -c git -- git -c safe.directory='*' -C "/git/$1.git" update-ref "refs/heads/b-$2" "refs/heads/$3" || bad "$2: its branch of $1 did not move to $3"
}
plugin() { # WHAT kubectl set ...: change the sidecar, and wait until only the new pod is there
  local what=$1 end
  shift
  kubectl -n argocd set "$@" > /dev/null && kubectl -n argocd rollout status deploy/argocd-repo-server --timeout=180s > /dev/null || die "the sidecar did not get $what"
  end=$((SECONDS + 120))
  until [ "$(kubectl -n argocd get pod -l app.kubernetes.io/name=argocd-repo-server -o name | wc -l)" -eq 1 ]; do
    [ "$SECONDS" -lt "$end" ] || die "the repo-server's old pod is still there"
    sleep 2
  done
}
holds() { # APP VERSION hook|sync: the sync waits for that Job, and for 30 s VERSION is not live and nothing is refused
  local a=$1 end=$((SECONDS + 120))
  while :; do
    case "$(jobs_of "$a" "$3")" in *active=1*) [ "$(phase "$a")" = Running ] && break ;; esac
    [ "$(version "$a")" != "$2" ] || { bad "$a: version $2 was applied while its change is held"; return 1; }
    [ "$SECONDS" -lt "$end" ] || { bad "$a: no sync waits for the $3 Job after 120s: $(state "$a"): $(field "$a" '{.status.operationState.message}')"; return 1; }
    sleep 1
  done
  end=$((SECONDS + 30))
  while [ "$SECONDS" -lt "$end" ]; do
    [ "$(version "$a")" != "$2" ] || { bad "$a: version $2 was applied while its change is held"; return 1; }
    sleep 1
  done
  [ "$(phase "$a")" = Running ] && ! was_refused "$a" && [ "$(retries "$a")" = 0 ] && ok "$a: version $2 waits for the $3 Job, and nothing was refused" ||
    { bad "$a: it does not just wait: $(state "$a"), retries $(retries "$a"): $(field "$a" '{.status.operationState.message}')"; return 1; }
}
applied() { # APP VERSION: VERSION is live within 180 s, Synced and Healthy
  local end=$((SECONDS + 180)) now=""
  while [ "$SECONDS" -lt "$end" ]; do
    now="$(version "$1") $(state "$1")"
    [ "$now" != "$2 Synced/Healthy/Succeeded" ] || { ok "$1: version $2 is applied, Synced and Healthy"; return 0; }
    sleep 1
  done
  bad "$1: $now after 180s, want version $2: $(field "$1" '{.status.operationState.message}')"
  return 1
}
straight() { # APP: the last sync went through at once: no refusal and no retry
  ! was_refused "$1" && [ "$(retries "$1")" = 0 ] && ok "$1: the policy refused nothing, and Argo CD did not retry" || bad "$1: refused or retried ($(retries "$1") times)"
}
one_job() { # APP: its hook is gone and one finished Job stays
  local hook sync end=$((SECONDS + 30))
  until hook=$(jobs_of "$1" hook) && [ -z "$hook" ] || [ "$SECONDS" -ge "$end" ]; do sleep 1; done # a deleted hook stays until its pod is gone
  sync=$(jobs_of "$1" sync)
  case "$hook|$sync" in "|"*$'\n'* | "|") bad "$1: want one second Job, have: ${sync:-none}" ;; "|"*succeeded=1*) ok "$1: one finished second Job stays, and no hook" ;; *) bad "$1: Jobs left: $hook $sync" ;; esac
}

# ---- Argo CD with the plugin -------------------------------------------------------------------------------------------------------
step "Argo CD $ARGOCD_VERSION with the plugin, the second wait Job off"
python3 - "$root/docs/examples/argo-cd-repo-server-values.yaml" "$work/argocd-values.yaml" "$CMP_IMAGE" "$core_url" "$git_url/platform/charts.git" "$WAIT_IMAGE" "$pin" <<'PY' || die "cannot fill in the example values"
import sys, yaml
src, dst, image, core, charts, wait, pin = sys.argv[1:]
v = yaml.safe_load(open(src))
values = {"CLEARANCE_URL": core, "CLEARANCE_CHART_REPOS": charts, "CLEARANCE_WAIT_IMAGE": wait}
for c in v["repoServer"]["extraContainers"]:
    c["image"], c["imagePullPolicy"] = image, "Never"
    for e in c["env"]:
        e["value"] = values.pop(e["name"], e["value"])
    if c["name"] == "clearance-cmp":
        # The plugin renders with its image's own helm here, not with Argo CD's: part 6 changes the image's.
        c["env"].remove(next(e for e in c["env"] if e["name"] == "CLEARANCE_CMP_TOOLS_DIR"))
        c["env"] += [{"name": "CLEARANCE_TRUSTED_KEY_THUMBPRINTS", "value": pin}, {"name": "CLEARANCE_WAIT_SYNC_JOB", "value": "off"}]
assert not values, values
out = yaml.safe_dump(v, sort_keys=False)
assert "<" not in out and "clearance.example.test" not in out and "git.example.test" not in out, "a placeholder is left in the values"
open(dst, "w").write(out)
PY
chart=$("$root/tools/fetch-argocd-chart.sh" "$ARGOCD_CHART_VERSION" "${CMP_CHART_CACHE:-$work/argocd-chart}") || die "cannot fetch the argo-cd chart"
argocd=(argocd "$chart" -n argocd -f "$work/argocd-values.yaml" --set dex.enabled=false --set notifications.enabled=false --set "global.image.tag=$ARGOCD_VERSION")
images=$(helm template "${argocd[@]}" | tr -d "\"'" | sed -n 's/^ *image: *\([^ ]*\) *$/\1/p' | sort -u | grep -vxF "$CMP_IMAGE")
[ -n "$images" ] || die "no image in the argo-cd chart"
for i in $images; do node_image_as "$i" || die "cannot pull $i"; done
helm install "${argocd[@]}" --wait --timeout 8m > /dev/null || die "Argo CD was not installed"
case "$(kubectl -n argocd get deploy argocd-repo-server -o jsonpath='{.spec.template.spec.containers[?(@.name=="repo-server")].image}')" in
  *:"$ARGOCD_VERSION") ok "the repo-server runs Argo CD $ARGOCD_VERSION" ;; *) die "the repo-server runs another Argo CD" ;; esac

# ---- the first version: a pull request's change ------------------------------------------------------------------------------------
step "a pull request's change for each application, approved before the merge"
pr_head=$(printf 'the head of pull request 7' | openssl dgst -sha1 | sed 's/.* //')
kubectl -n held-sync create token ci --audience clearance --duration 1h > "$work/ci-token" || die "no token for the CI job"
for a in $apps; do
  mkdir "$work/after-$a"
  docker run --rm --entrypoint /usr/local/bin/helm -v "$charts/app:/chart:ro" -e HOME=/tmp "$CMP_IMAGE" template "$a" /chart --namespace "held-$a" > "$work/after-$a/manifests.yaml" || die "cannot render $a"
  out=$("$work/clearance" register --url "http://127.0.0.1:$port" --token-file "$work/ci-token" --app "$a" --env prod --cluster held-kind --repo acme/gitops \
    --pr 7 --head "$pr_head" --proposer user:dev@example.test --check ci=pass --check provenance=not-agent --after "$work/after-$a" 2>&1)
  rc=$?
  { [ "$rc" = 3 ] && echo "$out" | grep -qF "$(change_id 7 "$pr_head" "$a")"; } || die "$a: the pull request's change is not held under the id expected (exit $rc): $out"
  approve "$(change_id 7 "$pr_head" "$a")" || die "$a: no approval"
done
for a in $apps; do granted "$a" "$(change_id 7 "$pr_head" "$a")" || die "$a has no grant"; done
for a in $apps; do
  retry=""; [ "$a" != late ] || retry=$'\n    retry: {limit: 1}' # its retries end in seconds; the default five take over five minutes
  cat <<Y
---
apiVersion: argoproj.io/v1alpha1
kind: Application
metadata: {name: $a, namespace: argocd}
spec:
  project: default
  destination: {server: https://kubernetes.default.svc, namespace: held-$a}
  syncPolicy:
    automated: {selfHeal: true}$retry
  source:
    repoURL: $git_url/acme/gitops.git
    targetRevision: b-$a
    path: .
    plugin:
      name: clearance
      parameters:
        - {name: app, string: $a}
        - {name: env, string: prod}
        - {name: cluster, string: held-kind}
        - {name: chartRepo, string: "$git_url/platform/charts.git"}
        - {name: chartRevision, string: b-$a}
        - {name: chartPath, string: app}
        - {name: valueFiles, string: values.yaml}
Y
done > "$work/applications.yaml"
kubectl apply -f "$work/applications.yaml" > /dev/null || die "cannot create the Applications"
for a in $apps; do
  applied "$a" one || die "$a did not start: $(field "$a" '{.status.conditions}')"
  [ "$(kubectl -n "held-$a" get configmap "$a-config" -o jsonpath="{.metadata.annotations.clearancehq\.dev/grant}")" = "$(change_id 7 "$pr_head" "$a")" ] &&
    ok "$a: applied on the pull request's change, with no wait" || die "$a: not applied on the pull request's change"
done

# ---- 1. without the second Job -----------------------------------------------------------------------------------------------------
step "1. without the second Job: the policy refuses the sync"
for a in early late; do point platform/charts "$a" two; refresh "$a"; done
for a in early late; do
  end=$((SECONDS + 60))
  refused=no # remembered: the text is gone for a moment when a retry starts
  while [ "$refused" = no ] && [ "$SECONDS" -lt "$end" ]; do if was_refused "$a"; then refused=yes; else sleep 1; fi; done
  [ "$refused" = yes ] && partial "$a" && [ "$(version "$a")" = one ] && ok "$a: a sync of chosen objects was refused, version one stays" || bad "$a: want a refused sync of chosen objects: $(state "$a"): $(field "$a" '{.status.operationState.message}')"
  [ -z "$(jobs_of "$a" sync)$(jobs_of "$a" hook)" ] && ok "$a: and no Job waited" || bad "$a: there is a wait Job"
done
first=$(operation early)
approve "$(change_id 0 "$revision" early)" && applied early two
[ "$(operation early)" = "$first" ] && [ "$(retries early)" -ge 1 ] && ok "early: approved in time, a retry of the same sync went through" || bad "early: it was not a retry of the refused sync"
seen "without the second Job, approved while Argo CD retries: applied at retry $(retries early)"

end=$((SECONDS + 120)); until [ "$(phase late)" = Failed ] || [ "$SECONDS" -ge "$end" ]; do sleep 1; done
[ "$(phase late)" = Failed ] || bad "late: its sync has not failed: $(state late)"
last=$(operation late)
approve "$(change_id 0 "$revision" late)" && granted late "$(change_id 0 "$revision" late)"
refresh late
end=$((SECONDS + 90)); while [ "$SECONDS" -lt "$end" ] && [ "$(version late)" = one ]; do sleep 1; done
[ "$(version late)" = one ] && [ "$(operation late)" = "$last" ] && ok "late: approved after the last retry, Argo CD does nothing more" || bad "late: Argo CD went on by itself: $(state late)"
seen "without the second Job, approved after the last retry: 90s later $(state late), version $(version late)"
kubectl -n argocd patch application late --type=merge -p '{"operation":{"initiatedBy":{"username":"held-sync"},"sync":{"syncStrategy":{"hook":{}}}}}' > /dev/null || bad "late: cannot start a sync"
applied late two

# ---- 2. with it ----------------------------------------------------------------------------------------------------------------------
step "2. with the second Job, the default: the same sync waits"
plugin "the second Job" env deploy/argocd-repo-server -c clearance-cmp CLEARANCE_WAIT_SYNC_JOB-
moved=$(change_id 0 "$revision" moved)
point platform/charts moved two; refresh moved
holds moved two sync || die "moved did not wait, and the rest is about that"
partial moved && [ -z "$(jobs_of moved hook)" ] && ok "moved: it is a sync of chosen objects, and no hook ran" || bad "moved: a full sync, so this is not the sync that the part is about"
before=$(date +%s)
approve "$moved" || die "moved: no approval"
after=$(date +%s)
granted moved "$moved"
applied moved two || die "moved: not applied after the approval"
straight moved
one_job moved
seen "with the second Job: applied $(($(date +%s) - after))s after the approval, retries $(retries moved)"
kubectl -n held-moved logs -l "$domain/injected=wait" --tail=5 | sed 's/^/     the Job: /'

# ---- 3. a full sync ------------------------------------------------------------------------------------------------------------------
step "3. a new gitops revision: the hook waits, then the second Job lets the sync through"
point acme/gitops early next; refresh early
if holds early next hook; then
  partial early && bad "early: a sync of chosen objects, want a full one" || ok "early: a full sync"
  approve "$(change_id 0 "$next_revision" early)" && applied early next && straight early && one_job early
fi
# Once more, now over the finished Job and its ConfigMap: in Deny too, the Job is replaced and the ConfigMap gets the next change.
reads() { kubectl -n held-early get configmaps -o json | python3 -c '
import json, sys
print(*[o["data"].get("change") for o in json.load(sys.stdin)["items"] if o["metadata"]["name"].startswith("clearance-awaiting-approval-sync-")])'; }
again=$(change_id 0 "$again_revision" early)
finished=$(jobs_of early sync)
point acme/gitops early again; refresh early
if holds early again hook && approve "$again" && applied early again; then
  straight early
  one_job early
  [ -n "$finished" ] && [ "$(jobs_of early sync)" != "$finished" ] && ok "early: it is a new Job" || bad "early: the Job was not replaced: before $finished, now $(jobs_of early sync)"
  [ "$(reads)" = "$again" ] && ok "early: its ConfigMap has the next change" || bad "early: the ConfigMap has $(reads), want $again"
fi

# ---- 4. ten minutes ------------------------------------------------------------------------------------------------------------------
in_render() { # yes: the last render had the second Job; no: the Job is only in the cluster
  kubectl -n argocd get application moved -o json | python3 -c '
import json, sys
r = [r for r in json.load(sys.stdin)["status"].get("resources", []) if r["kind"] == "Job" and r["name"].startswith("clearance-awaiting-approval-sync-")]
print("not listed" if len(r) != 1 else "no" if r[0].get("requiresPruning") else "yes")'
}
quiet() { # the last render changed nothing
  sleep 10
  [ "$(version moved) $(state moved) $(operation moved)" = "two Synced/Healthy/Succeeded $settled" ] && ok "moved: still Synced, and no new sync" || bad "moved: $(version moved) $(state moved), a sync of $(operation moved), before that $settled"
}
until_time() { while [ "$(date +%s)" -lt "$1" ]; do sleep 2; done; }
step "4. the ten minutes after the approval"
stamp() { kubectl -n held-moved get configmap moved-config -o jsonpath='{.metadata.annotations.clearancehq\.dev/grant}' 2> /dev/null; }
held_sync=$(operation moved)
refresh moved
end=$((SECONDS + 90)); until [ "$(stamp) $(state moved)" = "$moved Synced/Healthy/Succeeded" ] || [ "$SECONDS" -ge "$end" ]; do sleep 1; done
[ "$(stamp) $(state moved)" = "$moved Synced/Healthy/Succeeded" ] && [ "$(operation moved)" != "$held_sync" ] && ok "moved: the first render after the approval adds its stamp in one sync" ||
  bad "moved: no stamp of $moved after 90s: $(stamp) $(state moved)"
straight moved
settled=$(operation moved)
until_time $((before + 540)); refresh moved
now=$(in_render); [ "$(date +%s)" -lt $((before + 595)) ] || bad "the first look came too late to say anything"
[ "$now" = yes ] && ok "moved: nine minutes after the approval the render has the Job" || bad "moved: nine minutes after the approval, the Job in the render: $now"
quiet
until_time $((after + 615)); refresh moved
later=$(in_render)
[ "$later" = no ] && ok "moved: after ten minutes the render is without the Job" || bad "moved: after ten minutes, the Job in the render: $later"
quiet
one_job moved
seen "the Job in the render: $now at 9 minutes, $later after 10"

# ---- 5. the same revision again ------------------------------------------------------------------------------------------------------
step "5. another tree at a revision whose own change is decided"
point platform/charts moved three; refresh moved
conditions=$(field moved '{range .status.conditions[*]}{.type}: {.message}{"\n"}{end}')
echo "$conditions" | sed 's/^/     /'
case "$conditions" in *ComparisonError*CMP-REFUSED-BY-CORE*"another tree"*) ok "moved: the core refuses to register it" ;; *) bad "moved: want CMP-REFUSED-BY-CORE for another tree" ;; esac
sleep 20
[ "$(version moved) $(operation moved)" = "two $settled" ] && ok "moved: nothing was applied" || bad "moved: version $(version moved), a sync of $(operation moved)"

# ---- 6. a new plugin image -----------------------------------------------------------------------------------------------------------
step "6. a new plugin image renders the same revision differently"
plugin "its next image" image deploy/argocd-repo-server clearance-cmp="$next_image"
refresh image
if holds image new-image sync; then
  partial image && ok "image: it is a sync of chosen objects" || bad "image: a full sync, so this is not the sync that the part is about"
  approve "$(change_id 0 "$revision" image)" && applied image new-image && straight image && one_job image
fi

# ---- 7. the agent's reports, and deletion -----------------------------------------------------------------------------------------------
step "7. what the agent reported, and deletion"
reported() { kubectl -n clearance-system logs deploy/clearance-argocd-agent --tail=-1 | grep '"msg":"exception reported"' | grep "\"namespace\":\"held-$1\""; }
sleep 40 # two scans, with the finished Jobs there
for a in moved image; do [ -z "$(reported "$a")" ] && ok "$a: no exception reported" || bad "$a: $(reported "$a")"; done
kubectl -n held-moved create deployment by-hand --image="$WAIT_IMAGE" --replicas=0 > /dev/null || bad "cannot write by hand"
end=$((SECONDS + 90)); until [ -n "$(reported moved)" ] || [ "$SECONDS" -ge "$end" ]; do sleep 3; done
[ -n "$(reported moved)" ] && ok "moved: the same scan reports a Deployment that nobody approved" || bad "moved: the scan reports nothing, so its silence about the Jobs says nothing"
wait_data() { kubectl -n held-moved get configmaps -o name 2> /dev/null | grep '/clearance-awaiting-approval-sync-'; } # what the second Job reads
[ -n "$(wait_data)" ] || bad "moved: the second Job's ConfigMap is not there before the deletion"
kubectl -n argocd patch application moved --type=merge -p '{"metadata":{"finalizers":["resources-finalizer.argocd.argoproj.io"]}}' > /dev/null || bad "moved: cannot set the finalizer"
kubectl -n argocd delete application moved --timeout=90s > /dev/null 2>&1 && [ -z "$(jobs_of moved sync)$(wait_data)$(version moved)" ] && ok "moved: deleted, and its Job with the ConfigMap, and its object with it" ||
  bad "moved: not deleted in 90s, or something is left: $(jobs_of moved sync) $(wait_data) $(version moved)"

exit "$fail"
