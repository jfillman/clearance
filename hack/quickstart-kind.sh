#!/usr/bin/env bash
# The ten-minute quickstart (docs/quickstart-kind.md), end to end on a throwaway kind cluster: Argo CD, the Clearance core
# and the clearance-cmp plugin, one protected Application held, then cleared and synced.
#
#   hack/quickstart-kind.sh [up]       create the cluster (or reuse it) and run every step; safe to run again
#   hack/quickstart-kind.sh cleanup    delete the cluster and the scratch directory
#
# Every kubectl and helm call names the kind cluster's context, so no other context of yours is read or changed. Needs
# kind (with Docker or Podman), kubectl, helm, openssl, curl and python3 on PATH; with Podman, export
# KIND_EXPERIMENTAL_PROVIDER=podman first.
#
# Environment (all optional):
#   CLEARANCE_VERSION   the release to install, e.g. v0.68.0 (default: the latest GitHub release)
#   ARGOCD_CHART        the argo-cd Helm chart version (default 10.20.14, which runs Argo CD v3.6.7: one of the three
#                       combinations CI tests, docs/install-argocd-plugin.md)
#
set -euo pipefail

cluster=clearance-quickstart
ctx="kind-$cluster"
root="$(cd "$(dirname "$0")/.." && pwd)"
# The generated keys and values live in one directory of yours (mode 700), reused by a second run and removed by "cleanup".
work="${XDG_STATE_HOME:-$HOME/.local/state}/clearance-quickstart-kind"
argocd_chart="${ARGOCD_CHART:-10.20.14}"
ns_core=clearance
ns_oidc=clearance-oidc
ns_argo=argocd
app=guestbook
app_ns=quickstart-guestbook
repo_url=https://github.com/argoproj/argocd-example-apps.git   # a public example repository: the Application's source
person=alice@example.test
started=$SECONDS

k() { kubectl --context "$ctx" "$@"; }
h() { helm --kube-context "$ctx" "$@"; }
step() { printf '\n== [%3ds] %s\n' $((SECONDS - started)) "$*"; }
die() { echo "quickstart: $*" >&2; exit 1; }

if [ "${1:-up}" = cleanup ]; then
  kind delete cluster --name "$cluster"
  previous=""
  if [ -d "$work" ] && [ ! -L "$work" ] && [ -O "$work" ]; then
    [ ! -s "$work/previous-context" ] || previous="$(cat "$work/previous-context")"
    rm -rf "$work"
  elif [ -e "$work" ]; then die "$work is not a directory of yours: not removing it"; fi
  # kind made its cluster the current kubectl context and unsets it again on delete: put yours back, if it is still there
  if [ -n "$previous" ] && [ -z "$(kubectl config current-context 2> /dev/null)" ] && kubectl config get-contexts -o name | grep -qxF -- "$previous"; then
    kubectl config use-context "$previous" > /dev/null && echo "kubectl's current context is back to $previous"
  fi
  echo "cleaned up: the cluster $cluster and its scratch directory are gone"
  exit 0
fi
[ "${1:-up}" = up ] || die "usage: hack/quickstart-kind.sh [up|cleanup]"

step "checking the tools"
for t in kind kubectl helm openssl curl python3; do command -v "$t" > /dev/null || die "$t is not on PATH"; done
[ ! -L "$work" ] || die "$work is a symbolic link: remove it first"
mkdir -p "$(dirname "$work")"
[ -d "$work" ] || mkdir -m 700 "$work"
[ -O "$work" ] || die "$work is not owned by you"
chmod 700 "$work"
version="${CLEARANCE_VERSION:-}"
if [ -z "$version" ]; then
  version="$(curl -fsSL https://api.github.com/repos/jfillman/clearance/releases/latest | python3 -c 'import json,sys; print(json.load(sys.stdin)["tag_name"])')" ||
    die "cannot read the latest release; set CLEARANCE_VERSION (for example v0.68.0)"
fi
case "$version" in v[0-9]*.[0-9]*.[0-9]*) ;; *) die "CLEARANCE_VERSION must look like v0.68.0, not $version" ;; esac
echo "Clearance $version, argo-cd chart $argocd_chart, scratch directory $work"

step "the kind cluster $cluster"
# (kind get nodes, not kind get clusters: the latter fails on Podman 6, whose --format templates differ)
if [ -n "$(kind get nodes --name "$cluster" 2> /dev/null)" ]; then
  echo "it exists: reusing it"
else
  # kind makes the new cluster kubectl's current context; every call here names its context, and "cleanup" restores yours
  kubectl config current-context > "$work/previous-context" 2> /dev/null || : > "$work/previous-context"
  prev="$(cat "$work/previous-context")"
  kind create cluster --name "$cluster" --wait 120s
  echo "kubectl's current context is now $ctx (it was ${prev:-unset}); the script itself never relies on that"
fi
k wait --for=condition=Ready node --all --timeout=120s > /dev/null

# ---- the person's sign-in ---------------------------------------------------------------------------------------------
# Changes are cleared by people, who sign in to an OIDC issuer. A quickstart has none, so this makes a tiny one: a key pair,
# a CA and an nginx that serves the public key set over https inside the cluster, and a token for one person signed here.
# The issuer is a stand-in for your own (Dex, Keycloak, Entra, Okta): only the core's settings that name it carry over.
step "a stand-in sign-in issuer for one person ($person)"
# Not a *.svc name: the core refuses an approver whose issuer looks like a cluster-internal service (DG-APPROVER-AUTOMATION),
# so the issuer has a name of its own that the core's pod resolves through a hostAlias (below).
idp_host=idp.quickstart.test
issuer="https://$idp_host"
b64url() { openssl base64 -A | tr '+/' '-_' | tr -d '='; }
# Everything is made together, and again when any file is missing or a certificate has under a day left (they last a week).
# restart-pending stays until the oidc pod and the core have both restarted on the new files, across failed runs.
issuer_stale() {
  [ ! -s "$work/signing.key" ] || [ ! -s "$work/tls.crt" ] || [ ! -s "$work/tls.key" ] || [ ! -s "$work/ca.crt" ] ||
    ! openssl x509 -in "$work/tls.crt" -noout -checkend 86400 > /dev/null 2>&1 || ! openssl x509 -in "$work/ca.crt" -noout -checkend 86400 > /dev/null 2>&1
}
if issuer_stale; then
  touch "$work/restart-pending"
  # remove the old set first and write signing.key last, so an interrupted run leaves a file missing and the next run regenerates all
  rm -f "$work/signing.key" "$work/tls.crt" "$work/tls.key" "$work/tls.csr" "$work/ca.crt" "$work/ca.key" "$work/ca.srl" "$work/san.ext"
  openssl req -x509 -newkey rsa:2048 -nodes -keyout "$work/ca.key" -out "$work/ca.crt" -days 7 -subj "/CN=quickstart-ca" 2> /dev/null
  openssl req -newkey rsa:2048 -nodes -keyout "$work/tls.key" -out "$work/tls.csr" -subj "/CN=$idp_host" 2> /dev/null
  printf 'subjectAltName=DNS:%s\n' "$idp_host" > "$work/san.ext"
  openssl x509 -req -in "$work/tls.csr" -CA "$work/ca.crt" -CAkey "$work/ca.key" -CAcreateserial -out "$work/tls.crt" -days 7 -extfile "$work/san.ext" 2> /dev/null
  openssl genrsa -out "$work/signing.key.tmp" 2048 2> /dev/null && mv "$work/signing.key.tmp" "$work/signing.key"
fi
mod_hex="$(openssl rsa -in "$work/signing.key" -noout -modulus 2> /dev/null | sed 's/^Modulus=//')"
n="$(printf '%s' "$mod_hex" | python3 -c 'import sys,binascii; sys.stdout.buffer.write(binascii.unhexlify(sys.stdin.read().strip()))' | b64url)"
printf '{"keys":[{"kty":"RSA","use":"sig","alg":"RS256","kid":"quickstart","n":"%s","e":"AQAB"}]}\n' "$n" > "$work/keys.json"
cat > "$work/nginx.conf" <<'Y'
events {}
http {
  server {
    listen 8443 ssl;
    ssl_certificate /tls/tls.crt;
    ssl_certificate_key /tls/tls.key;
    default_type application/json;
    location = /keys { alias /keys/keys.json; }
  }
}
Y
k create namespace "$ns_oidc" --dry-run=client -o yaml | k apply -f - > /dev/null
k -n "$ns_oidc" create secret tls oidc-tls --cert="$work/tls.crt" --key="$work/tls.key" --dry-run=client -o yaml | k apply -f - > /dev/null
k -n "$ns_oidc" create configmap oidc-keys --from-file=keys.json="$work/keys.json" --from-file=nginx.conf="$work/nginx.conf" --dry-run=client -o yaml | k apply -f - > /dev/null
k create namespace "$ns_core" --dry-run=client -o yaml | k apply -f - > /dev/null
k -n "$ns_core" create configmap quickstart-oidc-ca --from-file=ca.crt="$work/ca.crt" --dry-run=client -o yaml | k apply -f - > /dev/null
k apply -n "$ns_oidc" -f - > /dev/null <<'Y'
apiVersion: apps/v1
kind: Deployment
metadata: {name: oidc}
spec:
  replicas: 1
  selector: {matchLabels: {app: oidc}}
  template:
    metadata: {labels: {app: oidc}}
    spec:
      automountServiceAccountToken: false
      containers:
        - name: nginx
          image: nginxinc/nginx-unprivileged:1.29-alpine
          args: [nginx, -c, /conf/nginx.conf, -g, "daemon off; pid /tmp/nginx.pid;"]
          ports: [{containerPort: 8443}]
          readinessProbe: {tcpSocket: {port: 8443}}
          volumeMounts:
            - {name: conf, mountPath: /conf}
            - {name: keys, mountPath: /keys}
            - {name: tls, mountPath: /tls}
      volumes:
        - {name: conf, configMap: {name: oidc-keys, items: [{key: nginx.conf, path: nginx.conf}]}}
        - {name: keys, configMap: {name: oidc-keys, items: [{key: keys.json, path: keys.json}]}}
        - {name: tls, secret: {secretName: oidc-tls}}
---
apiVersion: v1
kind: Service
metadata: {name: oidc}
spec:
  selector: {app: oidc}
  ports: [{port: 443, targetPort: 8443}]
Y
[ ! -e "$work/restart-pending" ] || k -n "$ns_oidc" rollout restart deploy/oidc > /dev/null   # new certificate and key set
k -n "$ns_oidc" rollout status deploy/oidc --timeout=180s > /dev/null
idp_ip="$(k -n "$ns_oidc" get svc oidc -o jsonpath='{.spec.clusterIP}')"

# person_token: an ID token for the person, valid for 30 minutes, signed with the key above.
person_token() {
  local now head claims sig
  now="$(date +%s)"
  head="$(printf '{"alg":"RS256","typ":"JWT","kid":"quickstart"}' | b64url)"
  claims="$(printf '{"iss":"%s","aud":"clearance-people","sub":"quickstart-alice","email":"%s","iat":%d,"nbf":%d,"exp":%d}' "$issuer" "$person" "$now" "$((now - 5))" "$((now + 1800))" | b64url)"
  sig="$(printf '%s.%s' "$head" "$claims" | openssl dgst -sha256 -sign "$work/signing.key" -binary | b64url)"
  printf '%s.%s.%s' "$head" "$claims" "$sig"
}

# ---- Postgres and the Clearance core ----------------------------------------------------------------------------------
# A new install names the product domain on every chart and on the plugin sidecar (docs/product-domain.md).
domain=clearancehq.dev
step "Postgres and the Clearance core $version (chart oci://ghcr.io/jfillman/charts/clearance, productDomain: $domain)"
if ! k -n "$ns_core" get secret clearance-db > /dev/null 2>&1; then
  pw="$(k -n "$ns_core" get secret clearance-db-password -o jsonpath='{.data.password}' 2> /dev/null | base64 -d)" || pw=""   # a half-finished run kept it
  if [ -z "$pw" ]; then
    pw="$(openssl rand -hex 16)"
    k -n "$ns_core" create secret generic clearance-db-password --from-literal=password="$pw" > /dev/null
  fi
  k -n "$ns_core" create secret generic clearance-db --from-literal=uri="postgres://clearance:${pw}@postgres.${ns_core}.svc:5432/clearance?sslmode=disable" > /dev/null
  unset pw
fi
# The same plain Postgres the chart's own install test uses. The chart can also create a CloudNativePG cluster (cnpg.enabled).
k -n "$ns_core" apply -f "$root/tools/chart-install-test/postgres.yaml" > /dev/null
k -n "$ns_core" rollout status deploy/postgres --timeout=180s > /dev/null
cat > "$work/core-values.yaml" <<Y
# A new install names Clearance's product domain (docs/product-domain.md); the charts refuse to render without one.
productDomain: $domain
database:
  existingSecret: clearance-db
# The repo-server's service account registers changes. A person (below) clears them.
verifiers: ["$ns_argo/argocd-repo-server"]
providers:
  - {name: argocd-cmp, version: "$version", principals: ["$ns_argo/argocd-repo-server"]}
  # The PreSync wait Job runs in the Application's namespace as its default service account and only reads the change:
  # a provider with no kinds, for the namespaces this quickstart syncs into.
  - {name: argocd-wait, version: "$version", principals: ["quickstart-*/default"]}
# Who may clear what: alice owns the guestbook app. (A real install reads groups from Backstage or its own directory file.)
directory:
  groups:
    team-guestbook: {members: ["user:$person"]}
  apps:
    guestbook: {owner: team-guestbook}
oidc:
  issuer: $issuer
  audience: clearance-people
  jwksURL: $issuer/keys
  allowedUsers: ["$person"]
core:
  hostAliases: [{ip: "$idp_ip", hostnames: ["$idp_host"]}]
  extraEnv:
    - {name: SSL_CERT_FILE, value: /etc/quickstart-ca/ca.crt}      # the stand-in issuer's CA, for the core's call to it
  extraVolumes:
    - {name: quickstart-ca, configMap: {name: quickstart-oidc-ca}}
  extraVolumeMounts:
    - {name: quickstart-ca, mountPath: /etc/quickstart-ca, readOnly: true}
networkPolicy:
  core:
    from:
      - namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: $ns_argo}}
        podSelector: {matchLabels: {app.kubernetes.io/name: argocd-repo-server}}
      # The PreSync wait Job the plugin adds to a held Application runs in that Application's namespace, labelled so:
      - namespaceSelector: {}
        podSelector: {matchLabels: {app.kubernetes.io/managed-by: clearance-cmp}}
  postgres:
    to:
      - podSelector: {matchLabels: {app: postgres}}
  extraEgress:
    - to: [{namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: $ns_oidc}}, podSelector: {matchLabels: {app: oidc}}}]
      ports: [{protocol: TCP, port: 8443}]
Y
h upgrade --install clearance oci://ghcr.io/jfillman/charts/clearance --version "${version#v}" -n "$ns_core" -f "$work/core-values.yaml" --wait --timeout 5m > /dev/null
if [ -e "$work/restart-pending" ]; then   # the core reads the issuer's CA and keys at start
  k -n "$ns_core" rollout restart deploy/clearance-core > /dev/null
  k -n "$ns_core" rollout status deploy/clearance-core --timeout=180s > /dev/null
  rm -f "$work/restart-pending"
fi
k -n "$ns_core" get pods
echo "core: $(k -n "$ns_core" logs deploy/clearance-core --tail=3 2>&1 | tail -1)"

# ---- Argo CD with the clearance-cmp sidecar ---------------------------------------------------------------------------
step "Argo CD (argo-cd chart $argocd_chart) with the clearance-cmp sidecar (docs/examples/argo-cd-repo-server-values.yaml)"
# The example values as they are, with its placeholders filled in: the release's image tag for the pinned digests, the
# core's address, the repository a chart or source may come from, and the wait Job's image.
sed -e "s#ghcr.io/jfillman/clearance-cmp@sha256:<digest of the release you pin>#ghcr.io/jfillman/clearance-cmp:$version#" \
    -e "s#ghcr.io/jfillman/clearance-cmp@sha256:<the same digest>#ghcr.io/jfillman/clearance-cmp:$version#" \
    -e "s#ghcr.io/jfillman/clearance-wait@sha256:<digest>#ghcr.io/jfillman/clearance-wait:$version#" \
    -e "s#https://clearance.example.test#http://clearance-core.$ns_core.svc:8080#" \
    -e "s#https://git.example.test/platform/charts.git#$repo_url#" \
    "$root/docs/examples/argo-cd-repo-server-values.yaml" > "$work/argocd-values.yaml"
if grep -q '<' "$work/argocd-values.yaml"; then grep -n '<' "$work/argocd-values.yaml"; die "a placeholder is left in the argo-cd values"; fi
h upgrade --install argocd argo-cd --repo https://argoproj.github.io/argo-helm --version "$argocd_chart" -n "$ns_argo" --create-namespace \
  -f "$work/argocd-values.yaml" --set dex.enabled=false --set notifications.enabled=false --wait --timeout 8m > /dev/null
k -n "$ns_argo" get pods
step "doctor, in the sidecar"
doctor_out="$(k -n "$ns_argo" exec deploy/argocd-repo-server -c clearance-cmp -- /usr/local/bin/clearance-cmp doctor 2>&1)" ||
  { echo "$doctor_out"; die "doctor reported a failure (above)"; }
echo "$doctor_out" | grep -E '^(warn|fail|doctor:)' || true

# ---- one protected Application ----------------------------------------------------------------------------------------
# The Application opts in with `plugin: name: clearance`; nothing else about it changes. It names the environment (prod),
# which is protected by default: a tree nobody has cleared holds for a person.
step "protecting one Application ($app, from $repo_url)"
k apply -f - > /dev/null <<Y
apiVersion: argoproj.io/v1alpha1
kind: Application
metadata: {name: $app, namespace: $ns_argo}
spec:
  project: default
  destination: {server: https://kubernetes.default.svc, namespace: $app_ns}
  syncPolicy:
    automated: {}
    syncOptions: [CreateNamespace=true]
  source:
    repoURL: $repo_url
    targetRevision: master
    path: .
    plugin:
      name: clearance
      parameters:
        - {name: app, string: $app}
        - {name: env, string: prod}
        - {name: cluster, string: quickstart}
        - name: sources
          string: '[{"repoURL":"$repo_url","path":"$app","targetRevision":"master"}]'
Y

wait_for() { # SECONDS DESCRIPTION COMMAND...: poll until the command succeeds
  local deadline=$((SECONDS + $1)) what="$2"; shift 2
  until "$@" > /dev/null 2>&1; do
    [ "$SECONDS" -lt "$deadline" ] || die "timed out waiting for $what"
    sleep 3
  done
}
# The wait Job is clearance-awaiting-approval-<10 hex> (the hash is of the Application's app, environment and cluster);
# releases up to 0.70 named it clearance-awaiting-approval, and CLEARANCE_VERSION may pick one of those.
held() { case "$(k -n "$ns_argo" get app "$app" -o jsonpath='{.status.operationState.message}' 2> /dev/null)" in
  "waiting for completion of hook batch/Job/clearance-awaiting-approval" | \
    "waiting for completion of hook batch/Job/clearance-awaiting-approval-"*) return 0 ;; *) return 1 ;; esac; }
wait_job() { k -n "$app_ns" get job -o name | grep -E '/clearance-awaiting-approval(-[0-9a-f]{10})?$' | head -1; }

synced() { [ "$(k -n "$ns_argo" get app "$app" -o jsonpath='{.status.sync.status}/{.status.health.status}' 2> /dev/null)" = Synced/Healthy ]; }
held_or_synced() { held || synced; }

step "it is held: the sync waits at the PreSync hook for a person"
wait_for 240 "the sync to wait for approval" held_or_synced
if ! held && synced; then
  echo "$app is already cleared (an earlier run did it): nothing to hold. 'hack/quickstart-kind.sh cleanup' and a new run shows the hold again."
else
  job="$(wait_job)"
  [ -n "$job" ] || die "no wait Job in $app_ns"
  change="$(k -n "$app_ns" get "$job" -o yaml | sed -n 's#^ *clearance[.a-z]*/change: *##p' | head -1)"
  [ -n "$change" ] || die "the wait Job names no change"
  echo "Application $app: $(k -n "$ns_argo" get app "$app" -o jsonpath='sync={.status.sync.status} health={.status.health.status}')"
  echo "operation:        $(k -n "$ns_argo" get app "$app" -o jsonpath='{.status.operationState.message}')"
  echo "change:           $change"
  wait_for 90 "the wait Job to report the hold" sh -c "kubectl --context $ctx -n $app_ns logs $job | grep -q holding"
  k -n "$app_ns" logs "$job" | tail -1
  if k -n "$app_ns" get deploy "$app-ui" > /dev/null 2>&1; then die "the workload exists although the change is not cleared"; fi
  echo "workloads in $app_ns: $(k -n "$app_ns" get deploy -o name 2> /dev/null | wc -l | tr -d ' ') (nothing was applied)"

  # ---- clear it -----------------------------------------------------------------------------------------------------
  step "a person clears it ($person, signed in at the stand-in issuer)"
  # A free local port, and the token goes out only once kubectl itself says it is forwarding that port.
  port="$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()')"
  kubectl --context "$ctx" -n "$ns_core" port-forward --address 127.0.0.1 svc/clearance-core "$port":8080 > "$work/port-forward.log" 2>&1 &
  pf=$!
  trap 'kill $pf 2> /dev/null || true' EXIT
  # shellcheck disable=SC2016  # the expansions belong to the inner sh, which gets them as arguments
  wait_for 30 "the port-forward" sh -c 'kill -0 "$1" && grep -q "Forwarding from 127.0.0.1:$2" "$3"' sh "$pf" "$port" "$work/port-forward.log"
  wait_for 30 "the core through the port-forward" curl -fsS --max-time 5 -o /dev/null "http://127.0.0.1:$port/healthz"
  cleared="$(curl -sS --max-time 30 -w '\n%{http_code}' -H "Authorization: Bearer $(person_token)" -H 'Content-Type: application/json' -d '{"reason":"quickstart: reviewed"}' \
    "http://127.0.0.1:$port/v1/clearances/$change/clear")"
  [ "${cleared##*$'\n'}" = 200 ] || die "the core refused the approval: ${cleared%$'\n'*}"
  printf '%s' "${cleared%$'\n'*}" | python3 -c '
import json, sys
d = json.load(sys.stdin)
print("cleared: change %s is %s (tier %s), record %s" % (d.get("id"), d.get("state"), d.get("tier"), d.get("audit_seq")))'
fi

# No agent runs here, so no grant is reported, and the wait Jobs of a held change end only some time after the change is
# cleared (docs/gate/second-wait-job.md): with 0.81.0 after 2 minutes each, one after the other.
step "it syncs (2 to 4 minutes: nothing here reports a grant, and the wait Jobs give it time to come)"
wait_for 420 "the Application to sync" synced
echo "Application $app: $(k -n "$ns_argo" get app "$app" -o jsonpath='sync={.status.sync.status} health={.status.health.status}')"
k -n "$app_ns" get deploy,svc
echo "stamp on the Deployment:"
k -n "$app_ns" get deploy "$app-ui" -o yaml | grep -E 'clearance[.a-z]*/(rendered|tree):' | sed 's/^ */  /'

step "the evidence: the chain verifies from the first record (helm test)"
h test clearance -n "$ns_core" --logs 2>&1 | tail -4

printf '\n== done in %ds. Look around with: kubectl --context %s -n %s get applications\n== Remove it all with:   hack/quickstart-kind.sh cleanup\n' $((SECONDS - started)) "$ctx" "$ns_argo"
