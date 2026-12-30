# shellcheck shell=bash disable=SC2154
# Sourced by adopt.sh: Argo CD with the built plugin image (clearance-cmp) as its sidecar, and a git host, on a kind cluster.
# Every function here is copied from tools/cmp-conformance.sh and cut down to what adopt.sh needs. tools/cmp-conformance.sh does
# not use this file yet; it can later, and then the two share one copy.
#
#   root   the repository's root (set by the script that sources this)
#   work   a scratch directory (the same)
# The caller has sourced tools/node-images.sh. Every function returns non-zero on a failure and says what failed.

# Copied from tools/cmp-conformance.sh (mkrepo).
mkrepo() { # SRC BARE: commit SRC and clone it bare to BARE
  local id=(-c user.name=adopt -c user.email=adopt@example.test -c commit.gpgsign=false)
  git -C "$1" init -q -b main && git -C "$1" add . && git -C "$1" "${id[@]}" commit -q -m fixture &&
    git clone -q --bare "$1" "$2" && git -C "$2" update-server-info
}

# Copied from tools/cmp-conformance.sh ("the test double"), without the core's part: tools/cmpsmoke is only the git host here.
git_host() { # NAMESPACE CLUSTER: serves $work/git/repos at http://git-host.NAMESPACE.svc.cluster.local/git/
  chmod -R a+rX "$work/git/repos"
  (cd "$root" && CGO_ENABLED=0 GOOS=linux go build -trimpath -o "$work/git/cmpsmoke" ./tools/cmpsmoke) || return 1
  docker build -q -f "$root/tools/cmpsmoke/Dockerfile" -t clearance-git-host:ci "$work/git" >/dev/null || return 1
  kind load docker-image clearance-git-host:ci --name "$2" >/dev/null || return 1
  kubectl create namespace "$1" >/dev/null || return 1
  kubectl -n "$1" apply -f - >/dev/null <<'Y' || return 1
apiVersion: apps/v1
kind: Deployment
metadata: {name: git-host}
spec:
  replicas: 1
  selector: {matchLabels: {app: git-host}}
  template:
    metadata: {labels: {app: git-host}}
    spec:
      containers:
        - name: git-host
          image: clearance-git-host:ci
          imagePullPolicy: Never
          args: [-listen, ":8080", -log, /tmp/register.log, -port-file, /tmp/port, -token, "", -git-root, /srv/git]
          ports: [{containerPort: 8080}]
          readinessProbe: {httpGet: {path: /healthz, port: 8080}}
          securityContext: {runAsNonRoot: true, allowPrivilegeEscalation: false, readOnlyRootFilesystem: true, capabilities: {drop: [ALL]}}
          volumeMounts: [{name: tmp, mountPath: /tmp}]
      volumes: [{name: tmp, emptyDir: {}}]
---
apiVersion: v1
kind: Service
metadata: {name: git-host}
spec:
  selector: {app: git-host}
  ports: [{port: 80, targetPort: 8080}]
Y
  kubectl -n "$1" rollout status deploy/git-host --timeout=120s
}

# Copied from tools/cmp-conformance.sh ("Argo CD, with the documented values"): the placeholders of the documented values filled in.
argocd_values() { # IMAGE CORE_URL CHART_REPOS WAIT_IMAGE OUT
  python3 - "$root/docs/examples/argo-cd-repo-server-values.yaml" "$@" <<'PY'
import sys, yaml
src, image, core, charts, wait, dst = sys.argv[1:]
v = yaml.safe_load(open(src))
set_env = {"CLEARANCE_URL": core, "CLEARANCE_CHART_REPOS": charts, "CLEARANCE_WAIT_IMAGE": wait}
for c in v["repoServer"]["extraContainers"]:
    c["image"] = image
    c["imagePullPolicy"] = "Never"  # kind-loaded: a pull would mean the image under test is not the one running
    for e in c.get("env", []):
        if e["name"] in set_env:
            e["value"] = set_env[e["name"]]
out = yaml.safe_dump(v, sort_keys=False)
assert "<" not in out and "example.test/platform" not in out, "a placeholder is left in the values"
open(dst, "w").write(out)
PY
}

# Copied from tools/cmp-conformance.sh (the same section): the chart's images pulled with retries, the install, and the check that the
# version asked for is the one that runs.
argocd_install() { # CHART_VERSION ARGO_CD_VERSION VALUES CHART_CACHE_DIR IMAGE
  local tgz args images img got
  tgz=$("$root/tools/fetch-argocd-chart.sh" "$1" "$4") || return 1
  args=(argocd "$tgz" -n argocd -f "$3" --set dex.enabled=false --set notifications.enabled=false --set "global.image.tag=$2")
  images=$(helm template "${args[@]}" | sed -n 's/^ *image: *"\{0,1\}\([^" ]*\)"\{0,1\} *$/\1/p' | sort -u | grep -vxF "$5")
  [ -n "$images" ] || { echo "no image found in the argo-cd chart's render"; return 1; }
  for img in $images; do node_image_as "$img" || return 1; done
  helm install "${args[@]}" --create-namespace --wait --timeout 8m >/dev/null || return 1
  got=$(kubectl -n argocd get deploy argocd-repo-server -o jsonpath='{.spec.template.spec.containers[?(@.name=="repo-server")].image}')
  [ "${got##*:}" = "$2" ] || { echo "the repo-server runs $got, not Argo CD $2"; return 1; }
  kubectl -n argocd rollout status deploy/argocd-repo-server --timeout=180s >/dev/null
}
