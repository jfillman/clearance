#!/usr/bin/env bash
# The follow-along test (DOC-19; docs/start/follow-along.md) for .github/workflows/follow-along.yaml, on a runner
# with Docker, kind, kubectl, helm and Go. It runs the commands of the page and compares what they print with what the page
# says (follow_along.py); the log is the transcript. This script only makes what a reader has and a runner has not:
#
#   the Git repository    a bare repository on the runner. The reader's git reads and writes it directly; Argo CD reads it over
#                         http, from the small read-only Git server of the plugin's tests (tools/cmpsmoke). It has no
#                         password, so giving Argo CD access to a private repository is NOT covered
#   the clone of          a repository made of this checkout, so that the page and the example files under test are the ones
#   Clearance             of the pull request. The charts, images and the clearance command are the published release's
#   the desktop           a keychain (gnome-keyring), and a program in place of the person's browser at the sign-in page
#
# The sign-in service is the page's own practice one (Dex): a real identity provider is NOT covered, nor are a database of
# the reader's own, a witness in another place, restoring the backup, and every "If you do not".
#
#   RELEASE   a published release (X.Y.Z), the one the page names in this run
#   STEPS     the steps to do: 1, or 2-10. Steps 2 to 10 need each other; step 1 stands alone
set -euo pipefail

: "${RELEASE:?}" "${STEPS:?}"
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
# shellcheck source=tools/retry.sh
. "$root/tools/retry.sh"
work=$(mktemp -d)
chmod 755 "$work" # the Git server reads it as another user; nothing secret is written here
prepare=""

finish() {
  local rc=$?
  if [ "$rc" -ne 0 ]; then
    echo "::group::diagnostics"
    if [ -f "$work/reader/follow-along/kubeconfig" ]; then export KUBECONFIG="$work/reader/follow-along/kubeconfig"; fi # step 2's own
    kubectl -n argocd get applications -o yaml || true
    kubectl get pods -A -o wide || true
    kubectl get events -A --sort-by=.lastTimestamp | tail -n 60 || true
    for d in clearance/clearance-core clearance/clearance-api clearance-system/clearance-argocd-agent \
      clearance-witness/witness-clearance-witness sign-in/dex; do
      echo "== $d"
      kubectl -n "${d%/*}" logs "deploy/${d#*/}" --tail=80 || true
    done
    kubectl -n argocd logs deploy/argocd-repo-server -c clearance-cmp --tail=100 || true
    kubectl -n argocd logs statefulset/argocd-application-controller --tail=60 || true
    kubectl -n web-prod get jobs,clearancegrants -o yaml || true
    docker logs --tail 50 clearance-git || true
    if [ -f "$work/prepare.log" ]; then tail -n 40 "$work/prepare.log"; fi
    echo "::endgroup::"
  fi
  if [ -n "$prepare" ]; then kill "$prepare" 2> /dev/null || true; fi
  docker rm -f clearance-git > /dev/null 2>&1 || true
}
trap finish EXIT

git config --global user.name ci
git config --global user.email ci@example.test
git config --global advice.detachedHead false

# This checkout, as the repository the page clones.
mkdir "$work/clearance"
git -C "$root" archive HEAD | tar -x -C "$work/clearance"
git -C "$work/clearance" init -q -b main
git -C "$work/clearance" add -A
git -C "$work/clearance" commit -q -m "the checkout under test"
git config --global "url.file://$work/clearance.insteadOf" https://github.com/jfillman/clearance

# Only for speed, and for one registry: while the page's commands run, build the command line tool into Go's cache, and pull
# the images into the cluster $1. Argo CD's redis comes from a mirror that refuses anonymous runners for minutes at a time:
# Docker Hub's copy of the same tag is taken then, as in argocd.sh.
prepare_images() {
  GOBIN="$work/gobin" go install "github.com/jfillman/clearance/cmd/clearance@v$RELEASE" || true
  local node="" img hub
  until node=$(kind get nodes --name "$1" 2> /dev/null | head -1) && [ -n "$node" ] &&
    docker exec "$node" crictl version > /dev/null 2>&1; do sleep 2; done
  helm template argocd argo-cd --repo https://argoproj.github.io/argo-helm --version "$(sed -n 's/.*argo-helm --version \([0-9.]*\).*/\1/p' \
    "$root/docs/start/follow-along.md")" --set dex.enabled=false --set notifications.enabled=false > "$work/argocd.yaml"
  {
    sed -n 's/^ *image: *"\{0,1\}\([^" ]*\)"\{0,1\} *$/\1/p' "$work/argocd.yaml"
    sed -n 's/^ *image: \([^ {]*\)$/\1/p' "$root"/docs/examples/follow-along/practice/*.yaml "$root/docs/examples/follow-along/web/web.yaml"
    for i in clearance clearance-cmp clearance-wait clearance-argocd-agent clearance-witness; do echo "ghcr.io/jfillman/$i:v$RELEASE"; done
  } | sort -u > "$work/images"
  while read -r img; do
    if RETRY_TRIES=2 retry docker exec "$node" crictl pull "$img" < /dev/null; then continue; fi
    hub="docker.io/library/${img#*/docker/library/}"
    [ "$hub" != "docker.io/library/$img" ] || continue
    if retry docker exec "$node" crictl pull "$hub" < /dev/null; then
      docker exec "$node" ctr -n k8s.io images tag --force "$hub" "$img" < /dev/null || true
    fi
  done < "$work/images"
}

mkdir "$work/reader"
if [ "$STEPS" = 1 ]; then
  cd "$work/reader"
  prepare_images clearance-quickstart > "$work/prepare.log" 2>&1 &
  prepare=$!
  # The script asks GitHub for the latest release; this is the same one, without the anonymous rate limit.
  CLEARANCE_VERSION="v$RELEASE" python3 "$here/follow_along.py" --release "$RELEASE" --steps 1
  exit
fi

# The Git server, on kind's Docker network, which kind uses as it finds it.
mkdir -p "$work/host/repos" "$work/repos"
(cd "$root" && CGO_ENABLED=0 GOOS=linux go build -trimpath -o "$work/host/cmpsmoke" ./tools/cmpsmoke)
docker build -q -f "$root/tools/cmpsmoke/Dockerfile" -t clearance-git-host:ci "$work/host" > /dev/null
docker network inspect kind > /dev/null 2>&1 || docker network create kind > /dev/null
git init -q --bare -b main "$work/repos/gitops.git"
docker run -d --name clearance-git --network kind -v "$work/repos:/srv/git:ro" clearance-git-host:ci \
  -listen :8080 -log /tmp/register.log -port-file /tmp/port -token "" -git-root /srv/git > /dev/null
git_url="http://$(docker inspect -f '{{.NetworkSettings.Networks.kind.IPAddress}}' clearance-git):8080/git/gitops.git"
git config --global "url.file://$work/repos/gitops.git.insteadOf" "$git_url"

prepare_images follow-along > "$work/prepare.log" 2>&1 &
prepare=$!

cd "$work/reader"
# A keychain needs a session bus, and an unlocked keyring on it. The password protects nothing: the keyring is new and empty.
export here RELEASE STEPS git_url
# shellcheck disable=SC2016 # the inner bash expands these
dbus-run-session -- bash -euo pipefail -c '
  printf ci | gnome-keyring-daemon --unlock --components=secrets > /dev/null
  python3 "$here/follow_along.py" --release "$RELEASE" --steps "$STEPS" --git-url "$git_url"'
