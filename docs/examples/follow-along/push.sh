#!/usr/bin/env bash
# Commits and pushes the folder clearance/, asks Argo CD to look at Git now (it looks every three minutes by itself), and
# waits until it has applied the commit. It does not wait for web, your app: that one may be waiting for a person.
#
#   clearance/push.sh "what this change does"
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
git add clearance
git commit --quiet -m "${1:?say what the change does}"
git push --quiet
commit=$(git rev-parse HEAD)

for app in clearance-apps clearance clearance-argocd-agent witness; do
  state=""
  for try in $(seq 1 120); do
    if [ $((try % 12)) = 1 ]; then # ask, and ask again each minute
      err=$(kubectl -n argocd annotate application "$app" argocd.argoproj.io/refresh=normal --overwrite 2>&1 > /dev/null) ||
        case "$err" in *NotFound*) break ;; *) echo "$app: $err" >&2; exit 1 ;; esac # NotFound: a later step adds it
    fi
    sleep 5
    state=$(kubectl -n argocd get application "$app" -o jsonpath='{.status.sync.status} {.status.health.status} {.status.sync.revision} {.status.sync.revisions}')
    case "$state" in
      # The witness takes nothing from Git but its Application, so it has no commit to compare.
      "Synced Healthy "*"$commit"*) echo "$app: applied"; continue 2 ;;
      "Synced Healthy "*) if [ "$app" = witness ]; then echo "$app: applied"; continue 2; fi ;;
    esac
  done
  if [ -n "$state" ]; then
    echo "$app: not applied after ten minutes: $state" >&2
    echo "look at: kubectl -n argocd describe application $app" >&2
    exit 1
  fi
done
