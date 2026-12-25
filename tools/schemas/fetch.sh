#!/usr/bin/env bash
# Downloads the schemas tools/kubeconform.sh reads, at the versions in versions.env (README.md).
#
#   tools/schemas/fetch.sh <apiVersion> <Kind>   add one kind, for example: fetch.sh batch/v1 CronJob
#   tools/schemas/fetch.sh                       download every file again; the files of an older Kubernetes are replaced
set -euo pipefail
cd "$(dirname "$0")"
. ./versions.env
k8s_url="https://raw.githubusercontent.com/yannh/kubernetes-json-schema/$KUBERNETES_SCHEMAS_COMMIT"
crds_url="https://raw.githubusercontent.com/datreeio/CRDs-catalog/$CRDS_CATALOG_COMMIT"
k8s_dir="kubernetes/v$KUBERNETES_VERSION"

get() { # url, file: the file changes only when the whole download worked
  mkdir -p "$(dirname "$2")"
  if curl -fsSL --retry 3 --max-time 60 -o "$2.new" "$1"; then
    mv "$2.new" "$2"
  else
    rm -f "$2.new"
    return 1
  fi
}

case $# in
  0)
    for f in kubernetes/v*/*.json; do
      new="$k8s_dir/${f##*/}"
      get "$k8s_url/v$KUBERNETES_VERSION-standalone-strict/${f##*/}" "$new"
      if [ "$f" != "$new" ]; then rm "$f"; fi
    done
    for f in crds/*/*.json; do
      case $f in crds/route.openshift.io/*) continue ;; esac # not from the catalog
      get "$crds_url/${f#crds/}" "$f"
    done
    get "$k8s_url/LICENSE" kubernetes/LICENSE
    get "$crds_url/LICENSE" crds/LICENSE
    ;;
  2)
    kind="$(printf '%s' "$2" | tr '[:upper:]' '[:lower:]')" version="${1##*/}" group=""
    case $1 in */*) group="${1%/*}" ;; esac
    builtin="$kind${group:+-${group%%.*}}-$version.json"
    get "$k8s_url/v$KUBERNETES_VERSION-standalone-strict/$builtin" "$k8s_dir/$builtin" 2>/dev/null ||
      { [ -n "$group" ] && get "$crds_url/$group/${kind}_$version.json" "crds/$group/${kind}_$version.json"; } ||
      { echo "fetch.sh: neither source has a schema for $1 $2" >&2; exit 1; }
    ;;
  *) echo "usage: $0 [<apiVersion> <Kind>]" >&2; exit 2 ;;
esac
