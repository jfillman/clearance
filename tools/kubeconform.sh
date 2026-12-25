#!/usr/bin/env bash
# kubeconform.sh [ARGS...]: kubeconform on the manifests on stdin, with -strict -summary; ARGS go to kubeconform. The
# chart workflow's one way to call it.
# It reads the schemas kept in tools/schemas, for the Kubernetes version in versions.env there, and downloads nothing.
# A kind that has no schema there fails: add its file with tools/schemas/fetch.sh. CustomResourceDefinition is skipped
# by name, because neither source of the schemas has one for it.
set -euo pipefail
schemas="${KUBECONFORM_SCHEMAS:-$(cd "$(dirname "$0")" && pwd)/schemas}"
. "$schemas/versions.env"
work="$(mktemp -d)"
trap 'rm -r "$work"' EXIT
cat > "$work/in.yaml"
if [ ! -s "$work/in.yaml" ]; then
  echo "kubeconform.sh: no manifests on stdin" >&2
  exit 1
fi
rc=0
"${KUBECONFORM:-kubeconform}" -strict -summary -kubernetes-version "$KUBERNETES_VERSION" \
  -skip apiextensions.k8s.io/v1/CustomResourceDefinition \
  -schema-location "$schemas/kubernetes/v$KUBERNETES_VERSION/{{.ResourceKind}}{{.KindSuffix}}.json" \
  -schema-location "$schemas/crds/{{.Group}}/{{.ResourceKind}}_{{.ResourceAPIVersion}}.json" \
  "$@" - < "$work/in.yaml" > "$work/out" 2>&1 || rc=$?
cat "$work/out"
if grep -q 'could not find schema for' "$work/out"; then
  echo "kubeconform.sh: tools/schemas has no schema for a kind above. Add it: tools/schemas/fetch.sh <apiVersion> <Kind>" >&2
fi
exit "$rc"
