#!/usr/bin/env bash
# kubeconform.sh [ARGS...]: kubeconform on the manifests on stdin, with -strict -summary for Kubernetes 1.35.0; ARGS go
# to kubeconform. The chart workflow's one way to call it.
# A schema that could not be downloaded is tried again, at most three tries in all; the last try's result stands. Any other
# failure, an invalid object first of all, ends it at the first try. KUBECONFORM_CACHE is the folder of downloaded schemas,
# which the calls of one job share.
set -euo pipefail
bin="${KUBECONFORM:-kubeconform}" delay="${KUBECONFORM_RETRY_DELAY:-10}"
work="$(mktemp -d)"
trap 'rm -r "$work"' EXIT
cat > "$work/in.yaml"
if [ ! -s "$work/in.yaml" ]; then
  echo "kubeconform.sh: no manifests on stdin" >&2
  exit 1
fi
cache="${KUBECONFORM_CACHE:-$work/cache}"
mkdir -p "$cache"
for try in 1 2 3; do
  rc=0
  "$bin" -strict -summary -kubernetes-version 1.35.0 -cache "$cache" "$@" - < "$work/in.yaml" > "$work/out" 2>&1 || rc=$?
  cat "$work/out"
  if [ "$rc" = 0 ] || [ "$try" = 3 ] || ! grep -q 'failed downloading schema' "$work/out" || grep -q ' is invalid: ' "$work/out"; then
    exit "$rc"
  fi
  echo "kubeconform.sh: try $try could not download a schema, again in ${delay}s" >&2
  sleep "$delay"
done
