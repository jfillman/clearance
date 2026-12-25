#!/usr/bin/env bash
# Tests of kubeconform.sh with the real kubeconform (KUBECONFORM, or the one on PATH), and no network: the proxy it is
# given does not exist, so a download would fail.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
log="$(mktemp)"
trap 'rm "$log"' EXIT
export HTTPS_PROXY=http://127.0.0.1:1 HTTP_PROXY=http://127.0.0.1:1
fails=0
check() { # name, want status, a line the output must have, the manifests
  local rc=0
  printf '%s' "$4" | "$here/kubeconform.sh" > "$log" 2>&1 || rc=$?
  if [ "$rc" = "$2" ] && grep -qF -- "$3" "$log"; then
    echo "ok   $1"
  else
    echo "FAIL $1: status $rc (want $2), and the output must have: $3"; cat "$log"; fails=1
  fi
}
account='{apiVersion: v1, kind: ServiceAccount, metadata: {name: a}}'
check "a kind of Kubernetes" 0 "Valid: 1, Invalid: 0, Errors: 0, Skipped: 0" "$account"
check "a kind of another project" 0 "Valid: 1, Invalid: 0, Errors: 0, Skipped: 0" \
  '{apiVersion: monitoring.coreos.com/v1, kind: PrometheusRule, metadata: {name: a}, spec: {groups: []}}'
check "an unknown field is invalid" 1 "is invalid: " '{apiVersion: v1, kind: ServiceAccount, metadata: {name: a}, sepc: {}}'
check "a wrong type is invalid" 1 "is invalid: " \
  '{apiVersion: monitoring.coreos.com/v1, kind: PrometheusRule, metadata: {name: a}, spec: {groups: 5}}'
check "a kind with no schema here fails" 1 "tools/schemas/fetch.sh <apiVersion> <Kind>" \
  '{apiVersion: example.com/v1, kind: Widget, metadata: {name: a}}'
check "a kind with no schema fails beside a valid one" 1 "Valid: 1, Invalid: 0, Errors: 1, Skipped: 0" \
  "$account"$'\n---\n''{apiVersion: example.com/v1, kind: Widget, metadata: {name: a}}'
check "a CustomResourceDefinition is skipped" 0 "Skipped: 1" \
  '{apiVersion: apiextensions.k8s.io/v1, kind: CustomResourceDefinition, metadata: {name: a}}'
check "a CustomResourceDefinition of another version is not skipped" 1 "could not find schema" \
  '{apiVersion: apiextensions.k8s.io/v1beta1, kind: CustomResourceDefinition, metadata: {name: a}}'
# A newer Kubernetes version with no schemas fetched for it fails, and is not checked against the old ones.
newer="$(mktemp -d)"
cp -R "$here/schemas/." "$newer"
sed 's/^KUBERNETES_VERSION=.*/KUBERNETES_VERSION=1.99.0/' "$here/schemas/versions.env" > "$newer/versions.env"
KUBECONFORM_SCHEMAS="$newer" check "a new Kubernetes version without its schemas fails" 1 "tools/schemas/fetch.sh" "$account"
rm -r "$newer"
check "no manifests is a failure" 1 "no manifests on stdin" ""
exit "$fails"
