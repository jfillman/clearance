#!/usr/bin/env bash
# The documented installs of the Argo CD plugin, rendered: does the sidecar get the helm and kustomize of the Argo CD beside it?
#
#   tools/cmp-installs-check.sh ARGO_CD_CHART_TGZ [INSTALL_YAML]
#
# - each example file for the official argo-cd chart, as it is, with another tag for all of Argo CD (global.image.tag), and with
#   another image for the repo-server only (repoServer.image): the init container must follow the repo-server's image each time;
# - the kustomization and the patch of docs/install-argocd-plugin/sidecar.md, as they stand there, on the upstream install.yaml
#   (the file given, or the one the page names, downloaded), as it is and with an `images:` entry.
#
# tools/cmp-tools-check.py is the check. No cluster and no container; needs helm, kustomize, python3 with PyYAML. The Argo CD
# Operator's example is checked by internal/tools/charttest: the operator fills in no image, so there is nothing to render.
set -euo pipefail

chart="${1:?usage: tools/cmp-installs-check.sh ARGO_CD_CHART_TGZ [INSTALL_YAML]}"
install="${2:-}"
root="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=tools/retry.sh
. "$root/tools/retry.sh"
work="$(mktemp -d)"
trap 'rm -r "$work"' EXIT

check() { python3 "$root/tools/cmp-tools-check.py" "$@"; }

for values in argo-cd-repo-server-values.yaml argo-cd-repo-server-ha-values.yaml follow-along/argocd-values.yaml; do
  echo "== docs/examples/$values"
  render() { helm template argocd "$chart" -n argocd -f "$root/docs/examples/$values" "$@" > "$work/argocd.yaml"; }
  render
  check "$work/argocd.yaml"
  render --set global.image.tag=v0.0.1
  check "$work/argocd.yaml" quay.io/argoproj/argocd:v0.0.1
  render --set repoServer.image.repository=registry.example.test/argocd --set repoServer.image.tag=v0.0.2
  check "$work/argocd.yaml" registry.example.test/argocd:v0.0.2
done

echo "== the kustomization in docs/install-argocd-plugin/sidecar.md"
overlay="$work/overlay"
mkdir "$overlay"
# A YAML block whose first line is `# <file>` is that file.
awk -v dir="$overlay" '
  /^```yaml$/ { first = 1; next }
  /^```$/ { file = "" }
  first { first = 0; file = ""; if ($0 ~ /^# (kustomization|repo-server-clearance-cmp)\.yaml$/) file = dir "/" $2; next }
  file { print > file }' "$root/docs/install-argocd-plugin/sidecar.md"
url="$(sed -n 's/^ *- \(https:.*install\.yaml\)$/\1/p' "$overlay/kustomization.yaml")"
[ -n "$url" ] && [ -s "$overlay/repo-server-clearance-cmp.yaml" ] || { echo "the page has no kustomization with its patch"; exit 1; }
if [ -n "$install" ]; then cp "$install" "$overlay/install.yaml"; else retry curl -fsSL -o "$overlay/install.yaml" "$url"; fi
sed "s#$url#install.yaml#" "$overlay/kustomization.yaml" > "$work/k.yaml" && mv "$work/k.yaml" "$overlay/kustomization.yaml"
kustomize build "$overlay" > "$work/argocd.yaml"
check "$work/argocd.yaml"
echo 'images: [{name: quay.io/argoproj/argocd, newName: registry.example.test/argocd, newTag: v0.0.3}]' >> "$overlay/kustomization.yaml"
kustomize build "$overlay" > "$work/argocd.yaml"
check "$work/argocd.yaml" registry.example.test/argocd:v0.0.3
echo "cmp-installs-check: PASS"
