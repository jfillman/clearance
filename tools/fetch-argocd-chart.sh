#!/usr/bin/env bash
# Downloads the argo-cd Helm chart tarball of one version into DIR, retried, and verifies it against the sha256 digest
# the argo-helm repository's index.yaml publishes for that version (a download that does not match is deleted and the
# script fails; the digest is never skipped). GitHub's release-asset downloads fail now and then with a transient
# error (a 618, an empty body) that a retry clears; a tarball already in DIR (a CI cache hit) is verified the same way
# and not downloaded again. Prints the tarball's path on stdout.
#
#   tools/fetch-argocd-chart.sh CHART_VERSION DIR
set -euo pipefail
version="${1:?usage: tools/fetch-argocd-chart.sh CHART_VERSION DIR}"
dir="${2:?usage: tools/fetch-argocd-chart.sh CHART_VERSION DIR}"
root="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=tools/retry.sh
. "$root/tools/retry.sh"

mkdir -p "$dir"
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
retry curl -fsSL -o "$tmp/index.yaml" https://argoproj.github.io/argo-helm/index.yaml >&2
meta="$(python3 - "$tmp/index.yaml" "$version" <<'PY'
import sys, yaml
idx = yaml.safe_load(open(sys.argv[1]))
hits = [e for e in idx["entries"]["argo-cd"] if e["version"] == sys.argv[2]]
assert len(hits) == 1, "argo-cd chart %s: %d entries in the index" % (sys.argv[2], len(hits))
d, u = hits[0]["digest"], hits[0]["urls"][0]
assert len(d) == 64 and all(c in "0123456789abcdef" for c in d), "bad digest in the index"
assert u.startswith("https://"), "chart url is not https"
print(d, u)
PY
)" || { echo "fetch-argocd-chart: cannot read argo-cd $version from the index" >&2; exit 1; }
want="${meta%% *}"; url="${meta#* }"
file="$dir/argo-cd-$version.tgz"

sum() { sha256sum "$1" | cut -d' ' -f1; }
if [ -f "$file" ] && [ "$(sum "$file")" = "$want" ]; then
  echo "fetch-argocd-chart: argo-cd $version already in $dir, digest ok" >&2
else
  rm -f "$file"
  retry curl -fsSL -o "$file.part" "$url" >&2
  got="$(sum "$file.part")"
  if [ "$got" != "$want" ]; then
    rm -f "$file.part"
    echo "fetch-argocd-chart: argo-cd $version digest $got, the index says $want" >&2
    exit 1
  fi
  mv "$file.part" "$file"
fi
echo "$file"
