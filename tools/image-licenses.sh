#!/usr/bin/env bash
# Builds every image the release publishes, for this machine's architecture, and checks that each one carries in /licenses
# a licence text for every module its Go programs say they were built from (tools/licenses check).
#
#   tools/image-licenses.sh            # all of them
#   tools/image-licenses.sh list       # name and Dockerfile, one per line
#
# The list is read from .github/workflows/release.yaml: the core's image (the Dockerfile at the root) and the matrix.
set -euo pipefail
cd "$(dirname "$0")/.."

list() {
  echo "clearance Dockerfile"
  sed -nE 's/^ *- \{name: ([a-z0-9-]+), dockerfile: ([^} ]+)\}.*$/\1 \2/p' .github/workflows/release.yaml
}
if [ "${1:-}" = list ]; then list; exit; fi

work=$(mktemp -d)
trap 'chmod -R u+rwX "$work"; rm -r "$work"' EXIT
go build -o "$work/licenses" ./tools/licenses
list > "$work/images"
[ "$(wc -l < "$work/images")" -ge 13 ] || { echo "release.yaml names fewer than 13 images" >&2; exit 1; }
failed=0
while read -r name file; do
  echo "== $name ($file)"
  docker build -q -f "$file" --build-arg VERSION=v0.0.0-ci -t "licenses-check/$name:ci" . < /dev/null
  mkdir "$work/$name"
  id=$(docker create "licenses-check/$name:ci" /none)
  docker export "$id" | tar -xpf - -C "$work/$name"
  docker rm "$id" > /dev/null
  "$work/licenses" check -tree "$work/$name" || failed=1
  if [ "$name" = clearance ]; then # the web UI's libraries are no Go modules
    head -n 1 "$work/$name/licenses/web-ui/THIRD-PARTY-LICENSES.txt" || failed=1
  fi
  echo "/licenses: $(find "$work/$name/licenses" -type f | wc -l | tr -d ' ') files, $(du -sk "$work/$name/licenses" | cut -f1) KiB; image: $(docker image inspect -f '{{.Size}}' "licenses-check/$name:ci") bytes"
done < "$work/images"
exit "$failed"
