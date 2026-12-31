#!/usr/bin/env bash
# Released clients read the answers of this checkout's contract (issue 766; docs/consumers.md, "Client compatibility"). For
# each release, its Python wheel (the published one) and its Go client (the source at its tag) call every route they have a
# method for, and get an answer that follows contract/clearance-core.json with every optional field present:
#
#   default mode   the answer is read, and every field that the release's own contract names is right
#   strict mode    an answer with a field the release does not know is refused, and the error names the field
#
#   tools/clientcompat/run.sh [vX.Y.Z...]   default: the last two releases before HEAD (releases.sh)
#
# A release of another major contract revision is skipped: the promise does not cover it. When every release was skipped, the
# check says so in a warning. Needs git with the release tags, go, python3 and curl.
#
# When it fails: a published client cannot be repaired, so change the contract, not this check. Give the field its old name
# and type back, and add the new one beside it. A change that must break released clients needs a new major contract revision
# (docs/consumers.md). An exception needs the architect's yes, and its reason in the release notes.
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../.." && pwd)
# shellcheck source=tools/retry.sh
. "$root/tools/retry.sh"
contract=contract/clearance-core.json
releases=https://github.com/jfillman/clearance/releases/download
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
fail=0
tried=0
compared=0

fetch() { retry curl -fsSL -o "$2" "$1"; }
revision() { python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["info"]["version"])' "$1"; }

if [ $# -gt 0 ]; then wanted=$# tags=$*
else
  # A release that was not published, or not yet, has a tag and no files: the one before it is taken then, as in chart.yaml.
  wanted=2
  tags=$("$here/releases.sh" "$root" | sed -n 1,4p)
fi
now=$(revision "$root/$contract")

for tag in $tags; do
  [ "$tried" -lt "$wanted" ] || break
  dir=$work/$tag
  mkdir -p "$dir/src/clientcompat"
  wheel=clearance_core_client-${tag#v}-py3-none-any.whl
  if ! fetch "$releases/$tag/SHA256SUMS" "$dir/SHA256SUMS" || ! fetch "$releases/$tag/$wheel" "$dir/$wheel"; then
    [ $# -eq 0 ] || { echo "$tag has no published wheel"; exit 1; }
    echo "::warning::$tag has no published wheel; trying the release before it"
    continue
  fi
  tried=$((tried + 1))
  grep -E "[ *]$wheel\$" "$dir/SHA256SUMS" > "$dir/sum" || { echo "$tag: SHA256SUMS does not name $wheel"; exit 1; }
  (cd "$dir" && if command -v sha256sum > /dev/null; then sha256sum -c --quiet sum; else shasum -a 256 -c sum > /dev/null; fi)
  git -C "$root" archive "$tag" | tar -x -C "$dir/src"
  then=$(revision "$dir/src/$contract")
  if [ "${then%%.*}" != "${now%%.*}" ]; then
    echo "== $tag: contract $then, and this checkout's is $now: another major revision, skipped"
    continue
  fi
  compared=$((compared + 1))
  echo "== $tag: contract $then, read against $now"
  python3 "$here/answers.py" "$root/$contract" "$dir/src/$contract" > "$dir/cases.json" || { fail=1; continue; }
  python3 -m venv "$dir/venv"
  "$dir/venv/bin/pip" install --quiet --disable-pip-version-check --no-index --no-deps "$dir/$wheel"
  "$dir/venv/bin/python" "$here/python_client.py" "$dir/cases.json" || fail=1
  # The driver is this checkout's; the client it is built with is the release's.
  # The release's Go module can have another path than this checkout's: the driver imports the release's.
  module=$(sed -n 's/^module //p' "$dir/src/go.mod")
  sed "s|\"[^\"]*/clearance/client\"|\"$module/client\"|" "$here/goclient/main.go" > "$dir/src/clientcompat/main.go"
  (cd "$dir/src" && go run ./clientcompat "$dir/cases.json") || fail=1
done
[ "$tried" -eq 0 ] || [ "$compared" -gt 0 ] ||
  echo "::warning::no released client was compared: every release tried has another major contract revision than $now"
[ "$tried" -eq "$wanted" ] || { echo "found $tried of $wanted releases to try"; exit 1; }
exit "$fail"
