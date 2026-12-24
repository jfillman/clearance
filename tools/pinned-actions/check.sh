#!/usr/bin/env bash
# Every third-party action is pinned by full commit SHA, with its version in a comment (`uses: o/r@<sha> # vX`).
# A tag can be moved to other code; a commit SHA cannot. Dependabot updates the SHA and the comment together.
# Local actions (./...) and docker:// references are not checked. Usage: check.sh [file...]
# (default: the workflows and the composite actions under terraform/, register/ and gate/).
set -euo pipefail
cd "$(dirname "$0")/../.."
if [ "$#" -eq 0 ]; then
  set -- .github/workflows/*.y*ml terraform/action.yml register/action.yml gate/action.yml
fi
bad=0
for f in "$@"; do
  while IFS= read -r hit; do
    line=${hit%%:*}; text=${hit#*:}
    ref=$(printf '%s' "$text" | sed -E 's/.*uses:[[:space:]]+//; s/[[:space:]]*#.*$//; s/[[:space:]]+$//')
    case "$ref" in ./*|docker://*) continue ;; esac
    if ! printf '%s' "$ref" | grep -Eq '@[0-9a-f]{40}$'; then
      echo "$f:$line: not pinned by commit SHA: $ref"; bad=1
    elif ! printf '%s' "$text" | grep -Eq '#[[:space:]]*v?[0-9]'; then
      echo "$f:$line: pinned, but no version comment (add '# vX.Y.Z'): $ref"; bad=1
    fi
  done < <(grep -nE '^[[:space:]]*-?[[:space:]]*uses:[[:space:]]' "$f" || true)
done
if [ "$bad" -ne 0 ]; then
  echo "Pin each action as uses: owner/repo@<40-hex commit SHA> # <tag>. Resolve a tag with:"
  echo "  gh api repos/<owner>/<repo>/commits/<tag> -q .sha"
  exit 1
fi
echo "all actions pinned by commit SHA"
