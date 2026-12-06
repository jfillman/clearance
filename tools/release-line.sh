#!/usr/bin/env bash
# Release lines: where a release tag may sit, and how its GitHub Release is created (docs/releasing.md).
#
#   tools/release-line.sh check-tag <tag> <sha>     prints "main" or "release/X.Y"; exit 1 with ::error:: if refused
#   tools/release-line.sh release-args <tag> <main|release/X.Y>
#                                                   prints the `gh release create` arguments after the tag and the
#                                                   assets, one per line (the dry run the test asserts on)
#
# A tag is accepted when its commit is on origin/main, or when it is vX.Y.Z with Z > 0 and its commit is on
# origin/release/X.Y and that branch is covered by every ruleset that covers main (GET repos/{repo}/rules/branches/
# {branch}). A tag from a release line never becomes the latest release.
#
# Environment: GITHUB_REPOSITORY (for the rules API), GH_TOKEN. RELEASE_LINE_RULES_CMD, when set, replaces the API
# call: it is run as `$RELEASE_LINE_RULES_CMD <branch>` and prints one ruleset id per line (the tests use it).
set -euo pipefail

rules() { # ruleset ids that apply to a branch, sorted and unique; fails if the API call fails
  if [ -n "${RELEASE_LINE_RULES_CMD:-}" ]; then
    "$RELEASE_LINE_RULES_CMD" "$1" | sort -u
  else
    gh api --paginate "repos/${GITHUB_REPOSITORY}/rules/branches/${1}" --jq '.[].ruleset_id' | sort -u
  fi
}

check_tag() {
  local tag=$1 sha=$2 line
  if git merge-base --is-ancestor "$sha" origin/main; then echo main; return 0; fi
  if [[ ! $tag =~ ^v([0-9]+)\.([0-9]+)\.([0-9]+)$ ]]; then
    echo "::error::$tag ($sha) is not on main, and only vX.Y.Z tags can be cut from a release line" >&2; return 1
  fi
  local x=${BASH_REMATCH[1]} y=${BASH_REMATCH[2]} z=${BASH_REMATCH[3]}
  line="release/$x.$y"
  if [ "$z" = 0 ]; then
    echo "::error::$tag ($sha) is not on main; a vX.Y.0 tag is cut from main, only a patch release (Z > 0) comes from $line" >&2; return 1
  fi
  if ! git rev-parse --verify --quiet "refs/remotes/origin/$line" >/dev/null \
     || ! git merge-base --is-ancestor "$sha" "origin/$line"; then
    echo "::error::$tag ($sha) is on neither main nor origin/$line" >&2; return 1
  fi
  local want have id
  want=$(rules main) || { echo "::error::could not read the rules for main" >&2; return 1; }
  [ -n "$want" ] || { echo "::error::main reports no rulesets, so $line cannot be compared with it" >&2; return 1; }
  have=$(rules "$line") || { echo "::error::could not read the rules for $line" >&2; return 1; }
  for id in $want; do
    if ! grep -qx -- "$id" <<<"$have"; then
      echo "::error::$line is not protected by ruleset $id, which protects main; add release/* to that ruleset before tagging" >&2; return 1
    fi
  done
  echo "$line"
}

release_args() {
  local tag=$1 line=$2
  case $line in
    main | release/[0-9]*.[0-9]*) ;;
    *) echo "::error::release-args: line must be main or release/X.Y, got '$line'" >&2; return 1 ;;
  esac
  printf '%s\n' --verify-tag --title "Clearance $tag" --notes-file notes.md
  if [ "$line" != main ]; then printf '%s\n' --latest=false; fi
}

case "${1:-}" in
  check-tag) [ $# = 3 ] || { echo "usage: $0 check-tag <tag> <sha>" >&2; exit 2; }; check_tag "$2" "$3" ;;
  release-args) [ $# = 3 ] || { echo "usage: $0 release-args <tag> <line>" >&2; exit 2; }; release_args "$2" "$3" ;;
  *) echo "usage: $0 check-tag <tag> <sha> | release-args <tag> <line>" >&2; exit 2 ;;
esac
