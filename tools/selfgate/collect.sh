#!/usr/bin/env bash
# shellcheck disable=SC1091
# Fetches what the self-gate needs to know about a pull request, through the GitHub API only, one JSON file per call
# (tools/selfgate reads them). It never checks out or runs anything the pull request contains. Needs `gh` and a
# read-only token (GH_TOKEN) with pull-requests: read, checks: read (the check runs) and contents: read.
#
#   REPO=owner/name PR_NUMBER=123 tools/selfgate/collect.sh OUTDIR
set -euo pipefail
out="${1:?usage: collect.sh OUTDIR}"
: "${REPO:?}" "${PR_NUMBER:?}"
case "$PR_NUMBER" in '' | *[!0-9]*) echo "collect: PR_NUMBER is a number" >&2; exit 2 ;; esac
printf '%s' "$REPO" | grep -Eq '^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$' || { echo "collect: REPO is owner/name" >&2; exit 2; }
mkdir -p "$out"
. "$(dirname "$0")/../retry.sh"
api() { retry gh api "$@"; }
api "repos/$REPO/pulls/$PR_NUMBER" > "$out/pr.json"
head=$(jq -r .head.sha "$out/pr.json")
printf '%s' "$head" | grep -Eq '^[0-9a-f]{40}$' || { echo "collect: no head commit" >&2; exit 1; }
# The check is posted on HEAD_SHA (the event's head): if the pull request has moved on, say so rather than judge one commit
# and post on another. The run ends as a "no decision" check.
if [ -n "${HEAD_SHA:-}" ] && [ "$head" != "$HEAD_SHA" ]; then
  echo "collect: the pull request is now at $head; this run was for $HEAD_SHA" >&2; exit 1
fi
api --paginate --slurp "repos/$REPO/pulls/$PR_NUMBER/files?per_page=100" > "$out/files.json"
api --paginate --slurp "repos/$REPO/pulls/$PR_NUMBER/commits?per_page=100" > "$out/commits.json"
api --paginate --slurp "repos/$REPO/pulls/$PR_NUMBER/reviews?per_page=100" > "$out/reviews.json"
api --paginate --slurp "repos/$REPO/commits/$head/check-runs?per_page=100" > "$out/checks.json"
echo "collect: pull request $PR_NUMBER at $head"
