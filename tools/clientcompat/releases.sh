#!/usr/bin/env bash
# The releases whose clients the check may take, newest first: releases.sh REPOSITORY
#
# A release that contains HEAD is not older than this checkout. Neither is one of a later release line: on a branch for
# patches of 0.79, the clients of 0.80 may call what this core does not have. The line is that of the newest release in
# HEAD's history. A patch of that line counts also when it was made on a branch of its own.
set -euo pipefail
versions() { grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' || true; }

newest=$(git -C "$1" tag -l 'v*' --merged HEAD --no-contains HEAD | versions | sort -V | tail -1)
[ -n "$newest" ] || { echo "releases.sh: no release tag in the history of HEAD" >&2; exit 1; }
end=${newest%.*}.999999
{ git -C "$1" tag -l 'v*' --no-contains HEAD | versions; echo "$end"; } | sort -V | sed "/^$end\$/,\$d" | sort -rV
