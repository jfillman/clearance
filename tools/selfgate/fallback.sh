#!/usr/bin/env bash
# Writes a neutral "no decision" check when tools/selfgate itself could not be built or run: the one place the check is
# made without it. Arguments: OUTDIR HEAD_SHA WHY. WHY is untrusted text for all this script knows, so it goes through jq
# as data and is cut short.
set -euo pipefail
out=$1 head=$2 why=$3
jq -n --arg head "$head" --arg why "${why:0:300}" '{
  name: "self-gate", head_sha: $head, status: "completed", conclusion: "neutral",
  output: {title: "no decision this time",
           summary: ("The self-gate could not reach a decision: " + $why + "\n\nThis check only warns. It never blocks a merge and is not a required check.")}}' \
  > "$out/check.json"
jq -r .output.summary "$out/check.json" > "$out/summary.md"
