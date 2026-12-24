#!/usr/bin/env bash
# Reports a failed strict latency run (.github/workflows/gateway-latency.yaml): opens an issue labelled latency-gate, or
# comments on the one already open. Reads RUN_URL and CORE_P99_MS (empty when the run did not measure it); gh reads
# GH_TOKEN and the repository from the checkout.
set -euo pipefail

: "${RUN_URL:?}"
p99=${CORE_P99_MS:-}
if [ -z "$p99" ]; then
  what="The run failed before it measured the core's decision p99, so the 50 ms target was not checked."
elif awk -v p="$p99" 'BEGIN { exit !(p >= 50) }'; then
  what="The core's decision p99 was ${p99} ms; the target is under 50 ms (ADR 0009 decision 11)."
else
  what="The core's decision p99 was ${p99} ms, within the 50 ms target: another check of the conformance test, or a later step, failed."
fi
body=$(printf 'The strict gateway latency run failed: %s\n\n%s\n' "$RUN_URL" "$what")

gh label create latency-gate --color B60205 --description "The scheduled gateway latency run failed" 2>/dev/null || true
open=$(gh issue list --label latency-gate --state open --json number --jq '.[0].number // empty')
if [ -n "$open" ]; then
  gh issue comment "$open" --body "$body"
else
  gh issue create --title "The scheduled gateway latency gate failed" --label latency-gate --body "$body"
fi
