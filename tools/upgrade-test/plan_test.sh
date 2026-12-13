#!/usr/bin/env bash
# Tests for plan.sh: tag lists on stdin, the matrix JSON on stdout. No network, no git.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
tool="$here/plan.sh"
fail=0
ok() { # name expected-json tag...
  local name="$1" want="$2"; shift 2
  local got
  got="$(printf '%s\n' "$@" | "$tool" 2>/dev/null)" || { echo "FAIL: $name: plan.sh failed"; fail=1; return; }
  [ "$got" = "$want" ] || { echo "FAIL: $name: got $got, want $want"; fail=1; }
}
ok "latest tag and the latest patch of the previous minor" '{"from":["v0.68.2","v0.67.3"]}' v0.67.0 v0.67.3 v0.68.0 v0.68.2
ok "input order does not matter, and 0.10 sorts after 0.9" '{"from":["v0.10.1","v0.9.4"]}' v0.10.1 v0.9.0 v0.9.4 v0.10.0
ok "a new minor tag shifts both legs" '{"from":["v0.69.0","v0.68.2"]}' v0.67.0 v0.68.0 v0.68.2 v0.69.0
ok "a pre-release tag is ignored" '{"from":["v0.68.2","v0.67.0"]}' v0.67.0 v0.68.2 v0.69.0-rc.1
ok "a pre-release alone does not add a leg" '{"from":["v0.1.1"]}' v0.1.0 v0.1.1 v0.2.0-rc.1
ok "a single minor is one leg" '{"from":["v0.1.1"]}' v0.1.0 v0.1.1
ok "a single tag is one leg" '{"from":["v0.5.0"]}' v0.5.0
if printf 'v0.2.0-rc.1\nnot-a-tag\n' | "$here/plan.sh" >/dev/null 2>&1; then echo "FAIL: no stable tag was accepted"; fail=1; fi
[ "$fail" = 0 ] && echo "plan_test: ok"
exit "$fail"
