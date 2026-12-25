#!/usr/bin/env bash
# Tests of kubeconform.sh with a fake kubeconform: only a failed download is tried again.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
tmp="$(mktemp -d)"
trap 'rm -r "$tmp"' EXIT
# The fake prints the file named by its call's number and fails unless that file holds only a summary.
cat > "$tmp/fake" <<'F'
#!/usr/bin/env bash
n=$(( $(cat "$FAKE/calls") + 1 )); echo "$n" > "$FAKE/calls"
cat > "$FAKE/stdin.$n"
cat "$FAKE/$n"
! grep -qE 'is invalid|failed' "$FAKE/$n"
F
chmod +x "$tmp/fake"
ok='Summary: 1 resource found parsing stdin - Valid: 1, Invalid: 0, Errors: 0, Skipped: 0'
bad='stdin - Service a is invalid: problem validating schema.'
down='stdin - Service a failed validation: failed downloading schema at https://example.com/service-v1.json: timeout'
other='stdin - Widget a failed validation: could not find schema for Widget'
fails=0
check() { # name, want status, want calls, then the output of each call
  local name="$1" want="$2" calls="$3" rc=0 i=0 out
  shift 3
  export FAKE="$tmp/case"
  mkdir -p "$FAKE"; echo 0 > "$FAKE/calls"
  for out in "$@"; do i=$((i + 1)); printf '%s\n' "$out" > "$FAKE/$i"; done
  echo 'kind: Service' | KUBECONFORM="$tmp/fake" KUBECONFORM_RETRY_DELAY=0 "$here/kubeconform.sh" > "$FAKE/log" 2>&1 || rc=$?
  if [ "$rc" = "$want" ] && [ "$(cat "$FAKE/calls")" = "$calls" ] && [ "$(cat "$FAKE/stdin.$calls")" = 'kind: Service' ]; then
    echo "ok   $name"
  else
    echo "FAIL $name: status $rc (want $want), $(cat "$FAKE/calls") calls (want $calls)"; cat "$FAKE/log"; fails=1
  fi
  rm -r "$FAKE"
}
check "valid" 0 1 "$ok"
check "an invalid object fails at the first try" 1 1 "$bad" "$ok"
check "a failed download is tried again" 0 2 "$down" "$ok"
check "three failed downloads fail" 1 3 "$down" "$down" "$down" "$ok"
check "an invalid object beside a failed download fails at the first try" 1 1 "$bad"$'\n'"$down" "$ok"
check "an invalid object found on the second try fails" 1 2 "$down" "$bad" "$ok"
check "a schema that does not exist is not tried again" 1 1 "$other" "$ok"
rc=0; KUBECONFORM="$tmp/fake" "$here/kubeconform.sh" < /dev/null > /dev/null 2>&1 || rc=$?
if [ "$rc" = 1 ]; then echo "ok   no manifests is a failure"; else echo "FAIL no manifests: status $rc"; fails=1; fi
exit "$fails"
