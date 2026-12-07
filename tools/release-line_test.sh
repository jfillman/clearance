#!/usr/bin/env bash
# Tests for release-line.sh against a scratch repository with origin/main, a protected origin/release/1.2, an
# unprotected origin/release/1.3 and origin/feature, and a fake rules API. No network.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
tool="$here/release-line.sh"
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
cd "$tmp"
git init -q -b main repo && cd repo
export GIT_AUTHOR_NAME=t GIT_AUTHOR_EMAIL=t@example.com GIT_COMMITTER_NAME=t GIT_COMMITTER_EMAIL=t@example.com
c() { git commit -q --allow-empty -m "$1"; git rev-parse HEAD; }
base=$(c base)
git checkout -q -b release/1.2; r12=$(c fix12)
git checkout -q main; git checkout -q -b release/1.3; r13=$(c fix13)
git checkout -q main; git checkout -q -b feature; feat=$(c feat)
git checkout -q main; mainsha=$(c main2)
for b in main release/1.2 release/1.3 feature; do git update-ref "refs/remotes/origin/$b" "$(git rev-parse "$b")"; done

cat > "$tmp/rules" <<'RULES'
#!/usr/bin/env bash
case "$1" in
  main) echo 11; echo 22 ;;
  release/1.2) echo 22; echo 11 ;;
  release/1.3) echo 22 ;;
  *) ;;
esac
RULES
chmod +x "$tmp/rules"
export RELEASE_LINE_RULES_CMD="$tmp/rules"

fail=0
ok()  { # name expected-output tag sha
  out=$("$tool" check-tag "$3" "$4" 2>"$tmp/err") || { echo "FAIL: $1 refused: $(cat "$tmp/err")"; fail=1; return; }
  [ "$out" = "$2" ] || { echo "FAIL: $1 printed '$out', want '$2'"; fail=1; }
}
no()  { # name tag sha
  if "$tool" check-tag "$2" "$3" >/dev/null 2>"$tmp/err"; then echo "FAIL: $1 was accepted"; fail=1
  elif ! grep -q '^::error::' "$tmp/err"; then echo "FAIL: $1 refused without an ::error::"; fail=1; fi
}
ok "tag on main" main v1.4.0 "$mainsha"
ok "patch tag on main stays a main tag" main v1.4.1 "$mainsha"
ok "old main commit" main v1.2.0 "$base"
ok "patch on protected release/1.2" release/1.2 v1.2.1 "$r12"
no "Z = 0 on a release branch" v1.2.0 "$r12"
no "patch on an unprotected release/1.3" v1.3.1 "$r13"
no "patch tag for the wrong line" v1.3.1 "$r12"
no "tag on another branch" v1.2.1 "$feat"
no "non-semver tag on a release branch" v1.2.1-rc1 "$r12"
# a failing rules API refuses
printf '#!/usr/bin/env bash\nexit 1\n' > "$tmp/broken"; chmod +x "$tmp/broken"
RELEASE_LINE_RULES_CMD="$tmp/broken" no "rules API failure" v1.2.1 "$r12"

# the release notes step: a line tag never takes latest; a main tag keeps today's arguments
main_args=$("$tool" release-args v1.4.0 main | tr '\n' ' ')
[ "$main_args" = "--verify-tag --title Clearance v1.4.0 --notes-file notes.md " ] || { echo "FAIL: main args: $main_args"; fail=1; }
"$tool" release-args v1.2.1 release/1.2 | grep -qx -- '--latest=false' || { echo "FAIL: line tag lacks --latest=false"; fail=1; }
"$tool" release-args v1.4.0 main | grep -q -- '--latest' && { echo "FAIL: main tag passes a --latest flag"; fail=1; }
"$tool" release-args v1.4.0 '' >/dev/null 2>&1 && { echo "FAIL: release-args accepts an empty line"; fail=1; }
[ "$fail" = 0 ] || exit 1
echo "all release-line tests passed"
