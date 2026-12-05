#!/usr/bin/env bash
# Tests for tools/dco/check.sh, on throwaway repositories. Run: tools/dco/check_test.sh
set -u
here=$(cd "$(dirname "$0")" && pwd)
check="$here/check.sh"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
fails=0

new_repo() { # $1 = dir
  mkdir -p "$1" && cd "$1" || exit 2
  git init -q .
  git config user.name "Ada Dev"
  git config user.email "ada@example.org"
  git config commit.gpgsign false
  echo base > f && git add f && git commit -q -s -m base
  base=$(git rev-parse HEAD)
}
commit() { # $1 = file content, rest = git commit args
  c=$1; shift
  echo "$c" >> "f-$c" && git add . && git commit -q "$@"
}
expect() { # name want_rc
  "$check" "$base" HEAD > "$tmp/out" 2>&1
  rc=$?
  if [ "$rc" -eq "$2" ]; then echo "ok   $1"; else echo "FAIL $1 (rc=$rc, want $2)"; cat "$tmp/out"; fails=$((fails + 1)); fi
}

new_repo "$tmp/allsigned"; commit a -s -m one; commit b -s -m two
expect "all signed passes" 0

new_repo "$tmp/oneunsigned"; commit a -s -m one; commit b -m two
expect "one unsigned fails" 1
grep -q "two" "$tmp/out" || { echo "FAIL offender not printed"; fails=$((fails + 1)); }

new_repo "$tmp/wrongemail"; commit a -m one -m "Signed-off-by: Ada Dev <other@example.org>"
expect "different email fails" 1

new_repo "$tmp/wrongname"; commit a -m one -m "Signed-off-by: Someone Else <ada@example.org>"
expect "different name fails" 1

new_repo "$tmp/merge"; commit a -s -m one
git checkout -q -b side "$base"; commit s -s -m side
git checkout -q -; git merge -q --no-ff --no-edit side -m "Merge side (unsigned)"
git log -1 --format=%B | grep -q Signed-off-by && { echo "FAIL setup: merge is signed"; fails=$((fails + 1)); }
expect "unsigned merge commit skipped" 0

new_repo "$tmp/mergeplusbad"; commit a -s -m one
git checkout -q -b side "$base"; commit s -m unsigned-side
git checkout -q -; git merge -q --no-ff --no-edit side -m "Merge side"
expect "non-merge commit inside a merge is still checked" 1

bot="49699333+dependabot[bot]@users.noreply.github.com"
new_repo "$tmp/bot"; git -c user.name="dependabot[bot]" -c user.email="$bot" commit -q --allow-empty -m "bump x"
expect "unsigned bot commit fails without the exemption" 1
DCO_EXEMPT_EMAIL="$bot"
export DCO_EXEMPT_EMAIL
expect "unsigned bot commit passes with the exemption" 0
commit h -m "human, unsigned"
expect "a person's unsigned commit still fails with the exemption set" 1
unset DCO_EXEMPT_EMAIL

[ "$fails" -eq 0 ] && echo "all tests passed" || { echo "$fails failure(s)"; exit 1; }
