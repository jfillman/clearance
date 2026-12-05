#!/usr/bin/env bash
# DCO check: every non-merge commit in BASE..HEAD must carry a Signed-off-by trailer whose name and email equal
# that commit's author. Usage: tools/dco/check.sh BASE_SHA HEAD_SHA   (run inside the repository, full history).
# Merge commits (more than one parent, such as GitHub's merge-from-base commits) are skipped; every other commit is
# checked. Bash 3.2 safe. Exit 0 = all signed, 1 = at least one offender, 2 = usage or git error.
# DCO_EXEMPT_EMAIL, when set, exempts commits whose author email is exactly that address. The workflow sets it
# only on pull requests opened by Dependabot, to Dependabot's own address (architect board A-26, 2026-12-05);
# a person's commits in the same pull request are still checked.
set -u
if [ $# -ne 2 ]; then
  echo "usage: $0 BASE_SHA HEAD_SHA" >&2
  exit 2
fi
base=$1
head=$2
list=$(git rev-list --no-merges --reverse "$base..$head") || { echo "dco: git rev-list failed" >&2; exit 2; }
bad=0
checked=0
for sha in $list; do
  checked=$((checked + 1))
  name=$(git log -1 --format=%an "$sha")
  email=$(git log -1 --format=%ae "$sha")
  if [ -n "${DCO_EXEMPT_EMAIL:-}" ] && [ "$email" = "$DCO_EXEMPT_EMAIL" ]; then
    echo "exempt: $(git log -1 --format='%h  %an <%ae>  %s' "$sha")"
    continue
  fi
  want="Signed-off-by: $name <$email>"
  if ! git log -1 --format=%B "$sha" | tr -d '\r' | grep -Fxq -- "$want"; then
    bad=$((bad + 1))
    echo "NOT SIGNED OFF: $(git log -1 --format='%h  %an <%ae>  %s' "$sha")"
    echo "    expected trailer: $want"
  fi
done
echo "dco: checked $checked commit(s), $bad without a matching sign-off"
if [ "$bad" -ne 0 ]; then
  cat <<'MSG'

Every commit needs a Signed-off-by trailer that matches its author (see CONTRIBUTING.md).
Fix the last commit:      git commit --amend -s --no-edit
Fix every PR commit:      git rebase --signoff origin/main     (then: git push --force-with-lease)
Make sure user.name and user.email match the author shown above.
MSG
  exit 1
fi
exit 0
