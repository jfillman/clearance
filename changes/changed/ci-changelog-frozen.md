- CI: released sections of `CHANGELOG.md` are frozen. A new `changelog-frozen` job in the go workflow checks that each
  version's section reads as it did at its tag, so an entry added inside a released section (a branch cut before the
  release and merged after it) fails the pull request instead of rewriting that release's notes. Four sections edited
  after their tags before this check (0.43.0, 0.57.0, 0.62.0, 0.68.1) are pinned as they are. Contributor process only.
