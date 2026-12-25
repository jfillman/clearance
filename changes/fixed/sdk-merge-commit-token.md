- `sdk/gate` accepts the clearance token of a pushed merge commit whose manifest tree was cleared on its pull request.
  `VerifyToken` compared the commit, which is the pull request's head in that token, and refused the change. For a
  `manifest-tree` described with no pull request it now compares the tree, target and repository, as the core does when
  it looks the change up. Every other token still has to name the commit.
