- Deployment gate: a new change no longer takes the grant of the version that runs. When a commit was registered while Argo CD still applied
  the version before it, or before that version's outcome had arrived, the core revoked the older version's token at once. With
  `Deny`, admission then refused the rest of the sync and every later correction of that version. The core now keeps the token and
  asks the cluster's Argo CD agent whether the version is in use, and revokes it when it is not. For everything else the older change
  is superseded at once, as before. Needs both the core and the agent of this release; with an older one of the two, the token is
  revoked at once ([upgrade note](docs/upgrade/notes-by-release.md#replaced-version-in-use)).
