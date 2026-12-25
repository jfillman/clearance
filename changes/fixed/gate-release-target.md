- `clearance gate release` compares the target too: the app, environment, cluster and repository of the cleared change
  must be the ones described now, with or without a clearance token. On a difference it exits 1 and names both targets.
  `clearance gate run` does the same before the apply ([docs/cli-gate.md](docs/cli-gate.md#the-commands)).
  So `release` now stops when one change id is used for a second environment, cluster, app or repository, when the repository
  was renamed after `hold`, and when a `terraform-plan` kind in `gate.yaml` was already held for another target with the same
  plan: hold once for each target.
  When the core answers no token, the line on stderr now says that it issued no live clearance token, and no longer names
  a missing signing key as the reason.
