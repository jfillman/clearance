- A `pr-auto-update` workflow that keeps pull requests with auto-merge on up to date with `main`, one at a time, using
  a GitHub App token so the branch update starts the checks. A branch that conflicts gets a `needs-rebase` label and one
  comment. See [CONTRIBUTING.md](CONTRIBUTING.md).
