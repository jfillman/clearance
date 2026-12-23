- A `self-gate` check on every pull request to this repository, in Warn (neutral, never required): Clearance's own core
  tiers the pull request, and an evidence bundle that `clearance verify` reads offline is uploaded as an artifact. It
  runs from the base branch's workflow (`pull_request_target`) and never runs the pull request's code. See
  [the self-gate](docs/self-gate.md).
