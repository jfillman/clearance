- The gate clears a manifest-tree change at tier 0 only when its `render` check is `ok`. A failed, errored, unknown
  or missing `render` verdict now holds it at tier 2 (`checks:render`): an empty render could not be told from a
  failed one. A placeholder or empty-tree `treeDigest` on a manifest-tree change now adds `tree:unbound` at tier 1,
  not 0, so it clears only when `ci`, `provenance` and `render` are all ok. A consumer that sends no `render` verdict
  will now see empty manifest changes held. Terraform-plan subjects and agent definition releases are unchanged
  (docs/gate.md, tiers and "The manifest-tree digest").
