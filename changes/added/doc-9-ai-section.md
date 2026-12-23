- Docs: a "Using Clearance with AI" section (`docs/ai/`): what an assistant can use (`llms.txt`, the bundles, the
  Markdown copies), a copy-paste install prompt pinned to the release (it verifies signatures, renders with
  `helm template`, asks before every change to a cluster, never weakens a setting and stops at a production cluster)
  and a docs prompt that answers only from a bundle, with a citation and the version. The docs build fills
  `{{ clearance_tag }}` and `{{ clearance_version }}` from the release, and each bundle now opens with the release it
  was built for.
