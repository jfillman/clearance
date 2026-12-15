- The agent-definition schema is now Clearance's own, `schemas/agent-definition.schema.json` (still published as the
  release asset `agent-definition.schema.json`, now with an `$id` under the product's schema base). It accepts profile
  sections it does not know: the profile names the sections the core reads (`tierCeiling`, `tools`, `repos`, `models`,
  `network`, `compute`, `limits`, `apis`), and any other profile key must be an object, which the core passes through
  unread (`RawProfile`) for a policy bundle to read. Every definition the previous schema accepted parses and tiers as
  before. A platform that wants its own sections checked validates its definitions against a stricter schema of its
  own; the previous byte-for-byte comparison with another project's schema is gone.
