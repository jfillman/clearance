- A change to a part of an agent definition's profile that Clearance does not read now waits for a person. Adding,
  changing or removing a profile section the agent-definition schema does not name is tier 2 in a definition review and at
  the gate, and the reason names the section and says Clearance does not read it; it used to be tier 0, "no change in
  authority", and cleared by policy. This holds whoever made the edit: a person's edit to a section Clearance cannot read
  waits at the agent release for a clearance. For a section a policy bundle names in `profile_sections`, a change to any
  field but `apps` is tier 2, and so is removing the section, emptying its `apps` list, dropping the `apps` key, or
  changing a missing `apps` to an empty list or back, since the bundle may read those as no limit. Removing one app from a
  list that still names others stays tier 1, and adding one stays tier 3. Reordering keys is not a change, and a
  definition with no such section tiers as before
  ([docs/upgrade.md](docs/upgrade.md#0730-more-agent-definition-edits-wait-for-a-person)).
