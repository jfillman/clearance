- A change to a part of an agent definition's profile that Clearance does not read now waits for a person. Adding,
  changing or removing a profile section the agent-definition schema does not name is tier 2 in a definition review and at
  the gate, and the reason names the section and says Clearance does not read it; it used to be tier 0, "no change in
  authority", and cleared by policy. For a section a policy bundle names in `profile_sections`, the `apps` list keeps its
  rule and a change to any other field is tier 2. Reordering keys is not a change, and a definition with no such section
  tiers as before ([docs/upgrade.md](docs/upgrade.md#0730-more-agent-definition-edits-wait-for-a-person)).
