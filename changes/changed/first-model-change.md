- An edit to an agent definition that changes which model is listed first now waits for a person. A launcher runs
  the agent on the first model its definition lists, so the change is tier 2 in a definition review and at the gate, the same as adding a model,
  and the reason names the old and the new first model. Reordering the list used to be tier 0, "no change in authority",
  and removing the first model so that the next one takes its place used to be tier 1; policy cleared both. A reorder that
  keeps the first model is still no change, and removing a model that is not the first, or every model, is still tier 1
  ([docs/upgrade.md](docs/upgrade.md#0740-a-change-of-an-agents-first-model-waits-for-a-person)).
