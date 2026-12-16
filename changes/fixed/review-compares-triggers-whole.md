- A definition review and the gate no longer miss a changed trigger of a known type. Triggers were compared by their fields
  joined as text, so two different ones could read the same: an `event` trigger with the binding key `k|brokerRef=b`
  replaced by one with the binding key `k` and the `brokerRef` `b` was tier 0, "no change in authority". They are now
  compared as canonical JSON, every field but `maxPerHour`, and that edit is tier 2 and waits for a person; its reasons
  show the JSON of both triggers, so a reader can tell them apart. `maxPerHour`
  keeps its rule (higher is tier 2, lower is tier 1). A repeated trigger now counts as well: of several that differ in
  `maxPerHour` alone only the last was read, so one with a higher cap listed before it was not seen
  ([docs/upgrade.md](docs/upgrade.md#0730-more-agent-definition-edits-wait-for-a-person)).
