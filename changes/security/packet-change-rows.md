- `clearance packet`: a change that still waits for a second approval, or for the evidence ledger, is listed as `holding`, with no `clear_seq`,
  and is not in the human-cleared list until its wait ends. A change has one human-cleared row.
- `clearance packet`: an apply from before the change's clearance, or from after it ended with no new one, is not counted as cleared before
  apply; a later clearance or sync does not change that. An apply reported after the end that its provider says started before it is claimed only.
- The Map counts a change as decided when its wait ends, not at the first approval.
