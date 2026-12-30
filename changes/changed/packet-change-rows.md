- Evidence packet: each approver has `approval_seq`, the record of that person's own approval, in packet.json, in the PDF and as the last column
  of `human-cleared.csv`. The printed line says why when there is none.
- Evidence packet: a change's `state` follows the gate. It can be `degraded`, a new value: a provider let a waiting change through while it could
  not reach the core. A refused attempt no longer makes a change `exception`, and neither does an exception about a change that was denied, had
  expired, was replaced by a newer one or is `degraded`, unless the window has an apply of it. A change from before the window starts at the
  state it had by then, and not at `holding`. If you filter on `state`, check the filter
  ([upgrade note](docs/upgrade/notes-by-release.md#packet-change-rows)).
- `clearance verify --sample` notes a sampled record that was one approval and not the clearance of its change.
