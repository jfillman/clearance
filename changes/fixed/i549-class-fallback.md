- A change under a kind pack (beta) is no longer recorded with the operational class `none` when it has items and no
  rule that fired names a class, or no rule fired. It is recorded as `availability`, the mapping's fallback, as a
  Kubernetes kind the mapping does not name already is. The pack format and the mapping version do not change, and
  records already written keep their class. `clearance kinds lint` warns about a rule with no `class`; its exit code
  does not change ([The clearance.kind/v1 format](docs/change-description.md)).
