- The Kubernetes collector goes on when the core refuses the record of one event. Texts longer than the core takes are cut and end with their
  length and hash, and the record of an object that the core cannot store as it is has its hash. After a 400, or a 413
  for the size, it posts a shorter record under the same event id, which says what is left out
  ([the steps](docs/observe-k8s/design.md#refused-record)), and `clearance_observe_records_shortened_total` counts it. The same holds for an audit
  gap, and the `audit-gap` check fails while a gap could not be recorded.
