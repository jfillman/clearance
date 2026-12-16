- The wait Job's old fixed name `clearance-awaiting-approval` in the `job-controller-wait-job` rule of the
  `clearance-observe-k8s` chart (`D-wait-job-fixed-name`). Each Application's wait Job has had its own name,
  `clearance-awaiting-approval-<suffix>`, since 0.71.0, and the rule accepts both. Earliest removal: 0.76.0, and not
  before 2027-03-16 ([deprecations](docs/deprecations.md)).
