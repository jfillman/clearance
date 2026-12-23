- `D-legacy-gate-keys`: the gate's labels and annotations under the legacy product domain's prefix, read at
  `domainMigration.step: 3` (the namespace labels `/protected`, `/environment`, `/protected-by`, the Application annotations
  `/protect` and `/switched`, the wait Job's `/injected` label and observe-k8s's own annotations). Use the same keys under the
  product domain. Every reader keeps accepting them through 1.0.x; the earliest removal is v1.1.0, the first minor release
  after v1.0.0, and not before 2027-03-22 ([docs/deprecations.md](docs/deprecations.md)).
