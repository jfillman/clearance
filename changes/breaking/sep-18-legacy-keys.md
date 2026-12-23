- **The gate's remaining keys follow `domainMigration.step` (SEP-18).** The namespace labels `/protected`,
  `/environment` and `/protected-by`, the Application annotations `/protect` and `/switched`, the wait Job's `/injected`
  label (and its `/change` and `/injected` annotations), the agent pod's `/gate-rule-checksum` annotation, the grant-expiry
  webhook's name and observe-k8s's own annotations (`observe-k8s.<domain>/beat`, `/body-stripped`, `/body-dropped-oversize`)
  move to the product domain in the same three steps as the grants: written under the legacy prefix at step 1, under both
  at step 2 and under the domain's alone at step 3. **Every reader accepts both prefixes at every step**, so tenants'
  annotations and operators' labels keep working through 1.x; a legacy key read at step 3 logs one warning per process
  and counts in `clearance_deprecated_use_total{item="D-legacy-gate-keys"}` (the agent publishes its count as
  `legacyKeyReads` in `product-domain.json`). The admission policies and the webhook select a namespace labelled protected
  under either key (one binding, or webhook entry, per key; fail closed). At step 3 the webhook is named
  `grant-expiry.<domain>`, so its audit annotation is `grant-expiry.<domain>/expired-grant`; through step 2 it keeps its
  name. **What changes on a cluster:** with the legacy domain named, nothing (each chart renders what 0.75.0 rendered). At
  steps 1 and 2 the names on existing objects stay; a namespace labelled only under the domain is now protected too (the
  webhook's second entry, and `clearance product-domain policy`'s copy of the legacy policy for it). At step 3 the
  domain's keys are written, the agent adds them to the namespaces it labelled, and `clearance-protected-writes.<domain>`
  takes its namespace selector from two bindings (a second, `clearance-protected-writes-legacy-label.<domain>`). **One
  line to add:** the `clearance-observe-k8s` chart gains its own `domainMigration.step`, required with a domain other than
  the legacy one (a new install writes `domainMigration: {step: 3}`; the render's error says which to write). It may
  differ from the agent chart's. [docs/upgrade.md](docs/upgrade.md) has the table.
