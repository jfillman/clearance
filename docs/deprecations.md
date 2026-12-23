---
summary: "The policy for removing a flag, route, field or setting, and the table of deprecated items with replacements and earliest removal dates."
brief: >-
  Clearance removes a flag, route, parameter, field or setting only after it has been deprecated in public, and
  only after at least 90 days and at least two minor releases, whichever is longer. The release that deprecates
  an item adds a Deprecated changelog entry naming the item, its replacement and the earliest removal date. A
  deprecated item keeps working: it logs one warning per process, increments the clearance_deprecated_use_total
  counter, and a deprecated HTTP route answers with the Deprecation, Sunset and Link headers. A deprecated
  command-line flag prints a warning to stderr. Each item has an id of the form D-short-name, and a test holds
  the table on this page to the registry in the code.
audience: [operate, author]
depth: 2
component: overview
---

# Deprecations

<figure class="clr-diagram" markdown>
![Upgrade, rollback and version skew: check, upgrade providers, upgrade the core, and the way back](visuals/upgrade.svg)
<figcaption>Deprecations are how a removal reaches an upgrade: announced in a release, removed no sooner than 90 days and two minor releases later.</figcaption>
<details class="clr-diagram-text"><summary>The diagram in words</summary>
Before an upgrade, clearance upgrade check compares the running install with the target release and names any release on the way that cannot be rolled back, so you take a backup first. A provider the new core would refuse is upgraded before the core, which applies its schema migrations at start, forward only. To roll back, start the older core, or restore the backup after a contract migration.
</details>
</figure>

Clearance removes a flag, route, parameter, field or setting only after it has been deprecated in public.

## Policy

- An item is removed only after at least 90 days and at least two minor releases since the release that deprecated it,
  whichever is longer.
- The release that deprecates an item adds a `Deprecated` entry to [`CHANGELOG.md`](https://github.com/jfillman/clearance/blob/main/CHANGELOG.md)
  (a file under `changes/deprecated/` in the pull request) naming the item, its replacement and the earliest removal date.
- A deprecated item keeps working until it is removed. Using one logs one warning per process that names the replacement
  and the removal date, and adds one to the counter `clearance_deprecated_use_total{item="<id>"}`.
- A deprecated HTTP route or parameter answers with the `Deprecation` header ([RFC 9745](https://www.rfc-editor.org/rfc/rfc9745)),
  the `Sunset` header ([RFC 8594](https://www.rfc-editor.org/rfc/rfc8594)) and a `Link` header with `rel="deprecation"`
  that points to this page.
- A deprecated command-line flag prints a warning to stderr, once per invocation.

## Deprecated items

Every item has an id of the form `D-<short-name>`. A test holds this table and the registry in `internal/deprecation` to the same ids.

| Id | Deprecated | Replacement | Deprecated in | Earliest removal |
| --- | --- | --- | --- | --- |
| `D-backstage-env` | The environment variables `BACKSTAGE_URL` and `BACKSTAGE_TOKEN_FILE` (the core and the api) | `CLEARANCE_DIRECTORY_URL` and `CLEARANCE_DIRECTORY_TOKEN_FILE` ([directory.md](directory.md)); the new name wins when both are set | v0.72.0 | v0.74.0, and not before 2027-03-16 |
| `D-backstage-values` | The clearance chart values `backstage.url`, `backstage.tokenAudience` and `backstage.tokenExpirationSeconds` | `directory.backstage.url`, `directory.backstage.tokenAudience` and `directory.backstage.tokenExpirationSeconds` ([directory.md](directory.md)); the new value wins when both are set | v0.72.0 | v0.74.0, and not before 2027-03-16 |
| `D-wait-job-fixed-name` | The wait Job's single fixed name `clearance-awaiting-approval`, still accepted by the `job-controller-wait-job` rule of the `clearance-observe-k8s` chart (`files/observe-rules.yaml`) | The per-Application name `clearance-awaiting-approval-<suffix>`, which the wait Job has had since v0.71.0; the rule already accepts it | v0.74.0 | v0.76.0, and not before 2027-03-16 |
| `D-legacy-gate-keys` | The gate's labels and annotations under the legacy product domain's prefix, read at `domainMigration.step: 3`: the namespace labels `/protected`, `/environment` and `/protected-by`, the Application annotations `/protect` and `/switched`, the wait Job's `/injected` label, and observe-k8s's own annotations (`observe-k8s.<legacy domain>/...`). Every reader still accepts them; the agent and the grant-expiry webhook log the first such read and count each one, and the admission policies keep a namespace labelled only under the legacy prefix protected ([product-domain.md](product-domain.md#the-migration-of-a-running-install)) | The same keys under the product domain: `<domain>/protected`, `<domain>/protect`, ... (writers use them alone from step 3) | v0.76.0 | v1.1.0 (the first minor release after v1.0.0, so every 1.0.x release reads them), and not before 2027-03-22 |
