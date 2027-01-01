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
| `D-ledger-values` | The `clearance` chart value `ledger.existingSecret`, and `ledger.key` given as a string | `ledger.key.existingSecret` and `ledger.key.item` ([the ledger](core/ledger.md)) | v0.82.0 (out of use since v0.60.0) | The next major version of the chart, and not before 2027-04-05 |
| `D-argo-controller-subject` | The `clearance-observe-k8s` chart value `rules.argoControllerSubject`; when set it wins over the new value | `argocd.applicationControllerServiceAccount` | v0.82.0 (out of use since v0.69.0) | The next major version of the chart, and not before 2027-04-05 |
| `D-go-client-allow-unknown-fields` | The Go client's field `Options.AllowUnknownFields` (`client`). It is ignored, and nothing logs or counts its use | Nothing: unknown response fields are tolerated by default; `Options.StrictResponses` refuses them | v0.82.0 (out of use since v0.64.0) | v0.84.0, and not before 2027-04-05 |
| `D-wait-job-fixed-name` | The wait Job's single fixed name `clearance-awaiting-approval`, still accepted by the `job-controller-wait-job` rule of the `clearance-observe-k8s` chart (`files/observe-rules.yaml`) | The per-Application name `clearance-awaiting-approval-<suffix>`, which the wait Job has had since v0.71.0; the rule already accepts it | v0.74.0 | v0.76.0, and not before 2027-03-17 |
| `D-legacy-gate-keys` | The gate's labels and annotations under the legacy product domain's prefix, read at `domainMigration.step: 3`: the namespace labels `/protected`, `/environment` and `/protected-by`, the Application annotations `/protect` and `/switched`, the wait Job's `/injected` label, and observe-k8s's own annotations (`observe-k8s.<legacy domain>/...`). Every reader still accepts them; the agent and the grant-expiry webhook log the first such read and count each one, and the admission policies keep a namespace labelled only under the legacy prefix protected ([product-domain.md](product-domain.md#the-migration-of-a-running-install)) | The same keys under the product domain: `<domain>/protected`, `<domain>/protect`, ... (writers use them alone from step 3) | v0.76.0 | v1.1.0 (the first minor release after v1.0.0, so every 1.0.x release reads them), and not before 2027-03-24 |
| `D-values-audience` | The `clearance` chart value `audience` | `auth.workload.audience` | v0.79.0 | The next major version of the chart, and not before 2027-04-01 |
| `D-values-signing` | The `clearance` chart value `signing` | `token.signingKey`; a mix that gives another Secret or key stops the render | v0.79.0 | The next major version of the chart, and not before 2027-04-01 |
| `D-values-agents` | The `clearance` chart value `agents` | `agentDefinitions` | v0.79.0 | The next major version of the chart, and not before 2027-04-01 |
| `D-values-foreign-cluster` | The `clearance` chart value `foreignCluster` | An entry of `foreignClusters`; needs https addresses and restarts the core; while the old block is set it works as before, beside the list | v0.79.0 | The next major version of the chart, and not before 2027-04-01 |
| `D-values-authzen` | The `clearance` chart value `authzen` | `core.authzen` | v0.79.0 | The next major version of the chart, and not before 2027-04-01 |
| `D-values-rbac` | The `clearance` chart value `rbac` | `auth.workload.authDelegator` | v0.79.0 | The next major version of the chart, and not before 2027-04-01 |
| `D-values-route` | The `clearance` chart value `route` | `openshiftRoutes` | v0.79.0 | The next major version of the chart, and not before 2027-04-01 |
| `D-values-vocabulary-gate-outside-groups` | The `clearance` chart value `vocabulary.gateOutsideGroups` | `gate.outsideGroups` | v0.79.0 | The next major version of the chart, and not before 2027-04-01 |
| `D-values-vocabulary-gate-owner-fallback` | The `clearance` chart value `vocabulary.gateOwnerFallback` | `gate.ownerFallback` | v0.79.0 | The next major version of the chart, and not before 2027-04-01 |
| `D-values-vocabulary-gate-release-stamps` | The `clearance` chart value `vocabulary.gateReleaseStamps` | `gate.releaseStamps` | v0.79.0 | The next major version of the chart, and not before 2027-04-01 |
| `D-values-vocabulary-approver-aliases` | The `clearance` chart value `vocabulary.approverAliases` | `gate.approverAliases` | v0.79.0 | The next major version of the chart, and not before 2027-04-01 |
| `D-values-vocabulary-automation-subjects` | The `clearance` chart value `vocabulary.automationSubjects` | `gate.automationSubjects` | v0.79.0 | The next major version of the chart, and not before 2027-04-01 |
| `D-values-vocabulary-automation-issuers` | The `clearance` chart value `vocabulary.automationIssuers` | `gate.automationIssuers` | v0.79.0 | The next major version of the chart, and not before 2027-04-01 |
| `D-values-slack-public-url` | The `clearance` chart value `slack.publicUrl` | `slack.publicURL` | v0.79.0 | The next major version of the chart, and not before 2027-04-01 |
| `D-values-slack-web-url` | The `clearance` chart value `slack.webUrl` | `slack.webURL` | v0.79.0 | The next major version of the chart, and not before 2027-04-01 |
| `D-values-attestation-rekor-url` | The `clearance` chart value `attestation.rekorUrl` | `attestation.rekorURL` | v0.79.0 | The next major version of the chart, and not before 2027-04-01 |
| `D-values-api-attest-rekor-url` | The `clearance` chart value `api.attest.rekorUrl` | `api.attest.rekorURL` | v0.79.0 | The next major version of the chart, and not before 2027-04-01 |
| `D-values-attestation-keyless-fulcio-url` | The `clearance` chart value `attestation.keyless.fulcioUrl` | `attestation.keyless.fulcioURL` | v0.79.0 | The next major version of the chart, and not before 2027-04-01 |
| `D-values-grc-vanta-base-url` | The `clearance` chart value `grc.vanta.baseUrl` | `grc.vanta.baseURL` | v0.79.0 | The next major version of the chart, and not before 2027-04-01 |
| `D-values-web-client-id` | The `clearance` chart value `web.clientID` | `web.clientId` | v0.79.0 | The next major version of the chart, and not before 2027-04-01 |
| `D-values-api-definitions-interval` | The `clearance` chart value `api.definitionsInterval` | `api.definitionsSeconds` | v0.79.0 | The next major version of the chart, and not before 2027-04-01 |
| `D-values-verify-page-network-policy-from` | The `clearance` chart value `verifyPage.networkPolicy.from` | `networkPolicy.verifyPage.from` | v0.79.0 | The next major version of the chart, and not before 2027-04-01 |
| `D-values-verify-page-route` | The `clearance` chart value `verifyPage.route` | `verifyPage.openshiftRoute` | v0.79.0 | The next major version of the chart, and not before 2027-04-01 |
| `D-values-sync-send-max-body` | The `clearance` chart value `sync.send.maxBody` | `sync.send.maxBodyBytes` | v0.79.0 | The next major version of the chart, and not before 2027-04-01 |
| `D-values-sync-receive-limits-max-body` | The `clearance` chart value `sync.receive.limits.maxBody` | `sync.receive.limits.maxBodyBytes` | v0.79.0 | The next major version of the chart, and not before 2027-04-01 |
| `D-values-sync-receive-limits-max-stream-body` | The `clearance` chart value `sync.receive.limits.maxStreamBody` | `sync.receive.limits.maxStreamBodyBytes` | v0.79.0 | The next major version of the chart, and not before 2027-04-01 |
| `D-values-extauthz-tls-secret-name` | The `clearance` chart value `extauthz.tls.secretName` | `extauthz.tls.existingSecret` | v0.79.0 | The next major version of the chart, and not before 2027-04-01 |
| `D-values-agent-labels` | The `clearance-argocd-agent` chart value `labels` | `applicationLabels` | v0.79.0 | The next major version of the chart, and not before 2027-04-01 |
| `D-values-agent-annotations` | The `clearance-argocd-agent` chart value `annotations` | `applicationAnnotations` | v0.79.0 | The next major version of the chart, and not before 2027-04-01 |
| `D-values-agent-issuer` | The `clearance-argocd-agent` chart value `issuer` | `tokenIssuer` | v0.79.0 | The next major version of the chart, and not before 2027-04-01 |
| `D-values-agent-cmp-image` | The `clearance-argocd-agent` chart value `cmpImage` | `notes.cmpImage` | v0.79.0 | The next major version of the chart, and not before 2027-04-01 |
| `D-values-agent-wait-image` | The `clearance-argocd-agent` chart value `waitImage` | `notes.waitImage` | v0.79.0 | The next major version of the chart, and not before 2027-04-01 |
| `D-values-observe-k8s-webhook-tls-secret` | The `clearance-observe-k8s` chart value `webhook.tlsSecret` | `webhook.tls.existingSecret` | v0.79.0 | The next major version of the chart, and not before 2027-04-01 |
| `D-values-observe-aws-rules` | The `clearance-observe-aws` chart value `rules` | `eventRules` | v0.79.0 | The next major version of the chart, and not before 2027-04-01 |
| `D-values-observe-aws-rule-regions` | The `clearance-observe-aws` chart value `ruleRegions` | `eventRuleRegions` | v0.79.0 | The next major version of the chart, and not before 2027-04-01 |
| `D-values-observe-aws-rules-bundle` | The `clearance-observe-aws` chart value `rules_bundle` | `ruleset.override` | v0.79.0 | The next major version of the chart, and not before 2027-04-01 |

## Renamed chart values

The `D-values-...` rows are setting names that changed before 1.0. They differ from the other items in three ways:

- No old name is removed before the date in its row, and an old name is removed only with a major version of its chart.
- When both names are set, the new one wins. `signing` and `foreignCluster` are the two exceptions, as their rows say.
  A new name set to its default counts as not set, so then the old one wins: remove the old name.
- The chart's notes after `helm install` and `helm upgrade` list the old names in use. No log line or counter does, because the
  programs never see a chart value's name. **With Argo CD you do not see these notes**: compare your values with the table above.

[The upgrade note for v0.79.0](upgrade/notes-0-79.md#setting-names) has the whole list.
