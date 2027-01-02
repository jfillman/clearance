---
summary: "What the Clearance release 0.79.0 changes for an upgrader, and what to do before and after upgrading."
brief: >-
  One section for each change in behaviour in release 0.79.0 that an upgrader has to know about. Among them: many chart
  settings have new names, and the old names still work. The notes for newer releases are on other pages.
audience: [operate]
depth: 3
component: install
---

# Upgrading: notes for 0.79.0

Newer releases: [notes for 0.80.0 to 0.81.0](notes-0-80-to-0-81.md), then [notes for each release](notes-by-release.md). Older ones: [notes for 0.78.0](notes-0-78.md).

## 0.79.0: chart settings have new names {#setting-names}

This is for an install whose values use one of the names below. **You do not have to change anything to upgrade.** Each old
name still works until the next major version of its chart, and at least until the date in [deprecations.md](../deprecations.md), and renders what it rendered before. After `helm install` or
`helm upgrade`, the chart's notes list the old names you use, so you do not have to search for them.

**Upgrade first, rename afterwards.** The chart before 0.79.0 refuses the new names. When you rename, do not leave the old
name behind: if both are set, the new one wins. In a map with several members, that is decided for each member, and a list
or a map with names of your own is taken whole. A new name set to its default counts as not set.
For example, with the old `route.core.enabled: true` still in your file, `openshiftRoutes.core.enabled: false` does not turn the
route off: remove the old name.

**With `helm upgrade --reuse-values`, an old name stays in the release after you remove it from your file.** Look with
`helm get values <release>`. To remove it, pass your complete values file with `--reset-values`. Settings that are not in that
file go back to their defaults.

**The signing key is the exception.** If `signing` and `token.signingKey` are both set and would mount another Secret or
use another key, the chart stops and names both. That includes a half-moved key, such as `token.signingKey.existingSecret`
with `signing.key`. Move the whole of `signing` to `token.signingKey` at once. The clearance token key does not change.

### The clearance chart

| Old name | New name |
| --- | --- |
| `audience` | `auth.workload.audience` |
| `signing` | `token.signingKey` |
| `agents` | `agentDefinitions` |
| `foreignCluster` | an entry of `foreignClusters` (second step, below) |
| `backstage` | `directory.backstage` |
| `authzen` | `core.authzen` |
| `rbac` | `auth.workload.authDelegator` |
| `route` | `openshiftRoutes` |
| `vocabulary.gateOutsideGroups` | `gate.outsideGroups` |
| `vocabulary.gateOwnerFallback` | `gate.ownerFallback` |
| `vocabulary.gateReleaseStamps` | `gate.releaseStamps` |
| `vocabulary.approverAliases` | `gate.approverAliases` |
| `vocabulary.automationSubjects` | `gate.automationSubjects` |
| `vocabulary.automationIssuers` | `gate.automationIssuers` |
| `slack.publicUrl` | `slack.publicURL` |
| `slack.webUrl` | `slack.webURL` |
| `attestation.rekorUrl` | `attestation.rekorURL` |
| `api.attest.rekorUrl` | `api.attest.rekorURL` |
| `attestation.keyless.fulcioUrl` | `attestation.keyless.fulcioURL` |
| `grc.vanta.baseUrl` | `grc.vanta.baseURL` |
| `web.clientID` | `web.clientId` |
| `api.definitionsInterval` | `api.definitionsSeconds` |
| `verifyPage.networkPolicy.from` | `networkPolicy.verifyPage.from` |
| `verifyPage.route` | `verifyPage.openshiftRoute` |
| `sync.send.maxBody` | `sync.send.maxBodyBytes` |
| `sync.receive.limits.maxBody` | `sync.receive.limits.maxBodyBytes` |
| `sync.receive.limits.maxStreamBody` | `sync.receive.limits.maxStreamBodyBytes` |
| `extauthz.tls.secretName` | `extauthz.tls.existingSecret` |

### The other charts

`clearance-argocd-agent`:

| Old name | New name |
| --- | --- |
| `labels` | `applicationLabels` |
| `annotations` | `applicationAnnotations` |
| `issuer` | `tokenIssuer` |
| `cmpImage` | `notes.cmpImage` |
| `waitImage` | `notes.waitImage` |

`clearance-observe-k8s`:

| Old name | New name |
| --- | --- |
| `webhook.tlsSecret` | `webhook.tls.existingSecret` |

`clearance-observe-aws`:

| Old name | New name |
| --- | --- |
| `rules` | `eventRules` |
| `ruleRegions` | `eventRuleRegions` |
| `rules_bundle` | `ruleset.override` |

### Two renames that change what runs

- **`backstage` to `directory.backstage`** (renamed in 0.72.0): the core and the api get other environment variable names,
  so their pods restart once.
- **`foreignCluster` to `foreignClusters`**: do this in a second step, after the upgrade. An entry of the list needs an
  `https` issuer, and `https` for `jwksURL` if you set it. The move restarts the core. While the old block is set, it works as before,
  and you may add other clusters to the list beside it.

The agent and observer charts also have a new setting, `image.digest`, to pin the image by digest. A digest written in
`image.tag` still works.

## 0.79.0: an approval has a new field, `own_change_check` {#own-change-check-field}

This is for a program that reads changes with a Go or Python client in strict mode: `Options.StrictResponses` in Go,
`strict_responses=True` in Python, or an old client that is [strict by default](../consumers.md#client-compatibility). Without
one there is nothing to do.

From 0.79.0 each new approval in the core's and the read API's answers has the field
[`own_change_check`](../gate/people.md#own-change-check). A strict client of an older release does not know it, and refuses an
answer that has such an approval. Before you upgrade the core, turn strict mode off in that program, or let an old client accept
unknown fields. After the upgrade, move the program to the 0.79.0 client; then you can turn strict mode on again.

## 0.79.0: a GitHub deployment waits for every change of its commit {#deployment-waits-for-every-change}

This is for installs whose GitHub App answers a deployment protection rule. From 0.79.0 every change of the commit for the
environment must be cleared: one that is denied or expired rejects the deployment, and one that holds makes it wait
([provenance-app.md](../provenance-app.md#built-phase-2a-v0220-the-deployment-protection-rule)).

- **If a repository deploys several applications** from one commit to one GitHub environment, a deployment can now wait for the
  other application. Give each application its own GitHub environment to keep them apart.
- **A pushed commit whose tree was already cleared** is approved on the change that cleared it. For a commit registered before the
  upgrade, register it again first.
- **If you manage the database grants yourself**, the core's role needs `INSERT`, `SELECT` and `UPDATE` on the new tables
  `clearance_commit_changes` and `clearance_deployment_requests`.
- **A Terraform plan** registered again from another commit counts for that commit, with the state it has. If the plan was registered for
  another application, environment or cluster, the deployment is rejected: make a new plan for each target and register it
  with `clearance hold`.
- **To go back to an old version by running its old workflow again** works for 7 days (by default) after its change was cleared. After that
  the run is rejected when Clearance knows that another version runs there: push a new commit with the old content and have it cleared. The version that
  runs can always be deployed again. This applies only where the workflow reports `deploy.outcome`.
- **Rollback** is open, but this note does not apply to an older core: it answers every deployment by its own release's rule. Before
  you roll back, cancel the workflow runs that wait on Clearance for a commit with several changes. Start them again when this
  release is back, and until then deploy such a commit only when you have checked that all its changes are cleared.

## 0.79.0: a full list of changed fields is tier 3 {#full-lists-of-fields}

This is for every install that uses the gate. A registration lists at most 400 changed fields for an object and at most 4,000 changed
files. From 0.79.0 a full list counts as not complete, so the change is tier 3 and needs two people.

- **An object with 400 or more changed fields**, labels and annotations included, has the reason `fields>=400`, unless it is
  tier 3 for another reason, which is then shown instead. **A change with 4,000 or more changed files** has the reason
  `paths>=4000`. This does not apply to an agent definition: its tier comes from its two documents, not from the list of files.
  Look at the Git diff before you clear such a change.
- **To need fewer people**, split a very large change into smaller ones.
- **A change that holds** gets the new tier when it is registered again. A change that is cleared stays cleared until it expires.
- **There is nothing to set**, and the rule is in the core: it applies with an older `clearance register` too.
- **Rollback** is open. An older core gives the tier by its own rules.
