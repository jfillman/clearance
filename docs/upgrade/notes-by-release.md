---
summary: "What each Clearance release from 0.78.0 changes for an upgrader, and what to do before and after upgrading."
brief: >-
  One section for each change in behaviour that an upgrader has to know about, from release 0.78.0 onward, in
  release order. The notes for 0.69.1 to 0.77.0 are on two pages of their own, which the end of this page lists.
audience: [operate]
depth: 3
component: install
---

# Upgrading: notes for each release

Upgrading from an older release? Read the notes in between first: [0.76.0 to 0.77.0](notes-0-76-to-0-77.md), and before that
[0.69.1 to 0.75.0](notes-0-69-to-0-75.md). From 0.75.0 every install must name its product domain.

## 0.81.0: the Argo CD plugin has kustomize 5.8.3 and Helm 4.3.3 {#plugin-kustomize}

This is for an install with the Argo CD plugin. Two rare kinds of Application render differently with the new image. For every
other Application there is nothing to do.

**With kustomize:** a `secretGenerator` with `behavior: merge` merges into a Secret that has `stringData` in Git. The plugin's
kustomize was 5.8.1, which leaves the keys of `stringData` out of the merged Secret. Argo CD 3.4.19, 3.5.13 and 3.6.7 have 5.8.3,
which keeps them, and now the plugin does too.

**With Helm:** a text at the end of an object keeps the blank lines at its own end. The plugin's Helm was 4.2.1, which cuts them.
4.3.3 keeps them, and fixes [seven published Helm vulnerabilities](https://helm.sh/blog/security-release-v4.3.3-v3.22.2/). It
happens only when all three are true:

1. The template file holds several objects, and another one follows this object after `---`.
2. The text is the last thing in its object, with no other key and no comment after it.
3. The text is written with `|+` or `>+`. `toYaml` writes `|+` too, for a value that ends in more than one line break.

What to do:

- **After you upgrade the plugin image**, such an Application renders a changed object: a Secret with more keys, or a text with
  more blank lines at its end. That is a new change, so it needs a new clearance. Look at it before you clear it.
- **To find the first case**, look in your Git repositories for `behavior: merge` under a `secretGenerator`.
- **To find the second case**, look in your chart templates for `|+` and `>+`. A search does not find what `toYaml` writes. The sure
  way is to render the chart with both Helm versions and compare.
- **If a pipeline of yours renders on its own** and clears the change before the sync, give it the same Helm and kustomize as the
  plugin image. With another version it can clear objects that the plugin does not render, and the sync is held.
- **A chart whose `values.schema.json` points to a file or an address outside itself does not render.** Copy what it points to into
  the schema.
- **Rollback** is open. The older image leaves the keys and the blank lines out again, and that is a new change too.

## 0.81.0: a network policy with an empty address list is refused {#empty-address-lists}

This is for an install of `clearance-argocd-agent`, `clearance-observe-k8s` or `clearance-observe-aws` that sets
`networkPolicy.enabled: true` and leaves one of the policy's address lists empty. Until now such a rule allowed **every** address, so
the policy did less than its name says. From 0.81.0 the chart does not render, and the message names the list.

- **Before you upgrade**, set the lists: [what each one is for, and how to find the addresses](../install/values-workloads.md#the-other-charts-egress-to-the-core).
  `[0.0.0.0/0]`, with `::/0` for IPv6, allows every address as before, except on Cilium.
- **On Cilium** the empty list also let the pod reach the API server and the core, and no address does that for a node or a pod of
  the cluster. Without [the policy for Cilium](../install/values-workloads.md#on-cilium) the agent and the observer lose the API server after the upgrade.
- A list that is too narrow cuts the pod off. After the upgrade, look at the pod's log for connections that time out.
- An upgrade that is refused changes nothing: the release you have keeps running.

## 0.78.0: the chart's database outlives the release

This is for an install with `cnpg.enabled: true`. From 0.78.0 an uninstall, `cnpg.enabled` set back to `false`, an Argo CD
prune and the deletion of the Argo CD Application leave the database in place
([chart.md](../install/chart.md#removing-the-release-keeps-the-database)). Before, each of them deleted it with the evidence.

- **Upgrade with `cnpg.enabled` unchanged.** An upgrade that also turns it off still deletes the database, because the new
  chart then does not render it and cannot protect it. Turn it off, or uninstall, only after the upgrade, when this command
  shows `helm.sh/resource-policy`:

    ```shell
    kubectl -n clearance get cluster.postgresql.cnpg.io clearance-pg -o jsonpath='{.metadata.annotations}'
    ```

- **Under Argo CD the same holds for three volume claims**: the ledger's, the witness's and the Kubernetes observer's. Do not
  turn one off in the sync that brings 0.78.0.
- An uninstall now leaves the database behind. If you do not want it, delete it by name.

## 0.78.0: check your own policy bundle, kind packs and observer rules first {#check-your-own-rules-cel}

This is for an install with CEL rules of its own. Without them there is nothing to do.

**If the new core refuses your policy bundle, the core stays down.** The chart stops the old pod before it starts the new one
(`Recreate`), so nothing decides until you correct the bundle or roll the release back. An observer with a refused rule set
does not start either, and records nothing meanwhile.

The new CEL library estimates the worst-case cost of some expressions higher, and a rule whose estimate is over the limit is
refused at the start. The limits are the same as before: 100,000 for a decision rule, and `cost_limit` (default 10,000) for an
observer rule. In the rules that ship with Clearance the largest rise was from 451 to 515.

Check with the new release before you upgrade:

- **Policy bundle.** Start the new core on a workstation with your bundle files (readable by every user). It keeps everything in memory and needs no
  database:

  ```
  docker run --rm -v "$PWD/bundle.json:/bundle.json:ro" \
    -e CLEARANCE_PRODUCT_DOMAIN=clearancehq.dev -e CLEARANCE_BUNDLES=/bundle.json \
    ghcr.io/jfillman/clearance:vX.Y.Z core --memory
  ```

  The bundle is accepted when the log says `clearance core serving` and lists its name under `bundles`; stop it with Ctrl-C.
  `policy bundle loaded` comes earlier and is not enough: the rules are checked after it. A refusal ends the program with the
  rule and its cost:

  ```
  core: core: loading the policy: decide: rule EX001: worst-case cost 120345 is over the limit 100000
  ```

  Name every bundle you load, separated by commas, because they are compiled together. For a bundle with `sources`, also pass
  `CLEARANCE_BUNDLE_SOURCES` as your core has it. The sources need not answer: the log then says `policy bundle degraded`, and
  the rules are checked all the same.
- **Kind packs.** `clearance kinds lint <pack.json>...` compiles every rule and runs the pack's fixture tests.
  A kind's rule has no estimate at load. One that reaches its limit while it runs raises the change to tier 3, so the change
  is held for a person; it is never let through.
- **Observer rules.** `clearance observe replay --rules <rules.yaml> <events.jsonl>` refuses a rule set the observer would refuse.
  An empty events file is enough for that; recorded events also show what the rules decide.

To correct a rule that is over the limit, make it do less work: one pass over a list instead of one inside another.

## 0.78.0: the owner fallback comes before the outside group {#owner-fallback-wins}

This is for an install that sets both `vocabulary.gateOwnerFallback` and `vocabulary.gateOutsideGroups`, and only for apps that
have no owner in the change request or the directory. Until now such a change was owned by the first outside group, and the
fallback was ignored. From 0.78.0 the fallback owns it.

- **If the fallback group is empty, or your directory does not know it**, such a change cannot get its owner clear, and it stays
  held.
- **Before you upgrade**, check that the fallback group exists in your directory and has people in it: they give the owner clear
  from now on. People who are only in the outside group can no longer give it; they still give the outside clear of a tier 3
  change. To keep the old behaviour, remove `vocabulary.gateOwnerFallback`.
- **A holding change** keeps its owner until it is registered again, and then takes the fallback group. A change that is already
  decided keeps its owner and its decision.

## 0.78.0: the charts refuse a name they do not know {#chart-refuses-unknown}

This is for every install. Each chart now names every setting with its type and refuses the rest. Until now a name it did
not know was ignored, so a misspelt setting did nothing. The upgrade stops before it changes anything.

**Check before you upgrade.** Render the new chart with the values you have now:

```shell
helm template clearance oci://ghcr.io/jfillman/charts/clearance --version 0.78.0 -n clearance -f values.yaml > /dev/null
```

No output means the values are accepted. Do the same for each other Clearance chart you run, with its name and its
values. Two settings of the clearance chart are gone in this release: `signing.kms` and
`gate.requireVerifiedApplyPath`. Both were reserved for features that are not built. A values file that still holds them,
even empty, prints:

```text
Error: values don't meet the specifications of the schema(s) in the following chart(s):
clearance:
- at '/signing': additional properties 'kms' not allowed
- at '/gate': additional properties 'requireVerifiedApplyPath' not allowed
```

`at` is the map that holds the name, and `''` is the top level. Remove the name or correct its spelling. A value of the
wrong type is refused the same way, for example a word where the chart wants true or false, or `"true"` in quotes.

- **With Argo CD** the Application shows a `ComparisonError` that starts with `Failed to load target state:` and holds
  Helm's message. An Application in that state is not synced automatically, and what runs now keeps running. To check first,
  copy the Application's `valuesObject` into a file and render it with the command above, with `--set` for each entry of
  `parameters`. An Application with `skipSchemaValidation: true` skips this check, and a misspelt name is ignored as before.
- **`helm upgrade --reuse-values`** carries the old chart's defaults, which include `signing.kms` and
  `gate.requireVerifiedApplyPath`, so it is refused. Use `--reset-then-reuse-values` (Helm 3.14 or later), or pass your values file.
- **`global`** is shared between charts, so your own names under it are accepted.
- **A chart that has this one as a dependency** passes its values under the dependency's key (`clearance:`, or its
  alias). `enabled` is accepted there, for the `condition`. Any other name the chart does not have is refused.

## 0.78.0: a core with the ledger on asks its witnesses at every start {#witnesses-at-start}

Before its first write the core asks each witness whether the chain lacks records that it cosigned. If it does, the core
refuses every write ([what it asks](../core/ledger.md#the-witnesses-are-asked-at-every-start)).

- **If `ledger.state` in `/readyz` says `witness-rejected` or `stalled` now**, this can be you: for example, records
  were lost in a restore, and the marker was cleared. Before you upgrade, run [`clearance restore
  verify`](../cli/chain-and-support.md#clearance-restore-verify-beta) of the version you run now. If it reports a finding, it writes a
  marker, so the next restart refuses writes on the old version too. Restore the records, or follow [When the records
  are gone for good](../backup.md#when-the-records-are-gone-for-good) before the upgrade.
- **For everybody else with the ledger on**, a start takes one more round trip to the witnesses, and up to 20 seconds if
  one hangs. With the ledger off nothing changes.

## 0.78.0: a running version keeps its clearance {#running-version-keeps-its-clearance}

Up to 0.77.0 a change's token ended 7 days after it was cleared, although the application still ran that version. Its grant
ended with it, so with the admission policy in `Deny` the namespace refused every matched write until the next release. From
0.78.0 the version an application runs keeps its token until another one is applied
([tokens.md](../core/tokens.md#nonce-replay-and-a-new-head)).

- **There is nothing to do.** Shortly after the first start the core gives a token back to each running version that had
  lost it this way. The Argo CD agent then writes the grant again.
- **Before you set a cluster to `Deny`**, check the active grant of each protected namespace. `Deny` reads no other grant.
  `<domain>` is your `productDomain`:

    ```shell
    kubectl get clearancegrants.<domain> -A -l '<domain>/active=true'
    ```

  Each protected namespace needs a line with `true` under `VALID`. A namespace that is not in the list has no active grant, and
  an empty list means that no grant was found, not that all is well.

  The line does not say which running versions the grant covers: `CLEARANCE` names one change, or `merged`. So check, in each
  protected namespace, every application that deploys to it. Read the active grant with `-o yaml`. For each running object, the
  hash in its `<domain>/rendered` annotation must be the one the grant lists for that object, in `spec.objects` or in one entry
  of `spec.carried`. This is the same for a merged grant. `Deny` refuses Argo CD's writes to an object that is not listed with
  its hash.

  The core's log names the changes that got their token back, at most 100 in one line. There is no such line when none had lost it:

    ```
    "msg":"gate: running versions whose token had lapsed have it again","changes":["ch-…"]
    ```

- **Old exceptions.** While such a version had no grant, the Argo CD agent reported its objects as `deploy.exception` (`hash listed
  by no grant`). Those records stay in the chain. They name no change, so they do not stop the core from giving the token back.
- **A version first applied after its 7 days** gets no token. Release it again.
- **If you manage the database grants yourself**, the core's role needs `INSERT`, `SELECT` and `UPDATE` on the new table
  `clearance_last_applied`.
- **Rollback** is open. On an older core the 7 days apply again.

## 0.79.0: chart settings have new names {#setting-names}

This is for an install whose values use one of the names below. **You do not have to change anything to upgrade.** Each old
name still works until the next major version of its chart, and renders what it rendered before. After `helm install` or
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

## 0.80.0: a deployment report counts only for the sender's own clusters {#reports-own-cluster}

This is for installs where something reports deployments to the core: the Argo CD agent, a sync hook, or a sender of your own that
posts `deploy.outcome`, `deploy.exception` or `deploy.degraded` to `POST /v1/records`. From 0.80.0 the core acts on such a report only
when its sender may speak for the cluster. The `protection` entries of the
[registered providers](../core/binary-api.md#registered-providers-clearance_providers) (`providers` in the chart) say who may.
Terraform outcomes sent to `POST /v1/clearances/{change_id}/outcome` are not affected.

**Before you upgrade, give every sender an entry for every cluster it reports for.** Older cores read the same entries, so you can
add them now. An entry takes effect at once, and also lets the sender publish the cluster's
[protected pairs](../core/binary-api.md#registered-providers-clearance_providers) and grant reports and read them: give one only to a sender you
trust for that cluster. If an agent's lists were refused until now, they are accepted from then on, and more applications can become protected.

1. **Find the senders.** As an auditor, list who reported in the last 30 days, and for which cluster. Do the same with
   `--tool deploy.exception` and `--tool deploy.degraded`:

    ```shell
    clearance evidence --tool deploy.outcome --since 720h --all -o json |
      jq -r '(.items[] | [.caller.provider, .caller.principal, (.destination.cluster // "no cluster")] | @tsv),
             (if .next then "NOT ALL: there are records older than \(.items | map(.ts) | min)" else empty end)' | sort | uniq -c
    ```

    Each line is a provider, its principal and a cluster. A line without a provider is a Terraform outcome that the core wrote: leave
   it out. The command reads the
   newest 2,000 records at most. If the list has the line `NOT ALL`, run the command again with `--until` and the time in that line, until
   the line is gone. Add a sender that you know of and that reported nothing in that time.

2. **Write the entries**, `<principal>=<cluster>`, both exactly as the list shows them. An entry must match one of the
   provider's `principals`, or the core does not start. Write the whole principal and not a `*`: a pattern that matches another cluster's
   agent lets that agent report for this cluster too.

    One agent, on the core's own cluster:

    ```yaml
    # example: one-agent
    providers:
      - name: argocd-agent
        version: "1.0.0"
        principals: ["clearance-system/clearance-argocd-agent"]
        kinds: [deploy.outcome, deploy.exception, deploy.degraded]
        protection: ["clearance-system/clearance-argocd-agent=prod-a"]
    ```

    The agent on several clusters, under one provider. A sender that itself reports for two clusters has two entries with the same
    principal:

    ```yaml
    # example: several-clusters
    providers:
      - name: argocd-agent
        version: "1.0.0"
        principals:
          - clearance-system/clearance-argocd-agent
          - prod-b/clearance-system/clearance-argocd-agent
        kinds: [deploy.outcome, deploy.exception, deploy.degraded]
        protection:
          - clearance-system/clearance-argocd-agent=prod-a
          - prod-b/clearance-system/clearance-argocd-agent=prod-b
    ```

    A sync hook beside the agent. **Keep the hook's provider after the agent's**: a cluster's protected pairs belong to the first provider
    that names the cluster, and with the hook first the agent's own list of them and its grant
    reports are refused (403):

    ```yaml
    # example: hook-beside-agent
    providers:
      - name: argocd-agent
        version: "1.0.0"
        principals: ["clearance-system/clearance-argocd-agent"]
        kinds: [deploy.outcome, deploy.exception, deploy.degraded]
        protection: ["clearance-system/clearance-argocd-agent=prod-a"]
      - name: sync-hook
        version: "1.0.0"
        principals: ["argocd/deploy-report"]
        kinds: [deploy.outcome]
        protection: ["argocd/deploy-report=prod-a"]
    ```

3. **Give no entry to a provider that reports about Terraform workspaces**, such as the detector for untraced applies. Its reports name
   no cluster, and with an entry they would not count. If one provider sends both kinds, split it in two.

**If an entry is missing:**

- **On a cluster that any provider's entries name**, the report no longer counts. This is the usual case where an agent has an entry
  and a hook beside it has none. The core still answers 200 and records the report, with the reason in `unattached`, but:
    - the change gets no outcome and no attestation, and the core does not know that its version runs;
    - so its token and its grant end 7 days (by default) after it was cleared, although the application still runs it. With the
      admission policy in `Deny` the namespace then refuses matched writes;
    - an exception that the sender reports no longer ends the change's token;
    - **a gate exemption that the Argo CD agent asks for is refused with 403**, no longer answered 200. The core records the attempt with
      the reason. Agents of any release then ignore the exemption: the Application is gated, also one that was released under an
      exemption before the upgrade. The agent reports `gate exemptions ignored: the core refuses the record` once and asks
      again every 5 minutes, so the exemption works again soon after you add the entry.
- **On a cluster that nobody's entries name**, the report of a sender whose provider has no entries counts as before, and the core warns at
  each start. A provider that has entries counts only for the clusters they name, so its report for any other cluster does not count.

To repair it, add the entry, then sync the application again: the core does not act later on a report it has already recorded. A sender of
your own can instead send the report again, with the same `source.event_id` or a new one: the ignored report does not make it a
duplicate. If the 7 days are over, release the version again.

The report must also be about the change it names: the same application, environment and cluster. Any other is recorded, and the
core does not change that change.

**What evidence shows.** A report that does not count for the change it names stays in the chain. An evidence packet carries its record and
lists it under `reports_not_counted`, and the Map lists it on the target's detail, both with the reason. It does not move the row of the
change it names, and no count of the Map. In a packet, an assertion that would have tested such a report is `not-evidenced`
where it would have been `met` or `met-with-exceptions`
([which ones](../packet.md#reports-that-are-not-counted)), and an empty exceptions list is not called clean. The AWS detector does not take a report for another's cluster as the explanation of a state write. `clearance verify` of
an older release accepts such a packet and does not mention the list.

**An assurance statement does not show a report whose sender may not speak for the cluster.** It is in no count of exceptions and in no
blind window of a [statement](../statement.md). Look at `reports_not_counted` in the packet before you cut one: with such a report listed, a statement that says
0 exceptions does not mean that none was reported. So give the agent its `protection` entry **before** the upgrade: a record written without
it stays as it is, also after you add the entry.

**A packet that you make again for an old period can differ from the earlier one.** Before 0.80.0 a packet let a `deploy.outcome` set the
row of the change it named, also when the core had recorded it as not attached because the change has another destination, is not known, has a malformed id or is a
Terraform plan. Now that row stays as it was, the outcome has a row of its own (`seq-<n>`), and the report is in `reports_not_counted`. The
results of the control assertions and the agents' counts can differ for the same reason. If an auditor compares the two packets: the records
are the same, both verify, and the reason is in the `unattached` member of the record. A packet whose records have no such report does not change.

**After the upgrade, check three things:**

- **The start warning.** The core's log line `providers without protection entries` names the providers that may send these reports and
  have no entry, in two fields. `providers` have `kinds` that name one of the three: it must be empty, except for a provider that reports about
  Terraform workspaces. `providers_without_kinds` may send every kind, so a provider that never reports a deployment is in it too, such as
  the Argo CD plugin's: check it only for a sender from your list in step 1.
- **The counter** `clearance_reports_not_acted_on_total` (with `core.metricsListen` set) has no line with a `source`. If it has one, `source`
  is the provider and `reason` says why: `cluster` is a missing entry, `destination` is a report about another target than its change's.
  The log names the principal, at most once an hour. **Look again a day after the upgrade**, when each sender has reported: the counter
  starts at zero with each start of the core. A repeat of an event that is already recorded is not counted, so an empty counter
  after a restart clears nobody: also look in the evidence since the upgrade for records with `unattached`. Do not wait for harm to show: a missing entry stops exceptions and
  exemptions at once, and only the token and the grant of a running version end later, 7 days after the clear by default.
- **One deployment on each cluster**: `clearance changes show <id>` shows its outcome.

**Rollback** is open. An older core acts on every report again.

## 0.80.0: field lists compare every YAML and JSON file {#field-lists}

This is for agents with a field list: `repos.fieldAllow` or `repos.fieldDeny` in the agent's definition, or
`vocabulary.baselineDenyFields` in the chart, which gives every agent one. Without a field list nothing changes here, except for a
policy bundle with `documents` (last point).

- **Every YAML or JSON file in a pull request call now needs `before`**: the file's current content, or an empty text (`""`) for a
  new file. A call without it is refused with `R020`. So is a call whose `before` or `content` does not parse as YAML.
- **Before you upgrade**, have your agents read the file first and send what they read as `before`.
- **A denied field also counts when it comes or goes with the part around it**: a new section that holds the field, a removed one, or
  a new entry of a list. List entries are compared by position, so an entry put in front of one with a denied field is refused too.
- **Helm templates** (`templates/*.yaml`) usually do not parse as YAML, so an agent with a field list can no longer change or add
  them. A person makes such a change.
- **Files with another name** are checked against the denied fields when their content reads as YAML. For everything else use
  `repos.denyPaths`.
- **A policy bundle with `documents`** also refuses its file when `before` is missing or an `op` is sent, for every agent that its rules cover. Send the
  file's whole new content.
- **Rollback** is open. An older core decides by its own rules.

## 0.80.0: the Argo CD wait Job runs before your PreSync hooks {#wait-job-first-wave}

This is for an install with the Argo CD plugin where a PreSync hook of an application (also a Helm `pre-install` or `pre-upgrade`
hook) creates something that the wait Job needs in that namespace: its CA ConfigMap, a NetworkPolicy that lets it reach the core,
or the pull secret for its image. Without such a hook there is nothing to do.

**Create these before you upgrade the plugin, outside the application's PreSync hooks.** The wait Job is now in sync wave
`-1000000000`, so the hooks start only after it has ended. A Job that lacks one of the three waits until its deadline (by default a
little over 24 hours), and the sync then fails.

## 0.81.0: the Argo CD agent chart before the plugin {#agent-chart-before-plugin}

This is for an install with the Argo CD plugin. A held change now has a second wait Job, which is no hook, and a ConfigMap that it reads
([why](../gate/second-wait-job.md)). It holds `argocd app sync --strategy apply`, and self-heal in
[one case](../gate/second-wait-job.md#held-at-a-synced-revision).

1. **Upgrade the `clearance-argocd-agent` chart first, in every mode.** With the old plugin it changes nothing.
2. **An AppProject that lists the kinds it allows** (`namespaceResourceWhitelist`) must allow `ConfigMap` and `Job`.
3. **Then the plugin image, best while no change is held.** `clearance-cmp doctor` names the agent chart version that it needs. This holds for every
   later change of the plugin or of its wait settings: a self-heal sync that waits meanwhile, and then retries, can apply without a wait. The
   policy in Deny refuses that.
4. **To roll back**, take the plugin back first, then the agent chart.

**With the new plugin and an older agent chart:**

- *The policy only warns, or is off:* the sync waits as it should, but the older agent reports the second Job and its ConfigMap as exceptions in the evidence.
- *The policy is in Deny, or the grant-expiry webhook enforces:* an approved change does not sync. The sync fails with
  `no .../rendered annotation on /ConfigMap/clearance-awaiting-approval-sync-...: it did not come from the Clearance plugin`. Upgrade the
  agent chart, or set `CLEARANCE_WAIT_SYNC_JOB=off` on the plugin. Then hard-refresh the Application and sync it by hand.

**A finished Job and its ConfigMap stay** in the namespace of each Application that had a held change. A quota on Jobs or ConfigMaps must have room for them.
Each later change of the wait's settings, a plugin upgrade with a new wait image included, leaves one more finished Job until a sync with pruning.

## Older releases

The notes for 0.76.0 to 0.77.0 are on [a page of their own](notes-0-76-to-0-77.md):

- [0.76.0: the gate's remaining keys follow the migration step](notes-0-76-to-0-77.md#0760-the-gates-remaining-keys-follow-the-migration-step){#0760-the-gates-remaining-keys-follow-the-migration-step}
- [0.76.0: upgrade the core and the agent before the wait image](notes-0-76-to-0-77.md#0760-upgrade-the-core-and-the-agent-before-the-wait-image){#0760-upgrade-the-core-and-the-agent-before-the-wait-image}
- [0.76.0: an opted-in namespace is reported on before its first clear](notes-0-76-to-0-77.md#0760-an-opted-in-namespace-is-reported-on-before-its-first-clear){#0760-an-opted-in-namespace-is-reported-on-before-its-first-clear}
- [0.76.1: request fields have a fixed size](notes-0-76-to-0-77.md#0761-request-fields-have-a-fixed-size){#0761-request-fields-have-a-fixed-size}
- [0.77.0: go to 0.78.0 instead](notes-0-76-to-0-77.md#0770-go-to-0780-instead){#0770-go-to-0780-instead}
- [0.77.0: each registering principal gets a config record at its first registration](notes-0-76-to-0-77.md#0770-each-registering-principal-gets-a-config-record-at-its-first-registration){#0770-each-registering-principal-gets-a-config-record-at-its-first-registration}
- [0.77.0: a filter with no value stops the command](notes-0-76-to-0-77.md#0770-a-filter-with-no-value-stops-the-command){#0770-a-filter-with-no-value-stops-the-command}
- [0.77.0: trusted keys for Argo CD](notes-0-76-to-0-77.md#0770-trusted-keys-for-argo-cd){#0770-trusted-keys-for-argo-cd}
- [0.77.0: calls from remote parts](notes-0-76-to-0-77.md#0770-calls-from-remote-parts){#0770-calls-from-remote-parts}
- [0.77.0: `core.correlation.businessKey` needs an HMAC key](notes-0-76-to-0-77.md#0770-corecorrelationbusinesskey-needs-an-hmac-key){#0770-corecorrelationbusinesskey-needs-an-hmac-key}
- [0.77.0: clearance-extauthz bounds the calls of a pod](notes-0-76-to-0-77.md#0770-clearance-extauthz-bounds-the-calls-of-a-pod){#0770-clearance-extauthz-bounds-the-calls-of-a-pod}
- [0.77.0: `clearance packet` needs a place for temporary files](notes-0-76-to-0-77.md#0770-clearance-packet-needs-a-place-for-temporary-files){#0770-clearance-packet-needs-a-place-for-temporary-files}
- [0.77.0: mirrored streams are indexed after the first start](notes-0-76-to-0-77.md#0770-mirrored-streams-are-indexed-after-the-first-start){#0770-mirrored-streams-are-indexed-after-the-first-start}

The notes for 0.69.1 to 0.75.0 are on [another page](notes-0-69-to-0-75.md):

- [0.69.1: the change id covers the app, environment and cluster](notes-0-69-to-0-75.md#0691-the-change-id-covers-the-app-environment-and-cluster){#0691-the-change-id-covers-the-app-environment-and-cluster}
- [0.71.0: an app held during the upgrade keeps its old wait Job](notes-0-69-to-0-75.md#0710-an-app-held-during-the-upgrade-keeps-its-old-wait-job){#0710-an-app-held-during-the-upgrade-keeps-its-old-wait-job}
- [0.73.0: more agent-definition edits wait for a person](notes-0-69-to-0-75.md#0730-more-agent-definition-edits-wait-for-a-person){#0730-more-agent-definition-edits-wait-for-a-person}
- [0.73.0: Argo CD may not delete a protected namespace](notes-0-69-to-0-75.md#0730-argo-cd-may-not-delete-a-protected-namespace){#0730-argo-cd-may-not-delete-a-protected-namespace}
- [0.73.0: the old wait Job name is no longer recognised](notes-0-69-to-0-75.md#0730-the-old-wait-job-name-is-no-longer-recognised){#0730-the-old-wait-job-name-is-no-longer-recognised}
- [0.74.0: name the product domain before the next minor release](notes-0-69-to-0-75.md#0740-name-the-product-domain-before-the-next-minor-release){#0740-name-the-product-domain-before-the-next-minor-release}
- [0.74.0: a change of an agent's first model waits for a person](notes-0-69-to-0-75.md#0740-a-change-of-an-agents-first-model-waits-for-a-person){#0740-a-change-of-an-agents-first-model-waits-for-a-person}
- [0.75.0: name the product domain on every install](notes-0-69-to-0-75.md#0750-name-the-product-domain-on-every-install){#0750-name-the-product-domain-on-every-install}
