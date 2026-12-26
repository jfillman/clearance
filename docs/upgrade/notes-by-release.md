---
summary: "What each Clearance release from 0.76.0 changes for an upgrader, and what to do before and after upgrading."
brief: >-
  One section for each change in behaviour that an upgrader has to know about, from release 0.76.0 onward, in
  release order. The notes for 0.69.1 to 0.75.0 are on their own page, which the end of this page lists.
audience: [operate]
depth: 3
component: install
---

# Upgrading: notes for each release

Upgrading from a release before 0.76.0? Read [the notes for 0.69.1 to 0.75.0](notes-0-69-to-0-75.md) first: from 0.75.0
every install must name its product domain.

## 0.76.0: the gate's remaining keys follow the migration step

SEP-18 moves the keys 0.75.0 left on the legacy prefix (the namespace labels `/protected`, `/environment`, `/protected-by`;
the Application annotations `/protect`, `/switched`; the wait Job's `/injected` label; the agent pod's `/gate-rule-checksum`;
the grant-expiry webhook's name; observe-k8s's own `observe-k8s.<domain>/beat`, `/body-stripped`, `/body-dropped-oversize`)
onto the same three steps as the grants ([product-domain.md](../product-domain.md#the-migration-of-a-running-install)).
**Readers accept both prefixes at every step; only step 3 writes the domain's keys alone.**

- **The migration step is optional, and the default changes nothing.** An existing install that names the legacy domain
  (the 0.75.0 line) has nothing to add: each chart renders what 0.75.0 rendered and every step setting is ignored.
  Moving to the domain's keys, one step at a time, is up to you: 0.76.0 does not require it. The one line some
  installs must add is observe-k8s's own step when it runs with a domain other than the legacy one (below).
- **The required rename comes later.** The rename that every Go importer must follow (the Go module path) ships in a
  later release, with its own note there. Nothing in 0.76.0 renames a module, an import path, an image or a chart.

| | the legacy domain named | step 1 | step 2 | step 3 |
| --- | --- | --- | --- | --- |
| what you add | nothing | on `clearance-observe-k8s` with a new domain: `domainMigration: {step: N}` (any step; see below) | the same | the same; a new install writes `domainMigration: {step: 3}` on the agent and observe-k8s charts |
| what changes on the cluster | nothing: each chart renders what 0.75.0 rendered | a namespace labelled protected **only** under the domain is protected too (a second webhook entry; `clearance product-domain policy` adds a copy of the legacy policy for it) | the agent writes its labels, the switched marker and the wait Job's label under both prefixes | the domain's keys alone are written; the agent adds them to the namespaces it labelled; the policy is bound once per key; the webhook is named `grant-expiry.<domain>` |
| a key read under the legacy prefix | as before | accepted | accepted | accepted, and counted as deprecated (`D-legacy-gate-keys`, [deprecations.md](../deprecations.md)) |

- **The step is per install, and per chart.** `clearance-observe-k8s` gains its own `domainMigration.step`: with a domain other
  than the legacy one (and other than a custom `grantAPI`'s group) the chart refuses to render until it is set, and the
  error says which to write. Clusters may sit at different steps (one at 2, another at 1), and the agent chart and
  observe-k8s in one cluster may differ, because every reader accepts both prefixes.
- **Fail closed.** A namespace labelled `protected=true` under either prefix is protected at every step: through step 2
  the legacy policy selects the legacy label and `clearance product-domain policy`'s copy selects the domain's where the
  legacy one is not `true`; at step 3 `clearance-protected-writes.<domain>` has two bindings, its own (the domain's label)
  and `clearance-protected-writes-legacy-label.<domain>` (the legacy label where the domain's is not `true`). The webhook
  has one entry per key the same way, so no write is checked twice.
- **Audit annotations.** Through step 2 the webhook keeps its legacy name, so its audit annotation does not change; at step 3
  the entry for the domain's label is `grant-expiry.<domain>` (a webhook name needs three segments, so the domain alone
  cannot be one), and its annotation is `grant-expiry.<domain>/expired-grant`. Alerts or audit queries on the old key
  change at step 3.
- **An ApplicationSet** that owns a gated Application preserves the agent's `switched` marker under a key the step writes
  (`spec.preservedFields.annotations`): add `<domain>/switched` before step 3.
- **Your own manifests that name these keys.** Before any cluster reaches step 3, search the repositories you deploy from
  for the legacy keys and add the domain's form beside them. The usual places: an Argo CD `ignoreDifferences` on
  observe-k8s's `/beat` annotation; an ApplicationSet template that sets `/protect` on the Applications it generates (and
  preserves `/switched`, above); a NetworkPolicy whose `podSelector` matches the wait Job's `/injected` label. At step 3
  the wait Job carries only the domain's label, so a selector on the legacy key stops matching and the Job loses its
  network path.
- **Tenants** keep writing `/protect: "true"` under either prefix; the docs show the domain's form. A legacy annotation read
  at step 3 is counted, and stays accepted through every 1.0.x release.
- **Steps 1 and 2 of the installer's policies.** Render `clearance product-domain policy` again for the step: the output
  now holds the legacy policy's copy for the domain's label (`clearance-protected-writes-domain-label.<domain>`). It reads
  the legacy grants, so step 3's removal guard waits until the step-3 render replaces it.

## 0.76.0: upgrade the core and the agent before the wait image

From 0.76.0 the PreSync wait exits 0 on a cleared change only once the agent has reported that an active grant lists it
(CF-38, [the PreSync wait](../gate/plugin.md)). Upgrade in this order: the core, then the agent, then the wait image (the
plugin's `CLEARANCE_WAIT_IMAGE`). A new wait image with an older core is not affected (that core answers no `granted` field, so the wait
does not wait for it). A new wait image with an older agent, which does not report, waits out `--granted-timeout`
(default 2 minutes) on every change it waits for and then exits 0 with a warning: syncs are slower, never refused.

## 0.76.0: an opted-in namespace is reported on before its first clear

With the opt-in on, the Argo CD agent's exception scan now watches every in-cluster namespace an Application opts into (the
annotation or the gate rule) that the agent is configured for, from the opt-in, not only from the namespace's first clear. The
label, and so admission's refusal, still waits for the merged grant: only the report starts earlier
([argo-agent.md](../gate/argo-agent.md)). No value, flag or field changes.

- **An install that opted in and has no clear yet starts seeing `out-of-band` records** after the upgrade: one
  `deploy.exception` per namespace, reason and writer for the objects already there that no controller owns, including
  what the first sync will later replace: `result` "no grant annotation" for an object with no stamp (except one last
  written by a field manager in `exceptions.ignoreManagers`), "hash listed by no grant" for one that carries a stamp.
  The detail says the namespace is opted in and has no clear yet. Each is reported once; an object that a clear later covers is forgotten.
- To keep that first batch short, clear one change for each opted-in namespace before the upgrade, and list the platform
  controllers that write there in `exceptions.ignoreManagers`.

## 0.76.1: request fields have a fixed size

The core holds these request fields to a size, counted in bytes of UTF-8. No setting, chart value or schema version changes.

| Field | At most |
|---|---|
| `resource.id` and an agent's name on `POST /access/v1/evaluation` | 512 bytes |
| `subject.id` and other principals there | 2048 bytes |
| `context.hold.reason` | 4096 bytes |
| session and task ids | 256 bytes |
| `repo` on `POST /v1/clearances` and `POST /v1/provenance`, `effect.repo` on `POST /v1/decisions/{id}/outcome` | 512 bytes |
| `owner` on `POST /v1/clearances` | 200 bytes |

- **What a caller sees.** A longer value is a `400` that names the field and the limit, and nothing is recorded. From a
  `foreign` provider it is a deny, recorded with the rule `unparsable-request`.
- **A session that is already open with a session or task id over 256 bytes** has its later calls refused. Open a new session
  with a shorter id.
- **A long message is cut, not refused.** A decision's message or a record's `result` over 8192 bytes ends with a mark that
  says so.
- Records written before the upgrade are not changed: they are read, verified and exported as before.

([agent-path.md](../agent-path.md))

## 0.77.0: go to 0.78.0 instead

0.77.0 has images and charts, but no GitHub release and none of the files attached to one. Upgrade to 0.78.0, and read the notes
of both versions: what 0.77.0 changed is in 0.78.0 too.

## 0.77.0: each registering principal gets a config record at its first registration

The core now writes a `deploy.config` record on the first registration it sees from any principal that registers a change
(the Argo CD plugin's, a CI check's, a Terraform gate's or an SDK client's), in either enforcement mode. Before, a principal
that only ever ran in `enforce` never had its mode on the chain ([the config record](../gate/plugin.md)). No value, flag or
field changes.

- **An existing install gets one `deploy.config` record for each registering principal that has none yet**, at that
  principal's first registration after the upgrade: `enforcement` is set, there is no `previous_enforcement`, and the result
  reads "enforcement is enforce (first registration from this principal)" (or `record-only`). A principal that already has
  one gets no first record: it gets a record only when its mode changes, as before.
- A stored config record with no `enforcement` string counts as no record, so that principal's next registration writes a
  first record.

## 0.77.0: a filter with no value stops the command

`changes list`, `exceptions list`, `exceptions resolve`, `evidence`, `coverage`, `watch` and `breakglass list` refuse a
filter that is given with no value, such as `--app ""`: exit 2, before any call. Until now such a filter was left out, so the
command took everything. **A script that passes an empty filter on purpose to mean "everything" now stops**: leave the flag
out there ([cli.md](../cli.md)).

## 0.77.0: trusted keys for Argo CD

Optional. The Argo CD plugin, its wait Job and the agent can be given the core's public signing key, and then act only on
a clearance token it signed ([trust-model.md](../gate/trust-model.md#argo-cd-the-plugin-the-wait-job-and-the-agent)). An install
that sets no key works as before, with one warning on each plugin run and one when the agent starts. Upgrade in this order:

1. **The core.** From 0.77.0 a registration's answer carries the token. A plugin with a trusted key refuses every change of an
   older core, or of a core without a signing key (`tokenSigning.enabled` in `/readyz`).
2. **The agent chart**, with the admission policy and the grant-expiry webhook: they then accept the wait Job a plugin with
   a trusted key writes.
3. **The wait image** (`CLEARANCE_WAIT_IMAGE`, `waitJob.image`). An older image does not know the new arguments and fails the sync.
4. **The plugin**, still without a key. Run `clearance-cmp doctor`.
5. **The key**: on the agent (`trustedKeys`), then on one plugin, then on all. Take it from the key's source, not from the
   core you are about to check ([getting the pin](../gate/trust-model.md#getting-the-pin)).

To go back, remove the key first, from the plugins and then from the agent, and only then downgrade.

Three plugin checks need no key and apply to every install: an answer about another app, environment, cluster, repository or
tree is refused (`CMP-REFUSED-ANSWER`); while the core is unreachable a remembered tree is served only at tiers 0 and 1; and
nothing is served more than 24 hours after the core last confirmed it. **An install whose own outage policy set tier 2 or 3 to
`allow-and-record` holds those tiers in an outage from this release.**

If you generate a client from `contract/clearance-core.json`: the answer of `POST /v1/clearances` has a new type name,
`GateRegisteredChange`. It has every field of `GateChange`, unchanged, and more optional ones.

## 0.77.0: calls from remote parts

For an install that lets only listed paths through to the core, such as an allow-list in a proxy. **With no trusted key and no
required token, the agent, the plugin, the wait Job, the grant-expiry webhook and the observers make no call that 0.76.0's did
not make.** What an option adds:

| Part | When | It also calls on the core |
|---|---|---|
| The Argo CD plugin | a trusted thumbprint, or a required token without a trusted key | `GET /v1/keys`; not when it holds the signing key in a file |
| The wait Job | the plugin has a trusted key, also one in a file | `GET /v1/keys` |
| `clearance-cmp doctor` | a trusted key | `GET /readyz`, and `GET /v1/keys` when the core does not name its signing key there |
| `clearance hold`, `release` and `register` | a trusted key or a required token | `GET /v1/keys`, unless the key is in a file; `hold` and `register` also `GET /v1/clearances/{id}` |
| `clearance gate drift`, and `gate report` with a `readback` block | always | `GET /v1/clearances` |

From 0.75 or older: 0.76.0 added `PUT /v1/grant-reports/{cluster}` on the core, which the agent calls. Where that path is
not let through, the agent's report fails, and the wait Job waits until its time limit for a grant that is already there.

## 0.77.0: `core.correlation.businessKey` needs an HMAC key

Only an install that sets `core.correlation.businessKey` (`CLEARANCE_CORRELATION_BUSINESS_KEY`) has to act. `business_ref`
is now an HMAC-SHA-256 under a key you hold, and there is no unkeyed fallback: without the key the chart does not render
and the core does not start. **Add the Secret before you upgrade:**

```sh
openssl rand 32 > hmac-key
kubectl -n <namespace> create secret generic clearance-correlation --from-file=hmac-key
rm hmac-key
```

and set `core.correlation.hmacKey.existingSecret: clearance-correlation`. A program run without the chart sets
`CLEARANCE_CORRELATION_HMAC_KEY_FILE` to a file of at least 32 random bytes, on the core and on clearance-api. Records
already written keep their unsalted SHA-256, and `?business=` does not find them
([evidence.md](../evidence/fields-by-revision.md#trace-and-business-correlation-oc-1)).

## 0.77.0: clearance-extauthz bounds the calls of a pod

Only an install with `extauthz.enabled` has to look at this. A pod now holds at most 16 calls at once over all its
connections, and takes at most 128 connections. Before, only each connection was bounded, to 16 calls. **A gateway that opens
several busy connections to one pod can now get denials it did not get before.** They are not recorded: the adapter logs
`denied: the limit of calls in flight is reached`.

If the log shows them under ordinary load, raise `extauthz.maxCallsInFlight`, and `extauthz.resources.limits.memory` by about
`8Mi` for each call more ([extauthz.md](../core/extauthz.md)).

## 0.77.0: `clearance packet` needs a place for temporary files

Only a job that runs `clearance packet` with a read-only root file system, or with little disk, has to look at this. The
command no longer holds the chain in memory: it writes the records from the window's start on to temporary files in
`$TMPDIR` (`/tmp` when unset). **Where it cannot write there, it fails.** In a pod, mount an `emptyDir` there, one not backed by
memory, with room for about the size of those records ([packet.md](../packet.md#memory-and-disk)).

## 0.77.0: mirrored streams are indexed after the first start

Migration 9 (`sync-index`, expand) adds `clearance_sync_index` and `clearance_sync_index_state`, for
[search and coverage over a mirrored stream](../sync/search.md). An install with no stream sees no
change.

- **With streams**, the core indexes the records it holds in the background after it starts. It serves and takes batches
  meanwhile; search and coverage of a stream answer `503` with `Retry-After` until that stream is done.
- **If you manage the database grants yourself**, add the two tables: the core's role needs `INSERT` and `SELECT` on the index
  and `INSERT`, `SELECT` and `UPDATE` on its state, and clearance-api's role `SELECT` on both.
- **Upgrade the core before clearance-api**: a newer api on an older schema has no index to read and answers `503` for a
  stream that holds records.
- **Rollback** is open. An older core leaves the two tables alone; after the next upgrade the core indexes what it took
  meanwhile.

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

## Older releases

The notes for 0.69.1 to 0.75.0 are on [a page of their own](notes-0-69-to-0-75.md):

- [0.69.1: the change id covers the app, environment and cluster](notes-0-69-to-0-75.md#0691-the-change-id-covers-the-app-environment-and-cluster){#0691-the-change-id-covers-the-app-environment-and-cluster}
- [0.71.0: an app held during the upgrade keeps its old wait Job](notes-0-69-to-0-75.md#0710-an-app-held-during-the-upgrade-keeps-its-old-wait-job){#0710-an-app-held-during-the-upgrade-keeps-its-old-wait-job}
- [0.73.0: more agent-definition edits wait for a person](notes-0-69-to-0-75.md#0730-more-agent-definition-edits-wait-for-a-person){#0730-more-agent-definition-edits-wait-for-a-person}
- [0.73.0: Argo CD may not delete a protected namespace](notes-0-69-to-0-75.md#0730-argo-cd-may-not-delete-a-protected-namespace){#0730-argo-cd-may-not-delete-a-protected-namespace}
- [0.73.0: the old wait Job name is no longer recognised](notes-0-69-to-0-75.md#0730-the-old-wait-job-name-is-no-longer-recognised){#0730-the-old-wait-job-name-is-no-longer-recognised}
- [0.74.0: name the product domain before the next minor release](notes-0-69-to-0-75.md#0740-name-the-product-domain-before-the-next-minor-release){#0740-name-the-product-domain-before-the-next-minor-release}
- [0.74.0: a change of an agent's first model waits for a person](notes-0-69-to-0-75.md#0740-a-change-of-an-agents-first-model-waits-for-a-person){#0740-a-change-of-an-agents-first-model-waits-for-a-person}
- [0.75.0: name the product domain on every install](notes-0-69-to-0-75.md#0750-name-the-product-domain-on-every-install){#0750-name-the-product-domain-on-every-install}
