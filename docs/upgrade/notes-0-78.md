---
summary: "What the Clearance release 0.78.0 changes for an upgrader, and what to do before and after upgrading."
brief: >-
  One section for each change in behaviour in release 0.78.0 that an upgrader has to know about. Among them: the chart
  refuses a name it does not know, and an uninstall leaves the database in place. The notes from 0.79.0 onward are on
  two other pages.
audience: [operate]
depth: 3
component: install
---

# Upgrading: notes for 0.78.0

Newer releases: [notes for 0.79.0](notes-0-79.md), [notes for 0.80.0 to 0.81.0](notes-0-80-to-0-81.md), then [notes for each release](notes-by-release.md). Older ones: [notes for 0.76.0 to 0.77.0](notes-0-76-to-0-77.md).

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

- **Policy bundle.** Releases 0.78 to 0.80 do not have this command. To go to one of them, use the check in its own upgrade notes:
  [0.78.0](https://github.com/jfillman/clearance/blob/v0.78.0/docs/upgrade/notes-by-release.md#0780-check-your-own-policy-bundle-kind-packs-and-observer-rules-first-check-your-own-rules-cel),
  [0.79.0](https://github.com/jfillman/clearance/blob/v0.79.0/docs/upgrade/notes-by-release.md#0780-check-your-own-policy-bundle-kind-packs-and-observer-rules-first-check-your-own-rules-cel) or
  [0.80.0](https://github.com/jfillman/clearance/blob/v0.80.0/docs/upgrade/notes-by-release.md#0780-check-your-own-policy-bundle-kind-packs-and-observer-rules-first-check-your-own-rules-cel).
  To go to a later one, run [`clearance policy check`](../cli/commands.md#clearance-policy-check-beta) of the release you go to. It
  reads files only. The release image has the command (the files must be readable by every user):

  ```
  docker run --rm -v "$PWD/bundle.json:/bundle.json:ro" \
    ghcr.io/jfillman/clearance:vX.Y.Z policy check /bundle.json
  ```

  Exit code 0 means that the core would accept the bundle. A refusal says why. For a rule over the limit it names the rule and its cost:

  ```
  FAIL decide: rule EX001: worst-case cost 120345 is over the limit 100000
  ```

  Name every bundle you load, in the order your core loads them, because they are compiled together. For a bundle with
  `sources`, give a local copy with `--source NAME=FILE`, or add `--without-sources`. That checks the rest and
  prints `NOT CHECKED` for each source left out, rules in it included, so exit code 0 then speaks only for what was checked.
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
