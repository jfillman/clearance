---
summary: "What each Clearance release from 0.82.0 changes for an upgrader, and what to do before and after upgrading."
brief: >-
  One section for each change in behaviour that an upgrader has to know about, from release 0.82.0 onward, in
  release order. The notes for 0.69.1 to 0.81.0 are on five pages of their own, which the end of this page lists.
audience: [operate]
depth: 3
component: install
---

# Upgrading: notes for each release

Upgrading from an older release? Read the notes in between first: [0.80.0 to 0.81.0](notes-0-80-to-0-81.md), before that
[0.79.0](notes-0-79.md), before that [0.78.0](notes-0-78.md), before that
[0.76.0 to 0.77.0](notes-0-76-to-0-77.md), and before that [0.69.1 to 0.75.0](notes-0-69-to-0-75.md). From 0.75.0 every install must name its product domain.

## 0.82.0: a sign-in time that the provider does not send is refused {#sign-in-time-refused}

This is for an install that sets `gate.freshAuthTier2` or `gate.freshAuthTier3Breakglass` and leaves `gate.freshAuthTokenTime` empty.
Without a limit there is nothing to do.

Empty now means `refuse`. If your identity provider does not say when a person signed in (no `auth_time` in the token), nobody can clear
a change that a limit applies to with their own token. With `gate.freshAuthTier3Breakglass` set, **nobody can open or close break-glass
that way either**. A new sign-in does not help.

**Before you upgrade**, find out whether that is your install. A 0.81.0 core shows it in two places:

- its log has a warning that names `CLEARANCE_FRESH_AUTH_TOKEN_TIME` for each write that passed only on the token's own time;
- the records of clears and break-glass say `"sign_in_source": "iat"` for the same writes.

Seeing neither proves nothing if nobody made such a write: [make one with a real sign-in](../core/tokens.md#sign-in-time-check).
If you see one of them, make the provider send `auth_time`, or set this **before** the upgrade:

```yaml
gate:
  freshAuthTokenTime: accept
```

It keeps what 0.81.0 does. Without the chart, set `CLEARANCE_FRESH_AUTH_TOKEN_TIME=accept` for the core and for `clearance web`. A chart
before 0.81.0 refuses the setting: from there, set it in the same step as the upgrade.

**After the upgrade** the core logs one warning at every start while a limit is set and the setting is not `accept`, even when your
provider sends `auth_time`: the core cannot know that. The warning for each write is gone.

**If break-glass is closed already**, set `accept` and let the core restart. **Rollback** is open: a 0.81.0 core with the setting empty
accepts such a token again.

## 0.82.0: some registrations are refused now {#registrations-refused}

This is for CI jobs and tools that call `POST /v1/clearances` themselves or through a client. The Argo CD plugin and `clearance register`
send only manifest trees, so of the 400 and 409 rows only `is a … not a …` can concern them. `clearance hold` sends Terraform plans: read the rows about a plan for it.

| What you see | When | What to do |
| --- | --- | --- |
| 400, `a definition release is described by its old and new documents, not objects` | a `definition` with a non-empty `objects` | Leave `objects` out or send an empty list. Register manifests as a change of their own |
| 409 `DG-CHANGE-MISMATCH`, `of the same plan with other resources, or with another targeted` | a saved Terraform plan is registered again with other resources, actions, fields, action reasons or `targeted`, for example once with `--targeted` and once without | Send the same description each time. If the first one was wrong, make a new plan |
| 409 `DG-CHANGE-MISMATCH`, `which is not protected` | a plan that was cleared for an environment that is not protected is registered for a protected one | Make a new plan and register it for its own environment |
| 409 `DG-CHANGE-MISMATCH`, `is a … not a …` | a definition release and a manifest tree of one commit, for the same app, environment and cluster | Register the two from different commits, or for different environments |
| 409 `DG-CHANGE-MISMATCH`, `releases the agent …` | the releases of two agents of one app from one commit to one environment | Release each agent from a pull request of its own |
| 403 `DG-VERIFIER-APP` | a verifier named `app-<app>-cicd/<sa>` registers another app's definition release, or registers again a plan for another app that no verifier of `<app>` registered first | Register from that app's own pipeline. A plan can also be registered again from the pipeline that did it first |

A refused registration stores nothing, and the change that is there stays as it is.

**Before you upgrade**, look at the changes that the core has. This prints the definition releases with `objects`, and those that another
app's verifier registered. It needs a signed-in CLI and `jq`:

```sh
clearance changes list --all -o json | jq -r '.items[] | select(.subject.kind == "definition")
  | ((.registered_by | capture("^([^/]+/)?app-(?<app>[^/]+)-cicd/[^/]+$").app) // .app) as $by
  | select(.objects_count > 0 or $by != .app)
  | "\(.id) \(.app) objects=\(.objects_count) registered by \(.registered_by)"'
```

**It cannot show the other cases**: an older core wrote no record of a second registration. Look in your pipelines for a job that describes one
saved plan in two ways, or that registers a release and a manifest tree, or two agents, from one commit.

**If a pipeline of one app has to register for others**, `gate.verifierAppBinding: "off"` turns the 403 off for every verifier, and so also
the check on manifest trees that older releases have. The other refusals have no setting.

**Rollback** is open: an older core accepts such registrations again.

## 0.82.0: a statement needs a packet that the core's chain gives {#statement-packet-from-chain}

This is for an install that issues [verification statements](../statement.md) (`POST /v1/statements`), and for anyone who runs
`clearance verify`. Without either there is nothing to do.

- **A packet made by an older release can be refused** when you issue a statement over it. The core makes the packet again from its own
  chain and compares the two, so a figure that a later release counts in another way is a difference. Packets made before 0.81.0 are the
  likely ones: [0.81.0 reads in another way when a change was cleared](#packet-change-rows). You see a `422`
  that says the packet is not the one this core's chain gives, and names the part. **Make the packet again with 0.82.0** for the same
  window, publish it, and issue the statement over that one.
- **A packet of a mirrored stream is refused** there, because its records are not in this core's chain.
- **The answer can be `503` with `Retry-After`** on a long chain, while the core compares. Send the same request again until the answer is
  another one ([the comparison](../verify.md#comparison-at-issue)).
- **`clearance verify` checks more**: that no record is missing between the first and the last of the window, that the scopes agree, and
  the log's and each witness's signature by its own key ([what is checked](../verify.md#what-it-checks)). If the witness policy has two
  keys under one name, a witness that the issuer declares by that name does not count: give each key a name of its own.

## 0.82.0: a protected namespace takes a grant only from a clearance that fits it {#grant-fits-namespace}

This is for an install with the Argo CD agent and namespaces that carry `<domain>/protected=true`. The agent now writes no grant in such a
namespace from a clearance

- that the core gave at tier 0 because it does not protect the environment, or
- for another environment than the namespace's `<domain>/environment` label says. Without the label no environment is compared.

It also **removes a grant that is there already** from such a clearance. With `Deny`, admission then refuses every write of those objects.

**First, if the agent reaches clearance-api through a gateway or a proxy**, as from another cluster: for a tier 0 change it now reads
`/v1/clearances/<id>` there. Open that path before you upgrade. While it is closed, tier 0 changes get no new grant in a protected
namespace. Test it from the agent's cluster, with a change id of that cluster:

```sh
curl -sS -H "Authorization: Bearer $(kubectl create token <service account> -n <agent namespace> --audience clearance)" \
  <the agent's apiURL>/v1/clearances/<change id> | jq .protected
```

It must print `true` or `false`. Else the path is closed or the id is wrong.

**Then find the protected namespaces whose environment the core does not protect.** If `gate.protectedEnvironments` is empty, the
default, the core protects every environment: **skip this command** and check only the labels. Else put in the core's name for the cluster,
and the entries of the setting with spaces between them, without those for another kind than `manifest-tree` (`manifest-tree:*/prod` is
`*/prod`).

```sh
kubectl get namespaces -l '<domain>/protected=true,!<domain>/protected-by' -L '<domain>/environment' --no-headers |
  CLUSTER='prod-1' LIST='prod-1/* */prod' sh -c 'set -f
    while read -r ns status age env; do
      env=$(echo "$env" | tr A-Z a-z); hit=
      for entry in $LIST; do case "$CLUSTER/$env" in $entry) hit=yes ;; esac; done
      if [ -z "$env" ]; then echo "$ns: no environment label"; elif [ -z "$hit" ]; then echo "$ns: $env is not protected"; fi
    done'
```

For a namespace with no label, add the environment that its changes are registered under (the plugin's `env`
parameter), and run it again. For one that is not protected, go in this order:

1. **Correct the list**: add the environment to `gate.protectedEnvironments`, and let the core restart. New changes there are now checked,
   and can be held for approval.
2. **Make a commit that changes the rendered tree**, have it cleared, and let Argo CD sync it. The core does not judge a cleared change
   again.
3. **Upgrade the agent.**

Check too that each label is the environment that the namespace's changes are registered under. Two environments cannot share a
protected namespace: give each its own.

**If the agent does not run with the chart's own ClusterRole**, check that it may list namespaces in the whole cluster. Without that it
writes no new grant and the existing ones [run out](../gate/argo-agent.md#a-clearance-must-fit-the-namespace). It must print `yes`:

```sh
kubectl auth can-i list namespaces --as=system:serviceaccount:<agent namespace>:<service account>
```

**After the upgrade**, the agent logs `no grant from a clearance that does not fit the protected namespace` with the reason, and posts a
`deploy.exception` (`attempted-refused`) that names the change. A corrected label works from the next grant pass (30 seconds). If you
missed a namespace whose environment is not protected, do steps 1 and 2 now. If it cannot wait, a person can
[take the protected label off it](../gate/argo-design.md) until the new change is cleared.

**Rollback** is open: an older agent writes such grants again.

## 0.82.0: a new change does not take the grant of the version that runs {#replaced-version-in-use}

This is for an install with the Argo CD agent. When a commit is registered while Argo CD still applies the version before
it, or just after, the older version now keeps its grant if the cluster uses it. Before, it lost the grant at once, and with
`Deny` admission refused the rest of its sync.

- **Upgrade the core and the agent**, in any order. Until both are on 0.82.0, it works as before.
- **What you can see.** A `superseded` change can keep its grant for a while. If the version is not in use, its grant goes and the
  record is `deploy.revoke`, `not in use on the cluster` ([the rules](../gate/exceptions.md#the-state-machine)).
- **A tool of yours that reads the grant feed** can see such changes too: [what the feed says](../gate-sdk.md#tokens-and-the-grant-feed).
- **If you manage the database grants yourself**, the core's role needs `SELECT`, `INSERT`, `UPDATE` and `DELETE` on
  `clearance_grant_uses`, and the first three on `clearance_grant_answers`.
- **Rollback** is open. An older core revokes the token of a version that only the agent's answer kept.

## 0.82.0: four smaller things to know {#smaller-things-0-82}

- **Kubernetes observations have a longer `source.event_id`**: [search for the audit id as its beginning](../observe-k8s/design.md#event-id-upgrade).
  On OpenShift with the log forwarder, [expect false `out-of-band` exceptions](../observe-k8s/openshift.md#aggregated-apis).
- **Do not start the Argo CD agent with `--repost-on-start` right after the upgrade.** Wait until each Application has synced again. Until
  then it records last outcomes a second time ([the details](../gate/argo-agent.md)).
- **Three more items are in [the list of deprecations](../deprecations.md)**: `ledger.existingSecret` with a string `ledger.key`,
  `rules.argoControllerSubject`, and the Go client's `Options.AllowUnknownFields`. All still work, and none goes before
  2027-04-05.
- **Evidence packets made before 0.64.0** verify again. The `clearance verify` of 0.64.0 to 0.81.0 fails them, because they do not list a
  state that came with 0.64.0.

## Older releases

The notes for 0.80.0 to 0.81.0 are on [a page of their own](notes-0-80-to-0-81.md):

- [0.81.0: the Argo CD plugin has kustomize 5.8.3 and Helm 4.3.3](notes-0-80-to-0-81.md#plugin-kustomize){#plugin-kustomize}
- [0.81.0: a network policy with an empty address list is refused](notes-0-80-to-0-81.md#empty-address-lists){#empty-address-lists}
- [0.81.0: a number given as text is used as written, or refused](notes-0-80-to-0-81.md#chart-number-forms){#chart-number-forms}
- [0.81.0: a sign-in time that the provider does not send](notes-0-80-to-0-81.md#sign-in-time-setting){#sign-in-time-setting}
- [0.81.0: evidence packets count some changes differently](notes-0-80-to-0-81.md#packet-change-rows){#packet-change-rows}
- [0.81.0: the Argo CD agent chart before the plugin](notes-0-80-to-0-81.md#agent-chart-before-plugin){#agent-chart-before-plugin}
- [0.80.0: a deployment report counts only for the sender's own clusters](notes-0-80-to-0-81.md#reports-own-cluster){#reports-own-cluster}
- [0.80.0: field lists compare every YAML and JSON file](notes-0-80-to-0-81.md#field-lists){#field-lists}
- [0.80.0: the Argo CD wait Job runs before your PreSync hooks](notes-0-80-to-0-81.md#wait-job-first-wave){#wait-job-first-wave}

The notes for 0.79.0 are on [a page of their own](notes-0-79.md):

- [0.79.0: chart settings have new names](notes-0-79.md#setting-names){#setting-names}
    - [The clearance chart](notes-0-79.md#the-clearance-chart){#the-clearance-chart}
    - [The other charts](notes-0-79.md#the-other-charts){#the-other-charts}
    - [Two renames that change what runs](notes-0-79.md#two-renames-that-change-what-runs){#two-renames-that-change-what-runs}
- [0.79.0: an approval has a new field, `own_change_check`](notes-0-79.md#own-change-check-field){#own-change-check-field}
- [0.79.0: a GitHub deployment waits for every change of its commit](notes-0-79.md#deployment-waits-for-every-change){#deployment-waits-for-every-change}
- [0.79.0: a full list of changed fields is tier 3](notes-0-79.md#full-lists-of-fields){#full-lists-of-fields}

The notes for 0.78.0 are on [a page of their own](notes-0-78.md):

- [0.78.0: the chart's database outlives the release](notes-0-78.md#0780-the-charts-database-outlives-the-release){#0780-the-charts-database-outlives-the-release}
- [0.78.0: check your own policy bundle, kind packs and observer rules first](notes-0-78.md#check-your-own-rules-cel){#check-your-own-rules-cel}
- [0.78.0: the owner fallback comes before the outside group](notes-0-78.md#owner-fallback-wins){#owner-fallback-wins}
- [0.78.0: the charts refuse a name they do not know](notes-0-78.md#chart-refuses-unknown){#chart-refuses-unknown}
- [0.78.0: a core with the ledger on asks its witnesses at every start](notes-0-78.md#witnesses-at-start){#witnesses-at-start}
- [0.78.0: a running version keeps its clearance](notes-0-78.md#running-version-keeps-its-clearance){#running-version-keeps-its-clearance}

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
