---
summary: "What the Clearance releases 0.80.0 and 0.81.0 change for an upgrader, and what to do before and after upgrading."
brief: >-
  One section for each change in behaviour in releases 0.80.0 and 0.81.0 that an upgrader has to know about, the newer
  release first. Among them: a deployment report counts only for the clusters of its sender. The notes from 0.82.0
  onward are on their own page.
audience: [operate]
depth: 3
component: install
---

# Upgrading: notes for 0.80.0 to 0.81.0

Newer releases: [notes for each release](notes-by-release.md). Older ones: [notes for 0.79.0](notes-0-79.md).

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

## 0.81.0: a number given as text is used as written, or refused {#chart-number-forms}

This is for an install that gives one of the settings below as text, in quotes or with `--set-string`. A number without quotes works
as before. Until now a text with a leading zero became another number, and nothing said so: `core.recordsInflight.max: "0100"` gave
64, and `"08"` turned the bound off.

**Before you upgrade**, look at the values you set, and write the number you want without quotes and without a leading zero.

| Setting | Newly refused, as text | Write |
| --- | --- | --- |
| `core.recordsInflight.max` | a leading zero, more than 100000 | 0 to 100000; 0 turns the bound off |
| `core.recordsRateLimit.burst` | more than 10000000 | 1 to 10000000 |
| `extauthz.maxCallsInFlight` | a leading zero | 1 to 10000 |

In the `clearance-argocd-agent` chart, `alerts.checkedAtStaleAfter`, `statusHeartbeat` and `grantExpiry.maxCacheAge` are durations.
There `010m` is now 10 minutes in the chart's checks and in its alert, as it always was in the agent; they used 8. A pair of values
that passed the checks because of that can now be refused, such as a heartbeat of `010m` with a threshold of `9m`. A number of more
than 9 digits is refused too.

An upgrade that is refused changes nothing: the message names the setting, and the release you have keeps running.

## 0.81.0: a sign-in time that the provider does not send {#sign-in-time-setting}

This is for an install that sets `gate.freshAuthTier2` or `gate.freshAuthTier3Breakglass`. Without a limit there is nothing to do.

This release changes no answer until you set `gate.freshAuthTokenTime`. **From [0.82.0](notes-by-release.md#sign-in-time-refused) a person whose identity
provider does not say when they signed in is refused, unless you have set `accept`.** Find out whether that is your install:

- the core's log has a warning that names `CLEARANCE_FRESH_AUTH_TOKEN_TIME` for each write that passed only on the token's own time;
- the records of clears and break-glass say `"sign_in_source": "iat"` for the same writes.

If you see one of them, make the provider send `auth_time`, or set `accept`
([which providers send it](../core/tokens.md#sign-in-time-not-sent)).

**Do not set `refuse` only because you see neither.** With `refuse` and a provider that sends no `auth_time`, nobody can clear a change
that a limit applies to with their own token, and with `gate.freshAuthTier3Breakglass` set nobody can open or close break-glass that way:
the emergency way is closed too. First [check with a real sign-in](../core/tokens.md#sign-in-time-check) that the record says `"sign_in_source": "auth_time"`.

**With `refuse`, upgrade the CLIs too.** An older one still says "sign in again" to a person whom a new sign-in does not help.

**Rollback** is open: an older core ignores the setting and reads the records with the new field. An older chart refuses the value it
does not know, so take it out first.

## 0.81.0: evidence packets count some changes differently {#packet-change-rows}

This is for anyone who compares packets over time or reads their files with a program. A packet now counts an apply as cleared only if the
clearance stood when it was recorded. A change that was applied while it still waited, and then cleared and synced again, is now in
`deploy-cleared-before-apply` as failed, with the seq of that first apply; before, it was counted as supported.

- **Lower numbers.** For the same window, a packet made after the upgrade can show fewer human-cleared rows (one per change, not one per
  approval), fewer changes with a `clear_seq`, and fewer supported in `deploy-cleared-before-apply`. The records are the same: the packet now
  reads a change as cleared only from the record that ended its wait, not before it, and only until its clearance ends. That assertion can go
  from `met` to `met-with-exceptions`, `claimed-only` or `not-met`; its seqs name the records to look at. In an insurer statement, the count of
  critical changes can go down for the same reason.
- **Other words in `state`.** A row can say `degraded`, which is new. Rows that said `exception` can now say `cleared`, `applied`, `denied`,
  `expired`, `revoked` or `degraded`, and rows that said `holding` can say what the gate had made of the change before the window. A filter on
  `exception` finds fewer rows; every exception still has its own row under Exceptions.
- **Packets you already have** still verify with the same result. Build them again to get the new reading. A packet or a statement made
  before 0.64.0 fails with the `clearance verify` of 0.64.0 to 0.81.0, which says that `recorded-not-gated` is not listed: check it with 0.82.0 or later.
- **A program that refuses unknown fields or columns** must accept `approval_seq`. One that compares the text of `printed`, or of
  `approvers_statement` in the CSV, must allow words after it.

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

    The agent on several clusters, under one provider. Where you need each cluster's outcomes recorded apart, give each cluster a
    provider of its own, with its own name: two outcomes with the same `source.event_id` under one provider count as one. A sender that
    itself reports for two clusters has two entries with the same principal:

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
