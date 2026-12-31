---
summary: "The deployment gate in pages: the life of a change, then the design, the Argo CD agent and plugin, people, exceptions and subjects."
brief: >-
  The deployment gate decides whether a change may land in a protected environment and records the decision. A
  change is described, given a tier from 0 to 3, held or cleared by policy or by named people, applied by Argo CD,
  reported, and recorded at every step. This page shows that life of a change, with each step linked to the page
  that holds its reference, and lists the fourteen pages the long reference was split into. Each opens with its own
  summary. Old links into the long page keep working: this page moves them to the new page that holds the section.
audience: [author, operate]
depth: 2
component: gate
---

# The deployment gate

The deployment gate decides whether a change may land in a protected environment, and records the decision. The
reference is split into the pages below; the status of what is built is the first thing on [the design page](gate/design.md).

<figure class="clr-diagram" markdown>
![The life of a change: describe, tier, hold or clear, apply, report, with a record at every step](visuals/life-of-a-change.svg)
<figcaption>The life of a change at the deployment gate: every step writes a record. Choose a step below for what happens in it.</figcaption>
<details class="clr-diagram-text"><summary>The diagram in words</summary>
A change is described when a CI check or the Argo CD plugin registers it, which writes deploy.request. Clearance gives
it a tier from 0 to 3. Tiers 0 and 1 whose checks hold are cleared by policy at once. Tiers 2 and 3, or a failed
check, hold the change until the people the tier asks for clear it: the owner, and for tier 3 someone from outside the
owner group. Either clear writes deploy.clear. A person may deny the change, its time to live (7 days by default) may pass, or a new head may
supersede it, and policy denies some changes outright; these write deploy.deny or deploy.expire. A cleared change is
applied by Argo CD, which syncs the stamped objects, its outcome is reported as deploy.outcome, and the core signs an
attestation, deploy.attestation.
</details>
</figure>

<!-- life-of-a-change:begin (tools/docs/life_of_a_change.py) -->
<div class="clr-life" markdown="1">

1. <strong class="clr-step-name">Describe</strong>: <span class="clr-step-summary">CI or the Argo CD plugin registers the change.</span> <span class="clr-step-brief">A CI check or the Argo CD plugin sends the change to the core: the rendered manifest tree and its objects, with the repo, pull request, head commit, app and environment. The core gives it a change id and writes deploy.request.</span> <span class="clr-step-link">[The change id and what a change is](gate/subjects.md#the-change-id)</span>
2. <strong class="clr-step-name">Tier 0 to 3</strong>: <span class="clr-step-summary">The core gives the change a tier from what the rendered diff touches.</span> <span class="clr-step-brief">The tier is the highest of anything the change touches. Docs, tests and comments are tier 0; an image bump from a trusted registry with CI green, provenance confirmed and at most 400 changed lines is tier 1; runtime shape is tier 2; secrets, RBAC and the clearance.yaml itself are tier 3. Policy can also deny a change outright.</span> <span class="clr-step-link">[Tiers at the deployment boundary](gate/design.md#tiers-at-the-deployment-boundary)</span>
3. <strong class="clr-step-name">Cleared by policy</strong>: <span class="clr-step-summary">Tier 0 or 1 is cleared at once when every check holds.</span> <span class="clr-step-brief">No person is asked. Tier 0 needs the render check to be ok; tier 1 needs CI green, provenance confirmed and the line limit. If a check fails the change becomes tier 2. The core writes deploy.clear.</span> <span class="clr-step-link">[Who clears, and how](gate/design.md#who-clears-and-how)</span>
4. <strong class="clr-step-name">Hold</strong>: <span class="clr-step-summary">Tier 2 or 3, or a failed check, waits for people.</span> <span class="clr-step-brief">A holding change waits for the people its tier names. It expires after seven days by default, and a new head supersedes it. When a provider cannot reach the core, the outage policy says what it does with the change.</span> <span class="clr-step-link">[The state machine](gate/exceptions.md#the-state-machine)</span>
5. <strong class="clr-step-name">Cleared by people</strong>: <span class="clr-step-summary">One owner for tier 2; for tier 3 two people, one from outside the owner group.</span> <span class="clr-step-brief">The people are never the proposer or anyone else behind the change, such as the authors and mergers of the source pull requests. Approvers are distinct people, never automation. Each clearance is a deploy.clear record.</span> <span class="clr-step-link">[Tier 3 approvers are people](gate/people.md#tier-3-approvers-are-people-c-14-built)</span>
6. <strong class="clr-step-name">Refused</strong>: <span class="clr-step-summary">A person denies it, its time passes, or a new head supersedes it.</span> <span class="clr-step-brief">Policy also denies some changes outright. Each refusal is a record, deploy.deny or deploy.expire, and a refused change is not applied.</span> <span class="clr-step-link">[The state machine](gate/exceptions.md#the-state-machine)</span>
7. <strong class="clr-step-name">Apply</strong>: <span class="clr-step-summary">Argo CD syncs the objects the plugin stamped with the grant.</span> <span class="clr-step-brief">The plugin stamps each rendered object with the tree and the grant; the agent makes the grant active; the admission policy admits a write to a protected namespace only under an active grant; and the PreSync wait holds a tree nobody cleared.</span> <span class="clr-step-link">[The Argo CD plugin and the PreSync wait](gate/plugin.md#the-argo-cd-plugin-and-the-presync-wait-g-argo-4-and-g-argo-5-built)</span>
8. <strong class="clr-step-name">Report</strong>: <span class="clr-step-summary">The outcome of the sync is reported to the core.</span> <span class="clr-step-brief">The Argo CD agent posts deploy.outcome for the sync, and the core signs a deploy.attestation bound to what was cleared. A Terraform plan reports its outcome through POST /v1/clearances/&#123;id&#125;/outcome.</span> <span class="clr-step-link">[The Argo CD agent](gate/argo-agent.md#the-argo-cd-agent-g-argo-3-built)</span>
9. <strong class="clr-step-name">The evidence chain</strong>: <span class="clr-step-summary">Every step is one record in the hash-chained evidence chain.</span> <span class="clr-step-brief">Describe, clear, deny, expire, outcome and attestation each append a record to the chain, and a verifier can check the chain offline from an evidence packet.</span> <span class="clr-step-link">[The evidence record](evidence.md)</span>

</div>
<!-- life-of-a-change:end -->

## The pages

- [The deployment gate: design and tiers](gate/design.md): The deployment gate's design as reviewed: vocabulary, the four tiers, who clears, soft and hard enforcement, the record, API, screens and phases.
- [The deployment gate: the Argo CD design pass and the grant](gate/argo-design.md): The Argo CD design pass for hard enforcement: the plugin, grant matching, the admission policy, the outcome source and the built grant and policy.
- [The deployment gate: release records, the grant feed and the policy in the record](gate/release-records.md): Release records and their join to the Clearance record, the signed grant feed, the Go port, the policy in the record and the operational class.
- [The deployment gate: the token, proposers and the people behind a change](gate/people.md): The clearance token, proposer kinds, the people behind a change, tier 3 approvers as distinct people, and commits nobody vouches for.
- [The deployment gate: protected environments, outage, exceptions and break-glass](gate/exceptions.md): Protected environments, the outage policy, the state machine, exceptions, degraded-mode reports, break-glass, and a person's resolution of an observation.
- [The deployment gate: the Argo CD agent](gate/argo-agent.md): The Argo CD agent that applies grants and reports outcomes, and its cluster-wide scope.
- [The deployment gate: the grant-expiry webhook](gate/grant-expiry-webhook.md): The grant-expiry webhook, which refuses a write under an expired grant even when the Argo CD agent has stopped.
- [The deployment gate: platform kinds, the change id and the Terraform plan](gate/subjects.md): What a change can be: OpenShift and KServe platform kinds, registering from GitLab CI, the change id, the manifest-tree digest and the Terraform plan subject.
- [The Argo CD plugin and the PreSync wait](gate/plugin.md): The Argo CD plugin and PreSync wait: what generate does, its three outcomes, record-only mode, the lookup by tree and rolling out a release.
- [The Argo CD plugin's second wait Job](gate/second-wait-job.md): The Argo CD plugin's second wait Job: why a held change has one, what you see while it waits, and what still does not wait.
- [The Argo CD plugin: settings, benchmarks and parity](gate/plugin-settings.md): The Argo CD plugin's parameters and settings, its caches and last-known-good store, the benchmarks CI runs, and parity with the Tekton check.
- [The Argo CD plugin's release gates](gate/plugin-release-gates.md): The CI jobs that the Argo CD plugin must pass before a release: what each one runs, and when it fails.
- [The Argo CD plugin: rendering any source](gate/render-any-source.md): How the plugin renders any Application source, its parameter contract and failure modes, the parity suite, and the wiring and checks for a workload cluster.
- [The Argo CD plugin: the annotation opt-in and its gate rule](gate/annotation-opt-in.md): The annotation opt-in: how a tenant turns the plugin on, who can set it, the platform's gate rule, and what the agent writes.
- [The Argo CD plugin: the parent, the merged grant and what a crash leaves](gate/annotation-parent.md): How an opted-in Application behaves under an app-of-apps or ApplicationSet parent, the parent-source annotation, and the merged grant.
- [The Argo CD plugin: order of operations, crashes, RBAC and the rules chosen](gate/annotation-safety.md): The opt-in's order of operations, protected pairs reported to the core, what a crash leaves, RBAC added, work left for later and rules chosen.

## Links to the old page

This page used to hold the whole reference. A link into one of its old sections, such as `/gate/#the-signed-grant-feed-c-10-built`,
moves you to the page that holds the section now. That move needs JavaScript; with it off, pick the page from the list above.
