---
summary: "Clearance decides whether a change may proceed and records its decisions in a hash-chained evidence chain; it enforces nothing itself."
brief: >-
  Clearance is change assurance in the path of every change. It has two boundaries. At runtime, an AI agent
  gateway asks the decision service before a tool call, model call, session open or spawn, enforces the answer
  and reports the outcome. At deployment, a gate decides whether a change may land in a protected environment:
  changes are tiered 0 to 3 from the rendered diff and cleared by policy or by named people. Every decision and
  outcome is one record in a hash-chained evidence chain stored in Postgres with a single writer. A denial
  carries a stable rule id and a fix hint. Clearance installs on its own, as one Go binary, and also ships a
  read API, a CLI, a web UI server, a Slack service and a GitHub App.
audience: [evaluate]
depth: 1
component: overview
---

# Clearance

Clearance is change assurance in the path of every change. It decides and records; it is not a gateway and enforces
nothing itself. An AI agent gateway asks it for a decision before a tool call, a model call, a session open or a
spawn, enforces the answer, and reports the outcome back; a deployment gate's providers ask it whether a change may
land in a protected environment. The runtime decision service answers any gateway that is registered as a provider and sends its request profile:
[the agent path](agent-path.md) says what is sent, what comes back and what is recorded. A denial carries a stable
rule id and a fix hint, so an agent corrects itself against a deterministic gate instead of guessing, and every
decision and outcome is one record in a hash-chained evidence chain.

It is part of the [Hangar](https://hangarplatform.dev) platform family. Autopilot, the family's agent gateway and
runtime, is one consumer of the decision service and its native one, but Clearance installs alone: the core knows
nothing about Autopilot or any other platform. Source: [github.com/jfillman/clearance](https://github.com/jfillman/clearance).

## Two boundaries

| Boundary | Question | State |
|---|---|---|
| **Runtime** | May this agent make this call, now, with this budget, and what happened? | Built and deployed: the decision service (tiers and tripwires, path and field scope, narrow-only limits, CEL policy rules, policy bundles) behind `POST /access/v1/evaluation`, which answers any registered gateway that sends its request profile ([the agent path](agent-path.md)), and the hash-chained evidence record, PR provenance for the agent gates. The gateway that asks and enforces (sessions and the run tree, budgets, tool dispatch, the model proxy, the human inbox, person controls) is the caller's own; Autopilot's is the one that exists today. |
| **Deployment** | May this change land in a protected environment, and can we prove it did so under policy? | Core built ([the deployment gate](gate.md)): changes tiered 0 to 3 from the rendered diff, cleared by policy or by named people, a 7-day TTL, a new head supersedes, `deploy.*` records. Fed by a CI provider's gate check (an integration, advisory until you make it required) and by `clearance register`; answered to GitHub Actions deployments by the App's protection rule. Built for Argo CD: the grant the agent pulls into each protected namespace and the native ValidatingAdmissionPolicy that refuses an object the grant does not list (not a Kyverno policy), and `deploy.outcome` records from the Argo CD agent and from `clearance report` for a Terraform plan ([the Argo CD agent](gate/argo-agent.md), [the Terraform gate](terraform-gate.md)). Not built: outcome records for HCP Terraform applies. |

## The life of a change

One change through the deployment gate, step by step; each step links to the reference for it ([the gate's pages](gate.md)).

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

## What is where

Clearance is one Go module and one binary, `clearance` ([core.md](core.md)).

- **The decision service** (`internal/decide`, `internal/scope`, `internal/docscope`): the rules, core plus each
  deployment's [policy bundles](core/decisions-and-auth.md#policy-bundles). Anything that fails to evaluate denies.
- **Definitions as a subject** (`internal/profile`, `internal/definitions`, `internal/review`): validating an agent
  definition, deciding each cluster pin, and tiering a definition change. The definitions themselves, their schema
  and the loader are Autopilot's.
- **Evidence** (`internal/evidence`, `internal/store`): one hash-chained record per decision in the
  clearance.evidence/v1 shape ([evidence.md](evidence.md)); Postgres with one writer.
- **The deployment gate** (`internal/gate`, `clearance register`): changes to protected environments, tiered and
  cleared; definition releases reviewed through the same gate; protected environments, the outage policy, the
  state machine, exceptions and break-glass (C-6).
- **The change description and subject kinds** (`internal/describe`, `internal/kinds`): one shape for a change of any
  subject kind, `clearance.kind/v1` for a kind as data, the versioned root functions and the golden vectors
  ([change-description.md](change-description.md), SDK-1). Loading third-party kinds is SDK-2, not built.
- **The GitHub App** (`internal/githubapp`, `internal/provenance`): check runs on PRs and the deployment protection rule.
- **The read API** (`clearance api`, `internal/api`, `contract/clearance-api.json`): clearance-api, a separate
  read-only process: evidence, counts, PR receipts and verdicts, clearances, the policy and its explainer,
  definitions, and for the gates the signed grant feed, the record stream (SSE) and the GitHub App installations
  ([clearance-api.md](clearance-api.md); an OpenAPI 3.1 contract). The runtime's reads (sessions, runs, agents, the inbox, trigger
  history, results) are the gateway's own API (Autopilot's, for its gateway).
- **The clients**: `client` (Go) and `clients/python` (`clearance-core-client`, generated from the contract).

Until v0.29.0 the repository also held the Python package (`src/clearance`), which ran the whole gateway in one
process. It left in v0.30.0; the [changelog](https://github.com/jfillman/clearance/blob/main/CHANGELOG.md) says
where each module went.

## On GitHub

The [provenance App](provenance-app.md) is built (the manifest's neutral default name is `CLEARANCE_ORG Clearance`): Clearance's own GitHub
App posting its own check runs (`Clearance / agent-identity`, `Clearance / agent-scope`, phase 1, v0.21.0), answering
GitHub Actions deployments from the deployment gate as a custom deployment protection rule (phase 2a, v0.22.0), with
`clearance register` as the CI step that registers what a workflow deploys (phase 2b, v0.23.0). Where another CI provider already posts an equivalent check, the two can run side by side until their verdicts agree.

## Where it shows up

Clearance has its own [web page](web.md) and [CLI](cli.md). In the Hangar portal it appears as the **Clearance** pages
(evidence, policy) beside the **Autopilot** pages (runs, agents, new agent).

## Releases

Tagged `vX.Y.Z` on `main` (the `VERSION` file names it); each tag publishes the image, the Helm chart, the Python
client's wheel and a GitHub Release whose notes are its section of
[CHANGELOG.md](https://github.com/jfillman/clearance/blob/main/CHANGELOG.md). Autopilot pins the tag (the Python
client) and ships the gateway image.
