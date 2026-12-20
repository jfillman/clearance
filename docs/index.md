---
summary: "Clearance decides whether a change may proceed and records every decision in a hash-chained evidence chain; it enforces nothing itself."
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

Clearance decides whether a change may proceed and records every decision in a hash-chained evidence chain; it enforces nothing itself.

<figure class="clr-diagram" markdown>
![Clearance at a glance: its eleven parts and how a change flows through them](visuals/overview.svg)
<figcaption>What Clearance is, in one picture: each part is a labelled area, and the taxiway lines are how a change and its records flow.</figcaption>
<details class="clr-diagram-text"><summary>The diagram in words</summary>
Clearance decides whether a change may proceed and records its decisions (one exception: a model call to a deployment with no model routes is denied unrecorded); it enforces nothing. Four parts bring changes to the core. On the agent path an AI agent gateway asks the core before a call and reports the outcome. The deployment gate, with the Argo CD plugin and agent, registers a change, which is tiered and held or cleared. Terraform and CI gates hold, release and report a plan through the core. Observe collectors send what they see in Kubernetes and AWS. The core decides, and is the one writer of the evidence chain in Postgres. It writes every decision and outcome as a record in the evidence part: the hash chain, the ledger, receipts, statements, attestations and sync. Trust signs and verifies, and makes evidence packets from those records that verify offline. Below, the SDK gives the core its kinds, providers and conformance tests; the API, CLI and web read from the core; and Install puts it all in place with charts, images, upgrades and releases.
</details>
</figure>

[Ten minutes on kind](quickstart-kind.md){ .md-button .md-button--primary }

<div class="grid clr-doors" markdown>

<div class="card" markdown>

**Evaluate**

---

See what it does and try it.

[//]: # (doors:begin evaluate)

- [The agent path: what a gateway sends and what it gets back](agent-path.md): The contract between a gateway and Clearance's runtime decision route: what the gateway sends, what it gets back, and the record written.
- [Quickstart: a protected Argo CD Application on kind](quickstart-kind.md): A ten-minute script that builds a kind cluster with Argo CD, the Clearance core and the plugin, holds one Application's sync, then clears it.

[//]: # (doors:end)

</div>

<div class="card" markdown>

**Operate**

---

Install it, run it, upgrade it.

[//]: # (doors:begin operate)

- [Deprecations](deprecations.md): The policy for removing a flag, route, field or setting, and the table of deprecated items with replacements and earliest removal dates.
- [Quickstart: a protected Argo CD Application on kind](quickstart-kind.md): A ten-minute script that builds a kind cluster with Argo CD, the Clearance core and the plugin, holds one Application's sync, then clears it.
- [TLS between Clearance and its callers](tls.md): How to serve the core and the API over https from cert-manager certificates, and how callers verify them. Off by default.
- [Verifying Clearance's images, offline and from a mirror](verify-images.md): How to check the keyless Sigstore signatures on Clearance's images and charts online, offline from release assets, and from a registry mirror.

[//]: # (doors:end)

</div>

<div class="card" markdown>

**Author**

---

Write a gate, a kind or a provider.

[//]: # (doors:begin author)

- [The agent path: what a gateway sends and what it gets back](agent-path.md): The contract between a gateway and Clearance's runtime decision route: what the gateway sends, what it gets back, and the record written.
- [Deprecations](deprecations.md): The policy for removing a flag, route, field or setting, and the table of deprecated items with replacements and earliest removal dates.
- [The Go gate SDK (`sdk/gate`, SDK-3)](gate-sdk.md): The Go gate SDK, sdk/gate (beta): what a gate implements, and the registration, waiting, verification, outage rule and outbox it gets.
- [Cutting a release, and a patch release line](releasing.md): The maintainer procedure for cutting a release from main with a release PR and tag, and for cutting a patch release from a release branch.

[//]: # (doors:end)

</div>

<div class="card" markdown>

**Audit**

---

Verify the evidence, offline.

[//]: # (doors:begin audit)

- [Verifying Clearance's images, offline and from a mirror](verify-images.md): How to check the keyless Sigstore signatures on Clearance's images and charts online, offline from release assets, and from a registry mirror.

[//]: # (doors:end)

</div>

</div>

It is part of the [Hangar](https://hangarplatform.dev) platform family. Autopilot, the family's agent gateway and
runtime, is one consumer of the decision service and its native one, but Clearance installs alone: the core knows
nothing about Autopilot or any other platform. Source: [github.com/jfillman/clearance](https://github.com/jfillman/clearance).
