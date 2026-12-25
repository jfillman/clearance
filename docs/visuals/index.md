---
summary: "A scratch gallery of the docs' diagram library (DOC-3): every diagram in one place until each moves to its own page."
brief: >-
  The diagrams of the docs' library, drawn to docs/visuals/STYLE.md: what Clearance is, the life of a change,
  tiers, the evidence chain, install shapes, the gate flow with exit codes, the agent path, outage behaviour by tier,
  upgrade and rollback, trust and signing, protection, the product-domain migration, and what a base install turns on. Each has a caption and a text
  description. This page is for authors; the diagrams move to their readers' pages in later changes.
audience: [author]
depth: 3
component: overview
---

# The diagram library

Every diagram in the docs' library, in one place, drawn to [the style](STYLE.md). This page is a gallery for authors:
each diagram is placed on the page it explains as those pages are written. The parts of the first diagram are the
parts every page names in its `component` field; `docs/visuals/components.yaml`
maps the code to them.

## 1. What Clearance is

<figure class="clr-diagram" markdown>
![Clearance at a glance: its eleven parts and how a change flows through them](overview.svg)
<figcaption>What Clearance is, in one picture: each part is a labelled area, and the taxiway lines are how a change and its records flow.</figcaption>
<details class="clr-diagram-text"><summary>The diagram in words</summary>
Clearance decides whether a change may proceed and records its decisions (one exception: a model call to a deployment with no model routes is denied unrecorded); it enforces nothing. Four parts bring changes to the core. On the agent path an AI agent gateway asks the core before a call and reports the outcome. The deployment gate, with the Argo CD plugin and agent, registers a change, which is tiered and held or cleared. Terraform and CI gates hold, release and report a plan through the core. Observe collectors send what they see in Kubernetes and AWS. The core decides, and is the one writer of the evidence chain in Postgres. It writes each recorded decision and outcome in the evidence part: the hash chain, the ledger, receipts, statements, attestations and sync. Trust signs and verifies, and makes evidence packets from those records that verify offline. Below, the SDK gives the core its kinds, providers and conformance tests; the API, CLI and web read from the core; and Install puts it all in place with charts, images, upgrades and releases.
</details>
</figure>

## 2. The life of a change

<figure class="clr-diagram" markdown>
![The life of a change](life-of-a-change.svg)
<figcaption>The life of a change at the deployment gate: describe, hold or clear, apply, report, with a record at every step.</figcaption>
<details class="clr-diagram-text"><summary>The diagram in words</summary>
A change is described when a CI check or the Argo CD plugin registers it. Clearance gives it a tier from 0 to 3. Tiers 0 and 1 whose checks hold are cleared by policy at once; tiers 2 and 3, or a failed check, hold the change until the people the tier asks for clear it. A person may deny a held change, its time to live (7 days by default) may pass, or a new head may supersede it, and policy denies some changes outright. A new head also supersedes a change that was already cleared: its clearance and token are revoked. Not drawn: an exception (drift, a digest mismatch, a change out of band) can also end a held or cleared change. A cleared change is applied by Argo CD, its outcome is reported, and the core signs an attestation. Every step is a record in the evidence chain.
</details>
</figure>

## 3. Tiers and who must clear them

<figure class="clr-diagram" markdown>
![Tiers and who must clear them](tiers.svg)
<figcaption>Tiers and who must clear them. The tier is the highest of anything the change touches.</figcaption>
<details class="clr-diagram-text"><summary>The diagram in words</summary>
A change's tier is the highest tier of anything it touches. Tier 0 covers docs, tests, and labels or annotations with no effect, and policy clears it at once when the render is ok. Tier 1 is an image bump of 400 changed lines or fewer, cleared by policy at once when CI, provenance and the render all pass. A tier 0 or 1 change whose checks do not hold becomes tier 2. Tier 2 is any other change to an object's spec, such as replicas, resources, probes, a ConfigMap or a Service, and needs one person from the app's owner group. Tier 3 is Secrets, RBAC, AppProject, Jobs, admission policies, clearance.yaml itself, and any secret, service-account or security field (a secretKeyRef, envFrom, serviceAccountName or securityContext, for example), and needs two people, one from the owner group and one from an outside group. The proposer and anyone behind the change can never clear it, and no one counts twice. A repository's clearance.yaml can only tighten these rules. Not drawn: a change whose proposer is unknown and whose commits no review vouches for (unvouched commits) holds at tier 3, for two people.
</details>
</figure>

## 4. The evidence chain and an offline verify

<figure class="clr-diagram" markdown>
![The evidence chain and an offline verify](evidence-chain.svg)
<figcaption>The evidence chain, and how a packet verifies on a machine that cannot reach Clearance.</figcaption>
<details class="clr-diagram-text"><summary>The diagram in words</summary>
Every recorded decision and outcome is a record. Each record carries the hash of the one before it, so the records form a chain. When the ledger is on, each record's hash also goes into a transparency log, whose checkpoints are signed by the log key and countersigned by a witness that Clearance does not operate; the witness signs only a checkpoint consistent with the last one it saw. The clearance packet job writes an evidence packet with the records, an inclusion proof for each, the log keys, the witness policy and the change attestations, and the witnessed checkpoint once there is one. With no witnessed checkpoint (the ledger off, or none yet) verify reports the packet as not checkpointed (exit 2). On a machine with no access to Clearance, clearance-verify checks the packet with the log keys, witness policy and trust root you give it. It exits 0 when every check passed, 1 when something failed, and 2 when nothing failed but something could not be established, or on a usage error.
</details>
</figure>

## 5. Install shapes

<figure class="clr-diagram" markdown>
![Install shapes: the core alone, and OpenShift](install-shapes.svg)
<figcaption>Install shapes: the core alone from the clearance chart, and the OpenShift draft.</figcaption>
<details class="clr-diagram-text"><summary>The diagram in words</summary>
Two of the three ways to install Clearance; the third, with the Argo CD plugin, is the next diagram. The core alone, from the clearance chart: one core replica, the one writer of the evidence chain, and an api of two replicas that only reads, both on Postgres, which is your own or a CloudNativePG cluster; providers and people call them with a projected service-account token; a web UI, a Slack service and a GRC push are optional and off by default. OpenShift, a draft not yet run on a cluster: the same charts with podSecurity.ids platform, so the restricted-v2 SCC assigns the user ids and no custom SCC is needed; a Route instead of an Ingress; the plugin added through the ArgoCD resource of OpenShift GitOps; and NetworkPolicies that allow DNS on ports 53 and 5353.
</details>
</figure>

<figure class="clr-diagram" markdown>
![Install shapes: with the Argo CD plugin](install-argocd.svg)
<figcaption>The third install shape: the core with the Argo CD plugin, its wait Job, agent and admission policy.</figcaption>
<details class="clr-diagram-text"><summary>The diagram in words</summary>
The third way to install Clearance: with the Argo CD plugin. The clearance-cmp plugin runs as a sidecar of Argo CD's repo-server, installed apart from the charts, and registers each rendered change with the core; while a change is held it adds a PreSync wait Job that waits on the core. The clearance-argocd-agent chart runs the agent, which reads cleared grants from the api and writes a ClearanceGrant in each protected namespace, and an admission policy that checks each object the Argo CD controller writes against that grant.
</details>
</figure>

<figure class="clr-diagram" markdown>
![Installing with Argo CD: first the namespace, database and Secret, then the core from Git, then the collectors and the plugin](install-order.svg)
<figcaption>The order of an install with Argo CD. Git holds the version and the values, never a secret.</figcaption>
<details class="clr-diagram-text"><summary>The diagram in words</summary>
First, before the first sync: the namespace, a Postgres database, and the database Secret, made by hand or by an ExternalSecret. Second, the core: your Git repository holds the Application, with the chart's version, and the values; Argo CD takes them, takes the published chart from the registry at ghcr.io, and applies the core and the read API, which use the database. Third, once the core is healthy: the audit collectors, then the agent and the Argo CD plugin, which gate your applications. Clearance's own Application is not gated.
</details>
</figure>

## 6. The gate flow with exit codes

<figure class="clr-diagram" markdown>
![The gate flow with exit codes](gate-flow.svg)
<figcaption>The gate flow with exit codes: each command's numbers mean different things.</figcaption>
<details class="clr-diagram-text"><summary>The diagram in words</summary>
Three commands ask the deployment gate about a change, and each answers with an exit code. clearance register, run in CI, registers the change once and does not wait; it exits 0 when the change is cleared, 3 when it is holding for people, which the register action treats as a pass because the deployment protection rule keeps the deploy job waiting, 1 when it is denied, refused or Clearance is unreachable, and 2 on bad input or a missing URL or token. clearance hold, the Terraform gate's first step, registers the plan and may wait; it exits 0 when the plan is cleared, 3 when it is still holding, 1 when it is denied or refused, or Clearance is unreachable when it registers (once the plan is holding, a core outage while it waits is retried, and when the wait timeout ends it exits 3), and 2 on bad input or a missing URL or token; clearance release then exits 0 only when the plan to apply is the cleared one, 2 on bad input or a missing URL or token, and 1 otherwise. clearance-wait, the PreSync Job the Argo CD plugin adds to a held change, polls the core until the change is decided; it exits 0 when cleared, 1 when denied, expired or superseded or when the core refuses the wait, 2 when the change is still holding at its deadline, 24 hours by default, or the core reports chain-suspect, and 3 on a usage error; while the core is unreachable it retries every 5 seconds. The same number does not mean the same thing in every command.
</details>
</figure>

## 7. The agent path

<figure class="clr-diagram" markdown>
![The agent path](agent-path.svg)
<figcaption>The agent path: the gateway asks and enforces, Clearance decides and records.</figcaption>
<details class="clr-diagram-text"><summary>The diagram in words</summary>
Clearance is not the gateway: an AI agent gateway asks it and enforces the answer. Before a tool call, a model call, a session open or a spawn, the gateway sends POST /access/v1/evaluation, an AuthZEN request with the subject, the action, the resource and a context, with its bearer token. The core checks the token, by TokenReview or a key set, and that the caller is a registered provider. The decision is a pure function of the request and the loaded policy. A model call to a deployment with no model routes is denied before anything is recorded, so its answer has no decision_id. Any other decision is recorded before it is answered; if the record cannot be written the core answers 503 and nothing is decided. An allow comes back as decision true with a decision_id and the spend the gateway must apply; a deny as decision false with a stable rule id, a message and a fix hint. The gateway enforces the answer. Only on decision true does it run the call, and after that call it reports what happened with POST /v1/decisions/{id}/outcome, which is recorded and linked to the decision. Session and run events go to POST /v1/records.
</details>
</figure>

## 8. Outage behaviour by tier

<figure class="clr-diagram" markdown>
![Outage behaviour by tier](outage.svg)
<figcaption>Outage behaviour by tier: what a deployment-gate provider does while the core cannot be reached.</figcaption>
<details class="clr-diagram-text"><summary>The diagram in words</summary>
While a deployment-gate provider cannot reach the core, the outage policy decides by tier. The platform baseline lets tiers 0 and 1 through and records them, allow-and-record, and holds tiers 2 and 3 until the core is back; a tier the provider cannot know is held. A repository's clearance.yaml may only tighten this, moving tier 0 or 1 to hold. In the Argo CD plugin, a tree that was cleared, is still within its expiry and whose action is allow-and-record is served from the plugin's cache; with CLEARANCE_CMP_LAST_KNOWN_GOOD on, a render that faults before the decision is served from the last-known-good store on the same terms, the cache entry's expiry being the bound, since that store has no lifetime of its own; anything else is an outage hold, CMP-REFUSED-OUTAGE-HOLD, and nothing syncs. A change already held keeps its PreSync wait Job retrying every 5 seconds until its deadline. A provider is to report what it did, once the core answers, as a deploy.degraded record; the plugin does not post it yet. Separately, while the evidence ledger cannot checkpoint, a tier 3 change whose approvals are in waits for the evidence, unless CLEARANCE_LEDGER_TIER3_WAIT is false.
</details>
</figure>

## 9. Upgrade, rollback and version skew

<figure class="clr-diagram" markdown>
![Upgrade, rollback and version skew](upgrade.svg)
<figcaption>Upgrade, rollback and version skew: forward-only migrations, min_core, and the provider range.</figcaption>
<details class="clr-diagram-text"><summary>The diagram in words</summary>
Before an upgrade, clearance upgrade check compares the running install with the target; it exits 0 when nothing blocks, 1 when something does, and 2 on a usage error, and it names any release on the way that cannot be rolled back, so you take a backup first. A provider the new core would refuse is upgraded before the core. The new core applies its schema migrations at start, forward only, each in one transaction under the writer lock. To roll back, start the older core: it accepts a newer schema as long as it is at least the schema's min_core, which holds across expand migrations; a contract migration raises min_core, so the older core refuses to start with schema_requires_newer_core and the way back is to restore the pre-upgrade backup. Between versions, a provider names itself in the Clearance-Provider header; a version outside the range the core accepts for that program gets HTTP 412 provider_version_unsupported, and a request with no header, from a program not in the table, or with a version that is not X.Y.Z, is not checked.
</details>
</figure>

## 10. Trust and signing

<figure class="clr-diagram" markdown>
![Trust and signing](trust.svg)
<figcaption>Trust and signing: what is signed, by whom, and who verifies it.</figcaption>
<details class="clr-diagram-text"><summary>The diagram in words</summary>
Four things are signed, each checked by someone other than its signer. Images and charts are signed in the release workflow with Sigstore keyless signing, under the workflow's GitHub identity; you verify them with cosign, offline with the release's trusted_root.json, and match each image to the signed images manifest by digest. The clearance token and the grant feed are signed by the core with its ES256 key; the core publishes the public keys at GET /v1/keys, and the Argo CD agent verifies the feed with them before it writes a grant. Change attestations are signed by the core, keyless through Fulcio and logged in Rekor, or with a static key in a lab; ledger checkpoints are signed by the log key and cosigned by a witness Clearance does not operate. The evidence packet carries the attestations and, once one is witnessed, the checkpoint, and clearance-verify checks them offline with the keys and trust root you give it; a key it can only take from the packet is reported as self-vouched. Signed packs are not built yet.
</details>
</figure>

## 11. Protection

<figure class="clr-diagram" markdown>
![Protection](protection.svg)
<figcaption>Protection: which targets are protected, and how each is enforced.</figcaption>
<details class="clr-diagram-text"><summary>The diagram in words</summary>
A target is protected in one of three ways. The core's protected environments list, CLEARANCE_PROTECTED_ENVIRONMENTS, names cluster and environment globs, and when it is empty every environment is protected. The Argo CD agent reports the applications that opted in with the protect annotation set to true, and the two sources add up. A Terraform change is decided the same way, by its environment: its workspace does not change the result. A caller cannot say a change is unprotected: protected false is refused. A change to an unprotected target is cleared at tier 0 with the reason unprotected, and recorded. A change to a protected target is tiered and held or cleared. Then it is enforced: in Argo CD, the plugin stamps each cleared object and adds a PreSync wait Job to a held change, and an admission policy on namespaces labelled protected checks each create or update by the Argo CD application controller against the namespace's grant, warning by default and denying with gate.enforce; in Terraform, release refuses a plan that is not the cleared one, and the HCP Terraform run task fails a change that is not cleared.
</details>
</figure>

## 12. The product-domain migration

<figure class="clr-diagram" markdown>
![The product-domain migration](product-domain.svg)
<figcaption>The product-domain migration: three steps, each checked before the next and each reversible.</figcaption>
<details class="clr-diagram-text"><summary>The diagram in words</summary>
Every program and chart needs the product domain named; none is assumed. A new install names its domain and goes straight to step 3. A running install keeps its legacy names until it moves in steps, each its own release. First the core and api take the new domain, and a packet signed before still verifies, because verifiers accept the legacy attestation type forever. Step 1: the new grant CRD beside the old, the agent writes every grant to both groups, objects keep the old stamp. Move on when the grants in both API groups match, compared by hand. Step 2: objects are stamped with both, and the new group is the agent's primary; sync every protected application. Move on when legacyOnlyObjects is 0. Step 3: objects carry the new stamp only, and the agent removes the old grants and then the old CRD, checking before each delete that no object is stamped only with the old domain and no admission policy reads the old grants. Each step rolls back to the one before by setting the step back.
</details>
</figure>

## 13. What is on after a base install

<figure class="clr-diagram" markdown>
![What is on after a base install, and what is off until you turn it on](settings-features.svg)
<figcaption>After a base install three things are on. Everything else waits until you turn it on.</figcaption>
<details class="clr-diagram-text"><summary>The diagram in words</summary>
On after a base install: the core, which decides and records each decision in the evidence chain, except the refusal of a model call to a deployment with no model routes; the read API, two copies that only read, which nobody outside the release can reach until you name them; and the network policy, which blocks all traffic to and from the pods that you do not list. Off, and to set before production: sign-in for people, the signing key, the ledger with a witness, TLS and alerts. Off until you need it, in five groups. People: Slack, the web UI, your own portal. CI and Terraform: the GitHub App, CI sign-in, Terraform, kind packs. Agent gateways: the ext_authz adapter, AuthZEN, policy bundles, agent definitions, the business reference. Evidence: GRC push, OpenTelemetry, sync, collectors, attestations, API readers, the verify page, recorder mode. Your platform: OpenShift, routes, an image mirror, CloudNativePG, IAM database sign-in, External Secrets, other clusters, protected environments, no ClusterRole, client certificates. Not drawn: backups, which have no setting.
</details>
</figure>
