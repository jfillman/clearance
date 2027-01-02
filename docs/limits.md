---
summary: "What Clearance refuses, what it only records and what it cannot see, for each way a change reaches production, with the test behind each claim."
brief: >-
  For a security reviewer. For each way a change can reach production, this page says what is refused, what is only
  recorded, what is missed, the settings it needs and the test that shows it. Then it names the attackers that the
  design has in mind and those it does not stop, and says what a signature, a packet and a witness each prove.
audience: [evaluate, audit]
depth: 1
component: overview
---

# What Clearance stops, only sees, and cannot see

This page describes 0.82.0. "Refused" names a test or a recorded run, or says **not proven yet**.

For every row:

- **A cleared change is not a correct change.** By default, policy clears tiers 0 and 1
  [without a person](start/tiers-and-approvals.md) when their checks pass.
- **Only [protected environments](gate/exceptions.md#protected-environments) are held.** A registered change to any other is cleared and recorded.
- **Enforcement is a setting.** Without the settings named below, a row's refusals become warnings or do not happen.

## Each way to production

### Argo CD

| | |
| --- | --- |
| **Refused** | Argo CD's create or update of an object in a protected namespace, unless a grant lists that object at that hash. A clearance for an unprotected environment, or another than the namespace's label says, gives no grant. A replaced version that still runs keeps its grant |
| **Only recorded** | Objects there that no clearance lists, found by the agent's [scan](gate/argo-agent.md) |
| **Missed** | Most deletes, most cluster-scoped objects, and a namespace not labelled yet. The policy compares [the stamp, not the content](gate/argo-design.md#g-argo-2-the-grant-and-the-admission-policy-built). In warn mode, [some syncs do not wait](gate/second-wait-job.md#what-still-does-not-wait). Without an environment label, a clearance for another protected environment counts. While clearance-api does not say whether a tier 0 change's environment is protected, a grant that the change has stays. [The app is not compared](gate/argo-agent.md#a-clearance-must-fit-the-namespace): limit with Argo CD projects which namespaces an application may write to |
| **Needs** | The plugin, the agent, a namespace labelled protected, `admission.enabled` and `gate.enforce`. Both settings are off by default. [List every other Argo CD controller](install-argocd-plugin/sidecar.md): one that is not listed is not held. Whoever may edit an Application's plugin parameters names its app and environment |
| **Proof** | On kind: [held, then admitted](https://github.com/jfillman/clearance/blob/v0.82.0/tools/chart-install-test/gate.sh) and, with a real Argo CD, [a refused sync](https://github.com/jfillman/clearance/blob/v0.82.0/tools/chart-install-test/held-sync.sh) ([run](https://github.com/jfillman/clearance/actions/runs/53237180097)). On OpenShift: [not proven yet](install-openshift.md#owed-live-checks) |

### Terraform

| | |
| --- | --- |
| **Refused** | `clearance release` exits 1 for another plan file, an unknown change, or one that is no longer cleared. The core refuses a plan that is registered again with other resources |
| **Only recorded** | A different plan at `report`. State written outside the gate, and drift, if the [AWS collector](observe-aws.md) runs |
| **Missed** | [Which file `terraform apply` read](terraform-gate.md#without-the-protection-rule). A workflow that leaves the steps out. Two applies in one environment can mask each other |
| **Needs** | `hold`, `release` and `report` around the apply, and a [pinned key](gate/trust-model.md) |
| **Proof** | [`TestEndToEndHoldReleaseReport`](https://github.com/jfillman/clearance/blob/v0.82.0/cmd/clearance/terraform_test.go), with fixture plans. In a private workflow on AWS (0.33.0, November 2026), `release` stopped held plans and four cleared ones were applied. HCP Terraform: **not proven yet** |

### GitHub Actions, with the GitHub App

| | |
| --- | --- |
| **Refused** | A deployment whose commit has no registered change, or a denied one. A held change keeps the job waiting |
| **Only recorded** | The outcome, and only if the workflow reports it |
| **Missed** | What the job does once it is approved. A pipeline bound to one app may name any repository, so it can register another team's commit, or stop its deployment |
| **Needs** | The App's protection rule on the environment. GitHub offers it for [public repositories or GitHub Enterprise](provenance-app.md#how-a-deployment-is-gated) |
| **Proof** | [`TestAnUnregisteredCommitIsRejected`, `TestADeniedChangeRejectsTheWaitingDeployment`](https://github.com/jfillman/clearance/blob/v0.82.0/internal/githubapp/githubapp_test.go), with a stand-in for GitHub. On GitHub itself, in November 2026: [rejected](https://github.com/jfillman/clearance-deploy-scratch/actions/runs/41274084765/attempts/1), and [approved after a person cleared it](https://github.com/jfillman/clearance-deploy-scratch/actions/runs/41276930932). A denied change there: **not proven yet** |

### The CLI gate

| | |
| --- | --- |
| **Refused** | The apply, when a bound file changed after the hold or the token is not from the pinned key |
| **Only recorded** | A mismatch found by `report` |
| **Missed** | Applies that do not run the gate. The core [never records the apply path as verified](cli-gate.md#the-apply-path) |
| **Needs** | `clearance gate` in the workflow, a signed kind pack, a pinned key |
| **Proof** | Flyway against PostgreSQL ([run](https://github.com/jfillman/clearance/actions/runs/53051094928), before 0.82.0) and [a wrong key](https://github.com/jfillman/clearance/blob/v0.82.0/tools/chart-install-test/gate.sh). In a real workflow: **not proven yet** |

### An agent's tool call

| | |
| --- | --- |
| **Refused** | A tool that the agent's definition does not grant, and every call while the core is down. The gateway enforces it |
| **Only recorded** | The outcome, which is the gateway's word. Arguments are kept as a hash |
| **Missed** | Calls that do not pass the gateway, or that it lets through without asking. [Session limits](core/foreign-profile.md), for a gateway that keeps no session |
| **Needs** | A gateway that asks for every call and denies when it gets no answer |
| **Proof** | [agentgateway on kind](https://github.com/jfillman/clearance/blob/v0.82.0/tools/gateway-conformance/run.sh) ([run](https://github.com/jfillman/clearance/actions/runs/53237180181)). Traefik Hub: [not proven yet](federate-traefik-hub.md#what-is-not-verified) |

### A person with cluster or cloud access

| | |
| --- | --- |
| **Refused** | Nothing, by design: Clearance is not your access control. [Break-glass](gate/exceptions.md#break-glass) grants no access either; it marks a period |
| **Only recorded** | Writes that a collector sees: who, what and, except for Secrets, the difference |
| **Missed** | Everything, without a collector. With one: reads, and [writes that the audit policy drops](observe-k8s/collector.md#limits) |
| **Needs** | The [Kubernetes](observe-k8s/collector.md) or [AWS](observe-aws.md) collector, each its own chart |
| **Proof** | [`TestSecretChangeCarriesNoValue`, `TestStoppedCollectorIsBlindNotClean`](https://github.com/jfillman/clearance/blob/v0.82.0/internal/providers/observe-k8s/collector/collector_test.go). Each collector ran in one lab. Managed clusters: **not proven yet** |

**If Clearance cannot be reached,** [the outage policy](gate/exceptions.md#the-outage-policy) lets a gate pass tiers 0 and 1 and report them later. The
Terraform and CLI gates hold everything.

## Attackers

| Who | What works against them | What remains |
| --- | --- | --- |
| An author who approves their own change | The proposer and known authors cannot clear it ([test](https://github.com/jfillman/clearance/blob/v0.82.0/internal/gate/source_test.go)); tier 3 needs two people ([test](https://github.com/jfillman/clearance/blob/v0.82.0/internal/gate/gate_test.go)). A pipeline bound to one app replaces only that app's changes and its own | The registering job [names the authors](gate/people.md#the-people-behind-a-change-built). Clearance believes it, and its check results. |
| A substituted core | A [pinned key](gate/trust-model.md), off by default ([test](https://github.com/jfillman/clearance/blob/v0.82.0/cmd/clearance/trust_test.go)) | It can [replay a token](gate/trust-model.md#what-a-pin-does-not-prove) until it expires, and swallow reports |
| Somebody with a stolen approver sign-in | [A limit on its age](install/settings.md#how-old-a-sign-in-may-be), off by default ([test](https://github.com/jfillman/clearance/blob/v0.82.0/internal/server/fresh_test.go)); by default it refuses a sign-in without a time. Two people at tier 3 | A fresh stolen sign-in is that person |
| Somebody who may change the workflow | The App's rule on an environment, and a cloud role that [only this environment can take](cli-gate.md#the-apply-path) | Without both, they can go around the gate. With both, the job still describes its own change |
| A cluster administrator | **Not stopped.** A collector may record it | They can remove the policy and the collector; that period reads blind, not clean |
| The database's operator | An edited record is found, and the core stops writing ([test](https://github.com/jfillman/clearance/blob/v0.82.0/internal/core/verify_test.go)). A witness refuses a rewritten log ([test](https://github.com/jfillman/clearance/blob/v0.82.0/internal/ledger/service_test.go)) | The ledger is off by default. Without a witness that somebody else runs, a full rewrite can pass |
| Whoever controls the real core or its keys | **Not stopped** | They can sign any clearance |

## What each proof proves

| | It proves | It does not prove |
| --- | --- | --- |
| **A signature** on a clearance or an [attestation](core/tokens.md) | The holder of the core's key made this statement about this digest | That the clearance still stands, or what runs now. The applied digest is the deploy provider's word |
| **A packet** that [verifies](verify.md#what-it-cannot-do) with exit 0, with keys you supplied | Its records are the ones the log committed to, and none is missing between its first and its last | That a record is true, or that nothing else happened. That every scope is there, or that [no record was cut from the start or the end](verify.md#what-it-cannot-do). Read its blind periods. Exit 2 is not a pass |
| **A statement** | The holder of the core's key signed it. The core first compares the packet with its own chain | That its scope is the whole organisation, or [what happened in a blind period](statement.md#what-the-seven-checks-do-not-prove-in-one-place) |
| **A witness** | The log it signed was not rewritten since | That the records are true. One that the core's operator runs is not independent |

## Limits on other pages

- **Gates:** [plugin](install-argocd-plugin/operating.md), [its settings](install-argocd-plugin/settings.md), [parent applications](gate/annotation-parent.md), [release records](gate/release-records.md), [change kinds](change-description.md), [rendering](gate/render-any-source.md), [opt-in](gate/annotation-safety.md), [expiry webhook](gate/grant-expiry-webhook.md), [Terraform](terraform-gate.md#not-built), [CLI gate](cli-gate.md#what-is-not-built), [GitLab](gate/subjects.md)
- **Agents:** [an unrecorded denial](agent-path.md), [field lists](core/decisions-and-auth.md#field-lists), [pull requests](provenance-app.md), [behaviour report](behaviour.md#what-it-cannot-tell-you)
- **Observation:** [Kubernetes](observe-k8s/design.md), [OpenShift](observe-k8s/openshift.md#limits), [AWS](observe-aws.md#not-done-in-this-build)
- **Evidence:** [packet](packet.md#what-a-verifier-can-and-cannot-do-offline), [uncounted reports](packet.md#reports-that-are-not-counted), [statement](statement.md#what-the-seven-checks-do-not-prove-in-one-place), [ledger](core/ledger.md#the-witnesses-are-asked-at-every-start), [receipts](assurance.md#known-limits), [samples](sampling.md#known-limits), [sync](sync/routes.md#limits), [keys](core/ledger-keys.md#what-is-not-built)
- **Running it:** [OpenShift](install-openshift.md#known-limits), [TLS](tls.md#known-limits), [Slack](slack.md), [GRC](grc-push.md#known-limits), [telemetry](core/otel.md#limits), [image mirrors](verify-images.md#owed-live-checks)
