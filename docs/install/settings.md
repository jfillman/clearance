---
summary: "Which chart settings to set, and when: five to install, a few before production, the rest only when you need a feature."
brief: >-
  Clearance's chart has about 600 settings, and an install needs about six. They come in four levels. Level 1 is the
  base: five settings to fill in and a file to copy. Level 2 is for before production: sign-in, the token's signing key, the
  ledger with a witness, TLS, backups and alerts. Level 3 has one row for each optional feature: what it does, the
  sign that you need it, and the settings that turn it on. Level 4 is the full list, for looking a setting up. Stop at
  the first level that is enough.
audience: [operate]
depth: 2
component: install
ids: [DOC-17]
---

# Which settings matter, and when

*Following along? Go back to [step 8](../start/follow-along.md#step-8).*

**To install Clearance, copy one line, set the five settings of level 1, and stop there.** Come back for level 2
before production. Everything else is off, or has a default that works.

<figure class="clr-diagram" markdown>
![What is on after a base install, and what is off until you turn it on](../visuals/settings-features.svg)
<figcaption>After a base install three things are on. Everything else waits until you turn it on.</figcaption>
<details class="clr-diagram-text"><summary>The diagram in words</summary>
On after a base install: the core, which decides and records each decision in the evidence chain; the read API, two copies that only read, which nobody outside the release can reach until you name them; and the network policy, which blocks all traffic to and from the pods that you do not list. Off, and to set before production: sign-in for people, the signing key, the ledger with a witness, TLS and alerts. Off until you need it, in five groups. People: Slack, the web UI, your own portal. CI and Terraform: the GitHub App, CI sign-in, Terraform, kind packs. Agent gateways: the ext_authz adapter, AuthZEN, policy bundles, agent definitions, the business reference. Evidence: GRC push, OpenTelemetry, sync, collectors, attestations, API readers, the verify page, recorder mode. Your platform: OpenShift, routes, an image mirror, CloudNativePG, IAM database sign-in, External Secrets, other clusters, protected environments, no ClusterRole, client certificates. Not drawn: backups, which have no setting.
</details>
</figure>

## Level 1: the base, for everyone

Copy [`clearance-values.yaml`](https://github.com/jfillman/clearance/blob/main/docs/examples/argocd/values/clearance-values.yaml) and
put your own names in it. [Installing with Argo CD](argocd.md) shows where it goes.

One line is the same for every new install. Copy it as it is: `productDomain: clearancehq.dev`. It is Clearance's own name, not a
domain of yours. Only an install from before 0.75.0 [keeps another one](../product-domain.md).

The rest is yours to fill in:

| Setting | What to put there |
|---|---|
| `database.existingSecret` | The name of the Secret with your Postgres connection string. |
| `verifiers` | Who may register a change: your CI job, as `<namespace>/<serviceaccount>`. |
| `providers` | Only for an AI agent gateway: [its name, version and service account](../core/binary-api.md#registered-providers-clearance_providers). |
| `networkPolicy.core.from` | The namespaces those callers run in. |
| `networkPolicy.postgres.to` | The address of your Postgres. |

On a cluster with **Cilium**, also set `networkPolicy.kubeAPIServer.ciliumEntity: true`. Without it every caller gets a 401.

That is enough to install Clearance, register changes and keep the evidence. A change of tier 0 or 1 whose checks pass is
cleared by policy. A person cannot clear a held change yet: that is the first row of level 2.

## Level 2: before production

Keep the file of level 1. Add
[`clearance-production-values.yaml`](https://github.com/jfillman/clearance/blob/main/docs/examples/argocd/values/clearance-production-values.yaml)
as a second file. Take only the parts you are ready for. The first two go together; each of the others works alone.

| What | Why | Settings | How |
|---|---|---|---|
| People sign in | Without it nobody can clear a held change. | `oidc.issuer`, `oidc.jwksURL`, `oidc.audience`, `oidc.allowedUsers`, `admins` | [People](values.md#people-and-other-identities) |
| **Names that match** | **Otherwise the author of a change can approve it.** The name a person signs in with must be the name that CI sends for the author. An email address never matches a Git login. | `oidc.userClaim` or `gate.approverAliases` | [Below](#names-that-match) |
| Who owns what | The gate asks the owner's group. A tier 3 change also needs a second group. | `directory.groups`, `directory.apps`, `gate.outsideGroups` | [The group directory](../directory.md) |
| How old a sign-in may be | Without a limit, any sign-in that is still valid may clear a change or open break-glass. | `gate.freshAuthTier2`: `8h`; after a test, `gate.freshAuthTier3Breakglass`: `15m` | [Below](#how-old-a-sign-in-may-be) |
| The signing key | It signs the token of each cleared change. Give it to the core before you set any gate to check tokens: without it, that gate lets nothing in. | `token.signingKey.existingSecret` | [Make the key](chart.md#the-clearance-token-signing-key) |
| The ledger, with a witness | It proves to others that nobody rewrote the records. | `ledger.enabled`, `ledger.key`, `ledger.witnessPolicy`, `ledger.egress` | [Install a witness](chart.md#install-a-witness) |
| Argo CD's plugin | It registers each change, and a job waits in the application's namespace. Both call the core. A list in the second file replaces the same list in the first, so keep your CI job in it. | `verifiers`, `providers`, `networkPolicy.core.from` | [The plugin](../install-argocd-plugin.md) |
| TLS | Callers send a token. Over plain http, someone on the network can copy it. | `tls.enabled` | [TLS](../tls.md) |
| The way to the API server | By default the pods may reach every address on ports 443 and 6443. | `networkPolicy.kubeAPIServer.cidrs` | [Below](#the-api-servers-address) |
| Backups | The database holds all the evidence. | None: you back up Postgres | [Backup and restore](../backup.md) |
| Alerts | You hear of a damaged chain before an auditor does. | `core.metricsListen`, `core.alerts.enabled`, `core.alerts.labels` (the labels your Prometheus selects by), `networkPolicy.core.metricsFrom` | [Ledger alerts](../core/ledger.md#ledger-alerts) |

For `oidc.jwksURL`, copy `jwks_uri` from `<issuer>/.well-known/openid-configuration`. Clearance does not look it up: when it is
empty, it tries `<issuer>/keys`, which many providers do not have.

The core and the API fetch the provider's keys from that address, so with `networkPolicy.enabled` they must be able to reach it.
**A provider that runs in the same cluster needs a rule of its own** in `networkPolicy.extraEgress`. Without it nobody can sign in:
the core refuses every person's token. Use the port of the provider's pod, not of its Service:

```yaml
networkPolicy:
  extraEgress:
    - to:
        - namespaceSelector: {matchLabels: {kubernetes.io/metadata.name: sign-in}}   # the provider's namespace
      ports: [{protocol: TCP, port: 5556}]                                           # the port its pod listens on
```

A provider outside the cluster on port 443 works without a rule only while `networkPolicy.kubeAPIServer.cidrs` still allows every
address. When you narrow that setting, or when the provider has another port, add its address here too. The web UI and Slack
have their own settings: `networkPolicy.web.idp.to` with `.ports`, and `networkPolicy.slack.extraEgress`.

If people are outside the cluster, they also need [a route](#your-platform) to the core.

### Names that match

Nobody may clear a change that they wrote. Clearance knows the author only by the name that CI sent with the change, and compares
it with the name of the person who signs in. `alice@example.com` and the Git login `alice` are two names, so the rule stops nobody,
and nothing warns you. Do one of these:

- set `oidc.userClaim` to a claim that holds the Git login; or
- list each person's names in `gate.approverAliases`, for example `alice@example.com=alice`.

**Then prove it.** Let someone from the owner group write a harmless tier 2 change, such as another number of replicas, and try to
clear it. Clearance must refuse with
[`DG-PROPOSER`](../gate/exceptions.md). If it does not, authors can approve their own changes.
[The people behind a change](../gate/people.md#the-people-behind-a-change-built) has the whole rule.

### How old a sign-in may be

A limit makes the core refuse an older sign-in with [`DG-AUTH-NOT-FRESH`](../core/tokens.md#fresh-sign-in-g3), and the person signs
in again. Both limits are off until you set them.

**First check that your identity provider puts `auth_time` in the ID token.** It says when the person really signed in. Without it the
core refuses every action that a limit applies to, break-glass too, and a new sign-in does not help
([how to check](../core/tokens.md#sign-in-time-check)). `gate.freshAuthTokenTime: accept` takes `iat` instead, the time the token was
issued. Many providers issue a new token without asking the person anything, so the limit then says little about the person.

- **`gate.freshAuthTier2: 8h`** is for everybody whose provider sends `auth_time`. Alone, it also holds for tier 3 changes. Break-glass
  then has no limit.
- **`gate.freshAuthTier3Breakglass: 15m`** is for tier 3 changes and break-glass. Set it only after this test has passed.

**The test.** Register `http://127.0.0.1/callback` at the provider, as a redirect address of the CLI's client. On a test install, set
`15m`. Sign in, wait more than 15 minutes, and try to open break-glass on a test app: the core must refuse with `DG-AUTH-NOT-FRESH`.
Then run [`clearance login --fresh`](../cli/commands.md#login-fresh) (since 0.81.0, beta) and open it again: now it must open.

A plain `clearance login` can fail this test. It does not ask the provider for a new sign-in, so the new token can carry the old
`auth_time`, and the core refuses it too. With `8h` this can also happen, but less often. Where `--fresh` does not work, such as over
SSH, there are two ways through:

- sign out at the provider, and run `clearance login` again; or
- to clear a change, use the web UI, which does ask the provider for a new sign-in. It cannot open break-glass: only the CLI can.

A person that a delegate names, in Slack or your own portal, is not checked unless `gate.freshAuthDelegates` is `require`.

### The API server's address

The core asks the Kubernetes API server who its callers are. This shows the addresses:

```shell
kubectl -n default get endpointslices -l kubernetes.io/service-name=kubernetes -o jsonpath='{.items[*].endpoints[*].addresses[*]}{"\n"}'
```

Put each one in `networkPolicy.kubeAPIServer.cidrs`, such as `192.0.2.30/32`. **On a managed cluster the addresses can change**, and
then every caller gets a 401. Give the range of the subnets they come from. If you do not know it, keep the default, and know that it
is open.

## Level 3: when you need it

Skip this until a sign in the third column is true for you. Each feature is off, and none needs another one unless its page says so.

<!-- features:begin (tools/docs/settings_ref.py) -->

### People

| Feature | What it does | The sign that you need it | Turn it on with |
|---|---|---|---|
| [Slack](../slack.md) | Tells people about held changes, and lets a linked person clear or deny one. | People miss held changes, or ask to clear them where they talk. | `slack.enabled` |
| [Web UI](../web.md) | Pages where people see, clear and deny changes, with their own sign-in. | The people who approve do not use a command line. | `web.enabled` |
| [Your own portal](../core/tokens.md#who-a-delegate-may-name-g8) | A service of yours acts for a person it names. | You already have a portal, and people should clear changes there. | `delegates` |

### CI and Terraform

| Feature | What it does | The sign that you need it | Turn it on with |
|---|---|---|---|
| [GitHub App](../provenance-app.md) | Checks each pull request and can gate GitHub deployments. | You want the answer on the pull request, before the merge. | `githubApp.enabled` |
| [CI sign-in](values.md#people-and-other-identities) | Accepts the identity tokens of GitHub Actions, GitLab CI and others. | A CI job outside the cluster must register a change. | `githubActions.audience`, `ciIssuers` |
| [Terraform](../terraform-gate.md) | Holds a Terraform run until it is cleared. HCP Terraform needs the settings; plain CI needs only the CLI. | Terraform changes production too, and nobody holds those runs. | `hcpRunTask.enabled` |
| [Kind packs](../change-description.md#kind-packs-sdk-2-beta) | Teaches the gate a new kind of change, from a signed file. | A change you gate is of a kind the core does not know. | `gate.kindPacks` |

### Agent gateways

| Feature | What it does | The sign that you need it | Turn it on with |
|---|---|---|---|
| [ext_authz adapter](../core/extauthz.md) | Answers an Envoy gateway's question about each agent call. | Your agent gateway speaks Envoy ext_authz and not Clearance's API. | `extauthz.enabled` |
| [AuthZEN](values.md#callers-and-policy) | Publishes the document an AuthZEN 1.0 gateway finds the core by. | Your gateway asks for an AuthZEN decision point. | `core.authzen.publicURL` |
| [Policy bundles](../core/decisions-and-auth.md#policy-bundles) | Adds your own rules to the core's. | The built-in rules allow or deny something you decide differently. | `policy.bundles` |
| [Agent definitions](../clearance-api/design.md#definitions-from-the-cluster-v0180) | Gives the core a set of agent definitions from a ConfigMap. | You release agents, and want each release reviewed like a change. | `agentDefinitions.configMap` |
| [Business reference](values.md#callers-and-policy) | Keeps one value from the caller's trace baggage in each record: a keyed hash of it, or the value itself for a provider with `intent_capture: full`. | An auditor must match a decision to an order or a ticket. | `core.correlation.businessKey` |

### Evidence

| Feature | What it does | The sign that you need it | Turn it on with |
|---|---|---|---|
| [GRC push](../grc-push.md) | Sends a summary of each cleared change to Vanta. | Someone copies evidence into your GRC tool by hand. | `grc.enabled` |
| [OpenTelemetry](../core/otel.md) | Sends a span for each runtime decision to your collector. Its account can read every record. Beta. | You want agent decisions next to your traces. | `otelExport.enabled` |
| [Sync](../sync.md) | Mirrors this core's records to another core, or receives another's. | The records must also live somewhere this cluster's owners cannot change. | `sync.send.enabled`, `sync.receive.enabled` |
| [Collectors](../observe-pipeline.md) | Report changes that went round the gate, in Kubernetes and AWS. | You must know about a change nobody asked for. | two charts of their own, `clearance-observe-k8s` and `clearance-observe-aws` |
| [Attestations](../core/tokens.md#change-attestations) | Signs a statement about each change after it is deployed. | Someone outside must check a deployed change without asking the core. | `attestation.existingSecret`, `attestation.keyless.fulcioURL` |
| [API readers](../clearance-api/design.md#who-sees-what) | Lets auditors, exporters and other clusters read, each only its part. | A machine or an auditor must read the records. | `api.auditors`, `api.notifiers`, `api.observationReaders`, `api.sessionReaders`, `api.recordReaders`, `api.feedReaders`, `networkPolicy.api.from` |
| [Verify page](../statement.md) | A public page that checks a statement. Do not turn it on before its security review. | People without the CLI must check a statement. | `verifyPage.enabled` |
| [Recorder mode](chart.md#the-hosted-recorder-mode) | The core keeps records that others send, and decides nothing. | This core should only keep records that other cores send. | `mode: hosted-recorder` |

### Your platform

| Feature | What it does | The sign that you need it | Turn it on with |
|---|---|---|---|
| [OpenShift](../install-openshift.md) | Lets the platform choose the user ids, and opens DNS on its port. | The cluster is OpenShift. | `podSecurity.ids: platform` |
| [Routes](values-workloads.md#routes-and-tests) | A Gateway API route, an OpenShift Route or an Ingress for the core, the API, the web UI or Slack. | Something outside the cluster must reach Clearance. | `httpRoutes.{core,api,web,slack}.enabled`, `openshiftRoutes.{core,api,web,slack}.enabled`, `ingress.{core,api,web,slack}.enabled` |
| [Image mirror](../verify-images.md) | Pulls every image from your own registry. | The cluster cannot reach `ghcr.io`. | `global.imageRegistry` |
| [CloudNativePG](values.md#database) | Makes the Postgres database for you. It [stays when the release is removed](chart.md#removing-the-release-keeps-the-database), or when you turn this off. | You have the CloudNativePG operator and no database yet. | `cnpg.enabled` |
| [IAM database sign-in](../core/decisions-and-auth.md#database-authentication) | Connects with a short-lived token and no stored password. | The database is on AWS RDS and stored passwords are not allowed. | `database.auth: iam` |
| [External Secrets](values.md#external-secrets-operator) | Makes the chart's Secrets from your secret store. | You run the External Secrets Operator and want the chart to make its ExternalSecrets. | `externalSecrets.enabled` |
| [Other clusters](values.md#people-and-other-identities) | Accepts workloads of another cluster as callers. | One core serves several clusters. | `foreignClusters` |
| [Protected environments](../gate/exceptions.md#protected-environments) | Gates only the environments you list. | Development changes are held, and you want only production held. | `gate.protectedEnvironments` |
| [No ClusterRole](../core/decisions-and-auth.md#workload-authentication) | Checks callers' tokens without a cluster-wide permission. | You may install only into one namespace. | `auth.workload.mode: jwks` |
| [Client certificates](../tls.md#client-certificates) | Accepts a caller's TLS certificate in place of a token. Beta. | A gateway has a SPIFFE certificate and no Kubernetes token. | `tls.clientCAConfigMap` |

<!-- features:end -->

## Level 4: every setting, to look one up

Each list gives the name, the type, the default, the level and one line. When a default is empty, the list says what empty means.

- [Callers, policy and the gate](settings/gate.md), with names, images and signing
- [People, identities and the database](settings/identity.md)
- [The core, the API and the optional services](settings/workloads.md)
- [The ledger, sync, TLS, network and routes](settings/network.md)

The longer explanations are on two pages: [image, callers, identities and database](values.md), and
[workloads, the ledger, network and routes](values-workloads.md).
