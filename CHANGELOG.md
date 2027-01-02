# Changelog

What each Clearance release shipped. The format is [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and
the versions are [semantic](https://semver.org/spec/v2.0.0.html): a `vX.Y.Z` tag on `main` after green CI. A tag
publishes a GitHub Release whose notes are that version's section here (`.github/workflows/release.yaml`), so a
release PR adds its section before the tag is pushed.

A pull request does not edit this file: it adds its entry as a file under [`changes/`](changes/README.md), and the
release PR assembles those into the version's section (`go run ./tools/changelog -release X.Y.Z`). `[Unreleased]`
stays empty; `go run ./tools/changelog` shows what the next release will say.

Entries before v0.26.1 were reconstructed on 2026-11-02 from the commits between tags and their pull requests.

## [Unreleased]

## [0.82.0] - 2027-01-02

### Breaking

- **The Argo CD agent writes no grant in a protected namespace from a clearance that does not fit it**: one that the core gave without a
  check because it does not protect the environment, or one for another environment than the namespace's `<domain>/environment` label
  says. A grant that is there already from such a clearance is removed, and with `Deny` admission then refuses the objects. The agent logs
  why and posts one `deploy.exception` (`attempted-refused`) that names the change. It also warns about each protected namespace without
  the label, where it compares no environment. An install with an empty `gate.protectedEnvironments` protects every environment and is
  concerned only by the label. Every grant pass now lists the protected namespaces. Without the right to `list` namespaces the agent writes
  no new grant and the existing ones run out, within 15 minutes with the default token lifetime; with `Deny`,
  admission then refuses the objects. The chart's role has always had it; an install with its own role must check it before the upgrade. For a tier 0
  change the agent asks clearance-api whether the core protects the environment. **An agent in another cluster must be able to read
  `/v1/clearances/<id>` of clearance-api: open that path before the upgrade**, or tier 0 changes get no new grant in its
  protected namespaces. **Before the
  upgrade**, if a namespace that you labelled as protected is in an environment that is not on the list, correct the list and then make a
  commit that changes the rendered tree: [the command that finds them](docs/upgrade/notes-by-release.md#grant-fits-namespace).

- **Some registrations that the gate accepted are refused now** (`POST /v1/clearances`). Nothing is stored for a refused one:
  - a `definition` together with a non-empty `objects` (400);
  - a saved Terraform plan registered again with other resources, actions, action reasons, fields or another `targeted`, or for a
    protected environment after it was cleared for one that is not protected (`DG-CHANGE-MISMATCH`, 409);
  - a registration whose change id belongs to a stored change of another kind, or to the release of another agent (`DG-CHANGE-MISMATCH`, 409);
  - from a verifier named `app-<app>-cicd/<sa>`: a definition release of another app, or again a stored plan for another app that no
    verifier of `<app>` registered first (`DG-VERIFIER-APP`, 403).

  [What to do for each, and how to look for such callers before the upgrade](docs/upgrade/notes-by-release.md#registrations-refused).

- **`CLEARANCE_FRESH_AUTH_TOKEN_TIME` (chart: `gate.freshAuthTokenTime`) left empty now means `refuse`; it was `accept`.** This changes
  something only when a limit on the sign-in's age is set (`gate.freshAuthTier2`, `gate.freshAuthTier3Breakglass`) and the identity
  provider sends no `auth_time`, such as Dex without sessions. A person's own token then clears no change that the limit applies to, and
  with the break-glass limit set nobody can open or close break-glass with one. To keep the old behaviour, set `accept` **before** the
  upgrade. [How to see whether your install is affected](docs/upgrade/notes-by-release.md#sign-in-time-refused).
  While a limit is set and the setting is not `accept`, the core logs one warning at every start, with a link to
  [the check with a real sign-in](docs/core/tokens.md#sign-in-time-check). The warning for each write is gone.

- **`POST /v1/statements` refuses a packet that the core's own chain does not give** (422, which names the part). It can concern a packet
  that an older release made: make it again with this release, publish it, and issue the statement over that one
  ([the upgrade note](docs/upgrade/notes-by-release.md#statement-packet-from-chain)).

### Added

- `PUT /v1/grant-reports/{cluster}`: `asked` in the answer lists replaced changes whose use the core does not know, and `in_use` in the
  report says for each whether live objects carry its tree. The Go client has them as `GrantReportResult.Asked` and
  `GrantReportRequest.InUse`. A reporter that leaves `in_use` out is not asked. The core's contract is at revision 1.11.0.

### Changed

- Deployment gate: a release of an agent's definition lists no objects. `POST /v1/clearances` with a `definition` and a non-empty `objects`
  is refused (400), as it is for a Terraform plan and a described change. Leave `objects` out or send an empty list. Register manifests
  as a change of their own.

- Docs: the list of what is stable, beta or internal says in which release each item was new, instead of "new in this release",
  and so do five other pages. The docs check refuses those words from now on.

- `clearance verify` and `clearance verify --statement` look for the log's signature and the witnesses' countersignatures by key, each
  among its own keys. A witness that an issuer declares independent by name counts when exactly one key of the witness policy has that
  name. A key given twice counts once.

- `source.event_id` of a Kubernetes observation is the audit id, `~` and a hash of what identifies the event, so each event is one observation
  also when two carry the same audit id. Whoever searches by the exact audit id must search by its beginning
  ([upgrading](docs/observe-k8s/design.md#event-id-upgrade)). Known, and to be corrected: on OpenShift with the log forwarder, a write to an
  aggregated API that a grant covers is two observations, and the one without the object is an `out-of-band` exception
  ([how to recognise it](docs/observe-k8s/openshift.md#aggregated-apis)). `clearance_observe_shared_audit_ids_total` counts the writes that share an audit id.

- The HCP Terraform run task reads and computes one plan at a time. A run that waits reports `running` to HCP Terraform, and the core logs
  that it waits. The wait counts toward the 55 minutes a run is held ([Terraform gate](docs/terraform-gate.md)).

- `source.event_id` of the Argo CD agent's `deploy.outcome` also has when the sync ended and a hash of its revisions
  (`<app UID>@<startedAt>@<finishedAt>@<hash>`). `source.operation` stays as it is. The upgrade reports no sync twice. But
  `--repost-on-start` records an Application's last outcome a second time as long as that outcome was reported before the upgrade. However
  often the agent has restarted, do not use it until each Application has synced again.

- `clearance verify` checks that a packet is complete: every record from the first to the last of the window, a coverage statement for
  each observed scope, and `window_verified`. A difference fails (exit 1). The report says how many records the chain has before and
  after those of the period. A packet as `clearance packet` wrote it passes ([what is checked](docs/verify.md#what-it-checks)).

- Deployment gate: a saved Terraform plan has one list of resources. A registration of the same plan that lists other resources, actions,
  action reasons or fields, or says another `targeted`, is refused (`DG-CHANGE-MISMATCH`, 409) and the stored change stays as it is. Make a new plan when
  the first description was wrong, for example without `--targeted`. The same plan for another app, environment or cluster is judged for
  the target it was registered for first, and a plan that was cleared for an environment that is not protected does not answer for a
  protected one.
- Deployment gate: a registration with a placeholder tree (an empty or a failed render) does not change a holding change that has a
  rendered tree. It is answered with the change as it stands, approvals included. A change that is held on a
  placeholder still takes a rendered tree ([placeholders](docs/gate/subjects.md#the-manifest-tree-digest-built)).
- Deployment gate: a verifier named `app-<app>-cicd/<sa>` may register a stored Terraform plan again only when the plan is for its own app
  or a verifier of the same app registered it first (`DG-VERIFIER-APP`, 403). It may still register a new plan for any app. Every other registrar,
  and every one with `gate.verifierAppBinding: "off"`, works as before.
- Deployment gate: a definition release is answered only by a stored release of the same agent. The releases of two agents of one app
  from one commit to one environment have one change id, and the second is now refused (`DG-CHANGE-MISMATCH`, 409). Release each agent
  from a pull request of its own.

- Deployment gate: a registration is answered only by a stored change of its own kind. A definition release and a manifest tree of the
  same commit, app, environment and cluster have one change id; the second of the two is now refused (`DG-CHANGE-MISMATCH`, 409) and
  changes nothing. Register them from different commits or for different environments.
- Deployment gate: a verifier named `app-<app>-cicd/<sa>` registers definition releases for its own app only (`DG-VERIFIER-APP`, 403), as
  manifest trees and described changes, and a new head that it registers supersedes only its own app's changes and those its app's verifiers registered. An older change of an
  app that a new head no longer touches stays until it expires. Every other registrar, such as the Argo CD plugin or one CI account for
  all apps, works as before, and so does every verifier with `gate.verifierAppBinding: "off"`.
- Deployment gate: when a registration sent again changes the decision on a holding change (its state, its tier or who must clear it),
  a `deploy.request` record names the verifier that sent it ([the change id](docs/gate/subjects.md#the-change-id)).

- Evidence packet: the request that a change names (`request_seq`) is the newest registration of the change, which its decision rests on,
  and not the record of a GitHub deployment that asked about the change. No field changes, and an older `clearance verify` accepts the
  packet ([more than one request](docs/evidence/record.md#how-the-envelope-is-built)).

- The core asks for the caller's right before it reads the body on `POST /v1/clearances`, `POST /v1/clearances/{id}/outcome`,
  `POST /v1/provenance`, `POST /v1/sync/records` and `POST /v1/sync/checkpoints`. A caller without the right gets the refusal also when its
  body is not valid. On the sync routes a principal of no registered stream gets a 403 that says so, where a stream that is not registered
  was a 404 `unknown-stream`. For a caller with the right the answers are the same, except the words for too many records in one batch,
  which no longer give their number. `POST /v1/clearance-policy/explain` explains one description over 64 KiB at a time. Another one waits
  for it, and is a 503 with `Retry-After` after 5 seconds ([change descriptions](docs/change-description.md#explain-lint-and-test-beta)).

- `POST /v1/statements` makes the packet from the core's own chain and compares the two before it signs. A difference is a `422` that
  names the part. On a long chain the first answer can be `503` with `Retry-After`: repeat the same request until it is answered
  ([the comparison at issue](docs/verify.md#comparison-at-issue)).

- A verifier skips a kind of key it does not know in a key set (`GET /v1/keys`, or a key file that is a JWKS), as RFC 7517 asks,
  instead of refusing the whole set: the Go gates and `sdk/gate`, the Argo CD plugin, its wait Job and agent, `clearance attest
  verify`, `clearance verify` and the Python client's `verify_token`. No other kind of key is accepted: a token still needs an
  ES256 signature by a P-256 key, and one bad key of that kind still refuses the set. A key file's skipped key is named on stderr,
  and a refusal names the kinds when a set held no other. `clearance keys thumbprint --url` prints `not checked: <kty>` for one.
  Verifiers of earlier releases go on refusing such a set. What the core serves does not change.

- The GitHub App's webhook (`POST /v1/github/webhook`) checks more before it keeps a message. A request without a well-formed
  `X-Hub-Signature-256` header is a 401, and its body is not read. The bodies that are read at once have a limit in memory: over it the
  answer is a 503 at once. Messages under 64 KiB, which are almost all of GitHub's, have a part of it that larger ones cannot use. A webhook
  secret file that is empty or blank is now an error like an unreadable one: each delivery is a 500, and the core logs
  `no webhook secret` at its start, with the setting's name. The core still starts, and a corrected file needs no restart
  ([how a PR is checked](docs/provenance-app.md#how-a-pr-is-checked)).

### Deprecated

- The table of deprecated items now lists two chart values that their charts already called deprecated: the `clearance`
  chart's `ledger.existingSecret` and a string `ledger.key` (`D-ledger-values`, use `ledger.key.existingSecret` and
  `ledger.key.item`), and the `clearance-observe-k8s` chart's `rules.argoControllerSubject` (`D-argo-controller-subject`,
  use `argocd.applicationControllerServiceAccount`). They have been out of use since 0.60.0 and 0.69.0, and both still work.
  Each is removed with the chart's next major version, and not before 2027-04-05
  ([deprecations](docs/deprecations.md)).
- The Go client's `Options.AllowUnknownFields` (`D-go-client-allow-unknown-fields`) is in the table of deprecated items. It
  has been ignored since 0.64.0: unknown response fields are tolerated by default, and `Options.StrictResponses` refuses
  them. Earliest removal: 0.84.0, and not before 2027-04-05.
- The earliest removal dates of `D-wait-job-fixed-name` (now 2027-03-17) and `D-legacy-gate-keys` (now 2027-03-24) are one and
  two days later, because the policy promises 90 days.

### Fixed

- Deployment gate: an applied change of a kind from a pack no longer takes the grant of a replaced manifest version that still runs under
  the same app, environment and cluster.

- Argo CD plugin, sources mode: a chart package is unpacked only inside its own folder. A package with a link that leads out
  of the folder is refused with `CMP-RENDER-SOURCES`. Links that stay
  inside the package work as before, up to 8 links in one path.

- `clearance keys revoke` no longer names a command that does not exist. For each verification statement that the revoked key signed it now
  says which two requests to send: `POST /v1/statements/{id}/revoke`, then `POST /v1/statements` with `reissue`.

- Deployment gate: a new change no longer takes the grant of the version that runs. When a commit was registered while Argo CD still applied
  the version before it, or before that version's outcome had arrived, the core revoked the older version's token at once. With
  `Deny`, admission then refused the rest of the sync and every later correction of that version. The core now keeps the token and
  asks the cluster's Argo CD agent whether the version is in use, and revokes it when it is not. For everything else the older change
  is superseded at once, as before. Needs both the core and the agent of this release; with an older one of the two, the token is
  revoked at once ([upgrade note](docs/upgrade/notes-by-release.md#replaced-version-in-use)).

- The Kubernetes collector goes on when the core refuses the record of one event. Texts longer than the core takes are cut and end with their
  length and hash, and the record of an object that the core cannot store as it is has its hash. After a 400, or a 413
  for the size, it posts a shorter record under the same event id, which says what is left out
  ([the steps](docs/observe-k8s/design.md#refused-record)), and `clearance_observe_records_shortened_total` counts it. The same holds for an audit
  gap, and the `audit-gap` check fails while a gap could not be recorded.

- The Argo CD agent reports both of two syncs of an Application that start in the same second. Before, the second one had no outcome, so the
  version before it kept its grant, and its change did not say that it was applied. A refused sync could go unreported in the same way.

- Argo CD plugin, sources mode: when the plugin packages a `file://` dependency, it moves the package into `charts/` with a rename, which
  replaces a link of that name. When a package cannot be moved and the chart still misses the dependency, the error names the package and the
  cause.

- `clearance verify` no longer fails a packet made before 0.64.0 because it does not list the coverage state `recorded-not-gated`, which
  that release added. A state that the packet does not list, and that no record has, is no failure by itself: the report names it. When a
  record has it, the packet fails as before.

- The kind quickstart (`hack/quickstart-kind.sh`) waits long enough for the Application to sync. With 0.81.0 it stopped with `timed out
  waiting for the Application to sync`: a held change has two wait Jobs since then, and without the Argo CD agent each waits two minutes
  after the approval. The docs now say how long that takes where no agent runs.

- `POST /v1/records` answers 400 to a record that is nested more than 512 deep or holds an integer of more than 4,300
  digits. Nothing is written.

- Argo CD agent: with more than 16 other cleared changes in a protected namespace, the active grant now lists the versions that run before newer
  ones. It took the 16 newest, so the running version could be left out, and admission with `Deny` refused every correction of it.

- Argo CD plugin: without the agent an approved change syncs about three minutes after the approval, not four. The second
  wait Job waited two minutes for a grant after the first one had already done so. It now waits 40 seconds at most when the change was
  cleared before it started ([how long the Jobs wait](docs/gate/second-wait-job.md)). With the agent only a sync
  without hooks changes: it has the same 40 seconds then, not two minutes.

- `clearance verify --statement` no longer fails a statement made before 0.64.0 because it does not list the coverage state
  `recorded-not-gated`. A state that the statement does not list and that has no record is no difference. One that has a record is.

## [0.81.0] - 2026-12-31

### Breaking

- Charts: a number given as text with a leading zero is refused or read as a decimal, no longer turned into another number
  ([#782](https://github.com/jfillman/clearance/issues/782)). It concerns an install that gives one of these settings as text.
  **Before the upgrade**, look at what is running: until now `core.recordsInflight.max: "0100"` gave 64 and `"08"` turned the bound
  off, and `extauthz.maxCallsInFlight: "0100"` gave 64. Write the number you want, without the zero.
  - The `clearance` chart refuses such a text in `core.recordsInflight.max` and `extauthz.maxCallsInFlight`, and a text over the
    maximum in `core.recordsInflight.max` and `core.recordsRateLimit.burst`. `core.recordsInflight.max: "0"` still turns the bound off.
  - The `clearance-argocd-agent` chart reads `010m` as 10 minutes in `alerts.checkedAtStaleAfter`, `statusHeartbeat` and
    `grantExpiry.maxCacheAge`, as the agent does; its checks and its alert used 8. A heartbeat of `010m` with a threshold of `9m`
    rendered and is now refused. So is a number of more than 9 digits.
  - If you did not look, `helm upgrade` or the Argo CD sync stops with a message that names the setting, and what runs stays as it is
    ([upgrade note](docs/upgrade/notes-by-release.md#chart-number-forms)).

- Charts `clearance-argocd-agent`, `clearance-observe-k8s` and `clearance-observe-aws`: an empty address or port list in the network
  policy is refused. It rendered a rule that **allowed every address** (or port). It concerns an install with
  `networkPolicy.enabled: true` where `apiServerCIDRs`, `controlPlaneCIDRs` or `clearancePorts` is empty, or both `clearanceCIDRs`
  and `clearancePeers` are. **Before the upgrade:** set the lists; every address is `[0.0.0.0/0]`, and `::/0` for IPv6. **On
  Cilium** addresses do not match the cluster's nodes and pods: read the note first. If you did not, the chart does not render:
  `helm upgrade` or the Argo CD sync stops with a message that names the list, and what runs stays as it is
  ([upgrade note](docs/upgrade/notes-by-release.md#empty-address-lists), [#794](https://github.com/jfillman/clearance/issues/794)).

- The Argo CD plugin image has kustomize 5.8.3 (before: 5.8.1), the version of Argo CD 3.4.19, 3.5.13 and 3.6.7, and Helm 4.3.3
  (before: 4.2.1), which fixes [seven published Helm vulnerabilities](https://helm.sh/blog/security-release-v4.3.3-v3.22.2/). Two
  rare kinds of Application render differently and need a new clearance:
  - with kustomize, a `secretGenerator` with `behavior: merge` that merges into a Secret with `stringData`: the Secret now keeps
    those keys;
  - with Helm, an object whose last text ends in blank lines (`|+`), when another object follows it in the same template file: the
    text now keeps those blank lines.

  A chart whose `values.schema.json` points to a file or an address outside itself does not render. **Before the upgrade:** look
  for the two cases as the [upgrade note](docs/upgrade/notes-by-release.md#plugin-kustomize) says, and plan the clearance. If you
  did not, the Application's next sync is held for a clearance after the upgrade, and what runs stays as it is.
- The plugin's git uses a bare repository only when a command names it (`safe.bareRepository=explicit`), as Argo CD's own
  git does since these versions. There is nothing to do.

- **Argo CD plugin: upgrade the `clearance-argocd-agent` chart before the plugin image, in every mode.** A held change now has a second wait
  Job, which is no hook, and a ConfigMap that it reads. An older agent chart does not know them: with the admission policy in Deny, or the
  grant-expiry webhook enforcing, an approved change does not sync, and otherwise the agent reports both as exceptions. An AppProject with
  a `namespaceResourceWhitelist` must allow `ConfigMap` and `Job`. To roll back, take the plugin back first. `CLEARANCE_WAIT_SYNC_JOB=off` on
  the plugin leaves both objects out ([upgrade note](docs/upgrade/notes-by-release.md#agent-chart-before-plugin)).

### Added

- A new Argo CD Application can be held from its first version, with automated sync on (Beta). Create it on the plugin source with
  `adopt: "true"` and its real sources in `sources`: it renders nothing until the Argo CD agent has adopted it, and the agent does that
  only once the core holds its app and environment as protected. Until then the plugin answers `CMP-REFUSED-NOT-ADOPTED`, and it refuses
  `adopt` beside `app`, `env`, `cluster` or `switched`. The agent's status says why an Application is not adopted, and
  `clearance_agent_unadopted_applications{reason}` counts them; the agent chart's alert `ClearanceApplicationNotAdopted` fires when one has
  waited for 10 minutes. Upgrade the agent, then the plugin image, then the templates. Nothing changes for an Application without the parameter
  ([docs/gate/annotation-opt-in.md](docs/gate/annotation-opt-in.md#a-new-application-held-from-its-first-version)).

- Charts `clearance-argocd-agent` and `clearance-observe-k8s`: `networkPolicy.kubeAPIServer.ciliumEntity`, as the `clearance` chart
  has it. Set it to true on Cilium, where an address does not match an API server on the cluster's nodes: the chart then also renders
  a `CiliumNetworkPolicy` for the API server, and `apiServerCIDRs` and `controlPlaneCIDRs` may be empty. In Cilium's tunnel mode, its default,
  the collector's audit events also need a policy of your own, which the docs give. Default false: nothing changes
  ([On Cilium](docs/install/values-workloads.md#on-cilium), [#795](https://github.com/jfillman/clearance/issues/795)).

- `CLEARANCE_CMP_TOOLS_DIR` in the Argo CD plugin's sidecar (beta): the directory `helm` and `kustomize` come from, so that the
  plugin can render with the versions of your Argo CD. Not set, nothing changes. Set, no other `helm` or `kustomize` is ever
  used: when one is missing or cannot be started, the render fails with `CMP-FAULT-TOOL`. `doctor` warns when the directory's
  `argocd-version` file does not name the Argo CD that runs. The programs of OpenShift GitOps have not been tried. See
  [the settings](docs/install-argocd-plugin/settings.md#helm-and-kustomize-from-argo-cd-optional).

- `gate.freshAuthTokenTime` (`CLEARANCE_FRESH_AUTH_TOKEN_TIME`, beta): with a limit on the age of a sign-in, whether to `accept` or
  `refuse` a person whose identity provider does not say when they signed in. Unset accepts, as before, and now logs a warning each
  time; **a later release before 1.0 will refuse** ([upgrade note](docs/upgrade/notes-by-release.md#sign-in-time-setting)).
- Evidence revision 19: the records of clears and break-glass say in `sign_in_source` where the sign-in time came from, when a limit
  was checked.

- `clearance login --fresh` (beta): a new sign-in in the browser, also when the identity provider still has a session, for an action
  that needs a recent sign-in. The operator registers `http://127.0.0.1/callback` for the CLI's client at the provider; without
  it plain `clearance login` works as before ([how it works](docs/cli/commands.md#login-fresh),
  [#823](https://github.com/jfillman/clearance/issues/823)).

- `oidc.caConfigMap` and `oidc.caKey` in the chart, `CLEARANCE_OIDC_CA_FILE` in the core, the api, the web UI and clearance-slack
  (beta): the CA of an identity provider behind a private CA. It is trusted for the calls to that provider only, unlike
  `SSL_CERT_FILE`, which is trust for the whole process. Not set, nothing changes. See
  [an identity provider behind a private CA](docs/tls.md#an-identity-provider-behind-a-private-ca).

- `clearance packet --reason-file <path>` (Beta): when no packet is made (exit 1), the file gets one word that says why, such as
  `stream_diverged`, `stream_key_unlisted` or `failed`, so a job need not read the sentence on stderr. It can be a container's
  termination message ([the codes, and an example Job](docs/packet.md#why-no-packet-was-made-in-one-word)). The sentences and the
  exit codes stay as they are.
- The packet of a mirrored stream has the time of the last record held as a field, `header.chain.stream.last_record_ts`. The
  packet of an install's own chain does not change.

- `clearance policy check <bundle.json>...` (beta): checks policy bundles offline with the code the core loads them with, so a
  bundle that a new version refuses is found before the upgrade stops the old core. It prints each bundle's digest and its
  highest rule cost beside the limit. `--source NAME=FILE` gives a local copy of a source, and `--without-sources` checks the rest
  ([the command](docs/cli/commands.md#clearance-policy-check-beta)).

### Changed

- Agent chart: with `alerts.enabled`, `metricsListen` and `optIn.enabled` all set, the chart now also renders a PodMonitor for the agent itself
  and the alert `ClearanceApplicationNotAdopted`. If you made a PodMonitor or ServiceMonitor of your own for the agent's `metrics` port, remove
  it: the samples are otherwise stored twice. The alert is right either way. Without one of the three settings nothing changes
  ([docs/gate/trust-model.md](docs/gate/trust-model.md#the-agents-metrics)).

- The files of one tool call have a limit together: 1,000,000 YAML values, counted again for every check that reads them. One text
  keeps its limit of 200,000. A long value now counts as one more for every 64 bytes, and an integer may be 4,300 characters
  long, which is Python's own limit for a decimal number. A call past a limit is refused with `R000`, as before. Ordinary files are
  far below all three.

- The documented installs of the Argo CD plugin (the `argo-cd` Helm chart, plain manifests, the Argo CD Operator and the
  follow-along) now copy `helm` and `kustomize` out of your Argo CD's image with an init container and set
  `CLEARANCE_CMP_TOOLS_DIR`, so the plugin renders with the versions of your Argo CD. An install you already have does not
  change until you take the new values over. A render can change on that day, and a changed render is a new change that can be
  held: check it first, as in [Before you upgrade Argo CD](docs/install-argocd-plugin/operating.md#before-you-upgrade-argo-cd),
  and do a hard refresh of the Applications after it. The example for OpenShift GitOps is as it was.

- Docs: the production example and the settings to add before production recommend a limit on how old a sign-in may be:
  `gate.freshAuthTier2: 8h`, and `gate.freshAuthTier3Breakglass: 15m` once a test of a new sign-in has passed. The chart's defaults
  stay empty.

- Install docs: an identity provider in the same cluster needs its own rule in `networkPolicy.extraEgress`, an https-only core
  behind an OpenShift Route needs `termination: reencrypt`, and an old init container on OpenShift GitOps is removed in a step of its own.

- Docs: how to trust an identity provider behind a private CA (`SSL_CERT_FILE` adds to the public roots, for the whole process),
  which client CA the OpenShift log forwarder needs, the plugin images to change for a mirror registry, and what guards a private
  repository where GitHub offers no deployment protection rule.

- Docs: the status lines now say what has run live and what has not, among others for OpenShift, the collectors, attestations, the
  Terraform gate and Slack. The README says that Clearance Cloud cannot be used yet.

- Evidence packet: each approver has `approval_seq`, the record of that person's own approval, in packet.json, in the PDF and as the last column
  of `human-cleared.csv`. The printed line says why when there is none.
- Evidence packet: a change's `state` follows the gate. It can be `degraded`, a new value: a provider let a waiting change through while it could
  not reach the core. A refused attempt no longer makes a change `exception`, and neither does an exception about a change that was denied, had
  expired, was replaced by a newer one or is `degraded`, unless the window has an apply of it. A change from before the window starts at the
  state it had by then, and not at `holding`. If you filter on `state`, check the filter
  ([upgrade note](docs/upgrade/notes-by-release.md#packet-change-rows)).
- `clearance verify --sample` notes a sampled record that was one approval and not the clearance of its change.

### Fixed

- The change attestation names the provider that reported the deploy, in `predicate.outcome.provider`. The field was always empty
  since 0.33.0, the first release with attestations. An attestation that is already signed does not change; one signed after the
  upgrade has the name ([#821](https://github.com/jfillman/clearance/issues/821)).

- The commands that page with `--all` warn on stderr when it stops at the 2000-item cap, naming the flag that
  narrows the range where the command has one, so a truncated list is not read as the whole of it
  ([#788](https://github.com/jfillman/clearance/issues/788)).

- The CLI guide explains the localhost-only plain HTTP rule and how to reach in-cluster services with `kubectl port-forward` or an HTTPS Route or Ingress.

- The Argo CD plugin no longer holds an application at once in an outage of the core when the version that runs was cleared more
  than 7 days ago. With a trusted key it now serves such a version until its clearance token ends, at tiers 0 and 1, as it does for
  a younger one. Without one it serves it for `CLEARANCE_CMP_CACHE_TTL` (2 minutes by default) after the core last confirmed it.
  While the core is up, the plugin's caches work for these versions again, so a render that did not change is not made again.

- Argo CD agent chart: with `gate.enforce: true`, Argo CD can compare an application with server-side diff while its change is held. The
  admission policy refused that comparison, which is a dry run by Argo CD's controller. So the application was `Unknown`, no sync started,
  and no wait Job came, until the change was approved; after a denial, until Git changed. Nothing got through. Argo CD 3.6 turns
  server-side diff on for every application with `ServerSideApply=true`. The policies `clearance-protected-writes` and
  `clearance-argocd-limits` and the grant-expiry webhook now let a dry run through, which stores nothing. If you render the admission
  policy yourself, render it again. A test with `--dry-run=server` as Argo CD's controller no longer shows what the gate refuses: test
  with a real write.

- Collector runbook: the settings for a new kind cluster now also work with Kubernetes 1.35 and older. Before, kind ignored them without a
  message there, so the API server sent no audit events.

- Argo CD agent: the outcome of a sync that failed no longer names the change that was running before it. When a sync of a new change was
  held and then denied, the record said that the running change was not applied, and an evidence packet showed that change as `failed` and
  later as `rolled-back`. The outcome now names a change only when the failed sync wrote objects of exactly that change, and it carries no
  digest. Records that are already written stay as they are.

- `clearance login` says when the identity provider reused an old sign-in, and a refusal with `DG-AUTH-NOT-FRESH` then says to sign
  out at the provider first. Until now it said only "sign in again", which could give the same old sign-in
  ([#823](https://github.com/jfillman/clearance/issues/823)).

- Argo CD agent: the outcome of a sync that waited for an approval names the approved change. Argo CD keeps a render (24 hours by default)
  and applies the one from the hold, whose objects carry no change id. The outcome then named no change, the change showed no outcome, an
  evidence packet did not say that it was applied, and its clearance ended at its horizon although the version still ran. The agent now
  takes the id from the signed clearance for the same target and tree that lists the applied objects. Records that are already written stay
  as they are. To repair a version that already runs: a hard refresh of its Application, then a sync. `clearance changes show ID`
  says `outcome  none reported` for such a change.

- With `tls.plainHttp: false` the chart refused every Ingress, HTTPRoute and `edge` Route, so the web UI and clearance-slack could not
  be exposed. It now refuses them for the core and the api only, which can still have a `reencrypt` Route. The web UI and
  clearance-slack always serve plain http, so the hop from the router or the gateway to these two stays plain inside the cluster.

- Argo CD plugin: the wait Job no longer stays behind when Argo CD renders again between the clear and the end of the Job, after a hard refresh
  for example. The Job kept a finalizer, so deleting the Application with its resources, or the namespace, hung until somebody removed it. A
  cleared render now carries the wait Job for 10 minutes after the hold has ended, and the sync waits for the Job until it ends
  ([#801](https://github.com/jfillman/clearance/issues/801)). A Job that an older version left behind is not removed.

- The web UI's new sign-in for an action that needs a recent one works with an identity provider that sends no `auth_time`. Until now
  that sign-in was always refused.
- The core's API contract no longer says that registering or denying a change and resolving an observation can be refused for an old
  sign-in. They never were: only a clear and break-glass have a limit.

### Security

- Policy bundles, `documents`: a `tighten` field can no longer be loosened in two steps, by way of a value that the rule could not compare
  (for example `2` to `2.0` to `0`). Such a change is now refused: numbers are compared by value, a new `null` is refused unless the
  rule's own order ranks it, and a change from a value that is not on the rule's order needs a person. An old `null` counts as an unset
  field.
- Policy bundles, `documents`: a key that is in a keyed list more than once is refused unless its items stay as they are, and a counted
  item whose field is `null` no longer meets `is_not`. In `equals`, `true` and `1` are two values.

- Argo CD gate: a change to the application's own Namespace (a label or an annotation, for example) no longer takes effect before it is
  approved. Argo CD applies a Namespace before the wait Job, so the change was live while it was held, and stayed after a denial. In a
  protected namespace it is now held to the grant like every other object, by a new policy and binding, `clearance-protected-namespace`. With `gate.enforce: true`
  a sync with such a change is refused until the change is cleared, and Argo CD's retry then applies it; with `false` it is admitted with a warning.
  **Upgrade the agent first** if you render the policies yourself: an older agent's grant does not list the Namespace, so a cleared change to it is
  refused until the new agent has written its grants. [What it covers and what it does not](https://github.com/jfillman/clearance/blob/main/docs/gate/argo-design.md#g-argo-2-the-grant-and-the-admission-policy-built).

- `clearance packet`: a change that still waits for a second approval, or for the evidence ledger, is listed as `holding`, with no `clear_seq`,
  and is not in the human-cleared list until its wait ends. A change has one human-cleared row.
- `clearance packet`: an apply from before the change's clearance, or from after it ended with no new one, is not counted as cleared before
  apply; a later clearance or sync does not change that. An apply reported after the end that its provider says started before it is claimed only.
- The Map counts a change as decided when its wait ends, not at the first approval.

- Argo CD plugin: a sync that runs no hooks now waits for the approval too. Self-heal at a gitops revision that Argo CD had already synced,
  and `argocd app sync --strategy apply`, skipped the PreSync wait Job, so they could apply a render whose change was still held, unless the
  admission policy was in Deny. For self-heal this needs a render that changes at the same gitops revision, for example with a chart on a
  branch, and a revision that was first cleared by a change of another commit, as after an ordinary pull request. A held change
  now also has an ordinary wait Job at the start of the sync ([what it holds, and what it does not](docs/gate/second-wait-job.md)). The
  upgrade has an order: see the entry under Breaking and the
  [upgrade note](docs/upgrade/notes-by-release.md#agent-chart-before-plugin).

## [0.80.0] - 2026-12-28

### Breaking

- For an agent with a field list (`repos.fieldAllow`, `repos.fieldDeny` or `vocabulary.baselineDenyFields`), every YAML or JSON file
  in a pull request call now needs `before`: the file's current content, or an empty text for a new file. A file that cannot be
  compared is refused with `R020`, Helm templates included, and a denied field also counts when it comes or goes with the part
  around it. A policy bundle's `documents` need `before` too, and refuse a file with an `op`: send its whole new content. Have your
  agents send `before` before you upgrade
  ([upgrade note](docs/upgrade/notes-by-release.md#field-lists)).

- A provider's report about a change counts only when the provider may speak for the change's cluster (its `protection` entries) and
  the report's destination is the change's own. **Before the upgrade:** give every provider that reports for a cluster an entry for
  it. Any other `deploy.outcome`, `deploy.exception` or `deploy.degraded` is recorded with `unattached` and the reason, and does not
  change the change it names. One from a sender that may not speak for the cluster changes nothing at all; one about another
  destination still counts for that destination. A provider without `protection` entries still counts for clusters that no
  provider's entries name. A gate exemption asked for another cluster is answered 403. Evidence packets list such reports under
  `reports_not_counted`, and neither the row of the change they name nor a Map count reflects them. **A packet made again for an old
  period can differ from the earlier one:** releases before 0.80.0 let a `deploy.outcome` that the core had not attached (a change
  of another destination, one it did not know, a malformed id, a Terraform plan) set the row of the change it named. It now has a
  row of its own, and assertion results can differ with it. The records and the chain are the same in both packets, and both verify.
  New metric: `clearance_reports_not_acted_on_total`.
  **A new value in evidence records:** a `deploy.exception` or `deploy.degraded` that names a change the core does not know now has
  `unattached: no such change: ...`, as a `deploy.outcome` has had. What the core does with it is the same.
  See [the upgrade note](docs/upgrade/notes-by-release.md#reports-own-cluster).

### Added

- The core measures how much evidence it is sent, and refuses nothing for its size. New metrics: `clearance_record_size_bytes`,
  `clearance_sender_hour_size_bytes`, `clearance_sender_hour_untracked_total` and `clearance_change_size_bytes`. When one record
  is over 1 MiB, or all records of one signed-in caller in an hour are over 64 MiB, the core logs a line that names the sender,
  the kind of record and the size. `CLEARANCE_EVIDENCE_WARN_RECORD_BYTES` and `CLEARANCE_EVIDENCE_WARN_SENDER_HOUR_BYTES` (chart
  `core.evidenceWarn.recordBytes` and `.senderHourBytes`) change the two sizes; `0` turns each off.

- `CLEARANCE_SYNC_REGISTRARS` (chart `sync.receive.registrars`, beta, empty by default): principal globs that may register mirrored
  streams (`PUT /v1/sync/streams/{id}`) without being an admin. The list gives no other route. A registrar can still name itself a
  reader or a writer of any stream and take out its sender: [registrars](docs/sync/routes.md#registrars). Only the description of
  `streamRegistration` in `sync.schema.json` changes.

- **`clearance web` embeds clearance-ui 0.6.1** (before: 0.5.0). No API, chart value or flag changes.
  - A change's detail says at an approval when Clearance could not compare the approver's name with the names behind the
    change, in the words of `clearance changes show`.
  - The Coverage page shows the observed scopes of the last 30 days and the number of open exceptions. Both said "not found"
    or "?" before. A Clearance admin can now resolve an exception there; everybody else reads it, as before, and the core
    still decides who may resolve one.
  - A change's detail names the delegate that passed an approval on, for example "via chat/slack". It said "via Tower" for
    every delegate.

### Changed

- The plugin and the chart install are tested with Argo CD 3.4.19, 3.5.13 and 3.6.7, and the kind quickstart and the
  follow-along install 3.6.7. Use at least the patch 3.4.19 on 3.4, 3.5.13 on 3.5, or 3.6.7 on 3.6. These patches fix two
  critical faults of Argo CD
  ([GHSA-43vj-mr2c-f2gw](https://github.com/argoproj/argo-cd/security/advisories/GHSA-43vj-mr2c-f2gw),
  [GHSA-32j2-vqvw-hj3m](https://github.com/argoproj/argo-cd/security/advisories/GHSA-32j2-vqvw-hj3m)).

- Docs: the example values files for Argo CD, OpenShift and the follow-along use the setting names of 0.79.0, such as
  `token.signingKey` and `gate.outsideGroups`. They need chart 0.79.0 or newer; a file with the old names keeps working.

- Docs: `clearance-cmp doctor` has a page of its own, `install-argocd-plugin/doctor.md`. It was the last section of the
  plugin's sidecar page. Links to the old section open the new page.

### Fixed

- The App's deployment protection rule, for a commit with several changes ([docs/provenance-app.md](docs/provenance-app.md)):
  - An approval that GitHub did not take at once, and that stands on more changes when it is sent again, has a `deploy.answer`
    record on each of them, and its comment names them all.
  - A waiting run is rejected as soon as the change that its commit is answered from under another commit is denied, expires or
    is superseded, and as soon as its commit is registered for a change that has ended. Before, it was rejected once its own
    change was decided.

- `clearance gate hold`, `gate release`, `gate run`, `hold`, `release` and `register` say why a required clearance token is missing, and what to
  do: the core signs no tokens, or the clearance has ended (7 days after the change was cleared by default, 24 hours for a Terraform plan)
  and needs a new commit, or a new plan. Before, no message named an ended clearance. The refusal and its exit code are the
  same. The Argo CD wait Job's message and the page of `CMP-REFUSED-TOKEN` name an ended clearance too.

- An evidence packet names the tree that was cleared. When a waiting change was registered again with another tree, the packet kept
  the first one, and `clearance verify` could then fail a good attestation of the cleared tree. The evidence chain was right. A packet
  made before this fix keeps the wrong tree until it is made again from the chain. The fix holds for records that the core wrote in
  0.27.0 or later: that is the first release whose records name the core as their provider. A change that still waits after it
  took another tree shows the earlier one until the gate writes its next record about it, such as its clear or its denial.

- A version that an application already runs is no longer held for approval again when the main branch moves more than 7 days after it was
  cleared and its manifests stay the same. The commit is answered with the change that cleared the version, for as long as that
  version runs. A change that was cleared late in its hold now counts for a pushed commit for its full 7 days after the clear, and the
  App's deployment protection rule uses the same moment.

- A YAML text whose merge keys (`<<`) repeat mappings more often than the document limit allows is refused like any other text
  over that limit, and so is a comparison whose field names together pass a limit.

### Security

- Before this release, a PreSync hook of the application (also Helm's `pre-install` and `pre-upgrade` hooks) could run while its change
  was still held for approval, unless the admission policy refused the hook. The Argo CD plugin's wait Job is now in the first sync wave,
  `-1000000000`, so the application's own PreSync hooks start after it has ended. Upgrade the plugin image; the agent chart needs no
  change. If a PreSync hook of the application creates something that the wait Job needs (its CA ConfigMap, a NetworkPolicy, the pull
  secret of its image), create that before the sync instead.

## [0.79.0] - 2026-12-26

### Breaking

- The App's deployment protection rule rejects a commit whose clearance has ended (7 days after it was cleared, by default) when
  Clearance knows that another version runs there. The version that runs can be deployed again at any time. What runs is known
  from the deployment outcomes a workflow reports ([docs/provenance-app.md](docs/provenance-app.md),
  [upgrade note](docs/upgrade/notes-by-release.md#deployment-waits-for-every-change)).

- **A GitHub deployment is answered from every change of its commit.** The App's deployment protection rule approves a run when all
  changes of the commit for the environment are cleared: one that is denied, expired, superseded, degraded or an
  exception rejects the run, and one that holds makes it wait. The comment on the run names the changes that block. To
  deploy two applications of one repository apart, give each its own GitHub environment.
  A pushed commit whose tree was already cleared for another commit is answered from that change. A Terraform plan registered
  again from another commit counts for that commit too, and only for the application, environment and cluster it was
  registered for ([docs/provenance-app.md](docs/provenance-app.md),
  [upgrade note](docs/upgrade/notes-by-release.md#deployment-waits-for-every-change)).

### Added

- `image.digest` in the `clearance-argocd-agent`, `clearance-observe-k8s` and `clearance-observe-aws` charts pins the image
  by digest, as in the clearance chart. When set it is used instead of the tag. Default empty.

- Each approval says whether the approver's name could be compared with the people behind the change, for the rule against
  clearing your own change: `own_change_check` is `compared`, `not-comparable` or `no-person`. It is on the approval in the
  API (contract revisions: core 1.8.0, clearance-api 1.9.0), in the packet, and in the records that list the approvals
  (evidence schema revision 18): `deploy.clear`, and on a cleared change the GitHub App's `deploy.request` and
  `deploy.answer`. `clearance changes show` and the packet's PDF print a line when the names were not compared. Who may clear
  does not change, and the clearance token does not have the field. An approval recorded by an older release has none
  ([people.md](docs/gate/people.md#own-change-check)).

### Changed

- An object with 400 or more changed fields, or a change with 4,000 or more changed files (agent definitions excepted), is now
  tier 3 and needs two people. A registration lists no more than that, so a full list counts as not complete. The reason is `fields>=400` or `paths>=4000`
  ([tiers](docs/start/tiers-and-approvals.md),
  [upgrade note](docs/upgrade/notes-by-release.md#full-lists-of-fields)).

- When policy clears a change that already had an approval, an approval by somebody who has since become an author of the
  change no longer appears in the clearance token or in the `deploy.clear` record. The change is cleared as before
  ([people.md](docs/gate/people.md#own-change-check)).

### Deprecated

- **Many chart settings have new names**, in the clearance, agent and observer charts: for example `audience` is now
  `auth.workload.audience`, `signing` is `token.signingKey` and `route` is `openshiftRoutes`. You do not have to change
  anything to upgrade: each old name works until the next major version of its chart, and the chart's notes list the ones
  you use. Upgrade before you rename, because older charts refuse the new names.
  [The whole list](docs/upgrade/notes-by-release.md#setting-names)

### Fixed

- A workflow run that is run again gets an answer of its own from the App's deployment protection rule, judged on the changes as
  they are then ([docs/provenance-app.md](docs/provenance-app.md)).

- `clearance gate drift` (experimental) no longer reports a cleared change as drift when the runner's clock and the core's differ:
  it orders the applied changes by the core's record number and time. This also works after the core is restored from a
  backup. `clearance gate report` no longer files an `untraced-apply` exception for that reason. When something differs,
  `drift` now waits 30 seconds for an apply that is not reported yet; the wait needs 40 seconds of `--timeout`. A hand edit
  that `drift` reads and a cleared apply then overwrites is now reported. `hold` and the first `drift` run now read the
  applied changes too, with the same right as `report`. Without it `hold` warns and goes on, and the first `drift` run exits 1
  and writes no baseline. [The docs](docs/cli-gate.md#readback-and-drift-sdk-11-experimental) name two cases in which a
  change can still be left out (#679).

- `clearance gate drift`, `clearance gate report` and `clearance gate run` (readback, experimental): the baseline and the
  inventory under `--dir` now name the kind, scope and environment they are of. `drift` on a baseline of another kind or
  target exits 2, names both, does not read the target and writes nothing. Before, it reported drift that was none and
  replaced the baseline. `report` with an inventory of another kind records the outcome, compares nothing and exits 1; the readback is
  on record as failed with `inventory-missing`. Files of an older gate are used as before (#743).

- **A core that lost its database connection for a while now also catches up on which version each target runs.** It matters
  only when a core before 0.78.0 recorded an outcome in that time. Until now the newer core learned of it at its next start,
  and until then it could let the token of a running version lapse.

- **`clearance web` embeds clearance-ui 0.5.0** (before: 0.4.0). The Clearances page no longer counts an approval that the core
  set aside, so it names who is still missing, and a change's detail marks such an approval as not counting, with the
  reason. The core counted correctly before; only the page was wrong. No API, chart value or flag changes.

## [0.78.0] - 2026-12-25

0.77.0 has images and charts, but no GitHub release and none of the files attached to one. Go from 0.76.1 straight to 0.78.0,
and read the breaking entries of both versions, here and [under 0.77.0](CHANGELOG.md#0770---2026-12-25): what 0.77.0 changed is
in 0.78.0 too.

### Breaking

- **An install with rules of its own must check them before it upgrades: a rule near its cost limit can now be refused.**
  The CEL library is `cel.dev/cel-go` v0.33.5 (before, `github.com/google/cel-go` v0.31.0), and it estimates the worst-case
  cost of some expressions higher. The limits are unchanged. With a policy bundle that is refused, the core does not start,
  and the chart stops the old core before it starts the new one. An observer whose rule set is refused does not start
  either. A kind pack has no estimate at load, and its rules are cut off at the same limit as before: a rule that is
  cut off raises the change to tier 3, held for a person, and never lets it through. No rule that ships
  with Clearance is near its limit, and none decides differently.
  [How to check your rules](docs/upgrade/notes-by-release.md#check-your-own-rules-cel)

- **If your values file for any of the five charts holds a name the chart does not have, or a value of the wrong type,
  you must correct it before you upgrade: the chart now refuses it.** Until now a misspelt name, such as
  `core.replicaz`, was ignored in silence, so a setting you meant to turn on could be off. Each chart's
  `values.schema.json` now names every setting with its type, and Helm names the one it refuses. Maps whose keys are
  yours (labels, annotations, node selectors, resources, Kubernetes objects such as `extraEnv`) stay open, and so does
  `global`. The clearance chart's reserved settings `signing.kms` and `gate.requireVerifiedApplyPath` are removed,
  and are refused even when empty, so `helm upgrade --reuse-values` is refused too: use `--reset-then-reuse-values`,
  or pass your values file. [How to check before you upgrade](docs/upgrade/notes-by-release.md#chart-refuses-unknown)

- **An install that sets both an owner fallback and an outside group must check that the fallback group has people in it.** The
  fallback (`vocabulary.gateOwnerFallback`, `CLEARANCE_GATE_OWNER_FALLBACK`) now owns every change nobody names an owner for.
  Before, the first outside group replaced it whenever there was one. If nobody is in the fallback group, such a change cannot
  get its owner clear and stays held. With no fallback set, the first outside group owns the change, as before.
  [What to check](docs/upgrade/notes-by-release.md#owner-fallback-wins)

### Added

- A core with the evidence ledger on now asks its witnesses before its first write whether they cosigned records its
  database lacks. A database restored from an old copy then starts in chain-suspect: it writes no record, signs nothing,
  and the marker names the witness. A witness that does not answer holds nothing up: the core keeps asking, and a later
  finding acts the same way. With no witnessed checkpoint in the database nobody can be asked: a restored
  backup that has none starts and writes, also with the setting below, and the core logs a warning. `/readyz` reports
  the result in `ledger.comparison`, and in chain-suspect the record and the reason instead
  ([docs/core/ledger.md](docs/core/ledger.md#the-witnesses-are-asked-at-every-start)). If
  `/readyz` says `witness-rejected` or `stalled` before you upgrade, read
  [the upgrade note](docs/upgrade/notes-by-release.md#witnesses-at-start) first.
- A sync sender stops when a witness finds that records are missing: it sends no more of that chain (`stopped_code`
  `chain-suspect`).
- Chart value `ledger.requireWitnessAtStart` (`CLEARANCE_LEDGER_REQUIRE_WITNESS_AT_START`, default `false`): after a
  start the core refuses every write until each witness has answered.

- `clearance conformance` loads signed kind packs (beta), so a gate of a pack kind can be tested from a shell. The
  gate and deployment roles read the core's own `CLEARANCE_KIND_PACKS`, `CLEARANCE_KIND_SIGNERS`,
  `CLEARANCE_KIND_TRUSTED_ROOT` and, for `source:` entries, `CLEARANCE_BUNDLE_SOURCES` and
  `CLEARANCE_BUNDLE_SOURCE_WAIT`. No new flag or variable, and the signature check is the core's
  ([provider-protocol/conformance.md](docs/provider-protocol/conformance.md#gate-sdk-4)).

- Golden vectors for the `tree/1` and `plan/1` root functions (beta), in `schemas/vectors/tree-v1.json` and
  `plan-v1.json`. The conformance suite runs them through a gate that declares `rootFns` and serves
  `POST /conformance/v1/root` (assertion `gate.root-vectors`, L1); `gatetest.Options.Roots` does the same from
  `go test`. A gate that declares neither passes as before, unchecked
  ([provider-protocol/conformance.md](docs/provider-protocol/conformance.md#gate-sdk-4)).

- Docs: [Which settings matter, and when](docs/install/settings.md) puts the chart's settings in four levels: six settings to
  install, a few before production, one row for each optional feature, and four lists with every setting. The lists are
  generated from the chart's `values.yaml`; CI fails when a setting has no level or no text, or when a listed default is not
  the chart's. A second values file to copy, `docs/examples/argocd/values/clearance-production-values.yaml`, holds what to add
  before production. The comments in the chart's `values.yaml` now carry each key's level; no value changed.

- A second prompt for AI assistants, [the production prompt](https://docs.clearancehq.dev/ai/production-prompt/): the assistant
  asks eight questions, writes the Argo CD folder and a runbook on a branch, and checks them without a cluster. People and
  Argo CD change the cluster. The `clearance-operator` skill follows it for a production install. CI installs a folder that
  was made with it.

- Docs: [Follow along](docs/start/follow-along.md) is one path in ten steps on a practice cluster, from nothing to a protected app
  and a first evidence packet, linked from the top of the home page. It says where practice ends and where to go for production.
  Each step has the same four parts: what you do, what you should see, what to do if you do not, and one link to read more.
  The files to copy are in `docs/examples/follow-along/`, with a practice database and a practice sign-in service. The
  five-minute pages now open with a step in the same form, and explain after it. The docs check fails when a step lacks one of its
  parts, and a workflow of its own (`follow-along.yaml`: weekly, by hand, and when the page or its files change) runs the page's own
  commands on a kind cluster and compares what they print with the page. No release waits for it.

- **The size of a cluster's grant feed is visible** (Beta): `clearance_grant_feed_entries{cluster}` and
  `clearance_grant_feed_max_entries` on the core's metrics, and with `core.alerts.enabled` the warning
  `ClearanceGrantFeedNearLimit` above 80 percent of the limit. Over it the core stops signing the feed.

- Every image carries the licence texts of what is in it, in `/licenses`: Clearance's own licence and notice, and those of
  the Go modules linked into its programs, Helm's and kustomize's in `clearance-cmp` included. The label
  `org.opencontainers.image.licenses` now says `Apache-2.0`. The `clearance` image also has the texts of the JavaScript
  libraries in its web UI ([verify-images.md](docs/verify-images.md#licence-texts-in-the-images)).

- The core says when it cannot compare an approver's name with the people behind a change, so that the rule against
  clearing your own change does not apply: people who sign in with an email address, and a CI that names the proposer by a
  login. A warning in the log at start and at each such clear, a warning per person in `clearance doctor directory`, and the
  counter `clearance_gate_clears_total{names}`. Who may clear does not change; approver aliases or a login as the sign-in
  name fix the cause ([people.md](docs/gate/people.md)).

- **Experimental:** the evidence packet says what a gate's readback checked, value by value: checked, different, present
  only, or not checked and why ([docs/packet.md](docs/packet.md#what-the-readback-checked)). `clearance gate report` and
  `clearance gate run` record it as `deploy.readback`, a new kind of `POST /v1/records` (evidence schema revision 17), with the
  names of the fields and whether each matched, never a value or a digest. `Runner.Readback` in `sdk/gate` does the same for
  a gate of your own. Upgrade the core before the gates, and before you add `deploy.readback` to a provider's `kinds`: an older core
  refuses the record, which the gate reports as a warning, and does not start with a kind it does not know.

- `clearance restore verify --checkpoint <file>` (beta) checks a restored database against a newer checkpoint of its
  log than the one it holds, for example `ledger/checkpoint.txt` of an evidence packet. A backup taken after the last
  records and before their checkpoint was stored can now pass. `--log-keys <file>` gives the log's public keys when
  the database holds none (key source `file`). A file that cannot be used is refused (`REFUSED`, exit 2) and nothing
  is recorded; a chain that does not hold what a good file covers is a finding, recorded as a chain-suspect marker.
  Without the options only two failure messages change: they now name `--checkpoint`
  ([binary-api.md](docs/core/binary-api.md#check-a-restore-against-a-newer-checkpoint)).

### Changed

- Docs: the person CLI, clearance-api, evidence record, provider protocol and sync protocol pages are folders of
  shorter pages, and the foreign profile, the grant-expiry webhook and OpenShift's break-glass, support, sizing and
  uninstall sections have pages of their own. On the docs site, old links still lead to the right section; on GitHub, a
  link to a section that moved opens the page it used to be on.

- The Go modules of the AWS SDK (`aws-sdk-go-v2` 1.51.1) and `github.com/coder/websocket` (1.8.17) are updated. With
  `database.auth=iam`, the pod's AWS credentials are now refreshed earlier. When the source of the credentials cannot be
  reached, credentials that are still valid go on being used. When they have expired, new database connections fail with
  `the AWS credentials expired at <time> and could not be refreshed`, and the log has the reason as a warning. The next
  try then comes after at least 60 seconds: up to 90 seconds when the credentials have expired, up to 10 minutes when
  they are valid for longer. When AWS STS refuses the role itself, for example with `AccessDenied`, new database
  connections fail with that error at the first refresh, also while the old credentials are still valid.

- The `clearance` image may now be up to 50 MB unpacked; the limit, and the README's promise, was 40 MB. The checks on a pull
  request now measure the unpacked size too, so an image over the limit fails there and not in the release run.

- `clearance verify` and `clearance-verify` no longer hold a packet's records and proofs in memory. They read them one at a
  time. Measured, a record of about 1 KB now takes about 0.2 KB of memory instead of about 6 KB, and a packet of 100,000 such
  records takes 22 MiB. What is checked, the report and the exit codes are unchanged. A file over 1 GiB is still refused, and
  `clearance packet` now prints a warning on stderr when it writes one
  ([docs/verify.md](docs/verify.md#memory-and-file-size)).

### Fixed

- `clearance changes show`, `clearance inbox` and the confirmation of `clearance changes clear` no longer count an approval
  that the core set aside, so they name who is still missing. `changes show` marks such an approval as not counting, with
  the reason. The core counted correctly before; only the text was wrong (#697).

- Docs: [the settings to make before production](docs/install/settings.md#level-2-before-production) say that the name a person signs in with
  must be the name that CI sends for the author of a change. With two different names, such as an email address and a Git login, the author
  of a change could approve it, and only `docs/gate/people.md` said so. The production values file has the setting too. Also new there:
  how to narrow the pods' way to the Kubernetes API server.

- A page of `GET /v1/evidence` for a person who sees little no longer reads the whole chain. The store now starts from
  the person's own tasks, agents and apps, so the time follows what the person sees and not the length of the chain. On
  a test chain of 40,000 records, a page for a person with 5 tasks reads about 2,100 records instead of 80,000. Who may
  see what, the order and the page cursors are unchanged. After the upgrade the core builds four new indexes on the
  evidence table in the background. Until they are ready, these pages are as slow as before. The indexes add about 8% to
  the size of the table in our measurement ([docs/core/store.md](docs/core/store.md#coverage-reads-and-the-background-indexes)).

- `clearance-extauthz` keeps serving for 5 seconds after it is told to stop. Before, it closed its listener at once, while the
  Service could still route a gateway to it, so a restart or an upgrade could deny a few calls (3 of 1,873 in a test with three
  rolling restarts). None was let through (#675).
  Once all adapter pods are gone, the gateway still denies every call, as before, but for about 11 seconds a caller can wait for
  the gateway's whole request timeout, where the denial came at once before (#694).

- `clearance gate release` compares the target too: the app, environment, cluster and repository of the cleared change
  must be the ones described now, with or without a clearance token. On a difference it exits 1 and names both targets.
  `clearance gate run` does the same before the apply ([docs/cli-gate.md](docs/cli-gate.md#the-commands)).
  So `release` now stops when one change id is used for a second environment, cluster, app or repository, when the repository
  was renamed after `hold`, and when a `terraform-plan` kind in `gate.yaml` was already held for another target with the same
  plan: hold once for each target.
  When the core answers no token, the line on stderr now says that it issued no live clearance token, and no longer names
  a missing signing key as the reason.

- Gate SDK (`sdk/gate`): `Run` now sends the report of an outage before it returns, when the core is back by then. Before,
  the client's circuit breaker was usually still open at that point, so `Run` returned at once and the `deploy.degraded`
  report waited in `OutboxDir`; a CI job that does not keep that directory lost it. A gate that ends in an outage can now
  return up to 7 seconds later. `OutboxDir` must still outlive the job, because a longer outage leaves the report there
  (#674).

- An Argo CD sync that prunes no longer deletes the volume claims of the witness's state, the ledger and the Kubernetes
  observer's queue, for example when `ledger.enabled` goes back to `false`. They had only Helm's `keep`, which Argo CD
  respects when it deletes an Application but not when it prunes (#682).

- The `clearance` chart no longer lets its CloudNativePG database (`cnpg.enabled`) be deleted with the release. `helm
  uninstall`, `cnpg.enabled` set back to `false`, an Argo CD prune and the deletion of the Argo CD Application now leave
  the `Cluster`, its volumes and its data; delete it by name when you mean to
  ([chart.md](docs/install/chart.md#removing-the-release-keeps-the-database)). An existing install
  must first upgrade with `cnpg.enabled` unchanged: if the same upgrade turns it off, the database is still deleted
  ([notes](docs/upgrade/notes-by-release.md#0780-the-charts-database-outlives-the-release)) (#682).

- Observers: a write is now assessed when the condition (`when`) of a `scope.governed` entry in your own rule set cannot be
  evaluated for it, because the condition reads a key the event does not have or reaches the cost limit. Before, the entry
  was skipped, and the write was counted out of scope if no other entry covered it. The observer logs the error, at most
  once an hour for each entry. An install with such a condition can get more assessments than before. To leave those writes
  out, ask for the key first: `has(event.labels.team) && event.labels.team == "shop"`. The rule sets in the charts have no
  such condition.

- `clearance gate report` and `clearance gate run` (readback, experimental): a field the cleared description holds as
  `present` is compared by presence only, also when `gate.yaml` does not list it under `sensitive`. Before, a
  `digest-mismatch` exception about such a field could be computed over the digest of its value. Keep listing every secret
  field under `sensitive`: the files the gate keeps under `--dir` still rest on that list.

- `clearance gate report`, `clearance gate run` and `clearance gate drift` (readback, experimental): an `untraced-apply` or a
  `drift` exception no longer carries a digest of a field that no cleared change declares with one. Such a field can be a
  secret that `gate.yaml` does not list under `sensitive`. The value is still compared on the runner, and a changed one is
  still reported with its address: the exception says `its value differs`. The digests in the files under `--dir` stay (#735).

- `POST /v1/records` says why it refuses a record while the core is in chain-suspect, as the gate's routes do. The
  status stays 503. Before, the answer was only "the record could not be recorded".

- **A running version keeps its grant past 7 days** (#691): the 7 days limit how long a cleared change may wait to be
  deployed, but the core also ended the token of a version that was already running. In `Deny` its namespace then refused
  every matched write until the next release. Now the version an application runs keeps its token until another one is
  applied, also after a failed sync. Running versions that had lost their token get it back after the upgrade.

- **A running version's grant ends when another tree is applied without a change** (#751): an apply that names no cleared
  change was recorded, but the version that ran before kept its token for as long as nothing else was applied. Now it has its
  7 days again, as after any other release. Two rare cases are closed as well: a version first applied after its 7 days no
  longer keeps a token when a new head follows at once (#752), and the fill after the upgrade no longer writes its answer
  onto a newer run (#753).

### Security

- **`clearance web` embeds clearance-ui 0.4.0** (before: 0.3.0). It is built with `react-router-dom` 7.18.7, which has the
  fix for GHSA-x8j4-g9rr-8j87. When the core asks for a fresh sign-in before an action, the page now says why and
  goes to the sign-in only when you press Continue. No API, chart value or flag changes.

## [0.77.0] - 2026-12-25

### Breaking

- **An install whose own outage policy sets tier 2 or 3 to `allow-and-record` for the Argo CD plugin must expect those tiers to
  hold while the core is unreachable** ([the upgrade notes](docs/upgrade/notes-by-release.md)). The plugin then serves a
  remembered tree only at tiers 0 and 1, whatever the policy says for a higher tier, and nothing the core last confirmed more
  than 24 hours ago. It also refuses an answer of the core about another app, environment, cluster, repository or tree than it
  asked about (`CMP-REFUSED-ANSWER`).

- **A script that passes an empty filter to mean "everything" must leave the filter out** ([the upgrade notes](docs/upgrade/notes-by-release.md)).
  The person commands refuse a filter that is given with no value, such as `--app "$APP"` when `APP` is not set: exit 2,
  before any call. It was left out of the query and matched everything, for `exceptions resolve --all-matching` too. This
  is for `changes list`, `exceptions list`, `exceptions resolve`, `evidence`, `coverage`, `watch` and `breakglass list`
  ([docs/cli.md](docs/cli.md)).

- **An install that sets `core.correlation.businessKey` must add a Secret before it upgrades.** Without it the chart does not
  render and the core does not start ([the upgrade notes](docs/upgrade/notes-by-release.md)).
  `business_ref` is now a keyed hash (evidence revision 15): the value is recorded
  as its HMAC-SHA-256 under a key you provide (`CLEARANCE_CORRELATION_HMAC_KEY_FILE`, chart
  `core.correlation.hmacKey.existingSecret` and `.key`), with `business_ref_key` naming the key.
  `GET /v1/evidence?business=<value>` and `clearance evidence --business <value>` find records by the raw value under the
  current key. `clearance-api.json` is revision 1.2.0.

- **A job that runs `clearance packet` needs a writable `$TMPDIR`** ([the upgrade notes](docs/upgrade/notes-by-release.md)).
  The command no longer holds the chain in memory. It reads the source once and puts the records from the window's
  start on in a temporary file, so the job needs disk in `$TMPDIR` for about their size (in a pod, an `emptyDir`). The
  packet is written in a hidden directory beside `--out` and renamed when it is whole: a job that fails or is told to end
  leaves nothing, and a hangup (`SIGHUP`) now ends it that way too, unless it is ignored (`nohup`). The packet's bytes,
  the flags and what is refused are unchanged; the wording of a chain error from `--file` differs
  ([docs/packet.md](docs/packet.md#memory-and-disk)).

### Added

- Behaviour report (beta): each agent now has a recommendation, widen, hold or narrow, with the rule that produced it
  and the figures it read, and the report has a digest a definition review can cite. It changes nothing: a wider limit
  still goes through `POST /v1/definitions/review`. The thresholds are fixed
  (50 verified decisions to widen, more than 2 pressed refusals to narrow). clearance-api contract 1.3.0.

- The Argo CD plugin, its wait Job and the agent can be given the core's public signing key (Beta, off by default;
  [docs/gate/trust-model.md](docs/gate/trust-model.md)): `CLEARANCE_TRUSTED_KEY_FILE` or
  `CLEARANCE_TRUSTED_KEY_THUMBPRINTS` on the plugin, `trustedKeys` in the agent chart. With a key, the plugin writes and
  remembers manifests only for a change whose clearance token that key signed for the rendered tree, app, environment, cluster and
  repository, the wait Job ends only on such a token, and the agent writes grants only from a feed the key signed. A registration's
  answer now carries the token of a cleared change (`token`, as `GET /v1/clearances/{id}` serves it; `RegisterChangeWithToken` in the Go
  client). A cleared change that is past its 7 days has no token, and the answer then has a signed statement that its tree may
  still be rendered (`render`), which only the plugin takes. `CLEARANCE_REQUIRE_TOKEN` and `CLEARANCE_TOKEN_ISSUER` are new on the plugin, and `clearance-cmp doctor` checks the
  key. The agent can serve metrics of its own (`metricsListen` in its chart, off by default): how many keys it
  trusts, and how many feeds it refused because no trusted key signed them. Upgrade order: [docs/upgrade.md](docs/upgrade.md).

- `argocd.additionalApplicationControllers` in the Argo CD agent chart: the cluster's other Argo CD application controllers, each
  `{serviceAccount: <namespace>/<name>, requireGrant: false}`. The admission policies matched one controller, so a second
  instance could delete a protected Namespace or take its label off. Every listed controller is now held to
  `clearance-argocd-limits`; one with `requireGrant: true` also to `clearance-protected-writes` and the grant-expiry webhook.
  Default empty: the render is unchanged. The webhook's `--argocd-user` (`CLEARANCE_ARGOCD_USER`) takes a comma-separated list,
  and an empty element is a start error. `grantExpiry.argocdUser` stays one username: the render refuses a comma, quote,
  backslash or line break in it. With `grantExpiry.enabled`, a `requireGrant: true` entry and an `image.tag` that is a version
  before 0.77.0 are refused together: that webhook would match no controller.

- Docs site: a switch in the page header with three positions, as the computer, light and dark. The choice is kept in
  the browser, and the diagrams and the "you are here" map follow it.

- An agent quickstart ([docs/quickstart-agent.md](docs/quickstart-agent.md), `hack/quickstart-agent.sh`): on kind,
  agentgateway in front of a sample MCP server, one tool call allowed and one refused, both records read back with
  `clearance evidence` and verified offline with `clearance verify`. The gateway conformance job runs the same script.

- `clearance-extauthz` bounds the calls one pod holds at once, over all connections: chart value
  `extauthz.maxCallsInFlight` (`CLEARANCE_EXTAUTHZ_MAX_CALLS`), default 16. A call over the bound is refused with gRPC
  `RESOURCE_EXHAUSTED`, which the gateway takes as a deny, and logged; nothing is recorded. Before this, only each
  connection was bounded (16 streams), so a pod could hold more than 16 calls at once: if the log shows refusals under
  ordinary load, raise the value and the memory limit together.
- `clearance-extauthz` now takes at most 128 connections a pod, and closes a connection after 256 calls refused on it
  with no short `grpc-timeout`. It closes a connection that has not finished its handshake after 10 seconds (was 120),
  and one with no call in flight for 5 minutes (was never). gRPC metadata is limited to 16 KiB (was 16 MiB).
- `clearance-extauthz` denies a tool or model call whose body is not valid UTF-8, with the reason `body-not-utf8`
  (possible only with a gateway that sends `raw_body`).

- **The OpenTelemetry exporter, `clearance-otel` (beta, new public surface).** An optional image, built from its own Go
  module (`otelexport/`) so the core takes no OpenTelemetry SDK or OTLP dependency, that reads clearance-api's record
  stream and sends a span for each runtime decision over OTLP/HTTP, with attributes built from an allowlist (the
  `clearance.*` names and the GenAI conventions' operation, tool and agent names; never `reason`, `intent`,
  `business_ref`, `principal` or arguments). The chart deploys it with `otelExport.enabled` (default `false`), which
  adds its service account to `CLEARANCE_API_RECORD_READERS`: **it can read every evidence record**, which names people and
  what they did, and no clearance token, change or anything else. Names over 256 bytes are cut, and
  a record the receiver refuses with 400 or 413, while it accepts others, is skipped, logged by its seq and counted.
  [docs/core/otel.md](docs/core/otel.md).

- `clearance packet --stream <id>` makes an evidence packet from a mirrored stream, after verifying it, up to the head
  read at the start. The packet names the stream and the sender's log in `header.chain.stream`. Unknown, anchored,
  diverged and failing streams are refused. ([docs/packet.md](docs/packet.md#a-packet-of-a-mirrored-stream))
  `clearance verify` of such a packet exits 2 when a carried record comes after the sender's last checkpoint.

- Beta: the `record-reader` role for service accounts (`CLEARANCE_API_RECORD_READERS`, chart `api.recordReaders`,
  default empty) reads every evidence record by `GET /v1/stream?types=records` and nothing else, so a program that
  follows the chain needs no auditor credential. A record stream that an auditor or a record reader opens with no
  `Last-Event-ID` or `after` now begins with a line `id: <seq>`, with no event or data: the head it starts from.
  clearance-api contract 1.6.0.

- The AWS collector can assume a **reader role** in the account it observes (beta, off by default), so that account trusts a
  role with an external id and needs no identity provider for the cluster. Chart `aws.reader.roleARN` and `.externalId`, and
  `aws.trailReader.*` for the logging account in place of `aws.trailRoleARN`; `aws.roleARN` is then the collector's own identity.
  A role that cannot be assumed is never replaced by the own identity: the new health check `role-assumed` fails and the
  account is blind on the next health record. Commercial AWS Regions only: a reader role in GovCloud (US) or China is refused.
  `ruleRegions` checks the EventBridge rules and the Config recorder in several
  regions. **If you pin `image.tag`:** the image must be this release or newer before you set `aws.reader`; an older image ignores
  it and reads with its own identity. See [Onboarding an account](docs/observe-aws.md#onboarding-an-account).

- The apply path a gate declares (SDK-10, experimental, off by default; [cli-gate.md](docs/cli-gate.md#the-apply-path)).
  `clearance gate hold` sends `gate.yaml`'s `applyPath` (`github-environment`, `role-trust`, `admission`, `none`) as
  the registration's new optional `applyPath` (Go client `ChangeRequest.ApplyPath`, `sdk/gate`
  `Provenance.ApplyPath`). Before it writes, the core checks `github-environment` from the caller's verified GitHub
  Actions token and its own GitHub App's read of that environment's deployment protection rules. Every record of the
  change carries `apply_path` `{declared, status, environment, detail}`, claimed (evidence revision 16; the status is
  `claimed`, `failed` or `none`: a path the core saw hold is recorded `claimed` for now, a later version records
  `verified`), and so do the change's view (`apply_path`) and the packet's change rows (the PDF prints "no apply path" for `none`).
  The GitHub reads share one 5-second deadline; past it the path is recorded `claimed`.
  `CLEARANCE_REQUIRE_VERIFIED_APPLY_PATH` (chart: `gate.requireVerifiedApplyPath`) is reserved: nothing is recorded
  verified yet, so the chart does not render and the core does not start with a value. The contracts move to
  clearance-core.json 1.4.0 and clearance-api.json 1.5.0 (additive).
  `clearance doctor gate --config gate.yaml` checks the path from the operator's side, including an AWS apply role's trust policy through `iam:GetRole`: `verified` only when nobody but that
  environment can assume the role, and `claimed`, naming each, when the trust also names other principals. That read adds the module `github.com/aws/aws-sdk-go-v2/service/iam` (D-11).

- Readback and drift for CLI kinds (SDK-11, experimental;
  [cli-gate.md](docs/cli-gate.md#readback-and-drift-sdk-11-experimental)). A pack declares per item type the fields whose
  after-values matter (`itemTypes[].values`, a sensitive one compared by presence only); a description's item carries
  `valueDigests`, bound by its `merkle/1` digest only when non-empty (every existing vector unchanged; a new one). The
  CLI gate maps them with `describe.map.values`, and a `gate.yaml` `readback` block (`command` or `input`, `items`,
  `map`, `inventory: hold | dryRun`) makes `report` read the target back after an applied outcome, fold the pre-apply
  inventory and every change recorded applied on the target in chain order, and record `digest-mismatch` (this
  change's own items) or `untraced-apply` (a difference no cleared change explains), exiting 1. `clearance gate drift`
  records every difference from a local baseline and the changes applied since as one `drift` exception, naming the
  change that set the expectation. The core's `GET /v1/clearances?target=<scope>/<environment>&applied=true
  &since=&until=[&kind=]` (D-12) lists a target's applied changes in outcome order, for a principal its provider's
  `protection` entries name for the scope; the Go client gains `AppliedChanges`, and `sdk/gate` gains
  `Runner.AppliedChanges` and `Report.Addresses` (sent by `DigestMismatch` and `UntracedApply`). The Flyway example
  declares its value fields and reads back. `gate.yaml` `sensitive` lists secret fields' pointers: the gate sends `present`
  or nothing for them, and refuses a value before any request.

- Beta: rule tables in `clearance.kind/v1`. A kind's `rows` are rules written as a table (`when` with `type`, `op`,
  `fieldsUnder`, `attr` and `fact`; a `tier`, or a `raise` with a `floor`), compiled at load to the same CEL rules, so
  they run in the one evaluator. `clearance kinds fmt <pack>` prints a pack's rules back as rows where it can, and
  `clearance kinds explain <pack> --table` prints a kind's item type, op, tier and why (`terraform-plan` prints the
  Terraform baseline as rows). `rows` in `schemas/kind.schema.json` is additive.
- Experimental: mapping presets (`operations`, `diff`) for common dry-run output shapes; `describe.map` in a
  `clearance.gate/v1` config may be a preset (`{preset: operations, ...}`) instead of CEL members (additive in
  `schemas/gate.schema.json`). `clearance gate init --tool <name> --sample <file>` writes a `gate.yaml`, a kind pack
  with a starter table (every item type at tier 2) and one fixture per sample, which pass `kinds lint`, `gate test`
  and `gate hold --dry-run` as written.

- Beta: the conformance suite's gate role takes a kind loaded from a signed pack (SDK-17). With the run's packs in
  `conformance.Options.KindPacks`, `Kind` may name a kind in them: the harness loads the packs as the core does, the
  gate declares the `described` flow, it is asked for changes of tiers 1 to 3 (and 0 when the kind has an item rule of
  tier 0), `gate.kind-fixtures` runs the loaded pack's own fixture tests, and `gate.describe-deterministic` checks
  that each `merkle/1` root recomputes. Both CLI gate examples (`examples/gates/flyway`, `examples/gates/helm`) reach
  L1 for their pack kinds through the real `clearance gate hold`, `release` and `report`. `clearance conformance` has
  no flag for kind packs yet, so a pack kind's run is from Go.

- The generic CLI gate can pin the core's token signing key and require a verified clearance token (Beta, off by
  default; [docs/gate/trust-model.md](docs/gate/trust-model.md)). `clearance gate hold`, `release` and `run` take
  `--trusted-key-file`, `--trusted-key-thumbprint` and `--require-token`, or the same environment variables as
  `clearance hold`; the experimental `gate` action takes `trusted-key-file`, `trusted-key-thumbprint` and
  `require-token`. With a pin, a change exits 1 when its token is missing or signed by any other key, even one the core
  serves; `--require-token` alone refuses a change whose token is missing or does not verify; `run` then never starts
  the apply. A `--require-token=false` given beside a pin has no effect, and the command says so. With either option
  `hold --no-wait` checks a cleared change's token too. With neither, the commands behave as before and print one line
  on stderr saying the token is not pinned or required.

- Gates can pin the core's token signing key and require a verified clearance token (Beta, off by default;
  [docs/gate/trust-model.md](docs/gate/trust-model.md)). `clearance hold`, `clearance release` and `clearance register`
  take `--trusted-key-file` (a PEM public key or JWKS file), `--trusted-key-thumbprint` (RFC 7638, repeatable) and
  `--require-token`, or `CLEARANCE_TRUSTED_KEY_FILE`, `CLEARANCE_TRUSTED_KEY_THUMBPRINTS` (comma separated) and
  `CLEARANCE_REQUIRE_TOKEN`; the `terraform` and `register` actions take `trusted-key-file`, `trusted-key-thumbprint`
  and `require-token`. With a pin, a token verifies only against a pinned key (a key the core serves counts only when
  its recomputed thumbprint is pinned) and a change without a token is refused, so a substituted core cannot clear a
  change the real core never cleared; `--require-token` alone refuses a change whose token is missing or does not verify
  (exit 1). A `--require-token=false` given beside a pin has no effect, and the command says so. `release` now verifies
  the token against the plan file's digest when either option is set. With neither, the gates behave as before and print
  one line on stderr saying the token is not pinned or required. `sdk/gate` (Beta API change): `Config.TrustedKeys`,
  `TrustedThumbprints` and `RequireToken`, `LoadTrustedKeys`, `Runner.Pinned`, `Runner.RequireToken`, `ErrUnpinnedKey`
  and `ErrNoToken`; `VerifyFeed` follows the pin too, and `VerifyToken` checks tokens of kinds loaded from a pack (bound
  to their root as `tree_root`) instead of refusing them. With a pin or `RequireToken`, `Run` holds every tier while the
  core is unreachable, tiers 0 and 1 included, unless the gate already holds a valid signed token for that exact change,
  and `New` refuses a `Config.Outage` of `allow-and-record`: the tier is the core's unsigned word.

- Python client: `CoreClient.verify_token(change_id, token, expect=...)` verifies a clearance token (DSSE signature, ES256
  P-256; issuer, expiry, change id, the served nonce, and the subject's root, as `sdk/gate` does), with the options
  `trusted_key_file`, `trusted_thumbprints` and `require_token`. When a pin is configured, keys from `keys()` are used only
  when their recomputed RFC 7638 thumbprint is pinned. It needs `cryptography`, the optional extra `clearance-core-client[verify]`; the base
  install stays dependency-free, and a client with no pin and no `require_token` behaves as before (beta, off by
  default). Shared vectors for Go and Python: `schemas/vectors/token-v1.json`.

- Search and coverage over a mirrored stream (beta): `GET /v1/sync/streams/{id}/evidence` and
  `GET /v1/sync/streams/{id}/coverage` on clearance-api, for the stream's principals, readers and admins
  ([docs/sync/search.md](docs/sync/search.md)). Migration 9 adds two derived tables. With streams held,
  the core indexes them in the background after the first start, and both routes answer `503` until a stream is done. An
  install that manages its own database grants must add `clearance_sync_index` and `clearance_sync_index_state`
  ([docs/upgrade.md](docs/upgrade.md)).

- A mirrored stream's registration takes an optional `readers` list (beta): callers that may read that stream and never write
  it. An update without the field clears the list. The `sync.stream.register` record names it, and migration 7 adds one
  nullable column. Upgrade a receiver before sending it the field ([docs/sync.md](docs/sync.md#registering-a-stream)).
  After a rollback and a return, send each registration again if a reader was meant to be removed
  ([docs/upgrade.md](docs/upgrade.md)).

- `pkg/syncverify` has `RecordBytes`: a record's canonical JSON with its `hash`, the line a packet's
  `evidence/records.jsonl` has for it. A record whose hash does not match is an error
  ([docs/consumers.md](docs/consumers.md)).

### Changed

- The core now writes a `deploy.config` record on the first registration it sees from any principal that registers a change (not only the Argo CD plugin's), in either
  enforcement mode: `enforcement` set, no `previous_enforcement`, result "enforcement is enforce (first registration from
  this principal)". Before, a principal that only ever ran in `enforce` never had its mode on the chain, and the first
  switch record named a previous mode no record showed. A switch still writes one record with both fields; the same mode
  twice writes nothing. A stored config record with no `enforcement` string counts as no record, so the next registration
  writes a first record. No new field. Upgrade note: an existing install gets one `deploy.config` for each registering principal
  with no stored mode, at its first registration after the upgrade, with no previous mode.

- Docs: Argo CD is now the main way to install and upgrade Clearance, and Helm the second. A new page,
  [Installing with Argo CD](docs/install/argocd.md), and an example folder to copy, `docs/examples/argocd/`: one Application
  that takes the published chart by version, your values in your own Git repository, and no secret in Git. CI installs and
  upgrades the folder with a real Argo CD and compares the result with `helm install`. The docs check refuses a fixed
  Clearance version in an Application too.

- Docs: the Argo CD plugin guide, the install guide, the upgrade guide and the Kubernetes audit collector's page are
  each split into pages, with the text moved and not reworded. The old addresses stay, and a link into an old section
  moves to the new page. New upgrade notes go in `docs/upgrade/notes-by-release.md`. No page under `docs/` may now be
  over 6,000 words; nine pages have their own limits for now.

- A packet of a chain that accepted mirrored streams now lists them in `header.mirrored_streams_not_read`, says in the
  coverage statement and the PDF that their records are not in it, and `clearance packet` prints the same on stderr.
  A receiver's packet of the same window therefore has a new id. Packets of other chains are unchanged.

- The Terraform tier table runs on the kind engine (SDK-6): it is the rules and fixtures of the embedded kind
  `terraform-plan` (`builtin: true` dropped), and a `GatePolicy` that sets its own tier-3 types, tag-only fields or
  tier-2 types replaces the matching rules. No behaviour change: every recorded Terraform plan gives the same tiers and
  reasons, and `clearance hold`, `release`, `report` and `terraform/action.yml` are unchanged. `clearance kinds lint`
  and the conformance check `gate.kind-fixtures` now run the kind's 14 fixtures. One new refusal: a
  `workspaces.tiers` glob in `clearance.yaml` over 256 characters is `DG-POLICY`, and the file's schema refuses
  it too. Argo CD's `manifest-tree` stays in Go
  ([The terraform-plan subject](docs/gate/subjects.md#the-terraform-plan-subject-g-tf-1)).

### Fixed

- A scoped evidence read of a few records (a page, one record, one task or session) by a person or a session reader
  looks up the first `session.open` of those records' tasks only, instead of first listing the first open of every
  task on the chain. It no longer grows slower with every session ever opened. Counts over more than one task or
  session, and the Map, work as before.

- The `session-reader` role keys task ownership on the pair (verified caller, `task_id`). Before, whichever caller opened
  a `task_id` first owned it, so one gateway could take another's task by guessing its id. Now two callers that use the
  same id have two separate tasks, and a session reader sees only the records that name it as their caller. Choose task
  and session ids at random, at least 128 bits (for example 32 hex characters). The core builds one more index,
  `clearance_evidence_session_open_caller`, in the background after the upgrade.

- **A held model change names only a model that ran (CF-45).** The reason of an Argo CD plugin's held model change
  (CF-43) said `model changed from` the newest registered model of the object, even one whose change was held and then
  denied, expired or superseded, so it never ran. It now reads the newest registration whose change was ever cleared (a
  change cleared and later superseded counts) or that was recorded in record-only mode. The store keeps whether a change
  was ever cleared (`clearance_changes.ever_cleared`, migration 8, `change-ever-cleared`, an expand migration); the
  changes already there are backfilled in the background after the core starts. No evidence or API change.

- All five charts render as a dependency of a chart that keeps its own values under `global`. Helm passes a parent's whole
  `global` to every dependency, and the charts refused each key there that was not `imageRegistry` or `imagePullSecrets`.
  Other keys are now ignored; those two are checked as before.

- Docs site: the install and upgrade commands name the latest release, also when that is a patch release. The site is
  published again when a new release becomes the latest.

- The docs site has a search box again. The theme drew none, and a second search script failed on every page.

- Docs: the `helm install`, `helm upgrade` and `clearance upgrade check` commands name the release the docs were built
  for. Three pages still named 0.75.0 after 0.76.0 was out. The docs check now refuses a fixed version there.

- A mirrored stream's `principals` and `readers` globs may be 256 characters long, as the schema says. The core counted
  bytes.
- The clearance chart quotes the name in `core.correlation.hmacKey.existingSecret`, so a name that YAML reads as another
  type, such as `null`, works.
- `POST /v1/records` answers an identifier too long for an index with a `400`, not a `503`, also when the database's messages
  are not in English.

- A change under a kind pack (beta) is no longer recorded with the operational class `none` when it has items and no
  rule that fired names a class, or no rule fired. It is recorded as `availability`, the mapping's fallback, as a
  Kubernetes kind the mapping does not name already is. The pack format and the mapping version do not change, and
  records already written keep their class. `clearance kinds lint` warns about a rule with no `class`; its exit code
  does not change ([The clearance.kind/v1 format](docs/change-description.md)).
- A held change of a pack kind that is registered again names the operational-class mapping its new classes were
  computed with (`class_mapping`). It kept the mapping it was first stored with, or none.

- A packet now carries the core's monitoring flips that are still in force when its window starts, beside the last
  health record before the window. Before, when a degraded or blind collector record followed a flip before the window,
  `clearance verify` could refuse an honest packet because its coverage statement did not recompute. Make such a packet
  again; packets that verify today still do.

- A packet now carries the health record that directly precedes, by `seq`, a health record of its window when that one
  is dated before the window. Before, when records were dated out of `seq` order around the window's start,
  `clearance verify` could refuse an honest packet because its coverage statement did not recompute. Make such a packet
  again; packets that verify today still do.

- `sdk/gate` (Beta): a verified `Grant` carries the tier from the signed clearance token, and `Run` refuses a cleared
  change whose answered tier differs from it. `VerifyToken`, and with it `clearance gate`, also refuses a token for
  another repository than the description's (compared without case).

- `sdk/gate` accepts the clearance token of a pushed merge commit whose manifest tree was cleared on its pull request.
  `VerifyToken` compared the commit, which is the pull request's head in that token, and refused the change. For a
  `manifest-tree` described with no pull request it now compares the tree, target and repository, as the core does when
  it looks the change up. Every other token still has to name the commit.

- `GET /v1/coverage` for a window in the past no longer fails with `503 {"error": "read failed"}`: the health look-back
  before the window was bounded only below, so it read every health record written since the window (past the
  statement timeout for a window two weeks back on a chain of millions of records). It is now bounded above by seq too,
  and a past window costs what a recent one does.

## [0.76.1] - 2026-12-25

### Fixed

- A `foreign` refusal for a `resource.id` over its cap keeps the request's `subject.id` as the record's `principal`.
- A message over 8192 bytes of UTF-8 is cut on a character boundary and ends with
  `[cut: the message was longer than 8192 bytes]`, in the answer and in the record: a decision's message and a change
  refusal's. In a record-only registration's record, `would_have`'s rule, text and reasons are cut the same way, the
  reasons as one list: whole entries are kept while they fit, the next is cut and the rest are left out.
- `POST /v1/records` answers an identifier too long to be indexed with a `400` that names the field where the database
  does, not a `503`; nothing is recorded.

### Security

- **Requests with longer identifiers, accepted before, are refused now.** `POST /access/v1/evaluation` accepts, in bytes of
  UTF-8, at most 512 for `resource.id` and agent names, 2048 for `subject.id` and other principals, 256 for session and
  task ids and 4096 for `context.hold.reason`; `POST /v1/clearances` and `POST /v1/provenance` accept at most 512 for
  `repo`. A longer value is a `400`, and from a `foreign` provider a recorded deny (`unparsable-request`) that gives the
  field, its length and the cap. This includes later calls of a session already open with a longer id: open a new session
  with a shorter one. Existing records are unaffected ([upgrade.md](docs/upgrade.md), [agent-path.md](docs/agent-path.md)).
- **A longer `effect.repo` or `owner`, accepted before, is refused now** with a `400`: `effect.repo` on
  `POST /v1/decisions/{id}/outcome` is at most 512 bytes and `owner` on `POST /v1/clearances` at most 200.

## [0.76.0] - 2026-12-24

### Breaking

- **The gate's remaining keys follow `domainMigration.step` (SEP-18).** The namespace labels `/protected`,
  `/environment` and `/protected-by`, the Application annotations `/protect` and `/switched`, the wait Job's `/injected`
  label (and its `/change` and `/injected` annotations), the agent pod's `/gate-rule-checksum` annotation, the grant-expiry
  webhook's name and observe-k8s's own annotations (`observe-k8s.<domain>/beat`, `/body-stripped`, `/body-dropped-oversize`)
  move to the product domain in the same three steps as the grants: written under the legacy prefix at step 1, under both
  at step 2 and under the domain's alone at step 3. **Every reader accepts both prefixes at every step**, so tenants'
  annotations and operators' labels keep working through 1.x; a legacy key read at step 3 logs one warning per process
  and counts in `clearance_deprecated_use_total{item="D-legacy-gate-keys"}` (the agent publishes its count as
  `legacyKeyReads` in `product-domain.json`). The admission policies and the webhook select a namespace labelled protected
  under either key (one binding, or webhook entry, per key; fail closed). At step 3 the webhook is named
  `grant-expiry.<domain>`, so its audit annotation is `grant-expiry.<domain>/expired-grant`; through step 2 it keeps its
  name. **What changes on a cluster:** with the legacy domain named, nothing (each chart renders what 0.75.0 rendered). At
  steps 1 and 2 the names on existing objects stay; a namespace labelled only under the domain is now protected too (the
  webhook's second entry, and `clearance product-domain policy`'s copy of the legacy policy for it). At step 3 the
  domain's keys are written, the agent adds them to the namespaces it labelled, and `clearance-protected-writes.<domain>`
  takes its namespace selector from two bindings (a second, `clearance-protected-writes-legacy-label.<domain>`). **One
  line to add:** the `clearance-observe-k8s` chart gains its own `domainMigration.step`, required with a domain other than
  the legacy one (a new install writes `domainMigration: {step: 3}`; the render's error says which to write). It may
  differ from the agent chart's. [docs/upgrade.md](docs/upgrade.md) has the table.

### Added

- A `self-gate` check on every pull request to this repository, in Warn (neutral, never required): Clearance's own core
  tiers the pull request, and an evidence bundle that `clearance verify` reads offline is uploaded as an artifact. It
  runs from the base branch's workflow (`pull_request_target`) and never runs the pull request's code. See
  [the self-gate](docs/self-gate.md).

- A `pr-auto-update` workflow that keeps pull requests with auto-merge on up to date with `main`, one at a time, using
  a GitHub App token so the branch update starts the checks. A branch that conflicts gets a `needs-rebase` label and one
  comment. See [CONTRIBUTING.md](CONTRIBUTING.md).

- Behaviour report (beta): `clearance behaviour report` and `GET /v1/behaviour` (auditor, clearance-api contract
  1.2.0) say, per agent over a period and from the verified chain alone, what was allowed and refused, what followed
  each refusal, how tier 3 escalations were answered, approval latency, tripwires and exceptions, each marked verified
  or claimed. Read-only.

- The PreSync wait Job no longer finishes before the agent's grant lists a cleared change. The agent reports the changes an active grant lists (`PUT /v1/grant-reports/{cluster}`, allowed by the provider's `protection` entry for the cluster), the change's answer gains an additive `granted` field, and `clearance-wait` exits 0 on `cleared` only once `granted` is true, or after the new `--granted-timeout` (default 2m) with a warning. The agent runs its grant pass every new `--grant-fast-interval` (5s) while a change is held or cleared and not yet granted. A core without the field is not waited on. Upgrade the core and the agent before the wait image.

- `exceptions.ignoreManagers` in the Argo CD agent chart (the agent's `--ignore-manager`, repeated): field managers whose
  writes the exception scan does not report as out-of-band, such as OpenShift's own controllers. Default empty: the scan
  reports every writer without a grant, as before. The scan's log line counts the objects it skipped. The OpenShift example
  sets the two managers seen in a first run.

- `web.tls.caConfigMap` and `web.tls.caKey` in the `clearance` chart: a CA for the web UI's calls to the core and the api,
  mounted and read as `CLEARANCE_CA_FILE` (`clearance web` trusts it for those two calls only). With `tls.plainHttp: false`
  the web UI now calls them over https on `tls.port` and the chart requires the CA, as for slack; clearance-grc keeps its
  refusal. Default empty: the renders are as before.

- A held model change from the Argo CD plugin names the model it replaces (CF-43). Registration records
  (`deploy.request`, `deploy.recorded`) carry an optional `serving_models` member: per `InferenceService` of the change,
  its key and each model field's new value, redacted. A plugin registration of a pushed commit fills the `from` of an
  added `InferenceService` from the newest admitted registration of a pushed commit of the same target that names that
  object (a pull request's check and a denied registration are not read), so its reason reads `model changed from
  "…/v2" to "…/v3" (…; from the model last registered, ch-…)` and no longer only `model is "…/v3"`. A record-only
  record's `would_have` gains `reasons`, the reason texts at its tier, so it says which model it would hold. A
  verifier's own `from` is never replaced. Evidence schema revision 14 adds `serving_models` and `would_have.reasons`,
  both additive. A new store read, `LatestModel`, bounded to the target's newest 500 registration records that carry
  `serving_models` (`store.LatestModelWindow`): an object named only further back reads as none, and the reason says
  `model is`.
- **Upgrade note (CF-43): one more index is built in the background.** After the upgrade the core builds a partial index,
  `clearance_evidence_serving_models`, on `clearance_evidence` in the background after it starts (`CREATE INDEX
  CONCURRENTLY`, as `clearance_evidence_config`: no write is held and nothing needs to be done). Until it is valid, the
  read a plugin registration of an `InferenceService` makes walks the evidence chain, so on a long chain such
  registrations are slower for that time. A core rolled back to an earlier release ignores the index; drop it by hand if
  you want it gone (`DROP INDEX CONCURRENTLY clearance_evidence_serving_models`).

- `clearance-docs mcp` (experimental): the docs of a release as an MCP server on stdio, for an AI assistant, offline and
  read-only: `search_docs`, `get_page`, `get_schema` and `explain_code`. `clearance-docs mcp --print-config` prints the
  JSON to add it to an assistant. It is a separate program in its own Go module (`tools/clearance-docs`), published as the
  image `clearance-docs` with the release's docs built in (about 2 MB); the `clearance` binary and its module gain no
  MCP code or dependency. A `go install` or plain `go build` has no docs
  ([docs/ai/docs-mcp.md](docs/ai/docs-mcp.md), ADR 0014).

- The `clearance-operator` Agent Skill (`skills/clearance-operator/`): installing, operating, upgrading and
  troubleshooting Clearance from a short `SKILL.md` and references generated from the docs (the operate bundle, the
  install and docs prompts, the install and troubleshooting pages and every error code; a page that names a platform-family product is not copied, and the skill links its live page instead). `make docs-skill`
  regenerates the references; the docs check fails when they are stale. Linked from "Using Clearance with AI".

- The docs site publishes `/llms.txt`, a Markdown copy of every page (the page's path with `.md`), and a bundle per
  audience at `/llms/<audience>.txt` (evaluate, operate, author, audit), each under 40,000 tokens; every page has a
  "Copy as Markdown" button.

- Every gate refusal that carries a `rule` now also carries an optional `docs` field: the address of that code's page
  (`https://docs.clearancehq.dev/e/DG-UNBOUND/`). Additive in `GateErrorBody` of `contract/clearance-core.json`, in the Go
  client's `APIError.Docs` and the Python client's `CoreRequestError.docs`; absent when the rule has no page. Every error
  and refusal code has a page under `/e/` on the docs site.

- Docs: a "Using Clearance with AI" section (`docs/ai/`): what an assistant can use (`llms.txt`, the bundles, the
  Markdown copies), a copy-paste install prompt pinned to the release (it verifies signatures, renders with
  `helm template`, asks before every change to a cluster, never weakens a setting and stops at a production cluster)
  and a docs prompt that answers only from a bundle, with a citation and the version. The docs build fills
  `{{ clearance_tag }}` and `{{ clearance_version }}` from the release, and each bundle now opens with the release it
  was built for.

- Docs: the diagram library: twelve diagrams in the docs' style (what Clearance is, the life of a change, tiers, the
  evidence chain, install shapes, the gate flow with exit codes, the agent path, outage behaviour by tier, upgrade and
  rollback, trust and signing, protection, the product-domain migration), each with a text description, gathered on
  `docs/visuals/index.md` until each moves to its page. `docs/visuals/components.yaml` maps the code to the eleven
  parts of the overview map.

- Eight five-minute pages under `docs/start/`, each opening with its diagram: what Clearance is, installing, the
  deployment gate, tiers and approvals, the evidence chain and packets, the agent path, upgrading, and troubleshooting by
  symptom. The six older depth-2 pages now lead with a diagram too (`LEADING_DIAGRAM_PENDING` is empty), and
  `docs/agent-path.md` is marked depth 3 beside its new five-minute page.

- Docs: a diagram style (`docs/visuals/STYLE.md`) with the first diagrams (the life of a change, tiers, the evidence
  chain), drawn with the diagram-design skill as committed HTML sources and rendered with the Python standard library
  (`make docs-diagrams`). The docs CI fails when a diagram's SVG is not the rendering of its committed source, and when a depth-2 page has no diagram before its first
  section ([ADR 0010](docs/adr/0010-diagrams-are-rendered-from-committed-sources.md)).

- Docs: the "you are here" map at the top of every page: the overview of Clearance, small, with the part the page is
  about highlighted and a one-line caption; each part links to its page, and on a phone it becomes a strip of part
  names. `check_pages.py` now reads `docs/visuals/components.yaml` as the list of parts: it fails on a page whose
  `component` is not a part, a part no page names, a map link to a page about another part, and a code directory
  placed in no part, and an overview map that breaks the parts' contract.

- **The foreign AuthZEN profile (beta, new public surface).** A gateway that keeps no session state can ask
  `POST /access/v1/evaluation` with a plain AuthZEN 1.0 request: register its provider in `CLEARANCE_PROVIDERS` with
  `"profile": "foreign"` and `"subjects"` (globs of the agent identities it may assert). `subject.id` is resolved to an
  agent definition (a Kubernetes-form SPIFFE ID through `identity.serviceAccount`, anything else through the new optional
  `identity.subjects` of the agent-definition schema); `action.name` may be the MCP form `tools/call`; there is no
  `context.now`. Kind and tier come from the definition, the clock from the core, and the rules that read session state
  (R001, R004, R005, R009, R010, R011) are skipped and recorded as skipped. A call that needs a person is a deny
  (`approval-required`), a truncated body denies any call that needs its arguments, and every refusal, an unparsable
  request included, is HTTP 200 `{"decision": false, "context": {"reason": ...}}`. `GET /.well-known/authzen-configuration`
  serves the AuthZEN 1.0 metadata (`policy_decision_point`, `access_evaluation_endpoint`) without authentication, from the
  new `CLEARANCE_AUTHZEN_PUBLIC_URL` (chart `authzen.publicURL`; an https base URL, refused at start-up otherwise; 404 when
  unset; never taken from the request). A `subjects` glob must begin with a literal `spiffe://<trust-domain>/` (no wildcard
  in the trust domain) or with a literal that is not the start of `spiffe://`; an identity of another trust domain is
  denied. The
  native profile is unchanged. Evidence schema revision 12 adds `profile`, `skipped_rules`, `args_complete`,
  `outcome_state`, the claimed `gateway_claimed` (the request's `context.gateway`, never read by a rule) and the claimed `trace_id`, `span_id` and `business_ref` (not yet read from a request). Client-certificate
  authentication (`CLEARANCE_CLIENT_CA_FILE`, GW-5) and the ext_authz adapter (GW-3) are not in this change.

- **The Envoy ext_authz adapter, `clearance-extauthz` (beta, new public surface).** A gateway that speaks
  `envoy.service.auth.v3.Authorization/Check` can ask Clearance through a new image of its own, built from its own Go
  module (`extauthz/`) so the core takes no Envoy or gRPC dependency. It maps the `CheckRequest` (an MCP `tools/call`
  body, or a call to a model API) to the foreign profile, answers `OK` with a `clearance-record` header carrying the
  `decision_id`, or `PERMISSION_DENIED` with the rule and the hint in the body, and denies on every error, timeout or
  unreachable core. A partial body is sent as truncated, with no arguments, and a cut MCP call is always denied. The chart deploys it with `extauthz.enabled`
  (default `false`; `extauthz.subjects` is required) and registers it at the core as a foreign provider; the image is
  released as `ghcr.io/<owner>/clearance-extauthz` with the other images.

- `clearance-extauthz` limits: at most 1 MiB of a body is read (longer is truncated), a gRPC message is at most 2 MiB and
  one connection has at most 16 calls at once. A renewed listener certificate is served without a restart, and a cut body
  from a gateway that gives no size (-1 or unset), or a size longer than the body, is marked truncated.

- A conformance test with a stock gateway: agentgateway in front of a sample MCP server, checked by
  `clearance-extauthz`, on kind (`tools/gateway-conformance/`), covering an allowed call, a refused one, the core down and
  the decision latency. [docs/core/extauthz.md](docs/core/extauthz.md) says how to run it and which gateway timeout to set.

- **Client-certificate authentication on the core's https listener (beta, new public surface).** With
  `CLEARANCE_CLIENT_CA_FILE` (chart `tls.clientCAConfigMap`, a ConfigMap holding `ca.pem`; needs `CLEARANCE_TLS_LISTEN` /
  `tls.enabled`) the listener asks for a client certificate and verifies it against that bundle only. A verified certificate's
  single URI SAN (`scheme://authority/...`) is the caller's principal, matched against provider `principals` and recorded as the
  record's `caller.principal`. A certificate from another CA, expired or not for client authentication fails the handshake; one
  with no URI SAN, two, or a URI of another shape is refused 401; none falls back to a bearer token. A caller with no certificate
  authenticates by bearer token as before. An unreadable or empty CA file stops the start. Unset, nothing changes.

- Beta: a `session-reader` role for the evidence API, set by `CLEARANCE_API_SESSION_READERS` (chart: `api.sessionReaders`;
  principal globs, default none). A gateway that opens sessions reads `GET /v1/evidence`, `/v1/evidence/{seq}` and
  `/v1/evidence/counts` for the tasks it opened only: a task belongs to the caller of its first `session.open` record
  (the verified `caller.principal`, spawned sessions included). A record with no `task_id` is not visible to it. A glob of
  `*`, or with no literal character, is refused at start-up. The evidence schema describes `caller` (verified), additive,
  `x-clearance-revision` 11.

- Foreign profile (beta): the core decides the MCP protocol methods `initialize`, `ping`, `tools/list` and
  `notifications/*` as tier 0 and allows them, recorded like any foreign decision (`resource` is optional for them). A
  closed list that is not configurable; a tripwire or bundle rule can still deny one, and any other method
  (`resources/read`, ...) is still refused `unsupported-action`.

- `clearance restore verify` (beta): checks a restored database before a core starts on it: the chain from genesis, the
  last witnessed checkpoint against the chain, and every witness of the policy against that checkpoint. A restore that
  does not continue from the head the witnesses cosigned is recorded as a chain-suspect marker; an unreachable witness
  fails the check. `--no-witness` checks the chain only, for a deployment without the ledger.
- `clearance support-bundle` (beta): one tar.gz for a support case with the doctor's output, the versions, the setting
  names with every value withheld, and the recent error and warning lines of a log, scrubbed of every setting's value.
- `docs/backup.md`: what to back up (the database, the keys, the witness's state), how to restore, and a restore drill.

- **Trace and business correlation on runtime records (evidence revision 12, beta).** A decision, native or foreign, now
  records the claimed `trace_id` and `span_id` from the request's W3C `traceparent` header and answers with `trace_id`.
  With `core.correlation.businessKey` (`CLEARANCE_CORRELATION_BUSINESS_KEY`, unset by default) it also records the
  claimed `business_ref` from that one `baggage` key: a SHA-256 of the value, or the value itself when the calling
  provider has `intent_capture: full`. A malformed header is ignored and logged, never an error. No rule, control
  assertion or gate input reads these fields. `GET /v1/evidence?trace=<id>` and `clearance evidence --trace <id>` find
  the records of a trace; a partial index on `trace_id` is built in the background with the others. No new evidence
  field: revision 12 (GW-2, OC-1) already declares all three.

- A successful `GET /readyz` reports `tokenSigning: {enabled, keyId}`: whether the core signs clearance tokens and the RFC 7638
  thumbprint of the active key, the `kid` `GET /v1/keys` serves for it (`enabled: false`, no `keyId`, when the core has no
  key; readiness is unchanged). New `clearance keys thumbprint` (`--key-file` or `--url`, `--out` for the public key as
  PEM) prints the thumbprint to pin and reports a JWKS `kid` that is not its key's thumbprint as a mismatch (exit 1).
  Beta; see [Getting the pin](docs/core/tokens.md#getting-the-pin).

- Beta: kind packs. The core loads third-party subject kinds from signed packs (`CLEARANCE_KIND_PACKS`,
  `CLEARANCE_KIND_SIGNERS`, `CLEARANCE_KIND_TRUSTED_ROOT`; chart `gate.kindPacks`, `gate.kindSigners`,
  `gate.kindTrustedRoot`): a pack that is unsigned, signed by an unlisted signer, claims a reserved name or collides
  fails the start, and packs reload like policy bundles (a validly signed older version of a kind in force is refused).
  The signing format (ADR 0012) is a DSSE in-toto Statement v1 of predicate type `https://clearancehq.dev/kind-pack/v1`
  naming the pack file's sha256, which stock cosign signs with `cosign attest-blob --statement`. `POST /v1/clearances` takes a change `description` of a loaded
  kind and tiers it by the kind's rules (a rule that errors at run time gives tier 3); `clearance.yaml` takes
  `tiers.2.items` and `tiers.3.items`, which only raise; `CLEARANCE_PROTECTED_ENVIRONMENTS` entries may name a kind
  (`<kind glob>:<cluster glob>/<env glob>`); every `deploy.*` record about a change carries `kind`
  `{name, pack_version, pack_digest}` (evidence revision 10), and the Go client's `Change` (and so `sdk/gate`'s) gains `kind`, `description` and `firing`; `sdk/gate`'s
  `Expect` gains `Kind`, which pins the subject kind a token is for. Nothing changes for an install that sets none of the new
  settings.

- The Go gate SDK, package `sdk/gate` (beta): a gate implements `Gate` (`Describe`, `Provenance`) and optionally
  `Applier`; the package registers the change, waits on the resumable long-poll (a timeout is never a decision),
  verifies the clearance token and the signed grant feed against `GET /v1/keys` (refetched once on an unknown key id),
  signs in with a service-account token or GitHub Actions or GitLab CI OIDC, follows the outage rule (hold for an
  unknown tier), and sends `deploy.exception` and `deploy.degraded` reports through a durable outbox replayed in
  order. Until the core loads kind packs it registers `manifest-tree` and `terraform-plan` descriptions only.
  `sdk/gate/example` is a whole gate built from it. `docs/gate-sdk.md`.

- Beta: `clearance conformance --role gate --kind manifest-tree|terraform-plan [--level L1|L2]`, a third role of the
  conformance suite for a deployment gate of one subject kind (SDK-4). It runs the deployment role's assertions on
  changes of that kind, then refusal (supersession, a replayed clearance and token, an artifact changed after it was
  cleared, a wait that ends with no decision), describe determinism, outcome mismatch (`digest-mismatch`), redaction
  of a value seeded into the artifact, the kind's fixture tests and, at L2, the outage rule at every tier and the
  `deploy.degraded` report after recovery. The report names the level reached (`kind`, `level`, `want`; levels are
  never written into evidence records) and the run passes when the gate reaches `--level`. The new assertion ids and
  their levels are in `testdata/conformance/assertions.json`; the runtime and deployment roles are unchanged. The
  Terraform gate reaches L2 for `terraform-plan`.
- Beta: `sdk/gate/gatetest`, the gate SDK's test kit: `gatetest.Run` runs the gate role against a gate built on
  `sdk/gate` from `go test`, with the suite's in-memory core, an outage and a slow core, and fails the test below the
  level asked for. The SDK's example gate reaches L2 under it.

- The generic CLI gate (SDK-8, beta; [cli-gate.md](docs/cli-gate.md)): `clearance gate hold`, `release`, `report` and
  `run`, configured by a `gate.yaml` (`clearance.gate/v1`, `schemas/gate.schema.json`). A dry run's output (or a
  file) is mapped to a change description in CEL with the kind library; the bound files and the redacted output are
  digested into the fact `bind`; `release` describes and binds again and refuses unless the change is cleared, its
  root is the cleared root and its token verifies; `report` posts `deploy.outcome` with the applied digest (`mode`
  `steps` or `run`) and records `digest-mismatch` when the bound files changed or a bound file is gone after the hold
  (the outcome is still posted, then exit 1). Exit codes are the Terraform gate's (0 cleared, 3 holding, 1 refused or
  unreachable, 2 usage). The `gate` action (`gate/action.yml`) is experimental.
  Two examples under `examples/gates/`, Flyway and Helm without Argo CD, each with a `com.example.` pack.
- Evidence schema revision 13 (additive): `outcome.mode` (`steps` or `run`) and `outcome.exit_code` (integer), the CLI
  gate's members of a `deploy.outcome`'s `outcome`, both claimed ([evidence.md](docs/evidence.md)).
- The Go gate SDK registers a change of a kind loaded from a pack as its description, verifies its token against the
  description's root, and gains `Runner.Outcome` (a `deploy.outcome` through the outbox) and `Runner.Clearance`.
  `ErrKindNotRegistrable` is deprecated: nothing returns it. The Go client's `ChangeRequest` gains `Description`
  (the request then carries no `treeDigest` key).
- The conformance harness gains the deployment flow `described` and `Options.KindPacks`, for a gate whose kind is
  loaded from a signed pack.

- Beta: the CEL library for subject kinds (`glob`, `diffPointers`, `allUnder`, `sha256`, `redact`) and `kinds.Parse` now
  compiles every rule and checks each rule's operational classes (a kind whose CEL does not compile is refused);
  `clearance kinds lint <pack>` and `clearance gate test --kind <pack> --input <description>` check and run a kind pack
  offline; `POST /v1/clearance-policy/explain` answers the tier and every firing rule for a `manifest-tree` or
  `terraform-plan` change description without registering anything. `tests` in `schemas/kind.schema.json` is unchanged.

### Changed

- The contract documents' `info.version` follows the [version policy](docs/consumers.md#version-policy): an additive
  change bumps the minor revision. `clearance-core.json` is now 1.2.0 (the Python client's `CONTRACT_VERSION` with
  it) and `clearance-api.json` 1.2.0, and CI refuses a contract change that lacks the revision bump it needs.

- With the opt-in on, the Argo CD agent reports out-of-band writes in a namespace from the moment an Application opts into it, not only after the namespace's first clear: the exception scan also reads the in-cluster, configured destination namespaces of the Applications that ask for protection, attributing findings to the Application's app and environment. Admission still refuses only after the first clear. An install that opted in and has no clear yet starts seeing `deploy.exception` (`out-of-band`) records, including one for the objects already in the namespace (docs/upgrade.md).

- Docs: the diagrams are drawn with the diagram-design skill: each is a committed HTML source whose `<svg>` the
  render takes as it is, with the Python standard library, and the docs CI renders it again to check
  ([ADR 0013](docs/adr/0013-docs-diagrams-are-drawn-with-diagram-design.md)). The palette, type and marks are the
  `clearance-docs` profile, committed as `docs/visuals/diagram-style.md`. All seventeen diagrams are redrawn, the three AI-section ones included (install
  shapes is now two); the Mermaid sources and renderer are removed, and rendering no longer needs Node.

- The docs site (https://docs.clearancehq.dev/) is restyled in the platform family look: paper and night colours, the Clearance green, Geist and Instrument Serif (self-hosted, SIL OFL), and the Clearance mark as logo and favicon. Light and dark follow the system preference. The content, navigation and the Backstage TechDocs build are unchanged.

- The docs: every page opens with front matter (a one-sentence `summary`, a five-minute `brief`, its `audience`, `depth` and `component`), the navigation is grouped by role (Evaluate, Install and operate, Write a gate, Audit, Reference) with plain titles, and card ids such as `OS-6` move from titles to a small label under the page title. `tools/docs/check_pages.py` runs in the docs workflow and fails a page without the fields, a field over its limit, an unknown audience or component, or a navigation title with a card id. The Backstage TechDocs build is unchanged.

- Docs: the home page is a map: one sentence, the overview diagram, a "ten minutes on kind" button and four role doors
  (evaluate, operate, author, audit) that list each depth-2 page by its summary. `tools/docs/check_home.py` keeps the
  home page to 150 words of prose and every depth-2 page one click from a door, and writes the door lists from the
  front matter. The long tour of the parts moved off the home page; the pages it linked remain.

- Docs site: the header logo and favicon are now the Clearance mark (a check over the hold-short lines in an
  instrument dial), in place of the GitHub App logo.

- The docs site is published to https://docs.clearancehq.dev/ from `main` (GitHub Pages). The navigation lists every
  user-facing page, including the Argo CD plugin install guide, and one entry for the ADR index; spikes stay out of it.

- The docs: `gate.md` (56,000 words) and `core.md` (27,000) are split into folders of pages under `docs/gate/` and `docs/core/`, none over 6,000 words, with the text moved and not rewritten and a front matter on each page. The old pages stay as short stubs: a link into an old anchor, such as `/gate/#the-signed-grant-feed-c-10-built`, moves to the page that holds the section (a small anchor map in plain JavaScript, generated by `tools/docs/split_reference.py`). The gate's opening status line is brought up to v0.75.0, and the tier 1 line limit now reads "at most 400 changed lines", as the code has it. The life of a change on the home page and the gate page is interactive: choosing a step shows its summary, brief and a link to its reference; with JavaScript off the static diagram and a list of the steps remain.

- Docs: the runtime decision service is described as answering any registered gateway, with Autopilot as one consumer;
  new page `docs/agent-path.md` covers what a gateway sends, what it gets back and what is recorded.

- **The published request schema of `POST /access/v1/evaluation` covers the foreign profile (GW-8).** In
  `contract/clearance-core.json` the request body is now `anyOf` the native shape (`DecideEvaluationRequest`, closed:
  the core refuses an unknown member, as before) and the foreign AuthZEN shape (`DecideForeignRequest`, open: the core
  ignores a member it does not know, so a body that mixes both is accepted from a provider registered with
  `profile: foreign`, as it always was). The foreign branch requires what `DecodeForeign` requires: `subject.id`,
  `action.name`, and `resource.id` unless the action is an MCP protocol method. Nothing the core accepts or refuses
  changes, and the evidence schema stays at revision 12. The generated clients' surface grows and no existing model
  changes: the Python client gains `ForeignRequest` (with `ForeignSubject`, `ForeignAction`, `ForeignEntity` and
  `ForeignArgs`), and the Go client gains `ForeignRequest` (and its parts) and `Client.EvaluateForeign`. `EvaluationRequest` and
  `Client.Evaluate` are as they were; there is no union model.

- **Behaviour change:** `POST /v1/records` now bounds the writes it has in flight: at most 64 requests are in the duplicate
  lookup and the append at once, and a request waits at most 2 s for a slot (less when its own context ends). Without one
  the core answers `503` with `Retry-After: 1` and an error saying it is busy, and writes nothing, instead of letting
  every request wait out the 25 s handler deadline once the writer is past its capacity. The wait for the lock around the
  duplicate lookup now ends with the request's context too, so a request that gave up does no lookup. Settings
  `CLEARANCE_RECORDS_INFLIGHT` and `CLEARANCE_RECORDS_INFLIGHT_WAIT` (chart `core.recordsInflight.max` and `.wait`; `0`
  slots turns the bound off), the reason `busy` on `clearance_records_rejected_total`, and the gauge
  `clearance_records_inflight` on the core's metrics listener. A sender must treat a 503 with `Retry-After` as it treats a
  429: keep the record and send it again after the wait; one that does not loses the records it does not resend. Every
  sender in this repository does: the Go client waits it out without moving its breaker and then returns
  `*client.UnavailableError` with `RetryAfter`; the Python client does the same (`CoreUnavailable.retry_after`); the Argo CD
  agent, the Kubernetes and AWS collectors, the Traefik Hub adapter and the GRC push send the record again until it is
  written ([provider-protocol.md](docs/provider-protocol.md#a-busy-core)). **Client behaviour change, every call:** the Go
  and Python clients now treat any 503 that carries a `Retry-After` above 0 (on any route, from the core or a proxy in
  front of it) as an answer, not an outage: it is waited out within the retries and does not move the breaker, and past
  them it is still `ErrCoreUnavailable` / `CoreUnavailable`, now with the wait. A 503 without `Retry-After` is unchanged.
  A write whose own request ended while it waited (the client went away) is answered without being counted as busy. `tools/recordload` waits for the old witness to
  exit and its address to be free before it starts the next, and reports the p99 of refused writes.

- **Behaviour change:** `POST /v1/records` now limits each authenticated sender (the principal a registered provider is
  matched by): by default 50 records a second with a burst of 500. Over it the core answers `429` with `Retry-After`
  (whole seconds) and an error naming the limit, and writes nothing. A sender must keep the record and send it again
  after the wait; one that ignores `Retry-After` loses the records it does not resend. Settings `CLEARANCE_RECORDS_RATE`
  and `CLEARANCE_RECORDS_BURST` (chart `core.recordsRateLimit.perSecond` and `.burst`; a rate of `0` turns the limit
  off), and the counter `clearance_records_rejected_total{source,reason}` (reason `sender-rate`) on the core's metrics
  listener. Every sender in this repository honours it: the Go client waits a `Retry-After` of up to 10 s itself and
  then returns `client.ErrRateLimited` with `APIError.RetryAfter`; the Python client does the same
  (`CoreRequestError.retry_after`); the Argo CD agent, the Kubernetes and AWS collectors, the Traefik Hub adapter and the
  GRC push wait and send the record again until it is written ([provider-protocol.md](docs/provider-protocol.md#the-records-rate)).

### Deprecated

- `D-legacy-gate-keys`: the gate's labels and annotations under the legacy product domain's prefix, read at
  `domainMigration.step: 3` (the namespace labels `/protected`, `/environment`, `/protected-by`, the Application annotations
  `/protect` and `/switched`, the wait Job's `/injected` label and observe-k8s's own annotations). Use the same keys under the
  product domain. Every reader keeps accepting them through 1.0.x; the earliest removal is v1.1.0, the first minor release
  after v1.0.0, and not before 2027-03-22 ([docs/deprecations.md](docs/deprecations.md)).

### Removed

- `catalog-info.yaml` and the `docs/spikes/g-argo-1/` spike (plugin, manifests, scripts) are removed from the
  repository; [docs/gate.md](docs/gate.md) links the spike files at commit 50d1f93e, the last one that had them. The
  policy-bundle test fixture moves from `testdata/bundles/hangar/` to a neutral `testdata/bundles/sample/` (bundle
  `sample`, tool families `forge.*` and `anvil.*`); the golden corpus and the tests that read it use the new names with
  the same assertions. No runtime behaviour changes.

### Fixed

- The OpenShift example values admit the PreSync wait Job to the core by pod label (`<productDomain>/injected: wait`) from any namespace; before, a cleared change never synced until each application's namespace was admitted by hand. The install guides name the three callers of the core and say that protection starts at a namespace's first clear.

- Docs: the "Using Clearance with AI" diagram no longer calls the operating skill and the docs MCP server "coming"; both have shipped (`skills/clearance-operator/`, `clearance-docs mcp`).

- Docs corrected to the code: `docs/install.md` no longer says an upgrade needs no migration step (migrations are
  versioned and forward only); `docs/upgrade.md` calls `clearance restore verify` built (beta); `docs/cli.md` documents
  `clearance register` and its exit codes 0, 1, 2 and 3; `docs/agent-path.md` lists `subject.properties.acting_as`; and
  the guardrails table in `docs/provider-protocol.md` follows the outage policy (tiers 0 and 1 allow-and-record).

- `docs/install-openshift.md` Uninstall step 3: the agent chart installs the `ClearanceGrant` CRD with
  `helm.sh/resource-policy: keep`, so `helm uninstall` leaves it; the step no longer says the CRD was applied by hand.

- `POST /v1/clearance-policy/explain` decides protection the way registration does: an app/environment pair the
  cluster's agent reported is protected even when `CLEARANCE_PROTECTED_ENVIRONMENTS` does not name it, and a store
  that cannot be read counts as protected. Explain read the static list alone, so it could answer "unprotected, tier
  0" for a change the gate would hold.

- A foreign evaluation reads the policy once. A bundle reload while a request was being evaluated could let the
  truncated-arguments guard see the old policy and the decision run on the new one, so a call with truncated arguments
  was decided by a rule that needed them instead of being refused `args-truncated`. The native evaluation, policy
  explain and policy view read one policy too.

- The receipt index's page size is now read and written atomically, so a test changing it while a background warm-up is still reading no longer trips the race detector.

- Redacting a URL is idempotent again for a value just under the 4096-byte cap: a value that redaction lengthens past
  the cap is now hidden whole on the first pass, so the client, the core and the API show the same text (#486).

## [0.75.0] - 2026-12-18

### Breaking

- **Name the product domain before you upgrade: the charts and the programs take no default (SEP-5).** Add one line on each of
  the `clearance`, `clearance-argocd-agent` and `clearance-observe-k8s` charts, and on the Argo CD plugin sidecar:

  | | the three charts' values | the agent chart, also | the plugin sidecar's environment |
  | --- | --- | --- | --- |
  | an existing install (keeps its names) | `productDomain: clearance.hangar.io` | nothing more | `CLEARANCE_PRODUCT_DOMAIN=clearance.hangar.io` |
  | a new install | `productDomain: clearancehq.dev` | `domainMigration: {step: 3}` | `CLEARANCE_PRODUCT_DOMAIN=clearancehq.dev`, `CLEARANCE_DOMAIN_STEP=3` |

  An install that set `productDomain` on 0.74.0, as its upgrade note asked, has nothing to add (except an agent install that
  named a new domain and ran step 1 by default: it writes `domainMigration: {step: 1}`, below): it renders the objects 0.74.0
  rendered, apart from the setting itself. Without the line each chart refuses to render, so `helm upgrade` and Argo CD stop
  before they touch anything, and the error gives both lines. The agent chart also refuses a new domain without
  `domainMigration.step`, which no longer defaults to 1 (an install on step 1 by default writes `domainMigration: {step: 1}`). `grantAPI` is
  empty by default on the agent and observe-k8s charts (the domain's group at `v1`); an install whose `grantAPI` names a
  ClearanceGrant group of its own keeps that group's names and needs no `productDomain`. Run without a chart, the core, the
  api, the Argo CD agent, the grant-expiry webhook and observe-k8s exit at start with the same lines (`CLEARANCE_PRODUCT_DOMAIN`);
  the plugin stays up and refuses each render with them, and serves no last-known-good render in its place. Nothing looks
  in the store or on the cluster to guess the kind of install.
  `clearancehq.dev` is now the compiled-in default (ADR 0004): the SDK-1 schemas' `$id`s (agent-definition,
  change-description, clearance-yaml, kind, policy) are `https://clearancehq.dev/schemas/<name>/v1.json` (were under
  `https://clearance.hangarplatform.dev/schemas/`; the statement, change-request, change-attestation and evidence schemas
  keep theirs), the SDK's
  reserved first-party kind prefix is `dev.clearancehq.`, and `clearance verify` and `clearance attest verify` accept the
  predicate type `https://clearancehq.dev/change-attestation/v1` beside the legacy one, which every verifier still accepts, so
  packets signed before stay valid. **What stays legacy in this release, on a new install too:** the namespace labels
  `clearance.hangar.io/protected`, `/environment` and `/protected-by`, the Application annotations `/protect` and `/switched`,
  and the grant-expiry webhook's name. They move in a later release, before 1.0. See
  [upgrade.md](docs/upgrade.md#0750-name-the-product-domain-on-every-install) and
  [product-domain.md](docs/product-domain.md).

### Added

- The Kubernetes audit collector says when the API server's audit policy records a protected namespace without its content (Beta).
  A namespace added to the collector's values and not to the audit policy is recorded at `Metadata`: who and when, with no before
  and after, and a routine controller there can be reported as out-of-band.
  `clearance_observe_undetailed_writes_total{object_namespace}` counts such writes in the protected namespaces and the Argo CD namespace
  (`--detail-namespaces`, `CLEARANCE_OBSERVE_DETAIL_NAMESPACES`; the chart sets it, and renders no other change), and the gauge
  `clearance_observe_audit_detail_missing{object_namespace}` is 1 while the policy mirror misses the namespace or such a write arrived
  in the last hour. The collector logs a warning with the fix when a gap opens, and a line when it is over. With
  `alerts.auditDetail.enabled` (default `false`; needs `alerts.enabled`) the chart adds the warning
  `ClearanceObserveAuditDetailMissing` (15 minutes). **After the upgrade an install with such a gap starts to log it**: render the
  policy with the namespace in it. The health record does not change.
  `observe-k8s policy check --namespaces a,b <file>` fails, and names the namespace, when a policy file would do this, so an
  installer's CI can catch it. The other governed namespaces (`rules.extraGovernedNamespaces`, default `kube-system`) are not
  judged; the documentation now says what is missing there and that rendering them too costs audit volume. See
  [The audit policy](docs/observe-k8s.md#the-audit-policy).

- Optional monitoring for the Kubernetes collector (Beta). With chart value `alerts.enabled` (default `false`; `alerts.labels` go on
  both objects) the `clearance-observe-k8s` chart renders a `PodMonitor` for the collector's `metrics` port, and with
  `alerts.exceptionSurge.enabled` (default `false`) a `PrometheusRule` with `ClearanceObserveExceptionSurge` (warning): one
  actor's `clearance_observe_exceptions_total` of the last hour, summed by exception and actor, above `alerts.exceptionSurge.factor`
  (default 10) times its hourly average of the last 7 days and above `alerts.exceptionSurge.minPerHour` (default 50), for 30
  minutes. Both need the Prometheus Operator's CRDs, and `alerts.enabled` without `metricsListen` fails the render. An actor with
  no history is at first held back only by `minPerHour`. Remove your own monitor for the collector when you turn this on, or each sample is
  counted twice. With the values unset the chart renders as before. See [observe-k8s.md](docs/observe-k8s.md#exception-surge).

## [0.74.0] - 2026-12-17

### Added

- Metrics for what is written to the evidence chain, and for what the Kubernetes audit collector takes in and drops (Beta).
  The core's metrics listener gains `clearance_records_written_total{kind,source}`: records appended, by record kind and by the
  registered provider that wrote them (`core` for the core's own); a de-duplicated repeat is not counted. `observe-k8s` gains
  an opt-in, unauthenticated `/metrics` listener (`--metrics-listen`, `CLEARANCE_OBSERVE_METRICS_LISTEN`; chart
  `metricsListen` and `networkPolicy.metricsFrom`; off by default) with events received, events filtered by rule, exceptions by
  exception, object kind and actor (the first `metrics.labelLimit` kinds and actors, default 20, get their own series and the
  rest count as `other`), and the queue's size and oldest event. An optional warning in the core chart,
  `ClearanceExceptionSurge` (`core.alerts.exceptionSurge.enabled`, default `false`, with `.factor` and `.minPerHour`), fires
  when the `deploy.exception` records of the last hour are far above the average of the last 7 days; it needs 7 days of
  Prometheus retention. With the new values unset, both charts render as before. See
  [core.md](docs/core.md#exception-surge), [observe-k8s.md](docs/observe-k8s.md#metrics) and the runbook entry on
  [finding a noisy actor](docs/observe-k8s-runbook.md#8-which-actor-is-noisy-and-the-rule-to-write).

- The evidence ledger reports its own trouble without Prometheus. The core appends an `audit.event` record with `action`
  `ledger.state` when the ledger becomes `stalled`, `witness-unavailable` or `witness-rejected`, moves between those, or
  recovers (at most one a minute; nothing for `current` and `checkpointing`)
  ([core.md](docs/core.md#the-state-in-the-evidence-chain)). clearance-slack reads the core's `/readyz` and tells the `ops`
  channel once when the ledger becomes unhealthy, at once when it moves to `witness-rejected`, every `slack.ledgerReminderEvery` (new chart value, default `6h`,
  `CLEARANCE_SLACK_LEDGER_REMINDER`) while it stays so, and once when it recovers. Its message for a tier 3 change with
  `evidence_wait` now says that approvals are complete and the change waits for the ledger, and asks nobody to clear it;
  [consumers.md](docs/consumers.md#a-hold-that-waits-on-the-evidence-ledger) says other consumers must read that field.

### Changed

- An edit to an agent definition that changes which model is listed first now waits for a person. A launcher runs
  the agent on the first model its definition lists, so the change is tier 2 in a definition review and at the gate, the same as adding a model,
  and the reason names the old and the new first model. Reordering the list used to be tier 0, "no change in authority",
  and removing the first model so that the next one takes its place used to be tier 1; policy cleared both. A reorder that
  keeps the first model is still no change, and removing a model that is not the first, or every model, is still tier 1
  ([docs/upgrade.md](docs/upgrade.md#0740-a-change-of-an-agents-first-model-waits-for-a-person)).

- **Set the product domain before the next minor release.** Its default becomes `clearancehq.dev` there; nothing changes its
  names in this release. An install that never set it keeps today's names with `productDomain: clearance.hangar.io` on the
  clearance, clearance-argocd-agent and clearance-observe-k8s charts, and `CLEARANCE_PRODUCT_DOMAIN=clearance.hangar.io` on
  the Argo CD plugin sidecar. Until it is set, the core, the api, the Argo CD agent, the grant-expiry webhook, observe-k8s
  and the plugin each log one warning at start with the line to add, and the charts' install notes say the same
  ([docs/upgrade.md](docs/upgrade.md#0740-name-the-product-domain-before-the-next-minor-release)).

### Deprecated

- The wait Job's old fixed name `clearance-awaiting-approval` in the `job-controller-wait-job` rule of the
  `clearance-observe-k8s` chart (`D-wait-job-fixed-name`). Each Application's wait Job has had its own name,
  `clearance-awaiting-approval-<suffix>`, since 0.71.0, and the rule accepts both. Earliest removal: 0.76.0, and not
  before 2027-03-16 ([deprecations](docs/deprecations.md)).

### Fixed

- The clearance-argocd-agent chart takes the legacy product domain set by name as it takes an unset one. With
  `admission.enabled` it refused to render unless `domainMigration.step` was 3, and at step 3 it renamed the admission policies.

- Chart `clearance-argocd-agent`: the admission policy's exemption for the wait Job now accepts `waitJob.previousImage` as
  well as `waitJob.image`, as the grant-expiry webhook and the agent's exception scan already did. A wait Job rendered
  before an upgrade changed the image got a warning from the policy, and was refused with `gate.enforce: true`. Every other
  condition of the exemption is unchanged; with `waitJob.previousImage` empty the policy renders as before, and with
  `waitJob.image` empty there is still no exemption. With `admission.enabled`, a character in `waitJob.previousImage` that
  the policy will not embed in an expression now fails the render, as for the other `waitJob` values. An installer that
  renders the policy itself from `providers/argocd/crd/admission.yaml` finds a placeholder for the previous image there.

## [0.73.1] - 2026-12-16

### Fixed

- Argo CD plugin: the hold for an added `InferenceService` now says which model it is changed to (`model is "<value>"
  (<field>)`), because the plugin registers the rendered tree as added objects and sent no values. The reason shows the
  new model only; `clearance register` still shows old and new. Other kinds are tiered as before. Docs: the `gate.md`
  sentence that said the reason names the field only is corrected, and the Role for `inferenceservices` is added to the
  OpenShift and Argo CD plugin install pages. Closes #443.

- `GET /v1/coverage` no longer times out on a large evidence chain, for a recent window or one that ended long ago. Each
  page of a statement's records read the scope's whole window again and sorted it, and the last page walked the scope's
  history back to the first record. Every page now stays between two bounds on `seq`, taken from `written_at` one hour
  before and after the window, and reads one index. The answer is unchanged.

- The Map (`GET /v1/map`) no longer leaves out a runtime decision at the start of its window. A decision's `ts` is the
  caller's `context.now`, which may be ahead of the core's clock by `CLEARANCE_MAX_CLOCK_SKEW` (default 5 minutes), so
  one written just before the window with a `ts` inside it was not counted.

- The `clearance-grant-expiry` ValidatingWebhookConfiguration (`clearance-argocd-agent` chart, `grantExpiry.enabled`)
  no longer carries the `app.kubernetes.io/version` label, so an upgrade that changes only the app version no longer
  makes Argo CD patch a live admission webhook. Every other object keeps its labels. The upgrade to this release itself
  still patches the object once, as the label is removed.

### Security

- Change records: the old and new model values of an `InferenceService` (`objects[].values`), which `clearance register` has
  sent since 0.64.0 (the Argo CD plugin sends them from this release on, redacted), were stored as the client sent them and
  returned by the API and the gate as stored. The reason of a model-change hold quotes the same address and was
  stored too. In 0.64.0 to 0.73.0 the reason hid a login only up to its first `@` (so the rest of a password that
  contains `@` stayed readable) and hid no signed link (`?sig=...`); the values hid nothing. Everyone allowed to read the
  change could read them. Now `clearance register`, the plugin and the core replace, in every URL of a value, the login
  (up to the last `@` before the first `/`) with `REDACTED@` and every query value with `REDACTED`, keeping the keys (a
  query key with no `=` and a fragment stay visible; an address with an `@` before any `/` loses its host from the shown
  value, on purpose), before a value is cut to 512 bytes. The core does it again on a request, and the gate and the API
  do it on every read, for the values and for the quoted addresses of model-change reasons, so a change stored earlier is
  shown redacted. The database rows written before this release still hold the original text: the API no longer returns
  it, but the database does. Copies made outside the database stay as they were: Slack messages posted earlier (they
  quote the first reasons of a change), terminal output and CI logs of `clearance` commands that printed a change, and
  anything else that read a change through the API before this release. Upgrade `clearance register` and the plugin as
  well as the core: the core cannot repair a value an older client already cut. A field whose only difference is hidden
  still holds at the same tier, and its reason says that only a part of the address that is not shown differs. A value
  over 4096 bytes that holds a URL is shown as `REDACTED`. Change any password or signed link that was used in a model address.

## [0.73.0] - 2026-12-16

### Changed

- The agent-definition schema accepts trigger types it does not know: a trigger whose `type` is a lower-case word other
  than `manual`, `interval`, `alert` and `event` may carry any other fields, and the core passes it through unread
  (`GET /v1/definitions` returns it as written). Any change to such a trigger counts as a change in authority: a
  definition review tiers adding it, or changing any of its fields (`maxPerHour` included, up or down), as tier 2, and
  removing it as tier 1. The four known types stay closed, so a misspelled field on one is still refused, and every
  definition accepted before still parses the same. An unknown type used to be refused: a platform that wants its
  trigger types checked validates its definitions against a stricter schema of its own.

- A change to a part of an agent definition's profile that Clearance does not read now waits for a person. Adding,
  changing or removing a profile section the agent-definition schema does not name is tier 2 in a definition review and at
  the gate, and the reason names the section and says Clearance does not read it; it used to be tier 0, "no change in
  authority", and cleared by policy. This holds whoever made the edit: a person's edit to a section Clearance cannot read
  waits at the agent release for a clearance. For a section a policy bundle names in `profile_sections`, a change to any
  field but `apps` is tier 2, and so is removing the section, emptying its `apps` list, dropping the `apps` key, or
  changing a missing `apps` to an empty list or back, since the bundle may read those as no limit. Removing one app from a
  list that still names others stays tier 1, and adding one stays tier 3. Reordering keys is not a change, and a
  definition with no such section tiers as before
  ([docs/upgrade.md](docs/upgrade.md#0730-more-agent-definition-edits-wait-for-a-person)).

### Removed

- A PreSync wait Job with the fixed name `clearance-awaiting-approval`, which releases before 0.71.0 used, is no longer
  recognised: the out-of-band scan reports one that is still there. 0.71.0 and 0.72.0 accepted it for the upgrade. Delete
  any that remain before you upgrade
  ([docs/upgrade.md](docs/upgrade.md#0730-the-old-wait-job-name-is-no-longer-recognised)).

### Fixed

- Docs: `model_version` on a run's records (`session.open`, `run.launch`, `run.finish`, `run.delete`) is the definition's
  first model as the gateway recorded it, not proof of the model the run used. The run's `model.call` outcomes name the
  model that answered ([docs/evidence.md](docs/evidence.md#the-flight-recorder-fields-revision-3-ap-c1-ap-c2)). No
  behaviour changes.

- A definition review and the gate no longer miss a changed trigger of a known type. Triggers were compared by their fields
  joined as text, so two different ones could read the same: an `event` trigger with the binding key `k|brokerRef=b`
  replaced by one with the binding key `k` and the `brokerRef` `b` was tier 0, "no change in authority". They are now
  compared as canonical JSON, every field but `maxPerHour`, and that edit is tier 2 and waits for a person; its reasons
  show the JSON of both triggers, so a reader can tell them apart. `maxPerHour`
  keeps its rule (higher is tier 2, lower is tier 1). A repeated trigger now counts as well: of several that differ in
  `maxPerHour` alone only the last was read, so one with a higher cap listed before it was not seen
  ([docs/upgrade.md](docs/upgrade.md#0730-more-agent-definition-edits-wait-for-a-person)).

### Security

- The admission policy `clearance-argocd-limits` now refuses the Argo CD application controller's delete of a Namespace
  labelled `clearance.hangar.io/protected=true` (a warning while `gate.enforce` is false). It is the same rule as for the
  label, which the controller already may not remove: a namespace deleted and created again without the label would be
  out of the gate. To retire a protected namespace, a person removes the label first; otherwise the Argo CD Application
  stays stuck deleting ([docs/upgrade.md](docs/upgrade.md#0730-argo-cd-may-not-delete-a-protected-namespace)).

## [0.72.0] - 2026-12-15

### Added

- Neutral group directory settings: `CLEARANCE_DIRECTORY_KIND` (`backstage`, `file`, or unset: taken from the settings
  that are set) and, for the `backstage` kind, `CLEARANCE_DIRECTORY_URL`, `CLEARANCE_DIRECTORY_TOKEN_FILE` and
  `CLEARANCE_DIRECTORY_TOKEN_AUDIENCE` in the core and the api; in the clearance chart `directory.kind`,
  `directory.backstage.url`, `directory.backstage.tokenFile` (a token file you mount instead of the projected one) and
  `directory.backstage.tokenAudience` and `directory.backstage.tokenExpirationSeconds` ([docs/directory.md](docs/directory.md#kinds-and-settings)). An install that sets
  only the old names renders and runs as before.

### Changed

- Docs: clearance-api, core, evidence, index, install, cli, slack, tls, terraform-gate and the observe-k8s, observe-pipeline and observe-aws pages and the audit-flag runbook now read for a reader with no Hangar cluster: neutral example names, no environment-specific rollout detail, and plain kubectl, openssl and node steps instead of a platform tool. The default on-behalf-of header is stated as `X-Clearance-On-Behalf-Of`. No behaviour changes.

- The name guard (`internal/tools/namecheck`) now covers the docs: every file under `docs/` and `README.md` has a
  per-file line count in `allow-docs.txt`, which may only shrink, like `allow.txt` for the code. Either list fails when
  a count is higher than the file's real count or names a file that is gone. CI prints both totals.

- Docs: `docs/gate.md` and `docs/provenance-app.md` are reworded for a reader outside the platform the product was built
  in: neutral example names, no platform-specific wiring, every rule unchanged. Headings that named a host, a platform or
  a deployment date were renamed in both files, so links from outside the repository to those headings' old anchors no
  longer reach the section.

- The agent-definition schema is now Clearance's own, `schemas/agent-definition.schema.json` (still published as the
  release asset `agent-definition.schema.json`, now with an `$id` under the product's schema base). It accepts profile
  sections it does not know: the profile names the sections the core reads (`tierCeiling`, `tools`, `repos`, `models`,
  `network`, `compute`, `limits`, `apis`), and any other profile key must be an object, which the core passes through
  unread (`RawProfile`) for a policy bundle to read. Every definition the previous schema accepted parses and tiers as
  before. A platform that wants its own sections checked validates its definitions against a stricter schema of its
  own; the previous byte-for-byte comparison with another project's schema is gone.

- The core's README, NOTICE and docs/index.md call Clearance "part of the Hangar platform family" and no longer say where it runs or what deploys it; Go and chart comments describe the behaviour instead of a lab. The `catalog.read` tool description in `core.json` now reads "Search a service catalog". `core.json` is part of the core policy version (the digest over the core rules and tools that every decision records as `policy.version`), so that version changes with this release; the rules and tiers are unchanged.

- The Argo CD plugin's old wait Job name, `clearance-awaiting-approval`, is still recognised in this release, so an
  upgrade straight from 0.70.0 does not report a running wait Job as out-of-band. Recognition of it is removed in 0.73.0
  ([docs/upgrade.md](docs/upgrade.md#0710-an-app-held-during-the-upgrade-keeps-its-old-wait-job)).

### Deprecated

- `BACKSTAGE_URL` and `BACKSTAGE_TOKEN_FILE` (`D-backstage-env`), replaced by `CLEARANCE_DIRECTORY_URL` and
  `CLEARANCE_DIRECTORY_TOKEN_FILE`, and the clearance chart's `backstage.url`, `backstage.tokenAudience` and
  `backstage.tokenExpirationSeconds` (`D-backstage-values`), replaced by `directory.backstage.url`,
  `directory.backstage.tokenAudience` and `directory.backstage.tokenExpirationSeconds`. The new name
  wins when both are set; the old names log one warning at start (the env) or carry a comment in the render (the chart
  values). Earliest removal: 0.74.0, and not before 2027-03-16 ([docs/deprecations.md](docs/deprecations.md)).

### Fixed

- The gate no longer treats an empty owner group as a group a person can be in: a change with no owner group is refused
  `DG-NO-OWNER` by construction, whatever the person's group set holds. Comment fixes only elsewhere.

- `docs/install.md` now lists the `ledger.*` values and has an "Install a witness" section (keys, the `clearance-witness`
  chart, the witness policy, the egress rule). The ledger runbook in `docs/core.md` no longer says a witness outage shows
  in `ledger:` log lines: it shows in the transparency-log library's lines, and `/readyz`, `clearance_ledger_state` and
  `ClearanceLedgerStalled` are the signals to watch.

- The docs build with `mkdocs build --strict` again: the links to `policy.schema.json` (core) and `clearance-yaml.schema.json` (gate) pointed outside `docs/`, and now point at the files on `main`.

- `GET /v1/evidence` and its counts for one session or one task no longer scan the whole evidence chain, and neither does
  the lookup of who opened each task, which is part of every read by a person who is not an auditor. On a chain of
  millions of records these reads passed the statement timeout and answered 503 `read failed`. The core builds three small
  partial indexes in the background after it starts (`clearance_evidence_session`, `clearance_evidence_task`,
  `clearance_evidence_session_open`); until they are valid, the reads are as slow as before.

- Test and CI flakes: `tools/fuzz-all.sh` no longer fails a fuzz target whose run ends on `-fuzztime` with only the
  Go fuzzer's own "context deadline exceeded" (a race in the fuzz coordinator at the end of a time-limited run; a
  saved input or any other failure still fails the job); the plugin's outage-at-the-boundary test reads the render's
  deadline and starts the core call at it instead of racing a render against its deadline; the per-event latency bound
  is checked without the race detector, in its own CI step that must pass; and the admission-policy harness waits up
  to 180 s for the API server, starts it once more on failure and prints the tail of its logs.

- clearance-witness: a witness with no saved state now accepts the first checkpoint it is sent, including an empty
  log's (size 0). Before, it refused an empty log's checkpoint as a different tree of the same size, so a fresh
  install with no records reported the ledger `witness-rejected` (`holding: true`, `ClearanceLedgerStalled`
  pending) until the first record. A different root at a size the witness has stored is still refused.

- The core chart's NOTES no longer say there is no group directory when a directory file is configured
  (`directory.groups`, `directory.apps` or `directory.existingConfigMap`); the note now appears only when neither
  `backstage.url` nor a directory file is set.

## [0.71.0] - 2026-12-15

### Added

- **`slack.extraVolumes` and `slack.extraVolumeMounts` (CF-22).** The chart's clearance-slack Deployment takes extra volumes and
  mounts, rendered after its own as `core` and `api` render theirs. Both default to empty and the default render does not change.
  Use them to give slack a file for one purpose (for example a CA bundle that `SSL_CERT_FILE` in `slack.extraEnv` points at) without
  widening `slack.tls.caConfigMap`, which is the trust for slack's calls to the core and the api (`docs/slack.md`).

- Gate: a change whose app has no owner group (no owner in the request or the directory, no
  `CLEARANCE_GATE_OWNER_FALLBACK`, no outside group) is still registered, with a warning in the core's log, and its
  change summary on `deploy.*` records and `clearance` stream events carries `ownerMissing: true`. A clear that needs
  its owner seat is refused `DG-NO-OWNER` (403), naming the app and the fix: set the app's owner in the directory and
  register the change again ([directory.md](docs/directory.md#an-app-with-no-owner)). Tier 0 changes clear as before.

- Metrics for the evidence ledger and the gate on the core's metrics listener (`CLEARANCE_METRICS_LISTEN`), Beta:
  `clearance_ledger_state{state}` (1 for the current state of `current`, `checkpointing`, `witness-unavailable`,
  `witness-rejected`, `stalled`), `clearance_ledger_pending_records`, `clearance_ledger_last_witnessed_timestamp_seconds`
  (read from the store at start, so it survives a restart), `clearance_ledger_tier3_wait` and
  `clearance_ledger_checkpoint_failures_total{reason}` (`witness-unavailable`, `witness-rejected`, `store`, `mark`),
  written only while the ledger is on, and `clearance_gate_holding{reason}` (`evidence-wait`, `approvals`), counted
  every 30 s in the background so a scrape never reads the store. With chart `core.alerts.enabled`, the core's
  `PrometheusRule` gains a `clearance-ledger` group: `ClearanceLedgerStalled` (the ledger `stalled`,
  `witness-unavailable` or `witness-rejected` for 15 minutes; critical with `CLEARANCE_LEDGER_TIER3_WAIT` on, warning
  with it off) and `ClearanceLedgerCheckpointFailing` (storing or marking checkpoints failing for 10 minutes; warning).
  No new chart value; `/readyz` is unchanged. [core.md](docs/core.md#metrics) lists every core metric and has the
  runbook for both alerts.

### Changed

- Security: the agent chart's admission policies gain `clearance-argocd-limits` and its binding (named with the
  product-domain suffix like the others; no param; Warn or Deny with `gate.enforce`). In a namespace labelled
  protected, Argo CD's application controller may no longer write any subresource (`scale`, `status`, ...), nor
  create, update or delete Endpoints or EndpointSlices, and it may not remove the protected label from a Namespace.
  Endpoints kept in Git in a protected namespace are refused; to unprotect a namespace a person removes the label by
  hand first, then the Git change is merged (docs/gate.md). The control plane, an HPA and people are not matched.

- The gate clears a manifest-tree change at tier 0 only when its `render` check is `ok`. A failed, errored, unknown
  or missing `render` verdict now holds it at tier 2 (`checks:render`): an empty render could not be told from a
  failed one. A placeholder or empty-tree `treeDigest` on a manifest-tree change now adds `tree:unbound` at tier 1,
  not 0, so it clears only when `ci`, `provenance` and `render` are all ok. A consumer that sends no `render` verdict
  will now see empty manifest changes held. Terraform-plan subjects and agent definition releases are unchanged
  (docs/gate.md, tiers and "The manifest-tree digest").

### Fixed

- Empty policy lists are now `[]` in API responses, not `null`. A held change's `requirement.outsideGroups`, when the
  policy names no outside groups, and the effective policy's empty lists (such as `outsideGroups`,
  `trustedRegistries` and the tier path lists) used to come back as `null`. The schema says these are lists, and the
  strict Python client refused the response (`list expected, not null`). Clients that handled `null` keep working.

- The `Clearance-Provider` header is now checked after the same trim it is read with: a value with leading or
  trailing whitespace is parsed and its provider version checked, where before it was treated as not sent.

- Gate: `DG-FORBIDDEN` says "no outside group is configured" when there is none, instead of an empty group list
  ("nor an outside group ()"), and `DG-FILLED` names only the part of the requirement still unfilled, not the whole
  requirement.

- clearance-api: a 403 on an observation read (`getCoverage`, `listExceptions`, the observation reads) refused to a
  machine principal by another role now also says what to configure: `a notifier may not call getCoverage; a machine
  poller also needs to be listed in CLEARANCE_API_OBSERVATION_READERS (chart: api.observationReaders)`. The status
  and the role model are unchanged. `clearance-slack` logs a refused alert poll at error level with that message once an
  hour per poll instead of a warning on every poll; `docs/slack.md` says all three lists are needed and has a
  troubleshooting entry for this refusal.

- The Argo CD plugin's PreSync wait Job is named `clearance-awaiting-approval-<h>`, `<h>` the first 10 hex characters of
  the SHA-256 of the Application's app, environment and cluster, instead of `clearance-awaiting-approval` for every
  Application. With one shared name and the hook's `BeforeHookCreation` delete policy, two gated Applications held at
  once in one namespace deleted each other's wait Job and one release lost its wait. The hook's name in Argo CD's UI and
  sync history changes: update anything that looks for the old name. The agent's out-of-band scan and grant-expiry's
  replay accept the old name too for one release, so a wait Job still running during the upgrade is not reported.

### Security

- `clearance-grant-writer` now matches DELETE of a ClearanceGrant: only the grant-sync agent and the cluster's
  `namespace-controller` and `generic-garbage-collector` (kube-system) may delete one. Anyone else is refused in Deny
  and warned and audited in Warn; before, deleting the active grant made the gate fail closed in Deny and went
  unrecorded in Warn. Deleting a protected namespace still completes.

- `clearance verify` checks that each change attestation's signed statement names the commit and the tree or plan
  digest the packet records for that change (`changes[].subject`). A statement that names another commit or tree
  fails; a packet that records no such digest gets a note, and its status is unchanged.

## [0.70.0] - 2026-12-14

### Added

- **Proposer kind `system` (CF-21; additive, a new value in the public contract).** A change a Clearance component
  registers on its own, with no person or agent behind it that Clearance can name, now records `proposerKind: system`
  (`proposer_kind` on the change, in the token's and the attestation's `provenance`, and as the GRC push's `origin`). The
  classifier treats it exactly as `person`: same tier, reasons and decision. The request parser and the change-request
  schema accept it; any other unknown kind is still refused. The Go and Python clients already carry the kind as a plain
  string, so older clients accept it too; code that switches on the kind should treat `system` as `person`
  (`docs/gate.md`, "Proposer kinds"; `docs/consumers.md`). `clearance register` and `clearance terraform` accept it in
  `--proposer-kind`, as they accept every kind the core does.

### Changed

- CI: released sections of `CHANGELOG.md` are frozen. A new `changelog-frozen` job in the go workflow checks that each
  version's section reads as it did at its tag, so an entry added inside a released section (a branch cut before the
  release and merged after it) fails the pull request instead of rewriting that release's notes. Four sections edited
  after their tags before this check (0.43.0, 0.57.0, 0.62.0, 0.68.1) are pinned as they are. Contributor process only.

- The upgrade test (`.github/workflows/upgrade.yaml`) now also starts from the latest patch of the minor before the latest
  tag's minor, besides the latest earlier tag (one run when there is no earlier minor): 1.0 criterion 9. The legs come from
  the tags alone (`tools/upgrade-test/plan.sh`), not from `VERSION`, so the release run tests the same two (with the latest
  tag v0.68.2: v0.68.2 and the latest v0.67.x). CI only; no product, chart or artefact change.

- Docs: `docs/quickstart-kind.md` lists kind v0.33.0 or later as a prerequisite when kind runs on Podman 6. With kind v0.32.0 and Podman 6.x, `kind get clusters` fails with an error (fixed upstream in kind v0.33.0, kubernetes-sigs/kind#4203). No behaviour change.

- Tests: `internal/argosrc` (76.7% to 87.3%) and `internal/pyyaml` (79.1% to 95.1%) gain tests for paths that leave the
  checkout, refused source fields, fetch and unpack failures, and PyYAML's quirks and refusals; no product code changes.

- Tests: `internal/attest` (offline bundle verification, inclusion proofs, trusted-root windows, statement shape) and `internal/kinds` (kind-document refusals, item-type classification, binding) cover the refusal branches; no product code changes.

- Tests: `cmd/clearance` coverage rises from 68.9% to 75.5%, with a re-exec of the built binary under an
  explicit environment: usage and exit codes, the exit code of each api answer, JSON and table output, and no token, DSN
  password or credential in any output.

- Tests only: `internal/decide` statement coverage rises from 53.6% to 86.7% (session open and spawn, model calls, request
  validation, limit narrowing, degraded bundles and fail-closed paths). No behaviour change.

- Tests: `internal/directory/backstage` (the owner and group lookup behind approval, now including the person's-apps
  lookup, cache expiry and fail-closed answers) and `internal/compat` (version parsing, row selection and provider bounds)
  are covered above 97%; no product code changes.

- Tests: fuzz targets for the attestation bundle parser, the verifier's packet reader and the policy bundle loader.

- Tests: the gate's resolutions (single and bulk), clearance tokens and exception reports are covered, including who may
  resolve, a bulk call that skips items, and the tokens a verifier refuses (internal/gate).

- Tests only: `internal/store/pg/iamauth` coverage rises from 59.3% to 100%, covering the default credential chain and token-minting error paths with fake credentials and no cloud calls.

- Tests: `internal/ledger` and `internal/receipt` gain tests for checkpoint-note verification, offline inclusion proofs, the witness protocol's refusals, key loading and the receipt payload rules.

- Tests: observe-k8s's command (run configuration and refusals, `main` dispatch and exit codes, policy and normalize errors,
  the export poll loop) and observe-aws's detector (credentials, SigV4 calls, Terraform plan, evidence paging, detection
  windows and de-duplication) gain tests; no product code changes.

- Tests only: the Argo CD plugin's sandbox refusal paths (a network namespace or Landlock refused after a good probe, require against try), the render cache's whole-entry and recorded-decision checks, and the step-limit classifier are now covered (`providers/argocd/cmp` 81.8% to 83.6%).

- Test coverage of `internal/gate/render` (74.5% to 97%) and `internal/statement` (74.9% to 95%): refusal and fail-closed paths pinned by new tests. No behaviour change.

- Tests only: `internal/store/memory` coverage rises from 64.0% to 94.6% (closed-store and finished-transaction errors on every call, record limits and cursors, concurrent appends, and the sync-stream store). No behaviour change.

- Tests only: `internal/token` coverage rises from 74.1% to 99.1% (expiry and clock-skew edges, issuer, algorithm, key-set and
  rotation refusals, malformed envelopes, JWTs and feeds, signer failures). No behaviour change.

- Tests only: `internal/verify` now has tests for the acceptance-receipt and change-attestation checks (fixtures are generated in the test; no network, no committed keys or certificates).

- Tests for the two command binaries that had none: `clearance-verify` (every refusal of `verify.Main` is exit 2, an empty or altered packet is exit 1, a missing statement or sample file is never a pass) and `clearance-slack` (version, each configuration refusal is exit 2, an unreachable database is exit 1, no secret is printed). No behaviour change.

- Tests: the Argo CD PreSync wait (binary exit codes, bad configuration, chain-suspect handling, retries) and the observation record checks (every refusal path, Secret guard, health and resolution shapes) are covered much more fully, plus a doc comment on `KubeObjectKey`; no behaviour change.

### Fixed

- The Argo CD plugin no longer records a person as the proposer of every change it registers: it sees a pushed commit,
  not who pushed it, and now registers with proposer kind `system` (was `person`; the proposer stays `system:argocd-cmp`).
  No decision changes; only the recorded kind does.

- Test only: `TestPerEventPathUnderOneMillisecond` (`internal/observe/pipeline`) no longer fails on a loaded runner or under
  `-race`. It checked the mean of one long run, which included every time the scheduler took the CPU away; it now checks
  the fastest of 200 short rounds, so the 1 ms budget is unchanged but the figure no longer depends on machine load.

- The evidence ledger records a witnessed checkpoint however large the backlog of records waiting for one. Storing a
  checkpoint marked every record under it `checkpointed` in the same statement, so a large enough backlog made that
  statement exceed the store's statement timeout; it was cancelled and retried on every round, never succeeded, and
  the ledger stayed `stalled` (holding tier 3 changes with `CLEARANCE_LEDGER_TIER3_WAIT` on). The checkpoint is now
  stored on its own and the records under it are marked afterwards in batches of 5,000, so a backlog drains over a
  few rounds; tier 3 changes settle as soon as the checkpoint is stored. A `stalled` ledger's wait is now counted from
  the last stored checkpoint across a restart, and its detail names the last checkpoint failure.

- observe-k8s: a rule that names a kind (noise rules, `rules.extraNoise`, the Crossplane composite and composed kinds,
  controller children, governed scopes) now matches a custom resource's audit events that do not carry the kind (a
  Metadata-level event, a patch, a status update), by the resource being a plural of the kind (`rolloutwatches` is a
  `RolloutWatch`, `policies` a `Policy`). Before, the kind guessed from the resource was misspelt (`Rolloutwatche`) and such
  writes were recorded out-of-band. A guessed kind is now the resource made singular, and the assessment and exception
  name the resource and its group (`rolloutwatches.widgets.example.com/<namespace>/<name>`).

## [0.69.1] - 2026-12-13

### Added

- Changelog entries are files: a pull request adds `changes/<section>/<name>.md` instead of editing `CHANGELOG.md`, and
  the release PR runs `go run ./tools/changelog -release X.Y.Z` to write the version's section and delete the entries
  ([changes/README.md](changes/README.md)). Pull requests no longer conflict on the changelog, and an entry from a branch
  cut before a release can no longer land in the released section. A test fails on entries under the `[Unreleased]` heading, and
  the release workflow refuses a tag while entries are left in `changes/`. Contributor process only.

- A load harness for the Argo CD plugin (`tools/cmp-load.sh`, run by hand or from the manual `cmp-load` workflow, never in pull-request CI): it renders
  50, 500 or 5000 Applications at a set concurrency against a real core on an in-memory store and prints renders per second, render and
  registration latency percentiles, peak memory of the core and the plugin, cache size and errors by code. Test tooling only.

### Changed

- Docs: `docs/directory.md` now says where a change's owner group comes from (the request, then the directory, then the fallback), that a holding change takes a new owner on re-registration while a decided change keeps its owner, and that the way to change an owner is the directory or catalog followed by a re-registration or a new head. `docs/gate.md` links to it. No behaviour change.

- Tests only: `internal/verify` statement coverage rises from 6.6% to 79%. The offline verifier's rejection paths (altered or reordered records, a broken chain link, a changed or extra file, a checkpoint under another log key or not countersigned, a tampered inclusion proof, figures that do not recount, a statement under another key or issuer or for another packet, a stale or revoked status, a sample whose population, seed, selection or sampling record was altered, the seen-checkpoints note and the command's flags) are pinned with keys generated in the test and no network. No behaviour changes.

### Fixed

- `CHANGELOG.md`: four entries merged after v0.69.0 had landed in the released `[0.69.0]` section, and one 0.69.0 entry
  was there twice; the section is again what v0.69.0 shipped, and the four entries wait in `changes/` for the next release.

- The test that a failed statement-index warm is retried in the background and the page recovers no longer races the
  background refresh: it breaks the store with the refresh loop paused, so no read already under way can warm the index behind
  it, waits until the broken store has refused a read instead of a fixed 2.5 s sleep, and gives recovery 60 s instead of 12 s.
  Test-only; no behaviour change.

### Security

- A change's identifier now covers its application, environment and cluster as well as its repository, pull
  request and commit, so each Argo CD Application, environment and cluster rendered from one commit is its own
  change. The core refuses a re-registration that does not match the change stored under its identifier
  (`DG-CHANGE-MISMATCH`, 409), and a holding change registered again with another tree now takes that tree, with the approvals given for the
  previous tree set aside. On upgrade, changes registered before keep their identifiers; a change cleared for its own
  application stays cleared, matched by tree; an application that was only covered by another application's change is
  held for review; a change denied before the upgrade is not returned to the same request, which opens a new change
  that must be decided again; hard-refresh each protected Application once ([docs/upgrade.md](docs/upgrade.md)).

## [0.69.0] - 2026-12-13

### Added

- Docs: [install the CMP plugin with the Argo CD Operator](docs/install-argocd-plugin.md#with-the-argo-cd-operator), with
  an example `ArgoCD` resource (`docs/examples/argocd-operator/argocd-clearance-cmp.yaml`). Not yet run on a live cluster.

- `networkPolicy.clearancePeers` in the `clearance-argocd-agent`, `clearance-observe-k8s` and `clearance-observe-aws` charts: NetworkPolicy
  peers (`namespaceSelector` and/or `podSelector`) added to the egress rule to the core and the api, beside the `clearanceCIDRs`
  ipBlocks, so an in-cluster core is selected by label and no address has to be known. The schema refuses a peer with no selector
  or with an `ipBlock`. Default empty: the policies render byte-for-byte as before (a chart test compares them).
- A switched Application follows its parent's source changes through a new annotation, `<domain>/parent-source`
  (`clearance.hangar.io/parent-source` until a product domain is set). The parent's template sets it to the child's intended
  sources (a JSON array of Argo CD source objects); when it differs from the plugin's `sources` parameter of an Application the
  agent switched and a parent owns, the agent rewrites the plugin source from it through the usual parent check and write
  bound, and the new sources are gated as any change. A value that is not an array of one or more objects, is over 64 KiB,
  uses a plugin or has no git source is refused, as is more than one source for an Application switched from one source
  (`spec.source`) (status `blocked: ...`, the sources stay). Additive: nothing changes until the
  annotation is set. Following is not limited to the parent: anyone who can annotate the child can set it, and what it
  names is gated as any change (`docs/gate.md`, "Who can set it"). `docs/gate.md` has ApplicationSet and app-of-apps examples; the manual procedure stays for
  parents that do not set it.

### Changed

- **The plugin image's base: Red Hat UBI 9 minimal (glibc), from Alpine (musl).** The `clearance-cmp` sidecar starts the
  repo-server's own `argocd-cmp-server`, and OpenShift GitOps links that binary against glibc, which the Alpine image could
  not run: the plugin never started there. The final stage is now `registry.access.redhat.com/ubi9/ubi-minimal`, pinned by
  digest, with `git-core` and `ca-certificates` from microdnf; uid 999 (named `argocd` in `/etc/passwd`, home `/home/argocd`) in group 0, the paths, and the SHA-256-checked static
  helm and kustomize are unchanged, and one image still serves every platform (upstream's static binary runs too). NOTICE and
  the image's labels name the base and its licence. A new smoke step, `tools/cmp-glibc-smoke.sh`, starts a glibc-linked
  `argocd-cmp-server` in the built image and makes the discovery call. Operators who added an init container that copies a
  static `argocd-cmp-server` into the sidecar remove it. The metrics checks call `curl` in the image (it has no `wget`).

- Tests: gate enforcement coverage (refused registrations, decided changes kept on re-registration, saved-plan ids, expiry, store failures that refuse, racing registrations).

- **Admission envtest: bypass drills (X5).** `providers/argocd/crd/test_admission.py` runs a new `run_bypass` matrix in Deny and Warn (CI job
  `admission-policy`): other identities and same names in another namespace, stamp tampering (dropped, blank, lookalike, wrong kind or key), the wait Job
  exemption abused (non-Job kinds, label or hook edits, previous-URL variants), subresources, dry-run, excluded resources and namespaces, and the grant
  expired, unlabelled or deleted. Tests only: no chart or policy change. The matrix also fails on any CEL evaluation error and waits for admission to see a namespace-label removal before asserting. Cases that pass on today's behaviour but let something through are marked `GAP:`.

- Tests only: the Postgres store tests (`internal/store/pg`) now cover every read inside a transaction and on the read-only reader, the mirrored-stream (sync) reads and writes with their refusals, and `Reader.Query` (package coverage with a database 70.8% to 85.8%).
- Tests: the ledger service loop and the witness binary (`Service.Step` and `Run` against a growing, refused, rolled-back, forked and unreachable witness, `FromEnv` validation, the key store's HTTP client, the keyring's cutover release, and `clearance-witness` argument, environment and listen failures).

### Breaking

- **The `clearance-observe-k8s` chart's defaults are product-neutral (OS-10).** A deployment
  that relied on the old defaults must set them in its values (docs/observe-k8s.md, "Defaults that left the chart"); with them
  set the render is the old chart's (a chart test pins it, as documents and rule text with the Deployment's rules checksum, for the CI values; the `calico-cni-pod-status` text lists the governed namespaces, so an upgrader writes the list of its own `protectedNamespaces`, Argo CD namespace and `rules.extraGovernedNamespaces`). The default
  rule set is named `observe-default` (version `2026.12.1`, was `observe-hangar` `2026.11.7`). Argo CD's application controller
  is one value, `argocd.applicationControllerServiceAccount` (`<namespace>/<name>`, default `argocd/argocd-application-controller`,
  upstream Argo CD's; the value the Argo CD agent chart's admission policy reads); `argocd.namespace` is empty (the controller's
  namespace) unless Applications live elsewhere. `rules.crossplaneSubject` and `rules.crossplaneCompositeKinds` default to empty
  (no Crossplane rule), and the `prometheus-operator-kubelet-service` and `calico-cni-pod-status` noise rules are no longer
  rendered; add them under `rules.extraNoise`, which now takes a rule's text and an `after: <rule>` place so a rule keeps its
  position. The new `productDomain` value moves the grant API group (`grantAPI` keeps the legacy group) and the annotation names
  (`rules.annotations.*` default to empty); with it empty they follow the group of `grantAPI`, which is `clearance.hangar.io` by
  default, so `clearance.hangar.io/grant`, `/rendered` and the strip list as before. An install whose `grantAPI` names another group
  now gets that group's names: set `rules.annotations.grant`, `rendered` and `strip` explicitly to keep the stamps it uses. An annotation name
  set explicitly is used as written. The collector's Application watches are not set by the rule set:
  which namespaces it watches is still set by `--watch-namespaces`, that is by `protectedNamespaces`, `argocd.namespace`
  (the controller's namespace by default), `rules.platformGitops.namespaces` and `watch.extraNamespaces`, so with `rules.override` set them too, and its `--grant-api` default is the legacy group, as the chart's. Chart comments that
  named clusters are generic. The boundary test now reads every chart's `values.yaml` and the embedded default rules and fails
  on a Hangar name; the only names it allows are the product's legacy API group and OpenShift GitOps' own service accounts.

### Deprecated

- `rules.argoControllerSubject` of the `clearance-observe-k8s` chart: use `argocd.applicationControllerServiceAccount`. It is
  still read (and wins over that value) until the next major chart version, as every renamed chart value is
  ([upgrade.md](docs/upgrade.md#chart-value-renames)); the install notes warn when it is set. When the alias names a controller outside `argocd` and Applications stay in `argocd`, set
  `argocd.namespace: argocd` too: the namespace is now taken from the alias, where the old chart's default was `argocd`.

### Fixed

- The `clearance-argocd-agent` chart's install notes for OpenShift GitOps (`notes.openshiftGitops`) no longer say to merge
  the sidecar into the `ArgoCD` resource: a `--type merge` patch replaces `spec.repo.sidecarContainers` and
  `spec.repo.volumes` whole and removes what is there. They now say to append (`oc edit`, or a JSON patch `add` at the end
  of each list). Notes text only; no rendered object changes.

- Docs and the values comments of the agent, observe-k8s and observe-aws charts: with the core in the same cluster,
  `networkPolicy.clearanceCIDRs` must cover the core's and the api's pod addresses and `clearancePorts` are their container ports.
  A NetworkPolicy is checked after a Service address is translated, so a Service ClusterIP never matches and the connections time
  out (seen on OpenShift with OVN-Kubernetes; Calico and Cilium behave the same) (docs/install.md, "The other charts' egress to the core").
- jwks workload authentication now works against API servers that serve the key set only as
  application/jwk-set+json (OpenShift). Every key set fetch (the local cluster's, a foreign cluster's and a CI issuer's)
  sends `Accept: application/jwk-set+json, application/json`; the discovery document keeps `application/json`. A failed
  fetch names its URL and HTTP status, and the readiness error names the step that failed (issuer discovery or the key set).

- The Argo CD plugin's kustomize edits (security hardening) end their flags with `--` before the first value for `set image`,
  `set replicas`, `add label`, `add annotation` and `add component` (as `nameprefix`, `namesuffix` and `namespace` already did), so
  a value from an Application's `spec.source.kustomize` that starts with `-` is never read as a flag. A kustomize component path
  that is absolute, or climbs out of the repository checkout (symlinks are resolved), is now refused as a source error naming `kustomize.components[i]`
  (also with `ignoreMissingComponents`, where Argo CD would skip a component it cannot find: the plugin is stricter here); `../../components/x` that stays inside the checkout
  still renders. No flag, value, chart or API change.
- The CMP conformance script (`tools/cmp-conformance.sh`) reads an Application's conditions again, for up to 60 s, before it
  reports a missing `hold:` line or a missing `CLEARANCE_CHART_REPOS` hint (never past the shared Application deadline), because Argo CD rewrites the conditions on each
  refresh and one read could land between two of them. Test script only; a condition that never appears still fails.
- The Argo CD plugin test for an outage at the render boundary (`TestAnOutageAtTheBoundaryStillGetsTheOutagePolicy`) is much less
  sensitive to timing: it now allows about 2 s for the work before the render and stops the render 500 ms short of its
  deadline (was 300 ms and 20 ms), so the short stalls of a loaded CI runner no longer fail it. A stall longer than those
  margins still could.
- The agent of `clearance-argocd-agent` has a `--wait-previous-url` flag (`CLEARANCE_WAIT_PREVIOUS_URL`, empty by default), set
  from `waitJob.previousURL`. Its exception scan now accepts a held wait Job that still carries the previous core URL for one
  release after `waitJob.url` changes, as admission and the grant-expiry webhook already did, so the rollover no longer
  records a false `deploy.exception`. Off by default; no new value, and the default render is unchanged.

## [0.68.2] - 2026-12-11

### Fixed

- CI and the release workflow's Go tooling move from Go 1.26.11 to 1.26.12, which fixes four standard-library `net/http`
  vulnerabilities govulncheck reports (GO-2026-7037, GO-2026-7049, GO-2026-7051, GO-2026-7052), so the vulnerability check
  passes again.

- `clearance chain verify --anchor` treats a head that is not 64 hex characters as a usage error (a message on stderr, exit 2)
  instead of comparing it and exiting 1; an uppercase head is accepted. `clearance trust-root build --out -` reports a failed
  write to stdout as `trust-root build: ...` on stderr and exits 1 instead of 0. A write to a pipe whose reader has closed is
  not covered: Go ends the process with SIGPIPE before the error can be returned. Only these two error paths change.

### Security

- Every image now builds with Go 1.26.12 (the `GO_IMAGE` build stage of all ten Dockerfiles, still pinned by digest), up from
  1.26.5. This fixes GO-2026-7037, GO-2026-7049, GO-2026-7051 and GO-2026-7052 in `net/http` and every earlier standard-library
  fix from 1.26.6 on. A new test, `internal/tools/goversion`, fails when a Dockerfile's `GO_IMAGE` Go version differs from the
  `go-version` / `GO_VERSION` the workflows use, or when those workflow values disagree with each other.

### Documentation

- A ten-minute quickstart on kind (`docs/quickstart-kind.md`, `hack/quickstart-kind.sh`): a throwaway cluster with Argo CD,
  the Clearance core and the `clearance-cmp` plugin from the latest release, one protected Application held for a person
  and then cleared and synced, and a `cleanup` step that deletes the cluster. No product code change.

## [0.68.1] - 2026-12-10

### Fixed

- The NetworkPolicies of `clearance-argocd-agent` (the agent and the grant-expiry webhook), `clearance-observe-k8s` and
  `clearance-observe-aws` allow DNS egress on 5353 as well as 53 (UDP and TCP, to the same peers), so their pods resolve names
  on OpenShift, whose DNS pods listen on 5353 behind the Service's 53. No new value; nothing else in any render changes.

- The OpenShift example values and the CI overlay now drop the default `k8s-app: kube-dns` label from the DNS egress
  selector (`k8s-app: null`), so the rule selects the OpenShift DNS pods. No chart default or template change.

### Documentation

- `docs/cli.md` documents `clearance chain verify`, `clearance chain clear-suspect` and `clearance trust-root build`: usage,
  every flag with its default, the environment each reads, and the exit codes. `docs/consumers.md` links the chain alerts to them.

- The `clearance-cmp` error codes table in `docs/install-argocd-plugin.md` is now generated from the plugin's code list
  (`go generate ./providers/argocd/cmp`, texts in `errors_docs_test.go`), and a test fails if a code is missing from it or
  it is stale. The rows are now ordered by class, then by code. No product code change.

## [0.68.0] - 2026-12-10

### Added

- The `clearance` chart's Slack deployment reaches the core and the api over https when plain http is off. With
  `tls.plainHttp: false` and `slack.tls.caConfigMap` set, `CLEARANCE_URL` and `CLEARANCE_API_URL` are
  `https://...:<tls.port>` and the chart renders; without the CA ConfigMap it refuses, naming the value. The web UI and
  clearance-grc keep their refusal. A `clearance.internalURL` helper builds the URL (the api's core URL is unchanged); no new value.

### Fixed

- Argo CD agent: each `deploy.outcome` now carries `source.name` (`argocd-agent`) and a stable `source.event_id` (the
  operation key, or its SHA-256 hex when that is not printable ASCII of 1 to 256 bytes), so the core de-duplicates it.
  With `--leader-elect`, an outcome the old leader posted but had not saved is no longer recorded twice by the new
  leader. A `duplicate: true` answer is treated as success: the agent saves its state and does not retry. The
  `--repost-on-start` default (off) is unchanged. A repeated `deploy.outcome` re-notifies the signer, so an outcome
  whose first answer was lost is still attested. No API, schema, chart value or flag change.

## [0.67.0] - 2026-12-10

### Added

- Chart `clearance`: a second Service, `<core name>-status`, with the core's selector and ports and `publishNotReadyAddresses: true`,
  always rendered (no new value). It keeps the core's endpoints while the core is not ready, for readiness reads only; ordinary
  clients keep using the core Service. The chart-issued core certificate (cert-manager) also names the `-status` Service, so an
  `https` status URL verifies.
- Argo CD PreSync wait (`clearance-wait`): a flag `--status-url` (environment `CLEARANCE_STATUS_URL`). When set, the wait reads
  `/readyz` from that base URL (the core's `-status` Service) and every other request still goes to `--url`, so a chain-suspect
  core, which its own Service drops, still stops the wait at once with the chain-suspect reason. Validated as `--url` is (no credentials, query or fragment, not even an empty `?` or `#`; the plugin applies the same check); unset,
  nothing changes. The plugin's new optional setting `CLEARANCE_STATUS_URL` passes it to the wait Job.
- Chart `clearance-argocd-agent`: `waitJob.statusURL` (empty by default). When set, the admission policy's exemption, the agent's
  exception scan and the grant-expiry webhook (`--wait-status-url`) admit the wait Job's `CLEARANCE_STATUS_URL` with exactly
  that value, and refuse any other. Empty, the rendered chart is as in 0.66.0. Order matters: set `waitJob.statusURL` first
  and let it roll out, then the plugin's `CLEARANCE_STATUS_URL`; in Deny mode the policy refuses the wait Job's third variable
  until its pin exists. `docs/upgrade.md` says how to set both for chain-suspect recovery.

### Fixed

- Removed a stray build binary (`providers/argocd/cmp/cmp`) from the tree; CI now refuses tracked binaries and files over 5 MB
  outside `testdata/`, and `.gitignore` lists the binaries `go build` leaves in each main package directory.

## [0.66.0] - 2026-12-09

### Changed

- Argo CD PreSync wait (`clearance-wait`): while it waits it reads the core's `/readyz` at most once every 30 s. If the core
  answers 503 `chain-suspect` (it can record no decision), the wait stops at once with exit 2, the code it would have reached at
  its timeout, and prints the first bad record's seq and reason to stderr, instead of running out its whole timeout with the
  ordinary timeout message. An error or any other answer from `/readyz` changes nothing. Through the chart's core Service a
  chain-suspect core is out of the endpoints (its `/readyz` answers 503), so the wait times out (exit 2) without the
  chain-suspect reason; the message shows when the wait reaches the core pod directly (for example via port-forward). No new
  flag, setting or exit code.

- A change held for an owner seat whose owner group has no members now says so: the reason on its `deploy.request`
  record ends with `owner group <ref> has no members; the owner seat cannot be filled (fix the owner in the catalog,
  or break-glass)`, and the core logs a warning. The change is registered and held exactly as before. The file
  directory answers from its groups and the Backstage directory from the group entity's `hasMember` relations; an
  error, a timeout or a directory without the lookup adds nothing.

### Added

- A private CA for an https core in observe-k8s and clearance-slack, and in the observe-aws chart. observe-k8s takes `--ca-file`
  (`CLEARANCE_CA_FILE`) for its records client and its feeds; clearance-slack reads `CLEARANCE_CA_FILE` for the client that calls the
  core and the api only (Slack's own endpoints and the IdP keep the system roots). The charts gain `tls.caConfigMap` and `tls.caKey`
  (observe-k8s, observe-aws) and `slack.tls.caConfigMap` and `slack.tls.caKey` (clearance), rendered as the env var, a read-only mount
  and a ConfigMap volume. Only the ConfigMap name defaults to empty; the key defaults to `ca.crt`. An empty ConfigMap name omits the env var, the mount and the volume, so default renders are unchanged. The chart's Slack deployment still reaches the core and the api over plain HTTP (`CLEARANCE_URL`, `CLEARANCE_API_URL`); the CA file is for a standalone clearance-slack given explicit https URLs.

- observe-k8s keeps what a ValidatingAdmissionPolicy in Audit mode reported on a request that succeeded. The observation's
  new optional `action.admission_audit` (text, 3,500 characters at most, only on an action that succeeded) holds the
  `validation.policy.admission.k8s.io/*` audit annotations, and the pipeline has a new CEL fact `vap_audit` (true for a
  succeeded write whose annotations carry a `validation_failure`). Such a write is never dropped by a noise rule or counted
  out as not a change; it is recorded when it is in scope. A refused request, `vap_denial` and `refused_reason` are unchanged.
  **Upgrade the core before observe-k8s:** an older core refuses an observation that carries `action.admission_audit`
  ([upgrade order](docs/upgrade.md#compatibility-as-data)).

- A plan test for the coverage statement (`TestCoverageStatementPlansOnABusyScope`): on a scope of 20,000 observations
  and 20,000 assessments in 24 hours, with 50,000 older records and 7,000 older health records, every query `GET
  /v1/coverage?scope=` sends reads the index of its kind with no sort, and the health look-back and the audit-gap read
  do not walk the scope's history. The docs say how to check that the background indexes are valid
  (`pg_index.indisvalid`) and that coverage reads are slow until they are.

## [0.65.0] - 2026-12-08

### Fixed

- Argo CD agent: an Application an exemption released, and that the rule gates again, now waits for the core to take its
  protected pair like every other switch while the core is reachable (the agent's last call to it got a 2xx or 4xx answer; a 3xx, a 5xx or no answer counts as unreachable). Before, it was switched at once, so if the report failed or was refused, or the
  5,000-pair cap left its pair out, its changes could clear at tier 0 until the core held the pair. With a 5xx or no answer from the
  core it is still switched at once: the plugin registers nothing then, and the switch stops the Application rendering
  unprotected. The agent's reads of the core (`/v1/protection`, `/v1/breakglass`) keep the HTTP status, so a 429 on them counts as an answer, and an exemption recheck that runs out of its deadline counts as no answer.

### Added

- **An opt-in alert rule for the chain's health (FS-8).** New chart values `core.alerts.enabled` (default `false`: nothing is
  rendered), `core.alerts.labels` (`{}`, on both objects, for the operator's selectors) and `core.alerts.verifiedStaleAfter`
  (default `50h`, one unit). Enabled, the chart renders a `PodMonitor` for the core pods and a `PrometheusRule` with
  `ClearanceChainSuspect` (critical, `clearance_chain_suspect == 1`, `for: 0m`) and `ClearanceChainVerificationStale` (warning: no
  clean background pass within `verifiedStaleAfter`, `for: 2h`, held by series continuity: any evaluation that finds no matching series resets it, and it carries across a container restart in the same pod only while the series stays present at every evaluation; a first pass gets up to 2 h of room, less when a pending timer carried across a same-pod restart, and the alert fires if it has not completed by then). Both rules select the release's own series by namespace and the pod's instance label (`podTargetLabels`). Needs the Prometheus
  Operator's CRDs. The chart refuses to render when it is enabled and `core.metricsListen` is empty, and when
  `verifiedStaleAfter` is not longer than `core.verifyInterval`, and when `core.extraEnv` sets `CLEARANCE_VERIFY_INTERVAL` (set `core.verifyInterval` instead). The default render is unchanged. Listed as Beta in
  docs/consumers.md; the rules have a `promtool test rules` case in the render tests.

- `clearance-witness` chart: `fullnameOverride` (default empty; when set it names every object, truncated to 63 characters) and
  `persistence.existingClaim` (default empty; when set the Deployment mounts that claim and the chart renders no
  PersistentVolumeClaim), so an existing witness and its state can move onto the chart. `nameOverride` is now documented.
  The chart's own claim is named `<fullname>-state`, appended after the fullname is truncated, so with a 63-character
  override it is 69 characters (a claim name may be up to 253). With both values empty and the tested values
  (`existingSecret: clearance-witness-key`) the render parses to the same resources as the previous release (compared as
  decoded documents against a golden file; the YAML text differs only in that names are now quoted). Other values can
  render differently: an `existingSecret` such as `true` used to render a YAML boolean and now renders a string. The chart README has a section on renaming an installed release in place (pause the callers, scale the old
  Deployment to 0 and wait for its pods to exit, then one `helm upgrade` that keeps the release's other values and sets the
  new `fullnameOverride` and `persistence.existingClaim` to the current claim; the Service is renamed too, so repoint the
  callers before resuming them) and an "Adopting an existing witness" section: pause the callers that request cosignatures, stop the old
  witness and wait for its pods to exit, put its state at `state.json` in the claim root (a missing file is empty state),
  check from a debug pod (the image has no shell), before the new witness starts, that the witness uid can create and
  remove a file in the claim root and replace `state.json` (a sticky root, `t` or `T`, is checked) and that the persisted
  per-log sizes and roots are exactly the recorded ones, then set `persistence.existingClaim` together with
  `fullnameOverride` and install. Afterwards sizes may grow and roots change as valid checkpoints are
  cosigned. Every rendered name, the claim reference and the signing-key
  `secretName` are now quoted, so a name such as `true` or `123` stays a string.
- **Choose the glob engine for the Argo CD version (CF-5, Beta).** The plugin sidecar's `CLEARANCE_ARGOCD_GLOB` (`3.5`, the
  default and today's behaviour, or `3.6`) selects the matcher for a Directory source's `include` and `exclude`; the agent
  chart's `argocd.globEngine` renders it only into the sidecar patch printed in the chart's notes (the OpenShift GitOps
  preset); on any other install set the variable in the sidecar's `env` yourself. `3.6` uses a vendored copy of gobwas/glob v1.0.0 (`internal/argosrc/globv1`, MIT,
  recorded in `NOTICE`), so on Argo CD 3.6 with `CLEARANCE_ARGOCD_GLOB=3.6` set the gate and Argo CD agree on `a/**/c.yaml`, an unclosed `{` and a trailing `\`.
  The value is trimmed; unset, empty or blank selects `3.5`; a value other than `3.5` or `3.6` stops the plugin at start. Off by default; no new module dependency.

- **An opt-in metrics listener for the core (FS-7).** `CLEARANCE_METRICS_LISTEN` (`host:port`; unset: off, no listener)
  serves `/metrics` in the Prometheus text format on its own port: the Go runtime's memory, goroutines and GC numbers (the
  same series as the api's, now written by one shared `internal/runtimemetrics`), the deprecation counter, and the
  verify-progress gauges `clearance_core_verify_records` and `clearance_core_verify_total_records`. The listener opens with
  the service port, before the chain is verified, so the gauges can be scraped while the core starts. Numbers only, and
  unauthenticated: the network is the control. New chart values `core.metricsListen` (default `""`, off; declares the
  `metrics` port) and `networkPolicy.core.metricsFrom` (peers allowed to scrape it, none by default), mirroring
  `api.metricsListen` and `networkPolicy.api.metricsFrom`. The default render is unchanged. Listed as Beta in
  docs/consumers.md. The 0.64.0 note that "the core has no /metrics listener yet" no longer holds.
  The chart now refuses a `core.metricsListen` or `api.metricsListen` whose port is not a number from 1 to 65535 (a
  named port such as `:http` used to render `containerPort: 0`; `values.schema.json` now describes both values), and reads
  the port as decimal (`:02000` is 2000).

- **Signed verified checkpoints, and starting from one (FS-4).** After the chain verifies from genesis, the core writes a
  checkpoint of the verified count (`count`, `head`, origin) to the new table `clearance_verified_checkpoints`, signed by the
  ledger log key (else the `CLEARANCE_SIGNING_KEY_FILE` key), and the next start verifies only the records after the newest
  checkpoint whose signature verifies with a key the core holds. A chain shorter than a signed checkpoint, or whose record at the
  checkpoint has another hash (a rewrite from an earlier record, however consistent), is refused at start with a named error;
  a checkpoint that does not verify (or is malformed, including an infinite time) is skipped and logged, and the start falls back to
  genesis. A checkpoint is never replaced: when a row already exists for the count (for example one signed by a rotated-out key),
  the core logs that it was not replaced instead of success. The start logs where it began.
  Migration 5 (`verified-checkpoints`) is an expand migration: the release before runs on its schema. The first start after the
  upgrade verifies from genesis and writes the first checkpoint. This ships in one release with the background verification of
  the chain's start (FS-5). The signed encoding is in `docs/core.md`, with a test vector.
- **Background full verification, and the chain-suspect state (FS-5).** The core re-verifies the whole evidence chain after it
  serves: once after the start (at once after a start from a checkpoint, about a minute after a start from genesis), then again
  `CLEARANCE_VERIFY_INTERVAL` after each pass ends (new; the wait between passes, a Go duration, default 24h, at least 1h; chart
  `core.verifyInterval`). A pass reads the chain on the read pool, without the writer lock, up to the count the core itself had
  committed when the pass began: rows removed from the tail (or every row) are a bad record, not a shorter clean pass. A clean
  pass writes a signed checkpoint (with a key) and sets the gauges `clearance_chain_verified_count` and
  `clearance_chain_verified_timestamp_seconds`. A bad record, for instance one edited in place, puts the core in
  **chain-suspect**, which a restart does not clear (the core refuses to start on a bad record the start's own check reaches;
  otherwise, with the marker of CF-7 below, it starts in chain-suspect again and runs no pass, until an operator clears it; a
  tail rewritten consistently above the newest signed checkpoint and above any witnessed ledger checkpoint is caught only by
  that marker; the evidence ledger checks the witnessed prefix, not a rewritten tail beyond its checkpoint, so it does not detect that
  rewrite: an alert on the chain-suspect `/readyz` answer, or on `clearance_chain_suspect` when the opt-in metrics listener is on, reports the marker, and only those alerts cover that case): every write answers 503 (now declared, as `ErrorResponse`, on the gate's write routes and
  on `POST /v1/provenance` in `contract/clearance-core.json`), `/readyz` answers 503 with the new body
  `{"state":"chain-suspect","seq":N,"reason":"..."}` (a new `oneOf` member of the 503 answer; `Starting`'s `state` is now declared
  as `verifying` or `starting`, the values it always took, so a chain-suspect body matches only the new member), the core logs at
  error level and `clearance_chain_suspect` is 1. The promise in `docs/core.md` is rewritten: the core verifies every record since
  the last signed checkpoint before it serves and keeps re-verifying the whole chain in the background, so an edit of an old
  record is caught after the start, not before it; the interval is the wait between passes, not a bound on detection.
  `docs/upgrade.md` separates the recovery for a chain shorter than a checkpoint from a chain that disagrees with one, and
  checks a restored chain with `clearance chain verify --anchor` against a signed checkpoint (it checks only the prefix the
  checkpoint covers, so the backup must be trusted for other reasons; a chain head is not comparable with a
  witnessed ledger root, which the core compares itself: at a start from genesis, and in the first background pass after a start from a verified checkpoint). Ships
  with FS-4.
- **The evidence ledger opens in time proportional to the new records (FS-6).** When the store started from a signed verified
  checkpoint, `ledger.Open` audits the volume's entries against the chain only from that checkpoint's count, writes the
  entries the volume lacks reading only those records, and no longer recomputes the witnessed root from every leaf; a chain
  shorter than the last witnessed checkpoint is still refused at once. The start compares the chain with the witnessed root only on a start from genesis; after a checkpoint start, a rebuilt (empty or lost) volume, or a rewrite of the chain below the range the start audits, serves until the first background pass finds the mismatch, while a rewrite inside the audited range is refused at start as `AlteredRow`. What the short start leaves out moves to the
  background verification: each pass also audits every volume entry against the chain from record 0, compares the volume's
  root, from its hash tiles, with the chain's at the size it audited, and compares the chain's root with the last witnessed
  checkpoint's; an altered entry, a root mismatch or a chain shorter than the volume puts the core in chain-suspect (the
  `/readyz` 503 above), with the seq of the altered entry for an altered entry, and the seq of the last record of the tree the finding compared for a root or length finding. A restore validated on a start from a
  checkpoint waits for that first pass (docs/upgrade.md). A lost or empty volume is still rebuilt in full at start, which reads the whole chain and is slow. No
  setting, route or chart value changes.
- **A chain-suspect finding survives a restart until an operator clears it (CF-7).** When a background pass enters
  chain-suspect, the core also writes a marker to the new table `clearance_chain_suspect` (`id`, `seq`, `reason`, `found_at`,
  `cleared_at`, `cleared_by`, `cleared_reason`, `recorded`); a failed insert is logged at error level and the in-memory state
  holds only until the core stops: a restart then finds no marker and can start writable. A core of the release before ignores the
  marker (it does not know the table), so a rollback can start writable; its start verifies the whole chain from genesis, so a bad record still there refuses the start; a record changed after that start goes undetected until the next restart, because it has no background pass or chain-suspect state. Every start reads the uncleared marker with the lowest `seq` and, if there is one, starts in chain-suspect with
  its `seq` and `reason` (writes 503, the same `/readyz` 503 body, `clearance_chain_suspect` 1, reads answer, no background
  pass), with or without a key; no new change attestation is signed or logged once the core is in chain-suspect (only one already in flight finishes; the attestor leaves the outcomes queued, counting no retry, and a start after the clear catches up: a signature and a transparency-log entry cannot be taken back, and the attestation record could not be written; the queue is in memory and the catch-up scans only the chain's last 2,000 records, so an older outcome is not queued again; entering chain-suspect is serialised with signing: no new signing starts once the state is set, while a signing already in flight finishes, and may add its transparency-log entry after the state is visible; the pass that found the bad record waits for it before going on); the start's own writes (the signing key, the directory file's record, the start checkpoint, refused before it is signed) are
  refused and logged without stopping it; a configured signing key that is not yet published is then not used to sign (it could not be
  verified offline), while a key already published and active (not retired or revoked) stays in use; with no signer the hosted statement page still verifies existing statements (it needs the issuer and the statement's stored key, not a signer). So a tail rewritten consistently above the newest signed checkpoint, once found, is no
  longer accepted and signed over after a restart. The new command `clearance chain clear-suspect --dsn <DSN> --reason "<text>"
  [--by <name>]` (`--by` defaults to the OS user) clears every uncleared marker and prints them; it refuses an empty reason and
  does not need the core stopped. The next start appends one `audit.event` (action `chain.suspect.cleared`) per cleared marker,
  (only at a start that succeeds with no uncleared marker left), holding the finding's `seq`, `reason` and `found_at` and the clear's `cleared_by`, `cleared_at` and `cleared_reason`, and sets
  `recorded` in the same transaction; if that append fails, the error is logged and the start goes on, the clear is not yet in the chain, and the next start tries again (check the start's log); then the check runs as before, with three outcomes: a bad record in the range the start verifies refuses the start (no marker is written); a bad
  record only the background pass finds enters chain-suspect again with a new marker; and a tail rewritten consistently above the newest signed
  checkpoint and outside the witnessed ledger's coverage passes both, is not found again, and can be signed over after the clear. Migration 6 (`chain-suspect`) is an expand migration: the release before runs on its schema (it ignores the
  marker). With a minted ledger key and no key row yet, a start on a chain-suspect store fails (the first key is minted through
  `Atomic`, which it refuses). Someone who can write to the database can also delete the marker: it guards against a careless or automated restart,
  and the evidence ledger guards against a database-level attacker. `docs/install.md` adds "Detecting tampering" (turn the
  ledger on; an example alert on `clearance_chain_suspect == 1`), and `docs/upgrade.md` the recovery: investigate, restore if
  needed, clear with a reason, restart.

### Changed

- CI no longer checks out the Autopilot repository to compare the embedded agent-definition schema. The schema is published
  with each release (`agent-definition.schema.json`), and Autopilot's CI compares its own copy with that asset. The local
  check (`CLEARANCE_AGENT_SCHEMA`) is unchanged. Build, install and run need nothing outside this repository.

### Security

- **CF-1: a pair the plugin still uses never drops out of protection.** The Argo CD agent kept an Application whose own
  environment label disagreed with its namespace's out of its protected-pair report, and does not rewrite such an Application
  (it is blocked). The plugin kept registering that Application's changes under the old pair, the next full report left the
  pair out, and the core cleared those changes at tier 0 (`unprotected`) unless the environment is on
  `CLEARANCE_PROTECTED_ENVIRONMENTS`. The report now also holds the pair of every plugin source on each Application that asks
  for protection (`PARAM_APP` and `PARAM_ENV`, read from the cluster on every pass, so it holds across an agent restart and a
  lost state). While the Application asks for protection, a pair leaves the report only once a rewrite has landed and been
  read back, or the Application is gone. An opt-out is the exception: the owner asked for no protection, so the pair is
  reported removed before the Application is put back, as before. An Application is rewritten to a target pair only after the
  core holds that pair (after a report that got no answer, only once a later report is acknowledged), including from a source
  with no valid pair; at the cap, spare report slots go to Applications the agent can rewrite first; the re-gate of an Application an exemption had released waits too while the core is
  reachable, and switches at once only when the core gave no answer (the plugin then registers nothing). Outcomes and refusals of an Application
  with exactly one plugin source are attributed to the pair that source carries, so an outcome after a relabel attaches to the
  change that was registered; with two or more plugin sources they keep the agent's own resolution (the report still holds
  every source's pair). A relabel of so many Applications that old and new pairs together pass the core's 5,000-pair report cap is done in batches across passes (carried pairs are never dropped to make room; the agent logs how many wait). If carried pairs alone fill the cap nothing can move: the fleet must carry fewer than 5,000 distinct pairs, and the agent logs and shows the stall in its status (`core/protection-cap`) while every carried pair stays protected. No API, schema, chart value or flag changes. Upgrade by deploying the new agent.

## [0.64.0] - 2026-12-07

This release has **one schema migration**, 4 (`outcome-lookups`), an expand migration: two partial indexes, built by the
migration itself before the core serves. A core of the release before runs on the new schema, so rolling back to 0.63.0 works.
On a long chain, plan for the first start of this release to wait for the index build (`docs/upgrade.md`). The core's start
changes too (FS-3): it listens before it verifies the chain, answers `/healthz` 200 and `/readyz` 503 with its progress until
it is ready, and the core chart's resource defaults are now requests of 500m CPU and 128Mi memory with a 512Mi memory limit
(was 50m, 64Mi and 256Mi; still no CPU limit). It also carries release lines from `release/X.Y` for patch releases of an older
minor version, the published witness chart and the contract and schema release assets, a deprecation registry, the
embedded clearance-ui 0.3.0, the start-time measurement (FS-1) and database lookups for outcomes and statements (FS-2), the golden corpus as release assets (PC-6), bounded reads of a sync stream (CF-3), and a glob parity test between Argo CD 3.5 and 3.6 (CF-2).

**Upgrade note: the Argo CD provider's labels and release-id annotation are no longer built in.** An install that relied on
the app label, the environment label and the release-id annotation names that were built in must now set all three (agent
chart `labels.app`, `labels.env`, `annotations.releaseId`; sidecar `CLEARANCE_APP_LABEL`, `CLEARANCE_ENV_LABEL`,
`CLEARANCE_RELEASE_ANNOTATION`), on the agent and the sidecar alike. Unset, the app is the Application's name, there is no
environment label, and last-known-good entries from the previous plugin are served only in the cases the Breaking entry
below lists. Read it and `docs/upgrade.md` before upgrading.

### Added

- **CF-2: glob parity between Argo CD 3.5 and 3.6.** A test-only module (`internal/argosrc/globparity`, not imported by the core) runs
  directory include/exclude patterns through Argo CD 3.6's matcher (gobwas/glob v1.0.0) and compares them with the plugin's
  (v0.2.3, as Argo CD 3.2 to 3.5); CI runs it and fails on a difference not listed with a reason. Seven cases differ and are
  listed in `docs/install-argocd-plugin.md`: one is a common pattern (`a/**/c.yaml` matches `a/c.yaml` on 3.5 and the plugin,
  not on 3.6), the other six are malformed or unusual patterns. The plugin keeps 3.5's answers. No behaviour change.
- **PC-6: the golden decision corpus is a release asset (beta).** The release attaches `golden-corpus.jsonl` and `golden-subjects.jsonl` (from `testdata/golden/`), covered by `SHA256SUMS`, and `docs/consumers.md` lists them: the decision-replay corpus, and the gate subject corpus with the gate policy each line was recorded under.
- **FS-3: the core listens before it verifies the chain, and says how far it is.** `clearance core` opens its listeners
  first and serves only `/healthz` (200) and `/readyz` until the store has verified the chain from genesis and the server is
  built; every other path answers 503 meanwhile. `GET /readyz` answers 503 with the new body
  `{"state":"verifying","verified":N,"of":M}` while the chain is re-hashed and `{"state":"starting"}` for the rest of the start
  (published in the contract as the new `Starting` schema: `/readyz`'s 503 is `oneOf` `Ready` and `Starting`; `Ready` is unchanged). Once ready, the full handler takes over on the
  same port and the 200 body is unchanged. A SIGTERM during verification stops the core cleanly. The progress is also kept as
  the gauges `clearance_core_verify_records` and `clearance_core_verify_total_records` (`core.StartProgress.WriteMetrics`); the
  core has no `/metrics` listener yet, so nothing scrapes them.

- **Start-time measurement (FS-1).** Start time grows with the chain: the core verifies the whole evidence chain before it
  listens. `tools/startbench.sh N` generates an N-record chain in a local PostgreSQL (`internal/store/pg/chaingen`, test
  tooling) and prints verify throughput (records/s), start seconds and peak RSS per core; `BenchmarkVerifyStream` and
  `BenchmarkOpen` run at `GOMAXPROCS=1`, and a 10,000-record smoke test runs in CI. `docs/install.md` has a Sizing note with
  the measured numbers. No startup behaviour changes.
- **Release lines: patch releases for an older minor version.** `release.yaml` now also accepts a tag `vX.Y.Z` with `Z > 0`
  whose commit is on `origin/release/X.Y`, provided that branch is covered by every ruleset that covers `main` (checked
  through the rules API; the run fails if it is not). A tag on `main` behaves as before. A tag from a release line publishes
  only its exact version (the release already pushed no floating image or chart tags) and creates its GitHub Release with
  `--latest=false`, so `latest` does not move. The check is `tools/release-line.sh`, tested by `tools/release-line_test.sh`
  in CI (`release-assets` workflow); `docs/releasing.md` describes cutting a line. No release branch exists yet.
- **A Clearance UI section on the consumer page** (`docs/consumers.md`): the package tag, the tarball and its sha256 (from
  `web-ui.lock`), and a link to clearance-ui's host contract, which marks each of the package's exports stable or beta and
  describes the two identity models. `docs/web.md` links the contract too. Docs only.

- **A test keeps `docs/consumers.md` true (`internal/tools/consumerspage`).** It runs with `go test ./...` and fails when a chart the release workflow pushes, or a release asset it copies into `dist/`, is missing from the page or the page lists one that is not published; when the check-run names, title prefix or comment marker differ from `internal/githubapp`; or when an action's inputs and outputs differ from its `action.yml`.
- **Clients tolerate a newer core.** The Go and Python clients now ignore a field in an answer that they do not know, so a core
  that has added fields to its answers does not break an older client. The new `Options.StrictResponses` (Go) and
  `strict_responses=True` (Python) restore the old strict decoding, where an unknown field is `ErrBadResponse` / `BadResponse`.
  A wrong JSON type and data after the JSON value are refused in both modes (the Python client also refuses a missing required
  field). The clients' own tests decode strictly, so a contract change without a client update still fails their CI.
  `Options.AllowUnknownFields` (Go) and `allow_unknown_fields` (Python) are deprecated and ignored; they are still accepted so
  existing code compiles and runs.
- **The sync receiver verifies witness cosignatures on mirrored checkpoints (C-25a).** New setting `CLEARANCE_SYNC_WITNESS_KEYS_FILE` (chart
  `sync.receive.witness.keys`, a ConfigMap of public cosignature verifier keys, one per line, the form `clearance ledger keygen --witness`
  prints) and `CLEARANCE_SYNC_WITNESS_MIN` (chart `sync.receive.witness.min`, default 1). With keys, a mirrored checkpoint on
  `POST /v1/sync/checkpoints` or on a checkpoint stream's `POST /v1/sync/records` batch must carry valid cosignatures of at least that
  many distinct witnesses, and none that names a configured witness may fail: otherwise `409 witness-unverified` (a new code in the
  vocabulary and `contract/sync.schema.json`), a `sync.refused` record, nothing stored. Checkpoints and attestations stored before the
  keys were set are re-verified when `GET /v1/sync/streams/{id}` reads the stream (at most 512 unverified notes per read, remembered per
  process): the new optional `witness` member of the answer gives `status` (`verified`, `failing`, `partial`, `none`) with counts and the
  failing notes by kind and size, and `/readyz` `sync_receive.witness` counts verified, refused and stored-failing notes. A failing stored
  note is reported and never deleted. With no keys configured nothing changes: no check, no new member, no new counter. Not in this
  release: `unknown_kinds` and `lag_hint` content.
- **OpenShift support: the app label, environment label and release-id annotation are settings.** The agent chart takes
  `labels.app`, `labels.env` and `annotations.releaseId`; the agent reads them as `--app-label`, `--env-label` and
  `--release-annotation`, and the plugin sidecar as `CLEARANCE_APP_LABEL`, `CLEARANCE_ENV_LABEL` and
  `CLEARANCE_RELEASE_ANNOTATION` (the chart's NOTES print them). Empty, the default, is the built-in fallback: the app is
  the Application's name, there is no environment label, and the release id is the plugin's own stamp. No other platform's
  label domain is spelled in `providers/argocd` any more (a boundary test holds it). An install that relied on the names
  that were built in must set the three values; the sidecar and the agent must be set alike.
- **The consumer page, `docs/consumers.md`.** One table of every artifact a release publishes with its location, how to verify it and a stability word; what is stable, beta and internal; the version policy (one release version, each contract document's own revision, what a breaking change needs while the core is 0.x); the deprecation rule; and the names that follow the product domain. The check-run names and the actions' inputs and outputs are in their own tables.
- **Published schemas for the policy bundle and for `clearance.yaml`.** `schemas/policy.schema.json` (`clearance.policy/v1`)
  and `schemas/clearance-yaml.schema.json` (a repository's `clearance.yaml` as sent in a registration's `policy`), in the
  same dialect and product-domain `$id` form as the other published schemas, embedded as `schemas.PolicyV1` and
  `schemas.ClearanceYAMLV1`. Each is derived from the parser that reads the format (`decide.ParsePolicyBundle` and
  `gate.Policy.Tightened`), and a test holds the schema and the parser to the same verdict on a table of edge cases and
  validates every policy file and `clearance.yaml` in `docs/examples`, `testdata` and `tests`, plus a known-invalid fixture
  for each that must be rejected with the failing path. New worked examples: `docs/examples/clearance.yaml` and
  `docs/examples/policy-bundle.json`. Linked from `docs/core.md` and `docs/gate.md`.

- **Release assets: the contract documents, the schemas and a `SHA256SUMS` file.** Each release now attaches `clearance-core.json`,
  `clearance-api.json`, `sync.schema.json`, every `*.schema.json` under `schemas/`, the beta `agent-definition.schema.json` and a
  `SHA256SUMS` covering every asset (`tools/release-assets.sh`).

- **The witness chart is published with each release.** `clearance-witness` is packaged at the tag's version, pushed to `oci://ghcr.io/<owner>/charts`, signed keyless, and listed with its digest in the release notes and the signed image manifest, like the other charts.

- **`GOVERNANCE.md`, `.github/CODEOWNERS` and an "Open source and Clearance Cloud" section in the README.** They say how
  the project is run and reviewed today (one maintainer, required checks, no required approval yet), that a second
  maintainer is sought, after which one approval from a maintainer other than the author becomes required, and what
  stays open source, with the promise that a feature released here stays here under the same licence.
- **OpenShift support: the PreSync wait Job takes its IDs from `podSecurity.ids`.** The plugin builds the wait Job with uid and gid
  65532 by default (`fixed`, unchanged byte for byte). The new plugin setting `CLEARANCE_POD_IDS=platform`, matching the agent
  chart's `podSecurity.ids: platform`, omits `runAsUser`, `runAsGroup` and `fsGroup` from the Job's pod and container security
  contexts, so the Job runs under the `restricted-v2` SCC without widening it; `runAsNonRoot`, the read-only root filesystem,
  dropped capabilities, no privilege escalation and `RuntimeDefault` seccomp stay. With `platform` the admission policy's
  exemption identifies the Job by its injected label, the PreSync hook and the pinned image and URL, exempts a Job that sets no
  ID and does not exempt one that sets any (65532 included), which the policy then treats like any other unstamped write: refused in
  Deny, a warning in Warn, subject to the ordinary grant checks; the agent's exception scan and the grant-expiry webhook skip the same form
  (new flag `--wait-pod-ids`, set by the chart). The `nonroot-v2` workaround in `docs/install-openshift.md` is removed. The
  live check on OpenShift is still owed: nothing was run under `restricted-v2`.

- **OpenShift and KServe support: DNS egress to `openshift-dns` on 53 and 5353.** New chart value `networkPolicy.dns.ports`
  (default `[53]`, so the default render is unchanged): the ports the DNS egress rule opens, each on UDP and TCP. The OpenShift
  overlay and `docs/examples/openshift/` set it with `networkPolicy.dns.namespace: openshift-dns` to `[53, 5353]`, so the example no
  longer needs a DNS `extraEgress` entry. The rule selects the namespace by its name label and opens 5353 to no other namespace.
  The live check on OpenShift is still owed.

- **Every GitHub Action is pinned by commit SHA.** The workflows and the `terraform/` and `register/` composite
  actions you run in your own CI now pin each third-party action by full commit SHA with its version in a comment,
  so a moved tag cannot change what runs. The new `actions-pinned` check keeps it that way, and Dependabot now
  also updates the actions in `terraform/` and `register/`.

- **OpenShift and KServe support: the group directory from a file (OS-13).** `CLEARANCE_DIRECTORY_FILE` names a YAML file
  (`apiVersion: clearance.directory/v1`: `groups` with `members`, `apps` with an `owner` group) that serves the gate's group, owner
  and owned-apps lookups for an install with no Backstage, so the approver rules work unchanged. Parsing is strict. The core
  refuses to start with it and `BACKSTAGE_URL` both set, or with an invalid file; it re-reads the file without a restart, records a
  valid new file as `directory.load` with the file's hash, and keeps the last good file when a new one is invalid (`/readyz` reports
  it in a new `directory` field). Chart values `directory.groups`, `directory.apps`, `directory.existingConfigMap`,
  `directory.pollSeconds`. `clearance doctor directory` checks a file. The file schema, the settings and the chart values are
  public contract. The OIDC groups claim is later work and not part of this. The live check on OpenShift is pending.

- **OpenShift and KServe support: the install guide (OS-6).** `docs/install-openshift.md` and `docs/examples/openshift/` (a values file for the
  core and api, the agent and observe-k8s charts beside the `ArgoCD` patch). Status Draft: nothing was run on an OpenShift cluster, the
  guide marks each step Rendered or Read, lists every owed live check, and states its known limits (the PreSync wait Job's live
  run under `restricted-v2` is not checked, the DNS egress rule's port, no admission cover for cluster-scoped kinds).
  The example `ArgoCD` patch now sets `CLEARANCE_CMP_MODE=record-only` for the advisory first phase.
- **OpenShift and KServe support: the Argo CD plugin on OpenShift GitOps (OS-5).** `clearance-cmp` runs as any UID in group 0 (the
  image's paths are group-0 writable, default user `999:0`); `clearance-cmp doctor` reads the repo-server's Argo CD version and fails
  below 3.4 (OpenShift GitOps 1.20); `docs/examples/openshift/` holds the `ArgoCD`-resource patch with no fixed UID, the agent chart
  prints it (`notes.openshiftGitops`), and `values-openshift-gitops.yaml` covers the default and a user-defined instance. CI runs the
  image smoke test as a random UID in group 0. The live check on OpenShift is pending.
- **OpenShift and KServe support: audit through the cluster log forwarder (OS-8).** `observe-k8s run --receiver-format forwarder`
  (chart `webhook.format: forwarder`) takes the batches an OpenShift Logging `ClusterLogForwarder` http output sends, where there is no
  kube-apiserver flag to set. It accepts JSON lines or a JSON array, each record the audit event or an envelope whose `message` holds it;
  authenticates the forwarder by client certificate (`webhook.allowedClients` names it); acknowledges a batch only after it is in the
  durable queue; cuts every Secret body as before; and de-duplicates by `auditID` (delivery is at least once). Its observations say
  `sourceVerified: false` with `integrity.method` naming the relay, since the hop is authenticated but the API server does not vouch for
  the event. The heartbeat, canary and blind-window checks work through the forwarder, so a stopped output is a blind window. The research
  record, an example `ClusterLogForwarder` and the `APIServer` audit profile are in `docs/observe-k8s.md`. The research is from
  documentation and is **unverified** until it runs on a cluster.

- **OpenShift and KServe support: mirror-ready charts and images that verify offline (OS-7).** Every chart takes
  `global.imageRegistry` and `global.imagePullSecrets`: the registry part of every image a chart renders is replaced (the
  Argo CD agent chart's wait image, its admission policy pin and its notes included), so a disconnected install needs one value.
  An image's own `repository`, when set, wins; the `repository` defaults are now empty and resolve to the same
  `ghcr.io/jfillman/<name>` references as before, so a render without the new values is unchanged. Each release attaches
  `clearance-vX.Y.Z-images.json` (every image and chart by digest), its signature bundle, each image's Sigstore bundle and
  `trusted_root.json`, so a signature verifies with `cosign verify-blob --bundle ... --trusted-root ...` and no network, with no
  new key. See `docs/verify-images.md`.

- **OpenShift and KServe support: platform kinds (OS-4).** The gate matches kinds on API group and kind (a `group/Kind` entry), so two
  kinds that share a name in different groups are told apart; bare entries keep their meaning. Tier 3: OpenShift cluster configuration,
  machine configuration, SecurityContextConstraints, Operator Lifecycle Manager kinds, `CustomResourceDefinition`, OpenShift AI's
  `DataScienceCluster` and `DSCInitialization`, and the GPU operator's `ClusterPolicy`. Tier 2: KServe's serving kinds and `Route`. A
  changed `nvidia.com/gpu` request is tier 2 (`capacity:nvidia.com/gpu`). An `InferenceService` change to `storageUri`, `runtime` or
  `modelFormat` puts the old and new values in the reason (`objects[].values`, an optional addition to the change request).
  `CLEARANCE_UNKNOWN_CLUSTER_TIER` (chart `gate.unknownClusterScopedTier`, default 2) sets the tier of an unknown cluster-scoped kind.
  **Contract addition:** the operational class `model-change`, so the mapping is `opclass/2` and the evidence schema's
  `operational_class` enum has a new value. See `docs/gate.md`.

- **CI identity support (OS-9): trusted CI issuers beyond GitHub Actions.** Contract additions: the trusted-issuer
  configuration (`CLEARANCE_CI_ISSUERS`, chart `ciIssuers`) and a new principal form. A verified token from a listed CI issuer
  (GitLab CI first, GitLab.com or self-managed) is the principal `<name>:repo:<host>/<path>`, kind `ci-identity`, with the
  repository `<host>/<path>` that `DG-REPO` binds the caller to, so two hosts cannot collide. GitHub Actions is the built-in
  entry: `CLEARANCE_GITHUB_OIDC_*` and its principals (`github:repo:<owner>/<name>:...`) are unchanged. A change request's `repo`
  now accepts `<host>/<path>` with subgroups (`schemas/change-request.schema.json`, `schemas/change-description.schema.json`);
  every value accepted before is still accepted. `clearance register` reads GitLab CI's `CI_SERVER_HOST`, `CI_PROJECT_PATH`,
  `CI_COMMIT_SHA`, `CI_MERGE_REQUEST_IID`, `CI_MERGE_REQUEST_DIFF_BASE_SHA` and `GITLAB_USER_LOGIN`, and the job token in
  `CLEARANCE_ID_TOKEN` (`id_tokens`); `docs/gate.md` and `register/README.md` have a `.gitlab-ci.yml` example. Not included:
  GitLab merge-request status checks.

- **Record-only mode for the Argo CD plugin (OS-3, OpenShift and KServe support).** `CLEARANCE_CMP_MODE=record-only` registers
  every render and gets the tier and the decision, then never refuses a render and never injects the PreSync wait Job. The
  core writes one `deploy.recorded` record per registration (`enforcement: record-only`, `would_have`, for example "would hold
  at tier 2 by rule kind:InferenceService") under a new coverage state, `recorded-not-gated`, and opens no change, so a change
  synced this way is never counted as cleared and the packet lists it as recorded, not gated. `clearance-cmp doctor` reports
  the mode. The default is `enforce`, unchanged. The change request gains an optional `enforcement` field.
- **Config record on an enforcement mode change (OS-3 follow-up, OpenShift and KServe support).** The core writes one
  `deploy.config` record (`enforcement`, `previous_enforcement`) on the first registration whose enforcement differs from the
  last one recorded for that plugin principal. With nothing recorded the baseline is `enforce`, so a first registration in
  enforce writes none and a first one in record-only writes one. The packet lists it under policy changes. New record kind,
  a new store read (`LatestConfig`) and a partial index, `clearance_evidence_config`.

- OpenShift and KServe support (OS-2): the Argo CD agent chart renders the admission policy and its bindings behind
  `admission.enabled` (default `false`), with `argocd.applicationControllerServiceAccount` for the controller's identity.
  `providers/argocd/crd/admission.yaml` is now generated from the chart template and a test fails on drift.

### Changed

- **CF-3: a read of a sync stream does bounded work.** `GET /v1/sync/streams/{id}` with witness keys configured no longer
  loads and sorts every checkpoint and attestation of the stream. It reads the newest notes it has not verified yet (at most
  the per-read budget of 512, plus one per kind) from the `(stream, size)` and `(stream, n)` primary keys, and two counts.
  The response is unchanged byte for byte (a test runs the old full read and the new one over the same streams and compares).
  No schema change: the existing primary keys are the index. The store gains `SyncNoteCounts` and `SyncNotes` on both stores.
- **FS-3: chart defaults for the core's start.** `core.resources` is now requests `cpu: 500m, memory: 128Mi`,
  limit `memory: 512Mi` (was `50m`, `64Mi`, `256Mi`; still no CPU limit), because the start re-hashes the whole chain in one sequential pass (about 25 s per million records per core at the low end of the measurements in PR 313, so half a core verifies 1,000,000 records in about 50 s; the ledger check, when on, adds to the start).
  `core.startupSeconds` (300) is unchanged but now only bounds the time to a listening process: the startup probe on
  `/healthz` passes once the core is up, and `/readyz` holds traffic until verification ends. `docs/install.md`,
  `docs/core.md` and `docs/install-openshift.md` follow.
- **FS-2: outcome and statement lookups come from the database, so the server no longer reads the chain a second time to start** (the store still verifies the whole chain when it opens). The one-outcome-per-decision
  rule (a second outcome for a decision is still `409 decision N already has an outcome`) is now checked in the same transaction as the append, by an
  indexed lookup of `outcome_of.seq`, instead of an in-memory map built at start; whether the core has issued a statement is one indexed `EXISTS` at
  start. Schema migration 4 (`outcome-lookups`, expand: a core of the release before runs on it) builds the two partial indexes before the core serves;
  the build reads every record once, so the first start of this release on a long chain waits for it (`docs/upgrade.md`). The store interface gains
  `HasOutcome` and `HasCoreStatement`, on Postgres and in memory alike. No API, schema or wire change.

- **`docs/consumers.md`: the stability lists match the Go packages row.** `client/`, `pkg/issuerkeys` and `pkg/syncverify` are listed as Stable, `providers/argocd/crd` as Beta, and the Go API of `contract/` and `schemas/` as Internal, as the artifacts table has said since V-1. No code change.
- **V-1: the public Go surface is narrower; the provider packages and three test tools moved under `internal/`.** Go import
  paths only: `providers/argocd/agent` and `providers/argocd/grantexpiry` are now `internal/providers/argocd/agent` and
  `internal/providers/argocd/grantexpiry`; `providers/observe-aws/{collector,detect,digest,digest/digesttest,feeds,scope}` and
  `providers/observe-k8s/{auditpolicy,collector,queue,readers,receiver}` moved to the same paths under `internal/providers/`;
  `tools/charttest`, `tools/imagectx` and `tools/namecheck` are now `internal/tools/...`. No binary, image or chart changes:
  the `cmd/` directories, Dockerfiles, image and binary names and chart paths stay where they were. What stays importable is
  listed in `tools/publicapi/allowlist.txt` (`client`, `pkg/issuerkeys`, `pkg/syncverify`, `contract`, `schemas`, and
  `providers/argocd/crd`, Beta, because its embedded YAML files cannot move), each with a stability statement in its package
  comment, and a test fails when a new importable package appears outside `internal/`. `contract` and `schemas` are Internal
  for their Go API; their JSON files are the published surface.
- **`clearance web` embeds clearance-ui 0.3.0** (was 0.1.0). The served UI now has the read-error handling added in 0.1.x,
  the Coverage view's Resolve panel (0.2.0), and works at phone width (0.3.0: the navigation folds into a menu and wide
  tables scroll in their own box). `web-ui.lock` is bumped with its sha256, `docs/web.md` no longer says the binary
  serves a placeholder, and the release procedure (`CLAUDE.md`) now asks that the lock names the latest clearance-ui
  release, or that the release PR says why not. No API, chart value or flag changes.

### Deprecated

- **A deprecation registry, and the list of what is deprecated.** New package `internal/deprecation` and `docs/deprecations.md`.
  Nothing is deprecated yet. A deprecated item will log one warning per process that names its replacement and removal date,
  count in `clearance_deprecated_use_total{item="<id>"}`, answer an HTTP request with the `Deprecation`, `Sunset` and
  `Link: rel="deprecation"` headers, and print a stderr warning for a flag. The policy: removal only after at least 90 days
  and two minor releases, whichever is longer, with a `Deprecated` entry here.

### Breaking

- **Argo CD provider: the app label, environment label and release-id annotation are no longer built in.** An install that
  relied on the names that were built in must set the three values (agent chart `labels.app`, `labels.env`,
  `annotations.releaseId`; sidecar `CLEARANCE_APP_LABEL`, `CLEARANCE_ENV_LABEL`, `CLEARANCE_RELEASE_ANNOTATION`), on the agent
  and the sidecar alike; unset, the agent resolves the app as the Application's name, with no environment label, and the release id is the
  plugin's own stamp (on an Application the agent switched it writes `PARAM_APP` and `PARAM_ENV` as the resolved pair; one configured on the plugin by hand is left alone and keeps its parameters). Changing `labels.app` or `labels.env` on a running install re-identifies every Application the agent switched at once (one configured by hand keeps its parameters until you change them). A hand-configured Application's refusals and outcomes are attributed to its plugin's own app and env parameters, just as relabelling them would; changing the release annotation changes release selection and the plugin's cache keys. If your Applications use the former names, set the three values to them BEFORE upgrading. The names to set are in [upgrading](docs/upgrade.md#argo-cd-provider-the-three-vocabulary-settings).
- Last-known-good entries from the previous plugin (`lkgKeyVersion` 2 looks up the version-1 key) are served after the
  upgrade only when the release id cannot differ: with `CLEARANCE_RELEASE_ANNOTATION` unset, unless the entry's stream
  contains the former annotation name anywhere (a substring match, so a comment counts); with it set to the former
  annotation, always; with any other value, never. An entry not served leaves that app with no fallback until its next
  cleared render writes a new entry.

### Fixed

- With no app label setting, an Application whose name is not a DNS label (for example `web.prod`, or over 63 characters) is
  reported as blocked at once, with the reason and `labels.app` as the way out, instead of waiting for the core.
- The agent no longer reads a release id from a label. Like the plugin, it reads the configured annotation only.
- **Flaky `go test -race` in the clearance-cmp plugin tests.** Under `-race` the sandbox tests re-executed the race-built test binary as the render step's shim, and ThreadSanitizer aborted (exit 66, "failed to allocate") once the shim had set its `RLIMIT_DATA`; the tests now build the shim without the detector, as the product ships it. The metrics concurrency test no longer races the 1s lock wait. Test-only; the limits and their enforcement are unchanged.
- **Docs: links fixed so `mkdocs build --strict` passes.** Relative links that left `docs/` now point at the GitHub source, and cross-page anchors point at the headings that exist now. No content removed.

## [0.63.0] - 2026-12-05

This release has **no schema migration**, and its new features (`jwks` workload authentication, the entries receiver) are
off by default, so rolling back to 0.61.0 works as before. Two changes are on by default: every signing key set is refreshed
on a timer (default 5m) and refused past its stale limit (default 1h), and the stricter key rules below. It carries C-22 (workload authentication in `jwks` mode, the exported `pkg/issuerkeys`, and a
refresh with a fail-closed bound for every signing key set), C-24 (the entries receiver, `POST /v1/sync/entries`) and the
chart fix for the sync sender's sizes.

**Upgrade note: stricter signing keys.** RSA keys under 2048 bits, RSA keys with an even modulus or exponent, and EC keys off
P-256 are no longer accepted from any key set (people's OIDC, GitHub Actions, other clusters' issuers and workloads). An issuer
that still publishes only such keys has its tokens refused after the upgrade, so check your identity providers' key sets
first. A key set whose refresh keeps failing past its stale limit refuses its own issuer's tokens until a fetch succeeds;
`auth.workload.keyMaxStale` and the per-set settings in `docs/core.md` change the limits.

### Added

- **The hosted-recorder preset (C-21, `docs/core.md`, The hosted-recorder mode).** `CLEARANCE_MODE` (chart `mode`) is `standard`
  (default; exactly today's behaviour, and the standard render is byte-identical to the last release's) or `hosted-recorder`, a
  validated preset for a core that records and does not decide. It refuses to start without the ledger, with a file log key
  (`minted` only), without the entries receiver, under `--insecure-dev-auth`, with a clearance token signing key, the GitHub App or the run task; the chart
  refuses the same combinations at render, naming the key (all but `--insecure-dev-auth`, a command-line flag the chart never sets and
  the core alone checks at startup). In that mode every route marked `Decides` in the route table (evaluation, decision and change outcomes, the clearance writes, break-glass, observation resolutions, provenance, the token key routes, the GitHub webhook and the HCP run task) answers
  `501` (to any caller on the unauthenticated ones: the key set, the webhook and the run task) with code `not-in-this-mode` and a body naming the mode, and `GET /readyz` reports `mode` in both modes.

- **Mirrored streams and checkpoints (C-25, `docs/sync.md`, The mirrored-stream receiver).** With the receiver on, the core keeps
  verified, verbatim copies of other chains beside its own: an admin (`CLEARANCE_ADMINS`) registers a stream at
  `PUT /v1/sync/streams/{id}` (origin, signed-note keys, principals, a `checkpoint` or `none` binding, an optional anchor with its
  Merkle frontier; recorded as `sync.stream.register`), its principals write it at `POST /v1/sync/records` (a `checkpoint` stream
  takes each batch with a sender-signed checkpoint and an RFC 6962 consistency proof from the batch end to it, all or nothing, so a
  continuation of another chain is `bad-proof` before storage and never a fork) and `POST /v1/sync/checkpoints`, and read it at
  `GET /v1/sync/streams/{id}` (the core and clearance-api) and `GET /v1/sync/streams/{id}/records?from=&limit=` (clearance-api,
  the `/v1/evidence` shape with `assurance` `received` or `attested`), both `403` for anyone but the stream's principals and admins.
  Each accepted batch commits with its rows, forward-only, and one `sync.accepted` record in the core's own chain, which its ledger
  checkpoints. `attested_count` is a cache rebuilt from the stored records, checkpoints and partial attestations alone;
  `clearance verify --stream <id> --dsn <dsn>` and `clearance chain verify --stream <id> --dsn <dsn>` check a copy from the database
  (the second prints what `chain verify` prints of the source). New settings `CLEARANCE_SYNC_MAX_RECORDS` and
  `CLEARANCE_SYNC_MAX_STREAM_BODY` (chart `sync.receive.limits.maxRecords`, `.maxStreamBody`), counters in `/readyz`. **Schema:**
  migration 3 (`sync-streams`, release 0.63.0) adds four tables and is expand-only (`min_core` unchanged, not no-rollback); grant the
  core's role `SELECT` and `INSERT` only on the records, checkpoints and attestations tables. Off by default; the default chart render
  is unchanged. Not in this release: witness cosignature checks on a mirrored checkpoint, `unknown_kinds` and `lag_hint` content.

- **The chart, upgrade and release install jobs install kind with a retry (I-101).** `tools/install-kind.sh` replaces
  `helm/kind-action` there: a retried download checked against a pinned sha256, then `kind create cluster` retried.
  Job and check names are unchanged.

- **The entries receiver (C-24, `docs/sync.md`, The entries receiver).** `CLEARANCE_SYNC_RECEIVE=true` (chart
  `sync.receive.*`, off by default; every setting with it off is refused) serves `POST /v1/sync/entries`: a registered
  appender (a `CLEARANCE_PROVIDERS` entry with `"routes": ["sync.entries"]` and `"kinds": ["audit.event"]`, new) records
  batches of claimed `audit.event` entries. The batch is checked entry by entry (`pkg/syncverify`) and the longest valid prefix
  is appended in one transaction; each entry is one record in the core's own chain, sealed with the appender's name, and its
  key is the idempotency key (`duplicate: true` for a key already held, `key-reused` for one held for another body), so a
  retry after a lost response leaves one record per key. An unknown field in an entry is an entry-level `invalid-entry` with the
  entries before it acked, never a batch-wide `400`; no kind but `audit.event` is accepted. Writes are never public: the core
  refuses to start with the receiver on unless a provider has the route or `CLEARANCE_ADMINS` names someone, and with
  `--insecure-dev-auth`; an appender-only provider cannot ask for a decision or use `POST /v1/records`. Over its rate
  (`CLEARANCE_SYNC_RATE`, per authenticated principal) or with the writer queue full (`CLEARANCE_SYNC_MAX_QUEUE`) a caller gets `429`
  with `Retry-After` and nothing is stored. An authenticated appender's refusal is recorded as a `sync.refused` record, at most
  one per (provider, code) per `CLEARANCE_SYNC_REFUSAL_INTERVAL`. Counters (requests by result, batch size, queue depth; no
  per-entry label) are in `GET /readyz` under `sync_receive`, since the core has no `/metrics` listener. The sender's `ts` is stored as the claimed `source.sent_at` (declared in the evidence schema; compared for `key-reused`, never used for ordering). An appender provider is appender-only whatever its kinds list repeats; envelope member names are exact; the byte budget is charged while a chunked body is read; and the refusal record's reason is fixed text.

- **The CMP CI jobs retry their release downloads (I-101).** The argo-cd chart tarball (`tools/fetch-argocd-chart.sh`:
  retried, checked against the digest the argo-helm index publishes, cached by chart version), the helm and kustomize
  downloads (`providers/argocd/cmp/Dockerfile`, `tools/install-cmp-tools.sh`: retried, sha256 checks unchanged) and kind
  (pinned sha256, retried) no longer fail a job on a transient download error. Job and check names are unchanged.

- **The DCO sign-off is enforced (`dco` workflow, `tools/dco`).** A `dco` job on every pull request fails when a commit
  in the pull request has no `Signed-off-by:` trailer matching its author's name and email. Merge commits are skipped,
  bots are not exempt, and commits before 2026-11-30 are not rewritten (`CONTRIBUTING.md`).

- **Workload authentication without a cluster-scoped binding (C-22, `docs/core.md`, Workload authentication).**
  `CLEARANCE_WORKLOAD_AUTH` (chart: `auth.workload.mode`) is `tokenreview` (the default: nothing changes, and every default
  chart render is byte-identical) or `jwks`: the core and clearance-api verify an in-cluster caller's projected
  service-account token locally, as a JWT, against the cluster's own issuer keys, read from the API server's issuer
  discovery endpoints with the pod's own token. No authentication API is called and the chart renders no ClusterRole and no
  ClusterRoleBinding (`rbac.authDelegator` is now unset by default: bound with `tokenreview`, not with `jwks`, refused if
  `true` with `jwks`), so a namespace-scoped install authenticates callers. The principal is the same
  `<namespace>/<serviceaccount>`. `CLEARANCE_WORKLOAD_ISSUER` is required and pinned; a token with no `exp`, or an
  `exp - iat` over `CLEARANCE_WORKLOAD_MAX_TOKEN_AGE` (default 1h), is refused, because a JWT check cannot see that the
  token's pod is gone: an install that needs instant revocation stays on `tokenreview`. Until the cluster's discovery
  document names the pinned issuer and its key set has a key, every workload token is refused and `/readyz` is 503. The new
  exported Go package `pkg/issuerkeys` is the one issuer-to-key-set derivation (EKS `/keys`, generic OIDC discovery,
  in-cluster `/openid/v1/jwks`, an explicit URL always wins, an unknown type is refused), importable by other modules.
  Its types `keys` and `published` exist only to keep the core's offline default key-set URLs; new consumers use `eks`,
  `oidc`, `kubeadm` or an explicit URL. The core's existing defaults (`<issuer>/keys` for people's OIDC,
  `<issuer>/jwks.json` for another cluster) now come from it, unchanged, with one fix: a default issuer with surrounding
  blanks is now trimmed (before, it gave a broken URL). The chart refuses `auth.workload.maxTokenAge` below 1h while `grc`
  or `slack` is enabled (they project 3600-second tokens).

### Changed

- **Every signing key set is refreshed and fails closed (C-22 follow-up 2, `docs/core.md`, Signing key sets of the other
  issuers).** The people's OIDC issuer, GitHub Actions and other clusters' key sets get the rule the workload keys already
  have: fetched again every 5 minutes by a timer (no traffic needed), kept for at most 1 hour after the last successful
  fetch while the issuer cannot be reached, with a warning at most once a minute, and then refused **for that issuer's
  tokens only** until a fetch succeeds, so a key an issuer removed is accepted for at most the refresh plus one fetch (the
  stale limit when the issuer is down). Before, these sets were fetched only when a token named an unknown key, so a removed key
  stayed trusted indefinitely. Each set is configurable: `CLEARANCE_OIDC_KEY_REFRESH` / `_KEY_MAX_STALE`,
  `CLEARANCE_GITHUB_OIDC_KEY_*`, `CLEARANCE_FOREIGN_KEY_*` and `keyRefresh` / `keyMaxStale` in each `CLEARANCE_FOREIGN_CLUSTERS`
  entry (chart `oidc.keyRefresh`, `githubActions.keyRefresh`, `foreignCluster.keyRefresh`, `foreignClusters[].keyRefresh`, and
  the `keyMaxStale` of each), validated like the workload settings (1m to 1h, up to 24h, stale not below the refresh; the chart
  refuses a numeric or oversized value). A cached principal is not served once its issuer's key set is past its limit, nor once a refresh removed or replaced the key
  that verified it. `/readyz`
  of the core and the api gains `key_sets` (state, age and limits of every set, no URLs); only the workload set expiring makes
  the service unready, so one issuer being down never takes the others' callers out of service (the contract and the Python
  client gain the `key_sets` field). The default chart render is unchanged.

### Fixed

- **Provider images failed to build since `pkg/issuerkeys` was added; v0.62.0 published no provider images.** The Slack, GRC and Vanta test double
  Dockerfiles copy a fixed list of directories into their build stage and none included `pkg/`, so `go build` could not find
  `pkg/issuerkeys` (C-22) and the release stopped at `provider-images`. Each now copies `pkg/`, and `tools/imagectx` (run by `go test ./...`
  on every pull request) fails when any image Dockerfile in the release matrix, or the core one, does not copy a directory its `go build` needs.

- **Signing-key cache (C-22 follow-up, `docs/core.md`, Signing key refresh).** `jwks` workload authentication fetches the
  cluster's signing keys again every `CLEARANCE_WORKLOAD_KEY_REFRESH` (chart `auth.workload.keyRefresh`, default 5m), so a
  removed key stops being accepted within that time plus one fetch; a timer does the fetching, so no traffic is needed. If the API server cannot be reached the last good keys
  stay in use, with a warning at most once a minute, for `CLEARANCE_WORKLOAD_KEY_MAX_STALE` (`auth.workload.keyMaxStale`,
  default 1h) after their last successful fetch; after that no workload token is accepted and `/readyz` is 503 until a fetch
  succeeds. Both settings are validated (bounds 1m to 1h and refresh to 24h, no wrap in the chart). For every key set
  (people's OIDC, GitHub Actions, foreign clusters, workloads): a refresh that returns no usable key no longer replaces the
  working keys (an RSA key under 2048 bits, with an even modulus or exponent, or an EC key off the curve is not a usable key), a
  cached workload principal is not served once the keys are past their limit, and the cache is not locked while the issuer is asked, so a cached key never waits behind a fetch and a waiting
  caller honours its context. `issuerkeys.Issuer.Resolve` now requires the discovery document's `issuer` to equal the
  configured issuer exactly, as OpenID Connect Discovery requires (no caller in the core used it).
- **The sync sender's sizes from a values file (chart).** `sync.send.maxRecords`, `maxRecordBytes` and `maxBody` written as
  numbers in a values file rendered in float form (`1048576` as `1.048576e+06`), which the core refuses at start. They now
  render as integers, as the web values already did.

## [0.62.0] - 2026-12-01

Not released: the release stopped after publishing the core image and the clearance chart; use 0.63.0.

## [0.61.0] - 2026-11-30

This release has **no schema migration**: `schema_version` stays 2 and the compatibility table gains no row, so an install
that turns nothing new on rolls back to 0.60.0 as before. Every new setting is off by default. One case closes that
path for a while:

- **A pending ledger key rotation (C-20).** A 0.60.0 core signs with the one key whose `not_after` is unset. During a
  rotation's lead time that is the pending key, which a 0.60.0 core would use at once, before its `not_before`, so a
  witness that has not yet learned it rejects those checkpoints. Roll back to 0.60.0 only when no rotation is pending,
  checked after the 0.61.0 core has stopped (its expiry loop can start a rotation until then): in the database, no row of
  `clearance_ledger_keys` has a future `not_before` and an unset `not_after`. A key an emergency rotation superseded has
  a zero-length period, never signs and does not count. An install that never rotates is unaffected.

The C-20 entry below was filed under 0.60.0 on main by mistake (#248 merged after v0.60.0 was tagged; the v0.60.0
release notes are correct). It is moved here, where it shipped.

### Added

- **The sync sender (C-26).** `CLEARANCE_SYNC_SEND=true` (chart `sync.send.*`, off by default) mirrors the core's sealed
  chain to a receiver over `POST /v1/sync/records` and `/v1/sync/checkpoints`, resuming from the receiver's
  `GET /v1/sync/streams/{id}` head or a kept cursor, in batches bounded by count and bytes. For a `checkpoint` stream each
  batch ends at or below the ledger's latest signed checkpoint and carries it with an RFC 6962 consistency proof
  (`Log.ConsistencyTo`, new). It honours `429`/`503` `Retry-After`, halves on `413`, rewinds on `gap`, and stops and reports
  on any refusal; every batch is checked with `pkg/syncverify` before it is sent. It authenticates with a projected
  ServiceAccount token (audience `sync.send.audience`) read on every request. `GET /readyz` gains an optional `sync` object.
  It only reads the chain: a receiver that is down changes no decision.
- **The sync protocol and its exported verifier (C-23).** `docs/sync.md` is the wire contract for receiving batches of
  claimed events (`POST /v1/sync/entries`) and for holding a verified copy of another chain (`POST /v1/sync/records`,
  `POST /v1/sync/checkpoints`, `GET /v1/sync/streams/{id}`), with one JSON schema (`contract/sync.schema.json`,
  `clearance.sync/v1`) and one error vocabulary. `pkg/syncverify` is the shared verifier, exported so a program in another
  module can import it: hash-chain continuity from a held head, RFC 6962 root recomputation with an anchor frontier,
  consistency-proof verification and signed-note checkpoint verification, on the Merkle and signed-note modules the ledger
  already imports (no new dependency). No receive route or mirrored stream ships yet (C-24, C-25); the sender is C-26, above.
- **The `audit.event` record kind (C-23).** A generic event about the instance, additive to `clearance.evidence/v1`
  (revision 9, field `audit`); it is accepted on the sync entries route when that ships, not on `POST /v1/records`.
- **Ledger key rotation (C-20, `docs/core.md`, Rotating the log key).** With `ledger.key.source: minted`, an admin
  (`CLEARANCE_ADMINS`) rotates the log key with `POST /v1/ledger/keys/rotate` or `clearance keys rotate --ledger` (the
  ledger arm of the one key-rotation command; its token and attestation arms come with N-2). The core mints the next key
  and, in one transaction with a `ledger.key.rotate` chain record, publishes it with `not_before` ahead by
  `CLEARANCE_LEDGER_KEY_ROTATION_LEAD` (chart `ledger.key.rotationLead`, default 10m) and sets the key in use's `not_after`
  to that instant. It signs with the old key until `not_before` and then with the new one, with no restart; checkpoints from
  before the switch verify with the old key and after it with the new one, and every record proves across it. One rotation
  may be pending (a second answers 409), a log holds at most 1,000 keys, and a rotation past `ledger.key.generations` is
  refused (the Role can read back no more). `CLEARANCE_LEDGER_KEY_MAX_AGE` (chart `ledger.key.maxAge`, 24h to 8760h,
  default unset: never) makes the expiry loop rotate a key older than that. `--emergency --reason R` starts the new key now,
  with no lead. The store enforces the table's invariants (one key with no `not_after`, one pending key, rows immutable
  except `not_after`, no reused key id or generation) and `CloseLedgerKey` is replaced by `RotateLedgerKey`, the only way a
  key is closed. `GET /v1/ledger/keys` shows the pending key (a future `not_before`) and the closed old key. A witness that
  has not learned the new key rejects its checkpoints, as today; the hosted witness learns pending keys from the cloud's
  key record, never from the core, so `rotationLead` must exceed the cloud's pickup interval plus its minimum notice.
  An emergency rotation during a pending routine one supersedes it (`SupersedeLedgerKey`, one transaction): the pending key
  gets a zero-length period and never signs, the key in use is closed now, the chain record carries `supersedes`, and a
  routine rotation during a pending one is still 409. A rotation setting with `source: file` or the ledger off is refused.
  No schema migration: the table and its indexes are C-19's.

## [0.60.0] - 2026-11-29

This release is **expand-only**: its new migration (2, `clearance_ledger_keys` for C-19) adds a table and changes no
existing one, `min_core` stays 0.0.0 and the compatibility row is not no-rollback, so rolling back to 0.59.0 on the
upgraded schema works (0.59.0 ignores the new table). Every new setting is off by default, and an install that leaves
them off rolls back to 0.59.0 as before. Three settings, once turned on, close that path:

- **`ledger.key.source: minted` (C-19).** The 0.59.0 chart and core know only a file key: the 0.59.0 chart reads
  `ledger.key` as a string and requires `ledger.existingSecret`, and the minted key lives in core-created Secrets in a
  format 0.59.0 was not written to read. A minted install rolls back only to 0.60.0 or later.
- **`database.auth: iam` (C-18).** The 0.59.0 core connects with a password, and an IAM-only database role has none. Roll
  back to 0.59.0 only after switching the install back to `password` with a role that has one.
- **The dual-group migration's step 3**, below.

**The dual-group migration's step 3.** An agent at step 3 removes the legacy ClearanceGrant objects and
then the legacy CRD (only when nothing on the cluster still depends on them). The 0.59.0 agent chart does not render the
domain's CRD and writes only to the legacy group, so an install that has reached step 3 cannot roll its agent back to
0.59.0: the legacy CRD and its grants are gone, and a rollback to the 0.59.0 chart does not restore the CRD. Roll back such an install only to a
release that has the dual-group migration (0.60.0 or later), or stay at step 2 until you no longer need a rollback to
0.59.0. Steps 1 and 2 keep both groups and roll back to 0.59.0 as before.

### Added

- **Cell-minted ledger key and the key-publication endpoint (C-19).** `ledger.key.source` (`CLEARANCE_LEDGER_KEY_SOURCE`)
  is `file` (the default: exactly the earlier behaviour) or `minted`. With `minted` the core makes the Ed25519 log key
  on first start, records it in the chain (`ledger.key.mint`), keeps the private half behind a `KeyStore` (the `secret`
  store: a create-only Kubernetes Secret in the core's own namespace) and keeps the public half in the new
  `clearance_ledger_keys` table (migration 2, expand). A restart loads the same key; a crash between storing and recording
  adopts the stored key instead of minting a second. `GET /v1/ledger/keys` (JSON: `key_id`, `public_key`, `not_before`,
  `not_after`; oldest first, retired keys included) and `GET /v1/ledger/vkeys` (one signed-note vkey per line) are public
  like `GET /v1/keys`, on the core and on clearance-api, and answer 503 until a key exists. The chart's `ledger.key` is
  now a map (`source`, `existingSecret`, `item`, `store`, `origin`); the old `ledger.existingSecret` and a string
  `ledger.key` still work until the next MAJOR chart version (NOTES says so), and a render-diff test proves the old
  values render byte-identical manifests. With `minted` the chart renders a namespaced Role and RoleBinding (create and
  get on secrets) for the core and no key mount. Rotation is C-20; the hosted-recorder preset is C-21. Where the shared
  rule with `clearance keys init` stands: with `source: minted` the core mints the key and `keys init` creates none; with
  `file`, `keys init` does (it does not exist yet).
- **Database IAM authentication (C-18, `docs/core.md`, Database authentication).** `CLEARANCE_DB_AUTH` (chart:
  `database.auth`) is `password` (the default: nothing changes, and every default chart render is byte-identical) or `iam`:
  a token minted for each new physical connection, no stored password, for the core, clearance-api's read-only DSN and
  clearance-slack. `iam` refuses a password (URL, `PGPASSWORD`, passfile), a unix socket, several hosts, any `sslmode` but
  `verify-full` and a missing pinned CA (`CLEARANCE_DB_SSL_ROOT_CERT_FILE`, the only trust root, TLS 1.2 or later). The
  writer's lock connection mints a fresh token on every reconnect. The `aws-rds` provider lives in
  `internal/store/pg/iamauth` behind a `TokenSource` interface, the only package that imports the AWS SDK. The chart
  renders the DSNs without a password and mounts the CA from `database.tls.caConfigMap`.

- **One product-domain setting (N-7, `docs/product-domain.md`).** `internal/product` derives every product name from one
  domain: the ClearanceGrant API group, the gate's label and annotation prefix, the change-attestation predicate type and
  the reserved first-party kind prefix. The setting is `CLEARANCE_PRODUCT_DOMAIN` (charts: `productDomain`), and
  `CLEARANCE_DOMAIN_STEP` (agent chart: `domainMigration.step`) sets the migration step. **Unset, nothing changes**: the
  legacy names, and every chart render is byte-identical. The cutover is not done.
- **The dual-group migration, steps 1 to 3, behind the setting.** The agent chart installs the ClearanceGrant CRD under
  the domain beside the legacy one (kept on uninstall). The agent writes every grant to both groups from one pass over
  the signed feed, and reads a stamp under either prefix. The plugin stamps the legacy prefix (step 1), both (step 2) or
  the domain's (step 3). The grant-expiry webhook follows. `clearance product-domain policy` renders the domain's
  admission policies from an installer's own legacy file. At step 3 the agent removes the legacy grants and then the
  legacy CRD only when no object on its cluster is stamped only with the legacy prefix and no admission policy reads the
  legacy CRD, re-checking before each delete. It publishes the count and the CRD's presence for doctor (N-3) in its
  state ConfigMap (`product-domain.json`).
- **Verifiers accept both predicate types.** The legacy `https://clearance.hangarplatform.dev/change-attestation/v1`
  always verifies, and so does a configured domain's (`--product-domain`, the api's `CLEARANCE_PRODUCT_DOMAIN`). The core
  signs with the domain's type once it is set.
- **A CI guard against new Hangar names** (`tools/namecheck`): any new line naming Hangar outside the docs, the changelog
  and the test fixtures fails, beyond an allow-list of the legacy defaults that only shrinks.
- **The generic change description and `clearance.kind/v1` (SDK-1).** A change is now described in one shape, which
  the core maps the built-in subject kinds `manifest-tree` and `terraform-plan` onto (an agent definition's release,
  `definition`, is tiered as before and has no description):
  `subject{kind, version, rootFn, root, facts}`, `target{scope, environment, app}`,
  `items[]{type, id, op, fields, attrs, hash}`, `source`, `describedBy` (`internal/describe`,
  `schemas/change-description.schema.json`, and in the core's contract as `DescribeDescription`, drift-tested). A
  subject kind is data: `clearance.kind/v1` (`internal/kinds`, `schemas/kind.schema.json`) names its item types
  (globs; `"*"` only with a default tier of at least 2), the JSON Schema of its facts and of each type's attrs, its
  root function, a default tier (never 0), item rules, change rules (only raise: `tier`, or `raise` with a `floor`),
  consistency checks and fixture tests. An item whose type or op the kind does not declare is refused `DG-UNBOUND`.
  Roots are versioned functions named in the description: `merkle/1` for new kinds (an RFC 6962 tree over the item
  digests, with per-item inclusion proofs), `tree/1` (the manifest-tree digest, unchanged) and `plan/1` (the saved
  plan's sha256, unchanged) for the built-in kinds. Golden vectors for the canonicalization and `merkle/1` are in
  `schemas/vectors`, checked in Go and, independently, in Python. Loading kinds from policy bundles and running their
  CEL is SDK-2 (not built). See docs/change-description.md.
- **The SDK-1 names come from the product domain.** `schemas.SchemaBase` (the `$id` base of the two SDK-1 schemas, still
  `https://clearance.hangarplatform.dev/schemas/`) is `product.Default().SchemaBase()`, and `kinds.FirstPartyPrefix`
  (`dev.clearance.`) is `product.Default().KindPrefix()`. Both are placeholders until the product domain is decided
  (Y-55). `TestTheSchemaIDsComeFromTheBase` holds the files' `$id` to the setting, and the contract reads the ids
  from the files.

### Changed

- The GitHub App manifest's default name is `CLEARANCE_ORG Clearance` (homepage `https://CLEARANCE_HOST/`), replaced in
  the manifest flow, instead of Hangar's own App name.
- **manifest-tree and terraform-plan are tiered through the description, with no change in behaviour (SDK-1).** The
  core maps each request onto the description and tiers its items. `testdata/golden/subjects.jsonl`, 56
  registrations recorded at v0.57.3 before the change, replays with identical tiers, decisions, reasons, change ids,
  subjects and token subjects. A terraform-plan change now stores the summary the core derives from its resources;
  a caller's summary is still required and still refused when it differs, and its `destroyedAddresses` are stored
  in resource order rather than the order the caller sent.

## [0.59.0] - 2026-11-28

This release has **no migration**: the schema and `min_core` are unchanged from 0.58.0, so rolling back to 0.58.0 works.

### Added

- **`clearance-vanta-mock`, a test double of the Vanta API (P-4).** A standalone https service (own image, amd64 and arm64)
  built on the unit-test fake, with a read-only `GET /mock/resources` to assert the evidence items and their links back,
  and `X-Mock: clearance-vanta-mock` on every answer. Chart `grc.vanta.caSecret` trusts a private CA for the hub (off by
  default). `cmd/clearance-vanta-mock/livecheck.sh` is the live check. See docs/grc-push.md, "Testing against the mock".

## [0.58.0] - 2026-11-28

This release is **expand-only**: its one migration (1, the existing idempotent DDL) is an expand migration, `min_core` stays
0.0.0 and the compatibility row is not no-rollback, so rolling back to the previous core on the upgraded schema works
(a core before this release has no version guard and simply runs).

### Added

- **The core trusts several foreign clusters (`CLEARANCE_FOREIGN_CLUSTERS`, chart `foreignClusters`).** A JSON list of
  `{cluster, issuer, serviceAccounts, jwksURL}`, beside the single `CLEARANCE_FOREIGN_*` form, which is unchanged. Each
  cluster's issuer admits only the service accounts its own entry lists, as `<cluster>/<namespace>/<sa>`. The core
  refuses to start on an incomplete entry, a non-https issuer, or a repeated issuer or cluster name (in the list, or
  against the single form).
- **Boring upgrades (N-6).** The schema is versioned: an ordered, forward-only list of migrations with a `clearance_schema`
  table recording each one (its kind, release, `min_core`, checksum and the core that applied it). Today's idempotent DDL
  is migration 1. A database that already has every object migration 1 creates (one built by v0.57.3, say) adopts it with no
  change to any existing object: the migration is recorded, its DDL is not run, and `clearance_schema` itself is the only
  thing created. A database missing an object runs migration 1, whose idempotent statements add what is missing. Each later
  migration runs in one transaction under the writer lock.
- **The version guard.** A core refuses to start, with the code `schema_requires_newer_core`, only when it is older than
  the schema's `min_core`; it accepts a newer schema whose `min_core` it meets, which is what makes a rollback across
  expand migrations work. Other named refusals: `schema_migration_changed` (a released migration was edited),
  `schema_history_invalid` (a hole in `clearance_schema`). Cores before this release have no guard and cannot refuse a
  schema, so the first contract migration waits for a release that carries it.
- **Compatibility as data.** `internal/compat/compat.json` (a release asset, and `GET /v1/version`, which also serves the
  schema's version, `min_core` and migrations) gives each release's schema, whether it is no-rollback, and the provider
  versions its core accepts. Providers send `Clearance-Provider: <program>/<version>` and the core answers a version outside
  the range `412` with code `provider_version_unsupported` (`ErrorResponse` gains an optional `code`; the Go client sends the
  header from `Options.ProviderVersion` and `argocd-agent`, `observe-k8s` and `observe-aws` set it).
- **`clearance upgrade check`** lists what an upgrade changes and what must go first (docs/upgrade.md). It does not run
  doctor, which is N-3 and not built.
- **Expand, then contract, enforced in CI.** Every migration is classified from its DDL: a contract migration (a drop, a
  rename, a type change, a new NOT NULL) must retire only shapes a release at least one version earlier already stopped
  using, raises `min_core` to its own release and marks the release no-rollback; a migration that is neither expand nor
  contract fails. `releasenotes -check-tag` runs the same rules at the tag and requires the notes of a contract release to
  say no-rollback and name the migration.
- **The whole-install upgrade test** (`.github/workflows/upgrade.yaml`, `tools/upgrade-test`) gates the tag: previous
  release, traffic, backup, candidate, traffic, chain verify, then the rollback (expand-only) or the refusal and the restore
  (no-rollback). The restore's gap is not yet recorded as an exception: that is `clearance restore verify` (N-11).

## [0.57.3] - 2026-11-23

### Fixed

- **`GET /v1/coverage` with no scope no longer reads every health record ever written (I-86).** The scope list
  (`Store.Scopes`) was a `DISTINCT` over every health record before the window's end, and a statement's health before
  its window (`Store.HealthBefore`) found each source's anchor with a window function over the scope's whole health
  history; a statement's health pages walked that history too, testing each record's `ts`. A record is TOASTed, so each
  read cost a fetch and a decompress per health record (about one a minute per source): on a lab with two weeks of
  history the first two passed the 5 s statement timeout and every unscoped coverage read answered 503 `read failed`,
  so clearance-slack's coverage alerts and the Backstage ingestor's coverage read failed. The scope list is now a skip
  scan over the scope names with a `LIMIT 1` probe per scope, and `HealthBefore` a skip scan over the scope's sources,
  one anchor probe each and a range from it; both read what they return. Two partial indexes, built by the core in the
  background as the Map's are: `clearance_evidence_health_page` (scope, seq, ts) for the health pages and the Map's
  health tail, and `clearance_evidence_health_src` (scope, source, seq, ts) for `HealthBefore`. Until they are built
  `Scopes` is fast regardless and `HealthBefore` keeps its one-pass statement (as slow as before) until
  `clearance_evidence_health_src` is valid, then switches. The answers are unchanged. See docs/clearance-api.md, "Budget".
- **observe-k8s no longer reports a foreground deletion as an audit gap (I-86).** When a write removes the last
  finalizer of an object already marked for deletion (the garbage collector ending a foreground deletion, as an Argo CD
  hook's delete policy asks for), the API server deletes the object itself: the watch's `DELETED` event carries the
  deletion's `resourceVersion`, and the finalizer write's audit event carries the version that write left. The gap
  tracker matched the two by version, never matched them, and after `--gap-grace` reported "a change was seen on the
  watch stream and never audited" and degraded the `k8s-audit-webhook` feed, on every sync of an Application with such
  hooks. A delete whose object carries `deletionTimestamp` (`Change.Finalized`) is now matched to an audit write of the
  same object by time, only an update or patch whose response (if any) is still marked for deletion, from 30 s before
  to 2 s after the deletion (never a create, or a later write to the object an Argo CD hook recreates under the same
  name), and an exact-version match is tried first; a plain delete is still matched by version. A `dryRun=All` write
  (query or DeleteOptions body) no longer accounts for any watch change. See
  docs/observe-k8s.md, "Gaps and the watch cache".

## [0.57.2] - 2026-11-23

### Added

- **Benchmarks of the Argo CD plugin's hot paths, with a regression check on pull requests (W-34 P4).** New
  `bench_test.go` files in `providers/argocd/cmp` and `internal/argosrc` time a warm run (pre-render cache hit), a cold
  run from a local chart fixture, the cleared-tree cache lookup, `ParseConfig`, `Canonical`, `Canonicalize` and the Helm,
  Kustomize and directory source resolution, with fakes for git, helm, kustomize and the core, so no network. A
  `cmp-bench` job in `cmp.yaml` (`tools/cmp-bench.sh`) runs them on the pull request's head and its merge base in one job,
  compares them with a pinned benchstat and fails when time/op or allocs/op is more than 25% worse at p < 0.01 and again on a second measurement. Pull
  requests only, not a release gate. No product code changed; a few test helpers now take a `testing.TB`.
  See docs/gate.md, "Benchmarks".

### Changed

- **The Argo CD plugin's render errors carry their class and code from where they are made (I-76).** `classifyRender`
  used to place a render error by the first words of its message and send any message it did not recognise to
  `CMP-FAULT-INTERNAL`, a class that is eligible for last-known-good and counts toward the fault alert, so rewording a
  message could silently change an error's class. The plugin's own refusals, helm and kustomize failures and chart
  fetch failures are now a typed error (`renderError`), and `argosrc` marks every error about the Application's sources
  (`SourcesError`), and `classifyRender` reads the type with `errors.As`. Matching on the message remains only as a last
  resort, and logs a debug line (`log/slog`) naming the message when it is used. New tests drive each producer through
  `Generate` and assert an explicit code, check that the fallback is still `CMP-FAULT-INTERNAL`, and fail when an
  untyped error is made with one of the old prefixes. No code, class or message changes.
- **The Argo CD plugin's image is tested on arm64, and the release tests the image it pushed (I-74).** The release
  publishes `clearance-cmp` for linux/amd64 and linux/arm64, but CI built and tested an amd64 image of its own, and the
  release then rebuilt the multi-arch image it pushes, so arm64 was never tested and the shipped image never was either.
  `cmp-image-smoke` now has an arm64 leg and `cmp-conformance` an arm64 leg for Argo CD v3.6.2, both natively on
  GitHub's hosted arm64 runner (`ubuntu-24.04-arm`), not under emulation, with the same assertions as on amd64 (the
  Landlock checks included). In `release.yaml`, a new `cmp-published` job (`.github/workflows/cmp-published.yaml`) pulls
  the pushed index's linux/amd64 and linux/arm64 images by digest, each on a runner of its architecture, checks the
  platform and the version label, and runs `tools/cmp-smoke.sh` on each; the GitHub Release needs it. The image is
  pushed before this runs, so a failure does not un-push it: it stops the GitHub Release (docs/gate.md, "The plugin's
  release gates"). `cmp-published` can also be dispatched by hand against any pushed index. Every new leg checks that
  its runner is the architecture it names (`tools/runner-arch.sh`). No plugin code changes.

### Fixed

- **An Application switched to the plugin in sources mode renders when its own gitops repository is private (I-83).**
  The plugin fetched every source itself, the Application's own repository included, and the sidecar holds no
  credential, so a private gitops repository failed with `CMP-RENDER-SOURCES` ("could not read Username"). A git
  source of the Application's own repository (`ARGOCD_APP_SOURCE_REPO_URL`, matched after normalising the URL) at the
  carrier's revision (`ARGOCD_APP_SOURCE_TARGET_REVISION`, as written) is now rendered from a copy of the checkout Argo
  CD hands the plugin, at `ARGOCD_APP_REVISION`, and its `$ref/` value files resolve against that copy. Another revision
  or another repository is fetched as before, with the same refusals. No credential is added anywhere; every other
  source must still be reachable without one. See docs/gate.md, "What it renders, and how".

## [0.57.1] - 2026-11-23

### Fixed

- **A plugin run that is killed leaves its warnings and progress on stderr again.** Since 0.57.0 the plugin held its
  stderr until the run ended, so its failure's code line came first; a run killed before that (the kernel's OOM killer,
  Argo CD's exec timeout) wrote nothing. A SIGTERM or SIGINT now writes what is held, then a line naming the signal,
  and exits 128 plus its number. A SIGKILL cannot be caught, so the hold is also bounded: past 20 s or 64 KiB held, the
  plugin writes what it held and streams from then on. A failure inside those bounds (every refusal, render error and
  early fault the conformance job checks) still starts with its code line; a later one shows it after the lines
  already written. No setting is added and no default changes.
- **The documented argo-cd values pass the plugin's own `doctor`.** `docs/examples/argo-cd-repo-server-values.yaml`,
  the HA example and the install guide's snippets warned twice: 4 renders x 512Mi against a 512Mi sidecar limit, and a
  world-readable (0644) token. The sidecar's memory limit is now 2560Mi (4 x 512Mi plus 512Mi for the plugin and the
  cmp-server; the request is unchanged at 128Mi), and the token volume has `defaultMode: 0440` with the pod's
  `fsGroup: 999` (the argo-cd chart's `global.securityContext`, merged with the chart's default). If you copied the
  earlier values, make the same two changes. `tools/cmp-conformance.sh` now fails on any `doctor` warn except `netns`
  (kind's nodes cannot give a private network namespace) and `core-tls` (the test's core double is plain http), each
  allowed by its check name; the `cmp-ha` job checks the HA example's limit, token mode and fsGroup.

## [0.57.0] - 2026-11-23

**Upgrading.** No setting is newly required and no default changes. The cleared-tree cache now has a bound (4096
entries) and a render removes a killed run's stale scratch older than 10 minutes. An evicted tree entry is a call to the
core on that tree's next render, or, while the core is unreachable, an outage hold instead of a served `allow-and-record`
tree; with 4096 trees kept that is a tree last cleared thousands of trees ago.

### Fixed

- **The plugin's stderr on a failure starts with the `clearance-cmp: <code>:` line.** The warnings (for example, no
  private network namespace under `CLEARANCE_CMP_NETNS=try`) and the run's summary used to come first, so a
  `ComparisonError` did not start with the code the install guide promises. The plugin now holds its stderr until the run
  ends: a failure writes the code line first, then the held lines; a success writes them as before. No code or wording
  changes. `tools/cmp-conformance.sh` now asserts the code line comes first and no warning precedes it.

- **The plugin's cleared-tree cache grew without bound (W-34 F7).** Every new tree a sidecar cleared added a file under
  `CLEARANCE_CMP_CACHE_DIR` for the pod's whole life. It now keeps the newest 4096 (about 1 MiB), the oldest written
  going first, pruned under a lock with the write. An evicted entry costs a call to the core on its tree's next render,
  or, while the core is unreachable, an outage hold where the outage policy would have served it.
- **A killed render's scratch stayed on the volume until the pod was replaced.** A run killed before its cleanup
  (SIGKILL: Argo CD's exec timeout, an OOM kill) left its `clearance-render-*` directory, with the chart checkout and
  the rendered manifests, on the `/tmp` emptyDir, which outlives the container. A later render now removes any such
  directory (and `clearance-lookup-*`) older than 10 minutes; no live run is older than 80 s.

### Added

- **A release runs the `go` and `chart` workflows on the tagged commit.** `release.yaml` calls them (`go-gates`,
  `chart-gates`, through `workflow_call`) as required jobs beside `cmp-gates`: no image, chart or GitHub Release is
  published unless the Go build and tests and the chart checks and install test pass on that commit. Before, they were
  checked by hand on main before a tag was cut. Their push and pull-request runs are unchanged.
- **Argo CD conformance of the plugin image (W-34 F3; `cmp-conformance` in `.github/workflows/cmp.yaml`).** On every
  push and pull request, and through `release.yaml`'s `cmp-gates` before any image is built, the built `clearance-cmp`
  image runs as the plugin sidecar of a real Argo CD in a kind cluster, installed with the official `argo-cd` chart and
  the new `docs/examples/argo-cd-repo-server-values.yaml` (the sidecar and the metrics container), under Argo CD
  v3.4.6, v3.5.0, v3.5.7 and v3.6.2 (`tools/cmp-conformance.sh`). Helm, Kustomize and directory sources and the
  chart-parameter mode must sync to Healthy; a denied change, an unreadable core answer and an unlisted chart repository
  must each show their own code (`CMP-REFUSED-DENIED`, `CMP-FAULT-CORE-RESPONSE`, `CMP-RENDER-REFUSED`) in the
  Application's `ComparisonError`; `doctor` must pass and `/metrics` must count the runs. Logs are an artifact on a
  failure. The install guide's Prerequisites now name this tested range (Argo CD 3.4 to 3.6). The test double
  (`tools/cmpsmoke`) gains `-deny`, `-garble`, `-token` and `-git-root` (off by default; the smoke test is unchanged).
- **Release gates for the Argo CD plugin (W-34 F7; `.github/workflows/cmp.yaml`).** Five jobs on every push and pull
  request, and called by `release.yaml` (`cmp-gates`) on the tagged commit before any image is built, so a tag whose
  plugin fails one publishes nothing: `cmp-image-smoke` (moved from `go.yaml`, unchanged; it was not a release gate
  before), `cmp-upgrade` (`tools/cmp-upgrade.sh`: the previous release's binary and this one on one cache directory and
  metrics store; the same manifests, every cache read or safely ignored, the metrics kept, the old last-known-good entry
  served, and rollback), `cmp-fuzz` (Go fuzz targets on path and parameter handling in `providers/argocd/cmp` and
  `internal/argosrc`, 30 s each), `cmp-soak` (`tools/cmp-soak.sh`: 200 real renders, concurrent and SIGKILLed ones, plus
  2000 in one process under the race detector; fails on an error, a leak or a cache past its bounds) and `cmp-ha`.
  docs/gate.md, "The plugin's release gates". `tools/fuzz-all.sh` takes packages and `FUZZ_EXCLUDE`.
- **Running the repo-server with more than one replica (W-34 F9).** docs/install-argocd-plugin.md, "More than one
  repo-server": what each of the plugin's stores (chart cache, pre-render cache, tree cache, last-known-good, metrics,
  scratch, render slots) does on a second replica, on a container restart and on a new pod, and an opt-in example for
  the `argo-cd` chart with two replicas and a PodDisruptionBudget (`docs/examples/argo-cd-repo-server-ha-values.yaml`,
  rendered and checked against chart 10.3.2 in CI). Tests that a cold replica and a replica restarted mid-write emit
  the same manifests and that renders sharing one cache directory are safe (`providers/argocd/cmp/ha_test.go`).
  **Upgrading:** nothing to do; Clearance's charts and the plugin's defaults are unchanged.

## [0.56.0] - 2026-11-23

**Upgrading from 0.55.x.** No setting is newly required; everything new is off or unset by default: the Argo CD agent's gate rule
(`gateRule`, `--gate-rule-file`) and its exemption reporting, the core's `gate-exemption` exception kind (evidence schema revision
8; older packets and statements still verify), the plugin's metrics (`CLEARANCE_CMP_METRICS_DIR`, `CLEARANCE_CMP_METRICS_ADDR`)
and the previous wait-image pin (`waitJob.previousImage`). With default values the charts render as in 0.55.0.

### Added

- **A previous wait-image pin for the Argo CD agent (I-59; `waitJob.previousImage`, `--wait-previous-image`, off by default).**
  During a wait-image rollover a held wait Job still running the previous image was reported as an out-of-band
  exception, which is false. The agent now accepts a wait Job on either `--wait-image` or the optional
  `--wait-previous-image` (`CLEARANCE_WAIT_PREVIOUS_IMAGE`; chart value `waitJob.previousImage`), for the one release of
  the rollover; any other image is still out-of-band. Set it to the previous image the admission policy's exemption
  also accepts. The grant-expiry webhook takes the same pin (`--wait-previous-image`, `CLEARANCE_WAIT_PREVIOUS_IMAGE`),
  driven by the same chart value, so in enforce a held wait Job on the previous image is not refused during a rollover.
  docs/gate.md, wait Job settings. **Upgrading:** nothing to do; unset, the agent and the chart render
  behave exactly as before.
- **Metrics and alerts for the Argo CD plugin (W-34 F6; `providers/argocd/cmp`; off by default).** Each `generate` run
  adds itself, as it ends, to a file-backed store in `CLEARANCE_CMP_METRICS_DIR` (`cmp-metrics.json`: an exclusive flock
  serialises concurrent renders, and the write is a temporary file renamed over the store, so a run killed mid-write
  leaves the store whole); `clearance-cmp metrics`, a small long-lived container beside the sidecar (same image, the
  store mounted read-only, no token), serves it as Prometheus text on `CLEARANCE_CMP_METRICS_ADDR` (`/metrics`,
  `/healthz`). Series: `clearance_cmp_renders_total{version,outcome}`, `clearance_cmp_render_errors_total{version,class,code}`
  (the F4 classes and stable codes; a setting that stops the plugin at start and a panic count as faults),
  `clearance_cmp_render_duration_seconds{version}` (histogram, 0.05 s to 80 s), `clearance_cmp_core_calls_total{version,result}`
  (`ok`, `unavailable`, `error`), `clearance_cmp_last_run_timestamp_seconds`, `clearance_cmp_metrics_store_up` and
  `clearance_cmp_metrics_store_resets_total`. Labels are a closed set: no token, URL, Application or message is recorded.
  Recording waits at most 1 s for the lock and only warns on failure: a render's answer never depends on its metrics.
  Both settings are optional (F8: unset records nothing, and `clearance-cmp metrics` refuses to start, so nothing
  listens). `doctor` has a `metrics` check. docs/install-argocd-plugin.md, "Metrics and alerts": the sidecar and metrics
  container, a PodMonitor, an example PrometheusRule (plugin fault rate, render error rate, core unreachable, p95 latency,
  store down) and the canary gate (the canary's own `version` label, five queries to hold before promoting; the gate is
  documented, not automated). The smoke test of the built image records a run and scrapes it.
  **Upgrading:** nothing to do; with neither setting the plugin behaves as before.

- **The platform's gate rule for the Argo CD agent (W-42; `providers/argocd/agent`, `charts/clearance-argocd-agent` `gateRule`; off by
  default).** A rule file (`--gate-rule-file`, rendered by the chart from `gateRule` into a read-only ConfigMap with a checksum that rolls
  the pod, and re-read every pass) selects Applications by project, destination-namespace glob and labels (AND inside an entry, OR across
  entries; a project-only entry is allowed, an empty one refused). A selected Application is gated as if annotated, and removing the
  annotation does not release it. Precedence: deny list, an exemption the core accepted, the rule, the annotation. A selected Application
  outside `protectedNamespaces` is `blocked` and still reported as a pair. Rule-caused releases are bounded (`--gate-release-max`, 3 an
  hour, persisted). A bad file keeps the last good rule (also kept in the state ConfigMap for a restart); with no good copy the agent
  changes nothing until one appears. `exempt` entries (reason, expiry at most 90 days) are honoured only after the core takes the
  `gate-exemption` record, re-asked every 5 minutes under a 30 s deadline; a refusal or no answer re-gates at once, without waiting for the
  core. A ruled ApplicationSet child needs `preservedFields.annotations: [clearance.hangar.io/switched]`; a wiped marker is a `drift`
  exception. With `gateRule` set, the agent's state Role keeps `get`/`patch` on its own ConfigMap only. The chart fails render on a bad
  rule or on `gateRule` without `optIn.enabled`. New flags, all with safe defaults (the rule is off until a file is named):
  `--gate-rule-file`, `--gate-exempt-max`, `--gate-release-max`, `--gate-exemption-recheck`, `--gate-exemption-recheck-timeout`.
  **With default values the chart renders byte for byte as before.** Needs a core with the `gate-exemption` kind for exemptions
  (an older core refuses the record and every exemption is ignored). docs/gate.md, "The gate rule (W-42)". Release reservations are saved before any write and count until the release completes;
  an exemption's release is recorded before the source is put back; exemption records the core missed are queued and
  retried by event id; and `PUT /v1/protection` takes the held report sent again (same number and set, a retry after a lost
  answer) as it was, without re-checking its exempted pairs or recording it again.

- **A new exception kind, `gate-exemption`, decided by the core (W-42; `internal/gate`, `POST /v1/records`, `PUT /v1/protection`).**
  The record an Argo CD agent posts when its platform gate rule exempts one Application until a date: `exception.exemption`
  {state (`requested`, `active`, `expiring`, `expired`, `refused`), application, entry, rule, rule_digest, reason (10 to 500
  characters), expires (at most 90 days), ref?, why?}, coverage `coverage-unavailable`, no `change.id` and no approver field (the
  pull request that changed the rule is the record of who). **The core refuses (409, `refused: static`) a requested, active or
  expiring exemption whose environment `CLEARANCE_PROTECTED_ENVIRONMENTS` protects**, and an empty list protects every environment;
  it refuses `refused: too-long` past 90 days. The decision runs before the `source.event_id` de-duplication, so a repeated ask
  is decided again. `PUT /v1/protection/{cluster}` takes an optional `exempted` list (pairs removed for an exemption) and refuses
  a static one the same way. In the packet the kind is its own exception class, `gate-exemption`, listed in `by_class` only when the
  window has one, so a packet or statement without one is exactly as before and older statements still verify. The evidence schema
  is revision 8 (additive). No setting is added; nothing posts the kind until an agent with a gate rule does (docs/gate.md,
  "Gate exemptions: the core's decision").

## [0.55.0] - 2026-11-22

**Upgrading from 0.54.x.** No setting is newly required. The two new settings are off or unset by default:
`CLEARANCE_CMP_LAST_KNOWN_GOOD` (`off`) and `CLEARANCE_CMP_LINK_BASE` (unset: links go to the core's record). An alert or
script that matches the start of the plugin's error message must allow the new `<code>: ` prefix; the old message is
kept whole on the `detail:` line. The new render limits (all optional) fit current renders with wide margins (measured: a 5.7 KB render
takes 0.06 s and 45 MB; every default is ten times that or more). Run `doctor` in the new image: `fs-sandbox` says whether the
token is now out of the render steps' reach on your nodes, and `render-limits` whether the bounds fit the container.

### Added

- **The grant-expiry webhook: expiry holds even when the agent stops (I-44; `providers/argocd/grantexpiry`, `charts/clearance-argocd-agent`
  `grantExpiry`; off by default).** The admission policy has no clock, so an expired grant kept admitting Argo CD's writes while the agent
  that marks it invalid was stalled. A separate Deployment (`clearance-grant-expiry`, two replicas, a PDB, a spread; the agent's image with
  command `/grant-expiry`) serves a ValidatingWebhookConfiguration that mirrors the policy's matching and compares each matching entry's expiry
  with its own clock. It can only refuse. Audit (the default once enabled) allows, warns and records `clearance.hangar.io/expired-grant`
  under `failurePolicy: Ignore`; enforce refuses under `Fail` with a 3 s timeout. `matchConditions` are `has()`-guarded and carry the
  policy's exclusions. TLS is the core's cert-manager scheme with CA injection, own CA by default. **The chart refuses `gate.enforce: true`
  unless the webhook is enabled and enforcing** (override: `grantExpiry.acceptResidualRisk`), which also orders the way back. Readiness
  reports the mode, and sync waves put the Deployment before the configuration. With default values the chart renders byte for byte as before.
- **Agent HA and a staleness alert (I-44 option 0; off by default).** `ha.enabled`: two agent replicas behind a `coordination.k8s.io` Lease
  (only the holder runs the loops, and every cluster write is fenced by it), a PDB and a spread. `statusHeartbeat`: `status.checkedAt` of every valid grant is refreshed at that age.
  `alerts.enabled`: a PrometheusRule (`ClearanceGrantStatusStale`, `ClearanceGrantExpiredButValid`, `ClearanceGrantExpiryNotSynced`) over the
  webhook pods' `/metrics`, and a PodMonitor.
- **An optional CREATE-only clock in the admission policy (option 2'; off as shipped).** The `createclock` variable of
  `providers/argocd/crd/admission.yaml`: with it rendered `true`, a CREATE after the active grant's `spec.expiresAt` is refused (the API
  server's own `creationTimestamp` is the clock). UPDATEs are not covered; the webhook is. Proven on envtest in both modes; verify live before
  turning it on.

- **Unvouched commits hold for two people instead of being denied (register API: `provenanceReason`,
  `unvouchedCommits`).** A change with `proposerKind: unknown` was always denied (`DG-PROVENANCE`). A verifier may now
  say why: `provenanceReason: unvouched-commits`, with the commits in `unvouchedCommits` (1 to 250 distinct 40-hex),
  means every pull request the change carries is accounted for but it also carries commits no merged pull request
  contains (a direct push, a merge made outside a PR). Such a change is **held at tier 3** (the maximum of its own tier
  and 3) for one person from the owner group and one from an outside group, under every hold's rules: never the
  proposer, a source author or merger, or the promoter; never one person in both seats; never automation. The hold's
  reason (`provenance:unvouched-commits`, subject "N commits in no merged pull request: ...") and its `deploy.request`
  result name the case and the commits, so a reviewer in Tower sees why. **Security:** this loosens an absolute deny
  into a two-person hold. The pusher of an unvouched commit cannot be named (a commit's author is the pusher's claim),
  so they are not excluded and may be one approver; they can never be both, so a second, distinct person who is shown
  the commits must approve. **Still denied:** `provenanceReason: unrecorded-agent` (agent impersonation: it looks like
  an agent's and Clearance has no record of an agent opening it) and **no reason at all** (a verifier that does not send
  the field fails closed, as today). The field with any other `proposerKind`, an unknown reason, `unvouched-commits`
  without commits, or commits without it are a 400. A change already denied stays denied; a new head registers anew.
  docs/gate.md, "Unvouched commits"; schemas/change-request.schema.json.
- **`clearance-cmp` errors have classes and stable codes (hardening F4, U1).** Each failure is a plugin fault
  (`CMP-FAULT-*`), an unavailable dependency (`CMP-DEP-*`: git or the chart host cannot be reached), a render error
  (`CMP-RENDER-*`) or a refusal (`CMP-REFUSED-*`). The `ComparisonError` starts with one short line `<code>: <summary>`,
  then `hold: <url>` for a refused or held change (`CLEARANCE_CMP_LINK_BASE/changes/<id>`, or the core's
  `/v1/clearances/<id>`), then the old message as `detail:`. A panic in the render is recovered as `CMP-FAULT-PANIC`. The
  table is in docs/install-argocd-plugin.md, "Error codes".
- **Last-known-good fallback, off by default (hardening F5).** `CLEARANCE_CMP_LAST_KNOWN_GOOD=on`: a plugin fault or
  an unavailable dependency, for an Application whose gitops revision, chart commit and parameters are exactly those of
  a render already cleared, serves that render after the core confirms the same change (the outage policy when it is
  down), instead of turning the app Unknown. Never a render error or a refusal, never a new revision, moved tag or
  changed parameter. When the chart host is unreachable it uses the commit the tag was last cleared at. Every serve is
  logged (`LAST-KNOWN-GOOD served`) and counted (`lkg/served`, shown by `doctor`). Its store (`lkg/` under the cache dir)
  has its own bounds (1024 entries, 256 MiB) and is lost with an emptyDir.
- **The settings rule is enforced (hardening F8).** `settings.go` lists every sidecar setting with what it does unset;
  a test fails when the plugin reads an unlisted `CLEARANCE_*` name, when a documented default is not the real one, when
  a setting with no default is not named by `doctor`, or when a new setting with no default appears. The audit added
  `CLEARANCE_CA_FILE` and `CLEARANCE_WAIT_CA_CONFIGMAP` to the install guide's settings table, where they were missing.
- **The clearance token is out of a render step's reach, and every render is bounded (`clearance-cmp`; W-34 S3, X6, X7).** Every
  `git`, `helm` and `kustomize` the plugin runs now starts through the binary's own shim, which applies Landlock (unprivileged; no
  capability, no user namespace, no node change; `RuntimeDefault` seccomp allows it) so the step reads only the system directories,
  its source and its own scratch directory, and gets `EACCES` for the mounted token and anything else under `/var` or `/run`.
  `CLEARANCE_CMP_FS_SANDBOX` is `try` (default; a kernel without Landlock renders unprotected and warns once), `require` or `off`;
  the summary line adds `fs-sandbox=on|unavailable|off`, and a token file under a directory every step may read stops the plugin at
  start. The same shim sets per-step `RLIMIT_CPU`, `RLIMIT_DATA` and `RLIMIT_FSIZE`; the plugin bounds a render's wall time (slot
  wait included), each step's stdout and the rendered manifests, the render's scratch directory, and the renders running at once in
  the sidecar (file-lock slots). Settings, all optional: `CLEARANCE_CMP_RENDER_TIMEOUT` (30s), `_RENDER_MAX_CPU` (30s),
  `_RENDER_MAX_MEMORY` (512Mi), `_RENDER_MAX_OUTPUT` (32Mi), `_RENDER_MAX_TEMP` (512Mi), `CLEARANCE_CMP_MAX_RENDERS` (4). A render
  over a bound stops with a coded error naming the setting: `CMP-RENDER-LIMIT-CPU`, `-MEMORY`, `-OUTPUT`, `-TEMP` (render errors,
  never answered by last-known-good), `CMP-FAULT-TIMEOUT` for the wall time and `CMP-FAULT-BUSY` when every slot stayed busy
  (faults); a malformed value stops the plugin at start and `doctor` lists every one. The plugin process itself gets a
  256 MiB soft `GOMEMLIMIT` unless one is set. See [the install guide](docs/install-argocd-plugin.md#render-limits-and-the-filesystem-sandbox).
- **Jittered backoff on calls to the core (`client`, `clearance-cmp`).** `client.Options.RetryBackoff` and `RetryBackoffMax` add a
  random wait in `[d/2, d]`, doubling per retry, between attempts (zero, the default, keeps the outage policy's retry at once). The
  plugin retries once after 125 to 250 ms, and the startup check reserves the chart lookup (5 s), the render's wall time and both
  attempts inside its 80 s, so an unreachable core is an outage, never a deadline.

### Changed

- **The admission policy's wait-Job exemption admits the plugin's optional CA, and for one release a previous core URL
  (`providers/argocd/crd/admission.yaml`; I-43, A-19).** It mirrors apron's rendered policy: a second volume `clearance-ca`, exactly a
  ConfigMap volume of the pinned ConfigMap with the one item `ca.crt`, mounted read-only at `/etc/clearance-ca` after the token's, and a
  `CLEARANCE_URL` that is the pinned URL or the previous one. Anything else is still refused. It is also stricter, as apron's is: the
  token's mount and volume are both required, so a labelled Job with neither is no longer exempt (the plugin always sets both).
  `test_admission.py` covers the new shape in both modes.

### Fixed

- **A `GOMEMLIMIT` in `extraEnv` no longer duplicates the chart's own (chart).** 0.54.0 rendered `GOMEMLIMIT` from the memory limit and then
  `extraEnv` after it, so a values file that set it in `extraEnv` gave the container two entries of one name. A repeated env name fails
  strategic-merge patching (Argo CD's dry run: "The order in patch list ... doesn't match $setElementOrder list"). The chart now adds none when
  `extraEnv` sets it, and refuses any render where a container's env names a variable twice. Set it with `<component>.goMemLimit`.

## [0.54.0] - 2026-11-20

**Upgrading from 0.53.x.** No setting is newly required. A new index builds after start and the core restarts once for the image;
TLS (`tls.enabled`) and `goMemLimit` (85% of each container's memory limit) change nothing you have not turned on or sized.

### Fixed

- **Ledger checkpoint no longer hits `statement_timeout` on a long chain (I-49).** Recording a checkpoint marked every record below it
  `checkpointed` with an UPDATE on the unindexed `assurance` column, which walked every row below the checkpoint size each poll and, on a
  long-lived ledger, overran the 5 s statement timeout ("ledger: recording a checkpoint failed ... SQLSTATE 57014"), so the checkpoint was
  never recorded. The UPDATE is bounded to `[held.Size, cp.Size)`, a primary-key range scan over only the new records. No schema change.

- **Slow coverage reads on a busy scope (I-26).** A coverage statement pages each kind (`ORDER BY seq DESC`, 200 at a time) through the
  `(scope, ts)` index, which holds observations and assessments together, so every page read the whole window's rows, discarded the other
  kind and sorted: about 3.5 s per read on a scope with 7,660 of each in 24 hours, growing with the square of the window. New partial index
  `clearance_evidence_obs_page` on `(scope, tool, seq, ts)` (built after start with `CREATE INDEX CONCURRENTLY`, like the Map's) makes each
  page a backward range scan of its own rows with no Sort. The tool condition of those reads is now a literal (`tool = 'observation'`, not
  `tool = ANY($n)`, which the planner cannot match to the index), and a coverage read pages 1000 at a time instead of 200.

### Changed

- The chart sets `GOMEMLIMIT` on every Go container to 85% of its own memory limit (`goMemLimit.percent`; per-container
  `goMemLimit` overrides, `off` disables), and a coverage statement keeps only the fields `observe.Build` reads of each
  record while it collects them (`observe.Project`), about 1.8x less held per statement. Memory work for I-27.

### Added

- **Optional TLS for the core and the API (I-43).** `tls.enabled` serves https on a second port (`CLEARANCE_TLS_LISTEN`, `_CERT_FILE`,
  `_KEY_FILE`) beside plain http, from cert-manager Certificates the chart creates (its own CA, or an existing issuer); the certificate is
  re-read when its files change. `CLEARANCE_LISTEN=off` (`tls.plainHttp: false`) drops plain http. Every client (the Go client, the
  plugin, the wait Job, the agent, observe-aws) takes an optional CA file (`CLEARANCE_CA_FILE`) and verifies the server. Default off; with it
  off the chart renders as before. docs/tls.md has the rollout order.

- **Argo CD agent chart: `scope: cluster` (W-41).** An install no longer has to list `protectedNamespaces`: `scope: cluster` renders one
  ClusterRole and ClusterRoleBinding (`<name>-scan`, the per-namespace scan Role's rules) instead of a Role per namespace, and with the
  opt-in `get`/`patch` on any Namespace instead of on the named ones. The default (`scope: namespaces`) renders as before. The agent
  binary is unchanged (the chart passes `--optin-namespaces=*`). docs/gate.md, "Cluster-wide scope", says what cluster scope still limits.

### Fixed

- **docs/gate.md, "What the parent must say": an ApplicationSet needs `preservedFields.annotations: [clearance.hangar.io/switched]`
  and the opt-in annotation in its template.** The ApplicationSet controller replaces a generated Application's annotations with the
  template's, so the agent's marker (and an annotation added to the generated Application by hand) is removed on the next reconcile;
  the agent then stops treating the Application as its own and leaves it on the plugin. The section said only
  `ignoreApplicationDifferences`. Documentation only; the agent does not check `preservedFields` yet. Also says that the ignore entry
  stays in force after an opt-out (the restored source is the snapshot taken at the switch).
  Also lists what a non-apron install must have in place first for the opt-in (the protected namespaces exist, the core's NetworkPolicy and
  provider entries, the agent's `environment`) and comments the chart's `environment` and `protectedNamespaces` values the same way.

## [0.53.0] - 2026-11-19

**Upgrading from 0.52.x.** No setting is newly required and nothing a 0.52.2 install renders is refused. Three things change
for an operator:
- The plugin now keeps a chart cache under `CLEARANCE_CMP_CACHE_DIR` (default bound 512 MiB and 32 entries). If the
  sidecar's `/tmp` volume has a `sizeLimit`, keep it above `CLEARANCE_CMP_CHART_CACHE_MAX_BYTES` plus room for the
  renders that run at once (each works in its own directory under `/tmp`), or lower that bound; `0` turns the cache off.
- Render subprocesses try a private network namespace (`CLEARANCE_CMP_NETNS=try`, the default). Under a container
  runtime's default seccomp profile this is usually refused and the plugin renders as before, logging one warning per
  process and `netns=unavailable` on each render. Where the namespace is allowed, a render step can no longer reach
  anything on the pod's loopback either: a chart or kustomization that fetched from a loopback address now fails, so
  set `CLEARANCE_CMP_NETNS=off` if you depend on that. Otherwise nothing to do unless you want `require`.
- After rolling the new image, hard-refresh every gated Application: Argo CD caches a plugin's output by source and
  parameters, not by the sidecar image.

Run `clearance-cmp doctor` in the new sidecar first (docs/install-argocd-plugin.md).

### Added

- **`clearance-cmp doctor`: a preflight for the Argo CD plugin's sidecar, and an install guide any Argo CD can follow**
  (W-34 I1 to I3). `clearance-cmp doctor` runs in the sidecar (`kubectl -n argocd exec deploy/argocd-repo-server -c
  clearance-cmp -- clearance-cmp doctor`) or anywhere with the same environment, prints one line per check (`ok`,
  `warn` or `fail`, with the fix) and exits 1 if any fails (2 for a usage error). It reports every settings problem at
  once, not the first (the per-run `ARGOCD_APP_*` and `PARAM_*` variables are not required), and checks the token file
  (exists, readable, non-empty, mode; never printed), that the core is reachable and accepts the token (`GET /healthz`,
  then a read of a change that does not exist, which cannot change anything), the chart allow list (non-empty, each
  entry canonical), that the cache directory is writable, the versions of git, helm and kustomize, the network
  namespace (`on`, `off`, `unavailable`), and the plugin socket directory. It writes nothing but a probe file in the
  cache directory. It also reports the chart cache (on or off, its bounds, a warning when the cache volume is smaller than the byte bound) and the render cache's TTL. CI runs it in the built image (`tools/cmp-smoke.sh`). New
  [docs/install-argocd-plugin.md](docs/install-argocd-plugin.md): prerequisites, the sidecar for the official `argo-cd`
  Helm chart and for plain manifests or kustomize, every setting and plugin parameter in one table, gating an
  Application by hand and from an ApplicationSet, turning it off, verifying, a troubleshooting table built from the
  plugin's own error strings, upgrade and rollback (settings before image, then hard-refresh), and what the plugin does
  not do. **Upgrading:** nothing is needed; `doctor` is a new subcommand and the plugin's `generate` is unchanged.

- **The `clearance-cmp` image can run as a second, canary plugin** (`clearance-canary`). The image carries
  `config-canary/plugin.yaml` (the same plugin with `version: canary`); a second sidecar started with
  `--config-dir-path /home/argocd/cmp-server/config-canary` registers under that name, so one Application can try a
  release before the rest and a rollback is one line per Application. The default plugin name `clearance` and
  `config/plugin.yaml` are unchanged. See `docs/gate.md`, "Rolling out a plugin release".

### Security

- **The `clearance-cmp` plugin renders in a private network namespace when the kernel allows it, so loopback is
  unreachable** (W-31). Since 0.52.0 the render steps had the proxy settings pointing at a dead port, but Go clients
  never proxy `127.0.0.1`, so a tenant chart or kustomization could still reach services on the repo-server pod's
  loopback (Argo CD repo-server ports and the like; a pathname UNIX socket such as the cmp-server's is not covered by a
  network namespace). `helm template`, `helm dependency build` and
  `kustomize` now start in their own user and network namespace (`CLONE_NEWUSER|CLONE_NEWNET`, the current uid mapped
  to itself; no capability) with a down loopback; chart fetches stay outside it. The new setting
  `CLEARANCE_CMP_NETNS` is `try` (the default), `require` or `off`: `try` isolates when the kernel allows it and
  otherwise renders as before and prints one warning line per process; `require` refuses to render without the
  namespace and names the missing capability; `off` never attempts it. The per-render summary line on stderr ends
  with `netns=on|unavailable|off`. **Upgrading:** nothing is needed; with the default the sidecar behaves as before
  where its seccomp profile (`RuntimeDefault`) blocks the namespace, and is isolated where it is allowed. To get
  isolation under `RuntimeDefault`-like profiles, give the container a `Localhost` seccomp profile that allows
  `unshare`/`clone` with `CLONE_NEWUSER|CLONE_NEWNET` and set `CLEARANCE_CMP_NETNS=require`. See docs/gate.md.

### Tests

- **CI smoke-tests the built `clearance-cmp` image as Argo CD runs it.** A new `cmp-image-smoke` job builds the image
  and runs it with the checkout as the working directory, Argo CD's environment, uid 999, a read-only root and a tmpfs
  `/tmp`, against a chart served over `git://` and a fake core (`tools/cmp-smoke.sh`). It asserts the rendered
  manifests, the refusal of a symlinked value file and the image's helm and kustomize versions, and fails on the 0.52.0
  image (the relative source directory, I-38). The go job also installs helm and kustomize at the versions and
  checksums the image pins (`tools/install-cmp-tools.sh`), so `TestKustomize`,
  `TestRealKustomizeDoesNotFetchAnHTTPBaseUnderTheSandbox` and the other real-binary tests run instead of skipping,
  and fails if they skip. See [docs/gate.md](docs/gate.md#the-smoke-test-of-the-built-image).

### Changed

- **The `clearance-cmp` plugin caches the chart it fetches and skips an unchanged render** (hardening S1 and S2).
  An independent review measured a render at about 1.5 s for a 9.9 MB chart, nine tenths of it the `git clone`, with
  nothing kept between renders and a plugin cache (2 minutes) shorter than Argo CD's reconcile interval.
  - **Chart fetch cache.** The checked-out chart is kept under `CLEARANCE_CMP_CACHE_DIR/charts`, keyed by the
    repository and the **commit the tag resolves to** (a `git ls-remote` on every render, so a moved tag is fetched,
    never served by name). Entries are written atomically, verified by a digest of every file while they are copied
    out for the render (a corrupted entry is discarded and refetched), safe under concurrent renders (one fetch per
    commit), and bounded by `CLEARANCE_CMP_CHART_CACHE_MAX_BYTES` (512 MiB) and
    `CLEARANCE_CMP_CHART_CACHE_MAX_ENTRIES` (32), least recently used first. The symlink and containment checks still
    run on what Helm reads.
  - **Pre-render cache.** An Application whose inputs did not change (gitops revision, resolved chart commit, every
    parameter, Kubernetes and API versions, plugin version) skips the clone, Helm and kustomize: the stored cleared
    stream is served. It never decides: the core is asked as often as before (not at all within
    `CLEARANCE_CMP_CACHE_TTL`, otherwise once with the stored registration request; when it does not confirm, the
    full render registers again as it would have without the cache), and the stream is served only if
    the core answers `cleared` as the same change. Another change, a hold or a denial drops the entry and renders in
    full (a hold emits the wait Job as before); an unreachable core follows the outage policy unchanged. No decision
    is cached longer than before. `CLEARANCE_CMP_RENDER_CACHE_TTL` (15 minutes) bounds only how long rendered bytes
    are reused, never past the clearance's expiry. A hold or denial also drops every cached render of its tree.
  - Generic mode (`PARAM_SOURCES`) is not cached yet. Set the new sizes or TTL to 0 to turn a cache off. The per-render summary line gains `chart-cache=hit|miss|off`
    (before `netns=`). The CI smoke test gains a case that a second render in one `/tmp` reuses the chart.

## [0.52.2] - 2026-11-18

### Security

- **The `clearance-cmp` plugin accepts only an allow list of kustomize build options** (#190). In generic mode the
  Application's `kustomizeBuildOptions` parameter was passed to `kustomize build` with only `--enable-helm` and
  `--helm-*` refused, so `--load-restrictor LoadRestrictionsNone` (read files outside the kustomization, such as the
  verifier token) or `--enable-alpha-plugins --enable-exec` (run code in the sidecar) went through. The plugin now
  passes on only `--reorder legacy|none`, `--enable-managedby-label` and `--load-restrictor LoadRestrictionsRootOnly`,
  and refuses anything else by name before kustomize runs. **Upgrading:** an Application in generic mode that sets
  any other build option now shows a ComparisonError naming the option; the chart (legacy) mode used by apron is not
  affected.

## [0.52.1] - 2026-11-18

### Fixed

- **The `clearance-cmp` plugin no longer refuses every value file** (#188). In 0.52.0 the check that a value file
  stays inside the repository compared a relative path with an absolute one, because the plugin runs with the source
  directory `.`. Every value file that existed was refused with "resolves outside the repository", so no gated
  Application could render or sync. The plugin now resolves the source directory once, before any check. Upgrade
  straight from 0.51.0 to 0.52.1, skipping 0.52.0. The
  [0.52.0 upgrade notes](https://github.com/jfillman/clearance/blob/main/CHANGELOG.md#0520---2026-11-18) still apply,
  including the required `CLEARANCE_CHART_REPOS`.

## [0.52.0] - 2026-11-18

### Changed

- **Upgrading from 0.51.0: read this before rolling out the `clearance-cmp` sidecar.**
  - **The `clearance-cmp` plugin now requires `CLEARANCE_CHART_REPOS` on its sidecar.** It is the list of repository
    URLs a chart may be fetched from (comma or white-space separated; there is no wildcard and no default). Without it
    **every chart is refused**: the Application shows a comparison error naming `CLEARANCE_CHART_REPOS`. Set it per cluster
    (apron renders it) before the 0.52.0 sidecar image reaches a cluster.
  - **Helm network dependencies are refused.** `helm template` and `helm dependency build --skip-refresh` run with the
    network off, so a chart whose dependencies are not on disk fails the render. Vendor them under `charts/`. In the
    generic mode only, a `file://` dependency inside the source is still accepted.
  - **Kustomize remote bases are refused.** `kustomize` runs with the network off too, so a base that is not in the source
    fails the render.
  - **Symlinks that leave the source are refused.** Any tree Helm or Kustomize reads (the cloned chart, a `file://`
    dependency, the kustomize directory, each value file) must resolve inside the repository it came from.
  - A `..` anywhere in a path parameter is now refused, even one that cleans to a path inside.
  - No schema change. Rolling back the sidecar to 0.51.0 restores the old behaviour.
- **The Argo CD plugin fetches a chart only from a repository the platform lists** (#186). Behind the gate the plugin,
  not Argo CD, fetches the chart, so the AppProject's `sourceRepos` did not apply to it. `CLEARANCE_CHART_REPOS` is
  set by the platform on the sidecar and is deliberately not a plugin parameter, since the parameters come from values the
  tenant writes. URLs are compared after normalising, and what git or Helm is given is the list's own string. A local path,
  `file://`, `ext::`, an option, a query, or a `..` / `.` / empty path segment is refused whatever the list says. An entry
  that is not a repository URL stops the plugin at start. An OCI registry is listed as `oci://host/path`.
- **Helm and Kustomize run network-sandboxed** (#186): `GIT_ALLOW_PROTOCOL=none`, proxy variables pointing at a closed
  local port, and empty Helm repository, cache and registry config files. Not covered, and said so in docs/gate.md:
  loopback inside the sidecar's pod, and a Helm index that names a package URL on another host.

### Added

- **See the API's memory.** Two opt-in listeners, off by default and never on the service port:
  `CLEARANCE_API_METRICS_LISTEN` serves `/metrics` (Go runtime memory, goroutines, GC, the coverage gauges; numbers
  only), and `CLEARANCE_API_PPROF_LISTEN` serves the pprof profiles on a loopback IP literal only (`127.0.0.1` or `[::1]`;
  `localhost` and anything else stops the api at start). The handlers are built from `runtime/pprof`: `net/http/pprof`
  is not imported, so nothing lands on `http.DefaultServeMux`. Chart `api.metricsListen` (declares the `metrics` port;
  `networkPolicy.api.metricsFrom` names who may scrape it, none by default) and `api.pprofListen`. How to read a heap profile with `kubectl
  port-forward` is in docs/clearance-api.md. The api had no metrics endpoint before, so there was nothing to scrape.

## [0.51.0] - 2026-11-16

### Changed

- **Upgrading from 0.50.0: read this before rolling out.**
  - **`clearance coverage` exit codes.** Exit **3 now means blind only**. A statement that cannot be read (api busy after the retries, down, unreachable, or an older api without the route) exits **8**. A script that treated 3 as
    "blind or unavailable" must handle 8 too.
  - **Three new api settings, with defaults that apply with no change to your values** (chart `api.coverageConcurrency`, `api.coverageWaitSeconds`, `api.coverageCacheSeconds`): `CLEARANCE_API_COVERAGE_CONCURRENCY` = 2 (coverage computations at once), `CLEARANCE_API_COVERAGE_WAIT_SECONDS` = 3
    (0 to 10; how long a read past the bound waits for a slot before the 503 + `Retry-After`; chart `api.coverageWaitSeconds`), `CLEARANCE_API_COVERAGE_CACHE_SECONDS` = 0 (off; up to 300).
  - **A busy coverage read is now a 503 with `Retry-After`** (it was unbounded work). Callers of `GET /v1/coverage` that poll many scopes at once must tolerate it; the CLI does.
  - No schema change, no new table. Rolling back to 0.50.0 is safe: the settings are ignored.
- **A coverage read waits briefly for a slot before it is refused.** A page that asks for several scopes at once
  was refused for all but the first few. A read past `CLEARANCE_API_COVERAGE_CONCURRENCY` now waits up to
  `CLEARANCE_API_COVERAGE_WAIT_SECONDS` (default 3, 0 to 10; 0 refuses at once; chart `api.coverageWaitSeconds`) and only
  then gets the 503 with `Retry-After`. The wait ends when the client goes away, and at most 4 reads per slot wait.
  A cache hit sends the same `Content-Type` as a computed answer (tested). The docs say that a caller varying the raw
  `from`/`to` strings can evict cache entries.
- **`clearance coverage`: exit 3 now means blind only.** A busy api (503 or 429) is retried using `Retry-After` (at most 4
  tries, each wait capped at 5 s, under 20 s in all). A statement that still cannot be read (api busy, down, unreachable,
  or an older api without the route) exits **8**, no longer 3. Nothing in this repo keys on exit 3 for coverage: the Slack
  alerter reads the API itself and treats a failed read as an error, not as blind. Scripts that treated 3 as
  "blind or unavailable" must handle 8 too. Tests now also compare the slim and whole-record coverage statements on Postgres where CI has a DSN.

### Fixed

- **`GET /v1/coverage` no longer exhausts the API's memory.** A statement read up to 10000 whole records of each kind per
  scope, each with its provider's `state_change` (up to 128 KiB) and `correlation`, which the statement never reads, and
  nothing bounded how many such reads ran at once, so a page polling every scope (and a 256Mi limit) was OOM-killed
  every few minutes. Now the records are read without those objects (a statement reads about 30x fewer bytes in the
  test; the statement is identical), the request's context ends the work between pages, kinds and scopes, at most
  `CLEARANCE_API_COVERAGE_CONCURRENCY` (default 2) computations run at once and a read past that is answered 503 with
  `Retry-After` instead of queuing. New, off by default: `CLEARANCE_API_COVERAGE_CACHE_SECONDS` reuses an answer for up
  to 300 s and says its age in `Age`; its `to` is when it was computed ([docs/clearance-api.md](docs/clearance-api.md#observations-and-the-coverage-statement-o-1)).
- The Map: a blind observer whose scope does have health records under other source names now says so
  (`reporting_sources`, and the blind-observer item's detail). A Kubernetes observer declared with source `observe-k8s`
  instead of the records' `k8s-audit-webhook` read as blind forever; the documented examples now use the real name.

## [0.50.0] - 2026-11-15

### Added

- **The people behind a change cannot clear it** ([docs/gate.md](docs/gate.md#the-people-behind-a-change-built)). A registration may carry `source: {authors, mergers, promoter}` (principals as `proposer`;
  at most 64 authors and 64 mergers, no duplicates; verifier only, since only a verifier registers). The proposer, a source author or merger and the promoter cannot clear the change at tier 2 or tier 3
  (`DG-PROPOSER`, naming the roles that excluded them); this closes the steer of making someone else, or a bot, the proposer and then clearing one's own release. Deny, break-glass and the token are
  unchanged (the set is not in the token). Names compare as the approver rules do (case, `user:` prefix): the proposer check now does too (it was an exact string match). The people behind a manifest tree are a record of their own (`clearance_tree_people`, keyed by app, environment, cluster, repository and bound tree digest; a new table, primary key only), grow-only and independent of any
  change's life: every registration of the tree adds its proposer and set first, and the change's excluded set is that record (re-read at clear time), so an expired, denied, revoked or superseded change cannot lose it
  and the Argo CD plugin's `pr 0` registration cannot be cleared by the pull request's authors. **Behaviour change even with no `source`:** the proposer of every change on a tree is excluded on that tree (a tree with one
  proposer and no source records exactly what it did). Re-registrations add, never remove (an omission is a `deploy.people` record). Each role holds at most 256 names; past it the registration is refused whole before any write
  (`DG-SOURCE-LIMIT`), and a registration is all or nothing (its transaction rolls back on any error). A verifier `app-<app>-cicd/<sa>` registers manifest trees for `<app>` only (`DG-VERIFIER-APP`;
  `CLEARANCE_VERIFIER_APP_BINDING=off`). Aliases (`CLEARANCE_APPROVER_ALIASES`) are honoured. Records of a change with a set carry `change.people` (digest, count, names); a refused clear is a `deploy.refuse` record (own
  budget). Break-glass is not source-aware. A change whose tree holds no author, merger or promoter is also behind the target's people records that hold one, written within its hold window (bounded; past it a clear is refused `DG-PEOPLE-WINDOW`), and at clear time approvals from people now behind the change are set aside (`set_aside`). Returned as `source` and `also_behind` on reads. Requests without it behave as before. Go and Python clients updated.

### Changed

- **Upgrading from 0.49.0: read this before rolling out** (the rule is [docs/gate.md](docs/gate.md#the-people-behind-a-change-built)).
  - **Who can no longer clear.** Even when no registrar sends `source`, the proposer of any change on a manifest tree can no longer clear *any* change on that tree (the Argo CD plugin's `pr 0` registration included), and
    a proposer is compared as the approver rules compare names (case, `user:` prefix). A deployment where one person proposes and clears every change (a lab with one owner) has nobody eligible for those changes: add a second person
    to the owner group (and, for tier 3, one to an outside group) before rolling out, or plan on break-glass, which is not source-aware.
  - **Registrars.** A verifier named `app-<app>-cicd/<sa>` can now register manifest trees for `<app>` only (`DG-VERIFIER-APP`, 403). Check that no pipeline registers for an app other than the one of its namespace; `gate.verifierAppBinding: "off"` (`CLEARANCE_VERIFIER_APP_BINDING=off`) turns the check off.
  - **Schema.** One new table, `clearance_tree_people`, and one partial index, created by the core on start with `CREATE TABLE IF NOT EXISTS` / `CREATE INDEX IF NOT EXISTS` (no data migration, no change to an existing table, nothing to apply first).
  - **Rolling back to 0.49.0.** Safe for the database: 0.49.0 never reads the table and ignores the new fields of a stored change (`source`, `also_behind`) and the new record kinds (`deploy.people`, `deploy.refuse`). The rule is lost while it runs (back to
    the exact-match proposer check), the table keeps what it recorded and is used again when 0.50.0 returns. The records written stay in the chain.
  - **Glidepath.** Until the Glidepath change that resolves source authors, mergers and the promoter from GitHub ships (jfillman/glidepath#247), the people a registration names are its proposer only; `source` is optional and a registrar that omits it behaves as before.

## [0.49.0] - 2026-11-14

### Added

- **Revocation of the W6 assurance surface** ([docs/assurance.md](docs/assurance.md#revocation)); the Cloud spec's access-grant revoke now has its core half.
  `POST /v1/packets/{id}/deliveries/{delivery}/revoke` (admin; `packet.revoke` record before the answer, idempotent): every read and sample under the delivery's credential is
  refused `PK-REVOKED` and the refusal is a record under the existing per-delivery cap; a new receipt for it is refused, receipts already recorded stay. Immediate in the
  process that took the revoke and within one second plus a store read in any other replica; a revocation state that cannot be read refuses the read (503).
  `POST /v1/assurance/recipients/{recipient}/keys/{kid}/revoke` (`assurance.key.revoke`, as of a time): a receipt signed with the key is refused at submit; the next packet carries
  the revocation (`acceptances.key_revocations` with its record) and `clearance verify` fails a receipt signed at or after it and prints the revocation on one signed before.
  `POST /v1/keys/{kid}/revoke` (`token.key.revoke`): a retired token signing key is revoked: `GET /v1/keys` omits it, credentials it signed are a bare 401, the key in use is refused (409),
  and the core will not start with it again (`clearance_signing_keys.revoked_at`, a nullable column added with `ADD COLUMN IF NOT EXISTS`). Statement keys are untouched.
  CLI: `clearance packet revoke`, `packet revoke-key`, `keys revoke`. Python client regenerated.
  Review round: a read's slow work now runs outside the revocation gate (it covers one re-check and one append) and every wait on it ends with the request's context;
  the revocation and receipt indexes are read in the background from start (credentialed and revoke routes answer 503 with Retry-After until then); a recipient-key `as_of`
  more than 24 hours back needs `backdate: true` (409 says how many recorded receipts it would fail), may not precede the first delivery to the recipient (422), and the record
  carries `recorded_at`; `clearance verify` also reads revocations from the carried records, fails a packet that omits one it carries, and judges a receipt by the core's record
  time, not `signed_at`; a revoked token key is revoked for verification statements too (`/v1/statement-keys`, the hosted page, the revoke answer lists the statements to reissue);
  revoke reasons refuse control, format and separator characters.
  Second review round: another process serving the verify page learns of a token-key revocation from the statement loop's once-a-minute re-read of the signing keys' revoked flags;
  `/readyz` reports `indexes` (warm, failed attempts) and a warm-up failing for over a minute is logged at error level, the receipt index resuming where it stopped; a carried receipt record
  with no readable time fails the receipt in `clearance verify`; a credential's window is checked again under the revocation gate with a fresh clock; `as_of` is whole seconds, the affected count
  is by record time, and a back-dated revoke for a recipient with no recorded delivery is refused.

- G-ARGO-10c: **annotation opt-in for the Argo CD gate** ([docs/gate.md](docs/gate.md#annotation-opt-in-g-argo-10c-built)). **Off by default**: with it off the agent
  and the default render of `charts/clearance-argocd-agent` are exactly what they were (a golden render from `main` is in `tools/charttest`).
  - argocd-agent (`--optin`, chart `optIn.enabled`): an Application annotated `clearance.hangar.io/protect: "true"` (exactly that
    value) is switched to the Clearance plugin with its original sources as the plugin's `sources`, one JSON patch guarded by the
    resourceVersion; removing the annotation puts the original back exactly (shape included). It builds **one merged `ClearanceGrant`
    per namespace** (`clearance-merged`) from the newest live clearance of every switched Application's own destination namespace
    (older ones carried), keyed by group, kind, name and rendered hash. Two Applications claiming one object, or a grant over
    `--optin-max-grant-bytes` (1,500,000) or the CRD's 2000 objects, is a `deploy.exception` (once) and the last good grant stays.
    The namespace is labelled protected only after its merged grant is read back active and valid, and unlabelled (only where the agent put
    its `protected-by` marker) before the grant is removed. The cluster's discovery fills the plugin's `clusterScopedKinds`.
    Never switched: Applications on the deny list (`--optin-deny`, default `clearance`, `clearance-*`, `*-clearance`), those whose parent
    app-of-apps or ApplicationSet does not ignore `/spec/source` and `/spec/sources` (the agent checks the parent and reports the missing
    entry; it never edits a parent), and those a plugin cannot carry. No write when nothing changed; failed writes back off; an Application
    is written at most three times in ten minutes.
  - core: **`PUT /v1/protection/{cluster}`** and `GET /v1/protection`. A cluster's agent reports the app and environment pairs it protects;
    the core protects a pair if `CLEARANCE_PROTECTED_ENVIRONMENTS` (unchanged, still the static source) or the agent says so. Who may report
    is the provider's new `protection` list (`<principal glob>=<cluster>`), so an agent cannot report for another cluster. A changed set is
    one `protection.report` record (pairs added and removed, the agent's reason); an unchanged one only renews the report's time; an agent
    that goes quiet leaves its last set in force and `GET /v1/protection` shows it stale after 15 minutes. New table
    `clearance_protection`; `contract/clearance-core.json` and the Python client's models change (new route and types); the Go client has
    `ReportProtection`.
  - chart: with `optIn.enabled` the agent also gets `patch` on Applications, `get` on ApplicationSets and `get`, `patch` on the
    `protectedNamespaces` Namespace objects only (`resourceNames`); `optIn.enabled` without `protectedNamespaces` is refused.
  - Review fixes: a merged grant never holds an object or carried tree the verified feed does not list (a revoked clearance leaves it; with
    nothing live it is written empty and the namespace stays labelled); a conflict on one key no longer freezes the namespace (the incumbent
    keeps the key, the newcomer's claim is left out; reported at the start, every 24 hours, and at the end); the destination namespace's
    environment label decides the environment and an unreadable namespace is unknown; the switched marker is two halves; Applications
    outside the agent's projects, for another cluster or outside `--optin-namespaces` are never switched; the write bound is kept in the
    state; reports are numbered (409 for an old one) and a set change is recorded at most 30 times per cluster per hour (429).
  - Second review round: every object in a merged grant has its own expiry (`objects[].expiresAt`) that the agent enforces on its own clock, feed or no feed
    (admission has no clock); the agent reads the CRD's schema and does not run the opt-in against one that lacks `app` or `expiresAt`
    (**upgrade order: CRD, then the agent, then `optIn.enabled`**); additions of pairs are not counted against the hourly bound and a pair is
    taken by the core before its Application is switched; an unlabelled configured namespace has the agent's environment and a different
    Application label is blocked; an opt-out whose original cannot be restored changes nothing; one unreadable namespace holds only itself; liveness
    is the owner's clearance; reports must carry `seq`; an Application that leaves `--projects` is put back.
  - Third review round: a failing schema read leaves a held merged grant and its label exactly as they are (only revoked and expired objects leave it);
    the failed-read retry backs off from the pass interval; the exception for a failing check waits five minutes and is posted at most daily; additions
    of pairs have their own bound (300 per cluster per hour); `GET /v1/protection` is for the cluster's own agent and admins; an ownerless held object is not
    live once a grant has owners; an addition beside an unexplained opt-out is sent at once.
  - **Upgrade notes.** For installs with the opt-in OFF: the exception scan now counts objects in live carried trees of a grant as covered, so an object that matches a
    carried tree is no longer reported out-of-band (it can only report fewer exceptions, and matches what admission admits). For every install: the core's decision for
    a change to an environment that is not in `CLEARANCE_PROTECTED_ENVIRONMENTS` now reads the reported pairs from the store, and a failed read treats the change as
    protected (never fail-open).
  - admission test: the merged grant of a namespace two Applications share, and the label-after-grant order, against a real kube-apiserver.
  - The plugin's cluster-scope rules moved to `internal/argosrc` so the agent and the plugin apply the same ones (no change in behaviour).

### Changed

- **Slack: a tier 3 clear can no longer be enabled.** `slack.clearMaxTier` / `CLEARANCE_SLACK_CLEAR_MAX_TIER` is now 0 to 2 (was 0 to 3; the default
  stays 2). A tier 3 clear needs a fresh sign-in, which a long-lived Slack link cannot give. A deployment that set 3 fails at render and at start: set 2.

### Fixed

- **`GET /v1/map` no longer times out (503 `read failed`, SQLSTATE 57014) on a real chain.** Records are TOASTed, and the Map's gate and
  health statements walked every record of the chain (the health one read a scope's whole history), so each took 5 to 8 s on the lab
  against the 5 s `statement_timeout`. Each statement now reads only its records from five new partial indexes, built by the core in the background after it starts (`clearance_evidence_gate`,
  `clearance_evidence_obs_ts`, `clearance_evidence_health` and two for the core's health flips), health reads the newest 500 records per scope plus every core flip since its source last reported healthy (the Map never shows a source better than the core declared), the four aggregates run at once (one Map at a time),
  and a record's fields are extracted with one `jsonb_to_record`. The response is unchanged. **The indexes are built by the core after it starts**, in the
  background, one at a time, with `CREATE INDEX CONCURRENTLY IF NOT EXISTS` on their own connection (no statement timeout), so the core serves
  at once and its writes are never blocked, however long the chain. **Until they exist the Map is slower** (the gate read is bounded to the window as before; the observation and health reads take seconds on the lab at 40 000 records; about 100 microseconds a record to build). An interrupted build's `INVALID` index is dropped and rebuilt at the next start (waiting first for a still-running build of it, and warning `rebuilt from zero` so a restart loop shows); a
  failed build is logged and retried at the next start, never fatal. Details in
  [docs/clearance-api.md](docs/clearance-api.md#the-coverage-map-and-the-target-registry).

## [0.48.0] - 2026-11-14

### Fixed

- clearance-api: the changes list's cursor is now `<updated_at>,<id>` (the list orders by updated_at then id), so changes that share a second
  are no longer dropped between pages (the old cursor was a bare time and skipped the rest of its boundary second). A bare-time cursor from an
  older client still works, meaning strictly older. `GET /v1/clearances` and `awaiting=me`; both stores.

### Added

- P-3: **the verification statement and the hosted verify page** ([docs/statement.md](docs/statement.md)). `POST /v1/statements` (an admin cuts an immutable, signed statement from a
  published packet: period, the scope as printed, policy version, counts by every coverage state, exceptions by every class, observation health with its blind windows, the
  verification result, the receipts attached, a questionnaire-mapping block as data; `profile: insurer` adds the five insurer figures; `supersedes` for a correction),
  `POST /v1/statements/{id}/revoke`; both are `statement.issue` / `statement.revoke` records written before the answer, idempotent, admin-only. The seven checks (signed by the
  issuer's identity; signature; every cited record under a checkpoint; a witness Clearance does not run; counts recompute; exceptions and health present and matching;
  not superseded or revoked) are `internal/verify`'s own code, run by `clearance verify --statement` (with `--statement-keys`, `--statement-issuer`, `--independent-witness`,
  `--packet`, `--status`; exit 0 only when every check ran and passed, 1 on a failure or a revoked statement, 2 when something could not be established) and by the page.
  Check 4 prints **"not yet independently witnessed"** when the only witnesses are ones the issuer runs: never a pass. The page is a **separate, off-by-default listener**
  (`CLEARANCE_VERIFY_LISTEN`; chart `verifyPage.enabled: false`, its own Service, HTTPRoute and NetworkPolicy, no default hostname): server-rendered with `html/template`, no
  JavaScript, a strict CSP, `no-store`, a 128-bit random id, one `404` for every id that is not a statement, no parameters, per-client and global rate limits with `429`, no
  record or cookie written by any anonymous request, no recipient detail. **Not to be enabled until its security review pass signs it off.** JSON schema
  `schemas/statement.schema.json`; fuzz targets for the verifier, the parser and the page's request handling.
  Review fixes: the listener refuses to start behind a proxy with 0 trusted hops unless `CLEARANCE_VERIFY_DIRECT_EXPOSURE=true` (chart: hops >= 1 and a
  NetworkPolicy, or `verifyPage.directExposure`); the global budget is charged only to verifications that must be computed; the hosted page never presents
  witness independence as verified (it reads "PASS, INDEPENDENCE DECLARED" with the declaration in the summary); public reads never wait on an issue or a
  slow store, never scan the chain, and a cold or stale index is 503; statement keys are published separately (`GET /v1/statement-keys`, `/s/<id>/keys.json`) and `GET /v1/keys` is unchanged; a status is good for an
  hour offline and its as-of is printed; the issuer is a public label or https URL; the packet's sets, times, hex and list lengths are validated; a request
  matching a revoked statement is 409 (`reissue` issues it again on purpose) and a statement whose correction was revoked says so; the core runs checks 3 to 6
  before it signs (422 on a failure); the log's origin hash is no longer in a statement.
  Second review round: the statement index is read in the background, page by page, never before the core serves, and requests never touch the store;
  `GET /v1/keys` is exactly as before and the statement keys are a separate set that no token, credential, feed or attestation verifier reads (`GET
  /v1/statements?key=` lists what a key signed); unattributable clients share one tight bucket, never the proxy's; content is shown only when checks 1 and 2
  pass and the id matches; the issuer host rules are strict (no IP spellings, no IDNA, whole-label suffixes); no statement is signed over a checkpointed packet
  without its proofs and the log keys, or over a packet on no checkpoint; the hosted headline is "VERIFIED, WITNESS INDEPENDENCE DECLARED" and a bare
  `--independent-witness NAME` is refused; reissue repeats the revoked content, chains of corrections are followed to their end, the signed status is cached per
  snapshot, the result cache is LRU with a setting, and the witness policy is in the pod checksum.
  Third round: nothing anonymous starts the statement loop (`GET /v1/statement-keys` on a core that never issued a statement answers with the key in use and
  reads nothing; the loop starts from the startup pass when statements exist, an admin call or the listener, and never after the core stops); the index trusts only
  records the core marked as its own statement records; `statement.json` is served from a bounded cache of immutable envelopes.
- P-1: **assurance providers, acceptance receipts and recipient access** ([docs/assurance.md](docs/assurance.md)). A new provider class
  (`class: "assurance"` in `CLEARANCE_PROVIDERS`: a name and registered ECDSA P-256 keys, no principals: never an account).
  `POST /v1/packets` (an admin publishes a `clearance packet` directory as a bundle; the id is the content address of its manifest),
  `POST /v1/packets/{id}/deliveries` (the subscriber names a recipient, a scope and a window; a `packet.deliver` record; the answer
  carries a time-boxed, audience-bound credential signed by the core's own key, once, never stored), `GET /v1/packets/{id}` (always
  credentialed; every read is a `packet.fetch` record written before the answer; an expired, not-yet-good or wrong-scope credential is
  refused with its rule and the refusal is a record) and `POST /v1/packets/{id}/receipts` (a DSSE acceptance receipt signed by the
  recipient's registered key: packet id and digest, engagement, framework and mapping versions, checkpoint, verdict, per-control notes;
  recorded as `packet.receipt`). The next packet's Acceptances section carries every prior receipt and `clearance verify` checks each
  offline (signature, printed fields, record, checkpoint consistency; `--recipient-keys`). `clearance packet publish|deliver` (admin) and
  `clearance receipt pull|sign|submit` (the recipient's side, no account). Store: `clearance_packets` (memory and Postgres).
  Reads are capped per delivery (`CLEARANCE_PACKET_READS_PER_HOUR`, default 60; chart `core.packetReadsPerHour`); resubmitting a signed receipt is idempotent;
  `clearance verify --recipient-keys <recipient>=<file>` binds keys to recipients.
  Gate evidence: `go test ./internal/server -run TestP1` (a fake assurance provider end to end, including the GRC-lead-forwards-unchanged case).
- P-2: **the sampling call** ([docs/sampling.md](docs/sampling.md)). `GET /v1/packets/{id}/sample?n=&seed=&stratify=` under the P-1
  packet credential (both parts in its scope; no new scope) returns a sample of the packet's cleared changes (uniform, or `tier-month`
  proportional), each with its clearing record and an inclusion proof against the packet's witnessed checkpoint, and the population it
  was drawn from (every change of the packet, with why any is not in the frame, and its SHA-256). The selection is public and reproducible
  (an effective seed bound to the packet's digest; `seed` is required: it is the auditor's, chosen after the digest is fixed, because any default would be something the packet's builder could grind for).
  The sampling is a `packet.sample` record written before the answer; the same request again is served from it and writes nothing; per
  delivery, 20 distinct samples, plus P-1's hourly read and refusal caps (429, nothing written past a cap). The core checks the stored packet's
  records and proofs before it samples and refuses a packet with no witnessed checkpoint (409). `clearance verify --sample F [--packet dir] [--sample-record R]`
  checks a sample offline (exit 0 needs the core's own `packet.sample` record, which the sample also carries; without it NOT CHECKED) and fails on a missing or extra record, a missing or invalid proof, a record outside the population, a population
  that does not match its digest or the packet, and a selection the rule does not draw; `clearance receipt sample` is the recipient's side.
  The cleared changes that could not be sampled (no inclusion proof) are counted in the document and reported by the verifier. Gate evidence: `go test ./internal/server -run TestP2SamplingGate -count=1` (a 25-record sample of a 30-day lab packet, through the real
  HTTP server, verified offline).

- P-4: **GRC push, Vanta first** ([docs/grc-push.md](docs/grc-push.md)). `clearance-grc` (`cmd/clearance-grc`, its own image `ghcr.io/jfillman/clearance-grc`)
  sends a summary of each cleared production change, and a daily coverage report, to Vanta as custom-resource evidence items that link back to the
  change in Clearance; the signed record stays in Clearance and the hub holds a pointer. Off unless `CLEARANCE_GRC_TARGET` is set. Only the documented
  fields leave (origin, tier, approver kind and count, the cleared digest, policy version, control ids, the link; counts for the
  report), held by a test on the outbound bodies. Idempotent (a stable item id; the hub replaces its set; the ledger record carries an event id the core
  de-duplicates), bounded retries with backoff and `Retry-After`, a failure is a `grc.push` record and never blocks the decision path, https and
  config-only URLs, capped response bodies, no token or secret in records, logs or errors. Behind a `Target` interface so a second hub is a new
  implementation. New record kinds `grc.push` and `grc.report`, written only by a provider that names them. Chart: `grc.enabled` (off by default), a
  Deployment, service account and NetworkPolicy; adds the service account to `api.notifiers` and registers it as the provider of those two kinds.
  The hub replaces its whole set on every push, so the service never sends one it cannot vouch for: it refuses and records an empty or much
  smaller set (`CLEARANCE_GRC_MIN_SET_RATIO`, `CLEARANCE_GRC_ALLOW_SHRINK`), an unreadable or truncated read, and keeps every change that was
  cleared in the window whatever state it is in now. No approver identity is sent (kind and count only). The core checks the shape of
  `grc.push` and `grc.report` records. `/healthz` and `/readyz` are separate. The chart's grc policy has no Postgres rule and can pin the hub's CIDRs.
  Gate evidence against fakes: `go test ./internal/server -run TestP4GRCPush`. Written against Vanta's public documentation and not yet run against a tenant
  (the assumptions and the owner's sandbox steps are in the doc).

## [0.47.1] - 2026-11-13

### Added

- web: the released `clearance-ui` bundle is built into `clearance web` ([docs/web.md](docs/web.md), "Building the bundle in").
  `web-ui.lock` pins the UI version and its tarball's sha256; `make web-ui` (`tools/webui`) downloads it over https, refuses it
  unless the sha256 is the pin's, extracts it safely (no traversal, links or devices) into `internal/web/static/`, and the
  Dockerfile runs it before `go build`, so released images carry the UI. A plain `go build` still embeds the placeholder.
  CI gains a `web-ui` job (pin resolves, checksum matches, release-style build embeds the UI) and `TestReleaseBundleIsTheUI`.

## [0.47.0] - 2026-11-13

### Added

- slack: **clearance-slack**, phases 3 and 4 of using Clearance without Backstage ([docs/slack.md](docs/slack.md)). A standalone Go
  service (`cmd/clearance-slack`, its own image `ghcr.io/jfillman/clearance-slack`, built in the release workflow like the
  other images) that is a delegate, notifier and observer of the core and clearance-api. Notifications: one thread per change in the owner
  group's channel and a DM to each linked person the gate would let clear it (the gate's own `RoleFor`), a tier 3 change on the outside
  group once the owner requirement is filled, exceptions and break-glass, coverage that turned degraded or blind (each source's `now`,
  not the window's worst), stuck attestations, an expiring-hold reminder; rate limited, de-duplicated, resumed from the SSE cursor.
  Actions: Block Kit **Clear**, **Deny** (reason required) and **Resolve**; tier 2 and below cleared in place, tier 3 and break-glass a link-out
  (`CLEARANCE_SLACK_CLEAR_MAX_TIER`), the tier policy applied again on submit; the person named to the core is always the identity
  link's (Sign in with Slack and the people IdP's login, per workspace, re-verified every 30 days, removed on deactivation);
  writes carry `X-Clearance-Via: slack`, the message permalink and, only when the IdP said it, the sign-in time. Socket Mode
  first, the Events API second (HMAC v0, 5-minute replay window, de-duplication). Secrets are mounted files. Not run against a
  live Slack workspace.
- chart: `slack.enabled` (off by default): a Deployment, service account, Service, routes ConfigMap and NetworkPolicy for
  clearance-slack; adds its service account to `delegates`, `api.notifiers` and `api.observationReaders` and opens the core's and api's
  ingress to it; `httpRoutes.slack`, `networkPolicy.slack.*`. `ci/slack-values.yaml` renders it.
- api: **the notifier role reads every change of the gate (G5).** `GET /v1/clearances` (the list), `GET /v1/clearances/counts` and the
  `clearance` events of `GET /v1/stream`, whole scope. Still no change by id, no clearance token (a `cluster=&state=cleared` filter is
  only a filter for it), no evidence record. This widens what a principal already in `CLEARANCE_API_NOTIFIERS` (Tower's backend)
  may read when it calls without naming a person.
- web: `CLEARANCE_WEB_UPSTREAM_AUDIENCE` / `--upstream-audience` / chart `web.upstreamAudience`: Dex cross-client trust, so the ID token
  the web forwards carries the audience the core and clearance-api require. The login asks for `audience:server:client_id:<aud>`;
  the check requires the upstream audience in `aud` and `azp` equal to the web's own client id. Default empty (unchanged).

- web: `clearance web`, the backend-for-frontend of the standalone web UI (WEB-4, [docs/web.md](docs/web.md)). Serves the
  UI bundle from `embed.FS` (a placeholder until WEB-3's build lands in `internal/web/static/`); signs people in with
  OIDC authorization code + PKCE (S256) as a confidential client (secret from a file), `state` and `nonce` checked, the
  ID token verified by `internal/authn` (new `authn.VerifyIDToken`); keeps sessions in memory only (`__Host-` cookie,
  HttpOnly, Secure, SameSite=Strict, capped by the token's `exp` and one hour, idle timeout, bounded map); forwards
  `/api/read/*` to clearance-api, `/api/write/*` to the core and `/api/gateway/*` to the gateway with the person's own ID
  token as the bearer and `X-Clearance-Via: web` on writes, from an allowlist of headers; CSRF token and Origin check on
  every non-GET; strict CSP and the usual headers; passes the core's `401 DG-AUTH-NOT-FRESH` refusal on with a fresh-login
  redirect (`prompt=login`, `max_age`). No policy, no answer caching. Config `CLEARANCE_WEB_*`.
- chart: the web UI (WEB-5), off by default (`web.enabled`). One-replica Deployment running `clearance web` (sessions are in
  memory; more is refused), Service, optional `httpRoutes.web`, client secret mounted as a file from an existing Secret
  (`web.clientSecret.existingSecret`), the API and core URLs defaulting to the release's Services, probes, the chart's
  hardened security context, no service-account token, and a NetworkPolicy (ingress `networkPolicy.web.from`; egress DNS, the
  IdP, the api, the core, the optional gateway). The core's and the api's policies admit the web pod. Render tests cover off,
  on, every `CLEARANCE_WEB_*` variable having a value, and the refusals. See [docs/web.md](docs/web.md).

## [0.46.0] - 2026-11-13

### Added

- cli: the person write commands, phase 2 of using Clearance without Backstage ([docs/cli.md](docs/cli.md#writes)). They
  go to the core (`CLEARANCE_URL`) with the person's own token and `X-Clearance-Via: cli`, show what they will act on
  first (to stderr), ask for confirmation, and send once. `changes clear <id> [--reason]`, `changes deny <id> --reason`,
  `exceptions resolve <seq>... | --from-file F | --all-matching <filters> --as still-live|reverted|ratified|declared-break-glass
  [--cause] [--note] [--plan] [--yes]` (one seq uses the single route; more use the bulk endpoint in calls of at most
  200, `--plan` prints the requests and sends nothing), `breakglass open|close|list`. `--yes` is not honored for a tier 3
  clear without a terminal, and break-glass open is always interactive (the `cluster/env` is typed back). A stale sign-in
  is exit 4 with "sign in again (`clearance login`)".
- core: **fresh sign-in (G3).** `CLEARANCE_FRESH_AUTH_TIER2` and `CLEARANCE_FRESH_AUTH_TIER3_BREAKGLASS` (Go durations,
  1m to 24h, unset: no requirement, the default) bound the age of the ID token's `auth_time` (else `iat`) for clearing a
  tier 2 change, and for clearing a tier 3 change and opening or closing break-glass (tier 3 falls back to the tier 2 limit
  when it has none). A stale token is `401` with rule `DG-AUTH-NOT-FRESH`, `max_age` and `age`; nothing is recorded.
  `CLEARANCE_FRESH_AUTH_DELEGATES` is `exempt` (default: a delegate-named write is not checked, as before) or `require`
  (the delegate forwards the person's sign-in time in `X-Clearance-Auth-Time`). The OIDC authenticator now carries the
  sign-in time in the principal's claims. Helm values `gate.freshAuthTier2`, `gate.freshAuthTier3Breakglass`,
  `gate.freshAuthDelegates`.
- core: **the surface of a person's write (G4).** `X-Clearance-Via` (`cli`, `web`, `slack`, `api`, plus names from `CLEARANCE_VIAS_EXTRA`, the deployment's portal) and
  `X-Clearance-Surface-Ref` (at most 512 bytes of printable text) on clear, deny, resolution (single and bulk),
  break-glass open and close are recorded as a **claimed** `surface` {`via`, `ref`}. Evidence schema revision 7 (additive;
  the `schema` string is unchanged). A clear may carry `{"reason"}`, recorded as the claimed `reason` of `deploy.clear`;
  other body fields are still ignored.
- core: `CLEARANCE_DELEGATE_PERSON_ALLOWED` (Helm `gate.delegatePersonAllowed`): globs (`user:<login>`) a person a delegate
  names must match, else `403 DG-PERSON-ALLOWED`. G8 finding: the admin and approver checks already applied to a
  delegate-named person; the OIDC allowlist did not (it runs on a token a delegate does not carry). Unset by default, so
  nothing changes until a deployment sets it.
- providers: `"kinds": []` in a `CLEARANCE_PROVIDERS` entry grants no record kind, so a provider that only publishes `targets` (or
  `definitions`) needs no write it never uses (Apron's target publisher had to register `federated.decision`). An entry
  with `"kinds": []` and neither `targets` nor `definitions` is refused at startup. Absent `kinds` still means every
  non-observation kind, also beside `targets`, so no existing registration changes.

### Changed

- cli: docs correction. The macOS keychain (go-keyring v0.2.8) writes the token to `security -i` on stdin, not to its
  command line; phase 1's note that it was briefly on `ps` was wrong (checked by polling `ps` through repeated saves). No
  cgo keychain binding is adopted (it would break the static `CGO_ENABLED=0` release). A token too large for a macOS
  keychain entry now says so and points at `--token-stdin`.
- `--insecure-dev-auth` person tokens carry a sign-in time of now, so a freshness limit never refuses them.

## [0.45.0] - 2026-11-13

### Added

- cli: the person commands in the `clearance` binary (and `clr`, the same binary under another name), phase 1 of using
  Clearance without Backstage ([docs/cli.md](docs/cli.md)). `login` / `logout` / `whoami`: the OIDC device-code flow
  against the people IdP (a public client, no secret; issuer and client id from `CLEARANCE_OIDC_ISSUER` /
  `CLEARANCE_OIDC_CLIENT_ID` or `~/.config/clearance/config.yaml`, which holds URLs and the issuer only). Only the ID
  token is kept, in the OS keychain (`github.com/zalando/go-keyring`, MIT), never a refresh token and never a file; use
  stops at the token's `exp` or an hour, whichever is first; `--token-stdin` keeps a token in memory for one invocation.
  Reads, each with the person's own bearer token, `-o table|json|jsonl|yaml`: `inbox`, `changes list|show|history`,
  `attest get|download|verify <change>` (server-side verify, or offline with `--trust-root`/`--key` through the code of
  `attest verify --file`), `exceptions list`, `coverage` (exit 0 covered, 2 degraded, 3 blind or unavailable),
  `evidence`, `watch` (SSE, reconnecting with `Last-Event-ID`). HTTP errors map to messages and exit codes
  (401: `run clearance login`).
- api: `GET /v1/whoami`, the caller's principal, kind, roles held, groups, owned apps, admin or not (`CLEARANCE_ADMINS`)
  and the token's issuer and expiry; and `awaiting=me` on `GET /v1/clearances`, the holding changes the caller may clear
  now, decided by the gate's own `gate.RoleFor` so the api re-implements no policy.
- api: `GET /v1/coverage?names=only`, the scope list without statements: `{from, to, scopes: [{scope}...], truncated, names_only: true}`
  from the one distinct-names read (`Store.Scopes`), up to 1000 names, no per-scope statement (a scope picker no longer waits
  seconds for statements it discards). `names` with a `scope`, or any value but `only`, is 400. Tests on both stores prove no
  statement read happens.
- api: `GET /v1/clearances/{id}/records`, one change's `deploy.*` records in chain order (`seq`, `hash`, `tool`, `ts`,
  `principal`, the record), paged by `seq` and visible as the change is; and `request: {seq, hash}` (the change's first
  `deploy.request`) on `GET /v1/clearances/{id}`. Backed by the new partial index `clearance_evidence_change`
  (`(record->'change'->>'id', seq) WHERE tool LIKE 'deploy.%'`).
- api: `GET /v1/attestations`, the signed attestations newest first (`app`, `env`, `since`, `until`, `limit`, `after`),
  each with its change (app, env, release, tree digest), signing time, digest, backend, key id, Rekor index and uuid and the
  outcome and `deploy.attestation` seqs (index `clearance_attestations_seq`); `GET /v1/clearances` rows gain `attested` and
  `attestation`; `GET /v1/clearances/counts?by=attestation` counts `attested`, `pending` (applied, not yet attested) and
  `none`.
- api: `GET /v1/clearances/{id}/attestation/verify` verifies the stored bundle with the code `clearance attest verify`
  runs, against the trust set in `CLEARANCE_API_ATTEST_KEY` or `CLEARANCE_API_ATTEST_TRUST_ROOT`, `_IDENTITY`, `_ISSUER`
  (and `_REKOR_KEY`) and the change's cleared digest, and answers `{verified, checked_at, subject, key_id, rekor, errors}`.
  The answer is cached in memory per attestation digest and shown as `verification` on the change and the lists.
  `GET /v1/attestation-config` serves the non-secret config a portal needs (`CLEARANCE_API_ATTEST_REKOR_URL`, identity,
  issuer, key ids, the offline verify command). Chart values `api.attest.*` (an existing ConfigMap of public material).

- The Map's API (Clearance core and clearance-api; the Backstage plugin's Map reads it).
  - core: `PUT /v1/targets/{source}`, the declared target registry. A source (a cluster's gitops render, an account's
    bootstrap) publishes the targets it declares (id, name, kind, group, env, app, owner, registry tier, the coverage `scope`
    they map to, gates `{type, instance, mode: enforce|flag}` and observers `{provider, source}`); the core validates strictly
    (caps: 2000 targets per source, 32 gates and 16 observers per target), replaces that source's set only, and records a
    changed set once as `targets.load` with the set's sha256 digest (an unchanged one records nothing). A provider publishes
    for the sources its new `targets` registration names (`CLEARANCE_PROVIDERS`). New table `clearance_targets`. Python
    client `publish_targets` (regenerated models), Go client `PublishTargets`.
  - api: `GET /v1/targets`, the union of every source's set. `GET /v1/map?from&to[&group][&expand][&target]`, the coverage
    map in one read: gate types with instance counts, mode mix, decisions, refusals and holds; target groups and targets with
    the six-state coverage mix, observer health and the Requested to Verified lanes; edges (width is decisions, status the
    worst state); the needs-attention list (no gate, blind or degraded observers, flag-mode gates, changes holding, declared
    gates that decided nothing, decisions from gates nobody declared); `partial`, what the records cannot yet say
    (Observed and Verified are not joined to each change until G-ARGO-3). `target=` adds the C10 detail: the changes moving
    through the target, its exceptions and recent evidence. Computed in four aggregate statements; `GET /v1/map` is about
    50 ms on 25 000 records and 0.5 s on 250 000. New index `clearance_evidence_written`.
  - api: `GET /v1/evidence/counts` groups by `provider` and `boundary`, takes `scope=` and `bucket=1m|5m|15m|1h|6h|1d`
    (time buckets, at most 1500).


## [0.44.1] - 2026-11-13

### Fixed

- api: `GET /v1/coverage` with no `scope` no longer slows down and times out as health history grows. The scope list was
  gathered by paging every `observation.health` record ever written; it is now one query for the distinct scope names
  (`Store.Scopes`) on the `clearance_evidence_observed` index's own predicate. A scope's statement no longer reads its
  whole health history either: it reads the window's health records plus, per source, those before it from the last
  collector-written healthy one (`Store.HealthBefore`), which is all `observe.Build` can use, so the statement is
  unchanged (a test builds both and compares). Tower's Exceptions tab listed no scopes while the read timed out.

## [0.44.0] - 2026-11-12

### Added

- core: `POST /v1/observations/resolutions`, bulk resolution of observations and gate exceptions (admin, or a delegate
  naming one; 1 to 200 items, the single route's state, cause and note). Each item gets a `resolution` record of its own,
  exactly as `POST /v1/observations/{seq}/resolution` writes it, and every record of the call carries the same
  `resolution.batch` `{id, size}`; all are written in one transaction. The answer is `{batch, recorded, skipped,
  failed}`: an item that is not resolvable or is named twice is skipped with the reason (a repeat is recorded again; Tower
  skips unchanged rows from the history it read, so the core never walks the chain under the gate's lock). Python client regenerated (`clients/python`). See [gate.md](docs/gate.md#bulk-resolution).

## [0.43.0] - 2026-11-12

### Added

- A-11, the `propose` scope class (Glidepath contract version 2; [docs/provenance-app.md](docs/provenance-app.md#a-pr-that-needs-a-person-needs-person-a-11-built)).
  The document field scope (`internal/docscope`, a policy bundle's `documents`) knows a fourth scope, `propose`, with `proposeOn`
  (`added`, `changed`, `removed`): a change to such a field is one only a person's merge may land, so the file-writing check refuses
  it under the document's new `propose` finding (rule and hint, required when a rule is propose), naming the tool that can mark the PR.
  Any other kind of change to the field reads `human`. (A bundle names the contract versions it is written for; Autopilot's Hangar bundle names 1 and 2.)
- Agent definitions: `profile.airframe.proposeFlight` (boolean, schema `agent-definition.schema.json`, byte-identical in Autopilot).
  A policy bundle may read it (Hangar's R025: an `airframe.apply` call that asks for the Flight half is refused unless the definition
  sets it).
- `Clearance / agent-scope` on an agent PR whose receipt says `merge: person` and names `needsPerson` paths the PR changed: status
  `needs-person`, ok but **neutral**, titled `needs a person: <paths>`, never success, until the PR is merged. Merged by a person
  (GitHub account type `User`, not a `[bot]` login, not in `AGENT_LOGINS`): `person-merged`, success. Merged by a bot, an agents'
  login or no one named: **AS005**, failure. The App handles a merged `pull_request` `closed` event for this (a close without a merge
  is still ignored) and reads `merged` and `merged_by`. `POST /v1/provenance` takes `merged`, `mergedBy`, `mergedByBot` (absent for an
  open PR); the verdict's check gains `needs_person` and `merged_by`. Go and Python clients updated.
- `POST /v1/decisions/{id}/outcome`: the `effect` receipt takes `merge: "person"` and `needsPerson: [paths]` (the paths are
  normalised like `paths`; `merge` is "person" or absent, and goes with `repo`, `pr` and at least one path). Set by the tool
  that opened the PR (a bundle names them in a tool's `receipt`), never by the agent; the scope verdict above reads them.

- clearance-api: `GET /v1/evidence` takes `coverage`, one coverage state or a comma-separated list of them
  (`authorized-and-verified`, `observed-not-attributed`, `out-of-band-detected`, `coverage-unavailable`,
  `break-glass`, `attempted-refused`); an unknown state is a 400. `GET /v1/evidence/counts` takes it too and adds
  `by=coverage`, so a view can show the total per state.

### Fixed

- store: a write no longer aborts when its caller goes away. The Postgres store ran a decision's append and commit on
  the HTTP request's context, so the gateway's decision timeout (250 ms) cancelling the request during a 306 ms
  append aborted the transaction mid-write (`pg: append: timeout: context already done: context canceled`), pgx
  closed the writer connection and with it the advisory lock, and the reconnect ran on the same cancelled context
  (`failed SASL auth: context canceled`): two more decisions and an outcome got 503 until it recovered. `Atomic`, the
  transaction's own statements and the reconnect and re-lock now run detached from the caller's cancellation
  (`context.WithoutCancel`) and bounded by a new `Options.WriteTimeout` (default 5s). A decision that was made is
  recorded whether or not the client is still waiting; the answer to a client that has gone is simply not read. A
  context already done when `Atomic` is called still starts nothing. The in-memory store follows the same rule, and the
  store conformance suite gains `CancelDuringWrite`. Seen live on hangar-dev 2026-11-12.

## [0.42.1] - 2026-11-12

### Fixed (0.42.1)

- observe-k8s: the garbage collector's metadata-only patch that removes a hook Job's finalizers after the TTL controller
  deletes it (a PartialObjectMetadata body) is part of the same hook cleanup and attributed with it. Seen live on
  hangar-prod 2026-11-12 on 0.42.0: the TTL delete came through attributed, the garbage collector's patch stayed
  out-of-band. Only a PartialObjectMetadata patch of a listed hook Job by exactly the garbage collector; a full-object
  patch, or a Job no Application lists, stays visible.

## [0.42.0] - 2026-11-12

### Fixed

- A provider's bundled agents are known to the core (seen live on hangar-dev 2026-11-12: `parachute` opened a pull request and
  `Clearance / agent-scope` failed AS004 "agent definition 'parachute' is not in this deployment"). Since R-3 the gateway's
  `agents/` lives in its own image, and the core learned only `CLEARANCE_AGENTS_DIR` (unset on Hangar) and the cluster pins.
  `PUT /v1/definitions` now takes an optional `bundled` list, the definitions that ship with the provider (`name`, `version` of the
  build, `doc`), decided with the agent-definition schema and held as source kind `provider`: a pin cannot shadow one, a name in
  `CLEARANCE_AGENTS_DIR` wins over one (the same document is ignored, a different one rejected), and each change is one `definition.load` / `definition.unload` / `definition.reject`
  (principal `provider:<provider>`, target `provider:<provider>@<version>`). `bundled` absent keeps the provider's earlier set, so
  an older provider unloads nothing; the answer gains `provided`. The Go and Python clients take it (`PublishDefinitions`,
  `publish_definitions(bundled=)`). Rollout: release the core first, then the gateway that sends `bundled` (a gateway that sends it to
  an older core is refused with 400 and retries without it).

## [0.41.4] - 2026-11-12

### Fixed (0.41.4)

- observe-k8s: Kubernetes' own removal of a finished Argo CD sync hook is no longer reported out-of-band (seen live on hangar-prod 2026-11-12:
  the TTL controller deleting a hook Job, the garbage collector deleting it and its ServiceAccount, Role and RoleBinding). It is attributed to
  the platform-gitops Application and operation that ran the hook (`hookCleanup`), only for exactly `kube-system:ttl-after-finished-controller`
  deleting a Job, or exactly `kube-system:generic-garbage-collector` deleting an object, and only when exactly one Application in a platform
  instance's namespace lists the Job as a hook (or the object itself is a listed hook, or a `Job` ownerReference names one), read from the
  delete's before-state; no before-state, no attribution. `scope.controller_children` is not widened. The collector's Application index keeps the
  hooks of the operation a new one replaced for one hour (`ArgoHookHistory.HookOfRecent`), since a TTL delete can arrive after the next sync. The
  chart now watches `jobs` so the before-state exists.

## [0.41.3] - 2026-11-12

### Fixed (0.41.3)

- clearance-api: a machine principal holding several machine roles is resolved per route (`Access.ViewerFor`). Tower's
  backend, both a `notifier` (`CLEARANCE_API_NOTIFIERS`) and an observation reader
  (`CLEARANCE_API_OBSERVATION_READERS`), was always the notifier, so its alert poll of `GET /v1/coverage` answered 403
  (seen live on hangar-prod 2026-11-12 with Backstage `clearance.alerts.enabled`). Persons, delegates and a principal
  with one role are unchanged.

## [0.41.2] - 2026-11-12

### Fixed (0.41.2)

Two platform-gitops (G-ARGO-10a) attribution gaps seen live on hangar-prod (observe-k8s, `internal/observe/pipeline`).

- **Cluster-scoped objects are attributed.** Argo CD writes the Application's destination namespace into the tracking id of a cluster-scoped object
  (v3.5.0, `UnstructuredToAppInstanceValue`), and the "id must name this object" check compared the namespace, so ClusterRole, ClusterRoleBinding and
  ValidatingAdmissionPolicy writes by the platform controller stayed out-of-band. For an object with no namespace the id is matched on group, kind and
  name; the Application must still be known with a revision, and an id naming another object, kind or group stays visible. The event now carries
  `Group` (`objectRef.apiGroup`), compared for every object.
- **Argo CD sync hooks are attributed.** A hook (`argocd.argoproj.io/hook`, `helm.sh/hook`) carries no tracking id. The platform controller's create
  or hook-delete-policy delete of one is attributed when exactly one Application in the platform namespace lists it with a `hookType` in
  `status.operationState.syncResult.resources` (new optional `ArgoHooks` lookup; the collector's Application index keeps that list and the operation's
  revision). A hook-looking object no Application lists stays visible.

## [0.41.1] - 2026-11-12

### Fixed (0.41.1)

Five defects found by the live verification of 0.41.0 on hangar-dev (observe-k8s, `internal/observe/pipeline`).

- **Observe-k8s: `lookups-fresh` no longer fails on a cluster with no gate.** The check listed `ClearanceGrant`s, a CRD that exists only
  where the Argo CD agent is installed, so hangar-dev's collector was `degraded` ("not read: kubernetes API: 404") since 0.40.0. New chart
  value `grants.enabled` (default `true`; `--grants-enabled`): `false` lists no grant, drops the `clearancegrants` rule from the
  ClusterRole and reports "no gate on this cluster" (break-glass windows are still read). Explicit, not detected: with grants enabled a 404
  stays a failure (a deleted CRD or a lost role on a gated cluster must not look healthy), and its message says to set the value if there is
  no gate. **Apron: set `grants.enabled: false` for hangar-dev.**
- **Observe-k8s: platform GitOps writes wait for the Application index.** During the collector's own rollout the platform Argo CD was still
  patching the RBAC that lets the collector watch its Applications; the index was empty and tracked writes were recorded out-of-band. A
  succeeded write by a `platformGitops` controller is now held (durable, with the grant settle) until every Application watch has listed
  once, for at most `argoIndexTimeout` (default `5m`, `--argo-index-timeout`; `-1s` never waits), then decided as it stands. New check
  `argo-applications-synced` (only when a platform instance is named). New pipeline disposition `HeldIndex`, `Pipeline.HoldUnsyncedApplications`,
  `ArgoIndexState` (optional on `Lookups`).
- **Observe-k8s: a platform Argo CD prune is attributed.** A delete has no body and the Application's `status.resources` no longer lists the
  pruned object, so a delete of a tracked Role, RoleBinding or ServiceAccount was out-of-band. The tracking annotation is now read from the
  collector's before-state (the watch cache), under the same rules as any other write. The chart now watches `roles` and `rolebindings`
  (new `watch.extraNamespaces` adds namespaces such as `kube-system`).
- **Observe-pipeline: `attempted-refused` means a security refusal.** A controller's 409 Conflict (a lost status update, AlreadyExists), 404
  NotFound and 422 Invalid that admission did not deny are no longer refusals: counted under `out_of_scope`, not assessed. 401, 403 and an
  admission denial (a policy's audit annotation, or a webhook/policy/Pod Security denial in the response message, whatever the code), any
  other code, and every refusal by a person, `kubectl`, an impersonation or of a monitoring kind stay as before. The event now carries
  `Reason` and `AdmissionDenied`.
- **Observe-pipeline: controllers' own children are out of scope.** `scope.controller_children` (chart `rules.controllerChildren`): the
  kube-system ReplicaSet, Deployment, Job, CronJob, StatefulSet, DaemonSet, garbage-collector and TTL-after-finished controllers writing the
  objects they created (Pods of a ReplicaSet or Job, ReplicaSets of a Deployment, Jobs of a CronJob) are counted out of scope when the object
  has a controller ownerReference (a Metadata-level event that shows nothing of the object is judged by the identity and the kind). Exact
  service accounts and kinds, validated at load; a person or another service account creating a Pod stays visible; a granted object's
  derived children keep their `owner-grant` attribution. A `PartialObjectMetadata` body (the garbage collector's) no longer names the kind. The garbage collector is narrowed (owner decision): delete only, of Pod, ReplicaSet and Job, plus a `PartialObjectMetadata` patch of those kinds; everything else it writes stays visible. Entries take optional `verbs` and `partial_metadata_verbs`, validated at load.
  Rule sets `observe-default` 2026.11.3 and the chart's `observe-hangar` 2026.11.7.

## [0.41.0] - 2026-11-12

### Added

- **Observe-k8s: `platform-gitops` attribution (G-ARGO-10a).** A write by an Argo CD instance's application controller to an object
  whose tracking annotation (`argocd.argoproj.io/tracking-id`) names an Application is attributed to that Application and its sync
  revision (`status.sync.revision`), not out-of-band; a write by that controller to an object with no tracking annotation stays
  out-of-band. The rule set names the instance exactly (`identities.platform_gitops`, exact service accounts, never one that is also
  `argo_controller`). Placed after `break-glass.live`, below every grant signal; outcome and coverage `observed-not-attributed`, tier 1: known
  source, not authorized (the application is not protected; protect it with the Argo CD gate). Never counted as cleared. The assessment carries `application` and `revision` and names both in its detail. A Secret or a
  delete carries no object, so for those the Application's own `status.resources` stands in (exactly one claimant in the
  controller's namespace). The collector indexes the Applications it watches (`pipeline.ArgoApplications`, optional on `Lookups`).
  Chart: `rules.platformGitops.subjects` and `.namespaces` (the namespace is watched and gets a watch Role), `rules.annotations.trackingID`.
- **Observe-k8s chart: `rules.extraNoise`**, a deployment's own noise rules (an exact identity and the exact shape it writes), held to the
  same validator as the chart's own; and the rule `external-secrets-owned-secrets` (External Secrets creating, updating or patching
  Secrets in the governed namespaces; by identity, because a Secret's owner reference is not visible at Metadata).
- **Argo CD plugin (G-ARGO-10b): a generic renderer, and a parity suite that proves it.** Set the plugin parameter `sources` (the
  Application's original `spec.sources`, unchanged, as JSON) and `clearance-cmp` renders what the Application already uses, as Argo CD
  would: Helm from an HTTP repository, an OCI registry or a git path (value files including multi-source `$ref/` ones, `valuesObject`
  and `values`, parameters, file parameters, release name and namespace, `--include-crds`, the cluster's `KUBE_VERSION` and
  `KUBE_API_VERSIONS`), Kustomize, and a plain directory (`recurse`, `include`, `exclude`). The code is `internal/argosrc`, written
  against Argo CD v3.5.0's own. Anything it cannot reproduce (another plugin, jsonnet, `kustomize.patches`, a version range, a remote
  value file, `.argocd-source.yaml`, submodules, a field it does not know) is refused with an error that names the gap; the Airframe-chart
  parameters work as before, and setting both is a configuration error. `clearance-cmp parity` renders each Application both ways and
  compares objects and hashes (identical, differs with the first differing pointer, unsupported, not comparable, error), with a scope
  audit against the cluster's discovery. Run against all 143 Applications on both clusters: 133 identical (2,130 objects), 6 differ, 3
  unsupported, 1 not comparable; the report and the parameter contract are in docs/gate.md ("Rendering any source"). `clusterScopedKinds`
  now also takes `!Kind` (a kind the built-in rules wrongly treat as cluster-scoped).

### Changed

- **Observe pipeline: a controller's status write and a service account's TokenRequest are not changes.** A succeeded `update` or
  `patch` of the `status` subresource by a controller (a service account or system identity, not `kubectl`, not impersonation, not a
  federated agent), and a service account's `create` on `serviceaccounts/token`, are counted under `out_of_scope` and not assessed
  (false exceptions on hangar-prod: the replicaset and deployment controllers' status writes, `calico-node` minting a token). Never for
  a refusal, a person, an operation on monitoring or a node's token; a status write to an object a grant lists or owns keeps its
  attribution (`listed-grant`, `owner-grant`); `scale` and every other subresource are as before. Named noise rules are still checked first.
- Rule set 2026.11.2 (default) and 2026.11.6 (the Kubernetes and AWS charts); the digests in the golden replay reports change with them.
- **Any signed-in person may read coverage and observations (O-5, owner decision 2026-11-12).** `GET /v1/coverage`,
  `GET /v1/observations` and `GET /v1/observations/health` on clearance-api were auditor-only; they now take a person
  (an OIDC user on `CLEARANCE_OIDC_ALLOWED_USERS`), a delegate acting for one (Tower's Backstage proxy) and an auditor,
  and a person reads the whole scope. A person's observation records have their `state_change` redacted by key name
  (`redacted` names the fields); an auditor reads them as stored. `GET /v1/exceptions` is the same: every person reads
  every exception, with `state_change` and `exception` redacted. The resolution write is unchanged (admin only).
- **`GET /v1/coverage` with no `scope`** answers every observed scope's statement (`{from, to, scopes, truncated}`)
  instead of 400.
- **`CLEARANCE_API_OBSERVATION_READERS`** (chart `api.observationReaders`): principal globs of machine pollers (the
  `observer` role) that read coverage, observations, observation health and exceptions, whole scope and redacted, and
  nothing else.
- **The plugin image's Helm and kustomize are Argo CD's: Helm v4.2.1 and kustomize v5.8.1** (were v3.21.3 and v5.7.1; checksum-verified,
  both architectures). A different Helm renders different objects (found by the parity suite); move them with Argo CD. Takes effect when
  the image is rebuilt.

## [0.40.3] - 2026-11-11

### Fixed

- **observe-aws: an add and a later removal of the same security group rule now fold as `reverted`.** A Config item that lists no
  `relatedEvents` was attached to every pending event its resource and 15-minute window matched, so the removal's item also joined the
  add (still pending), overwrote its diff, and both observations carried the same diff; nothing could cancel. Now such an item joins
  exactly one event, the nearest (latest event time no later than a minute after the item's capture; ties by event id), after waiting
  a short grace (`Reconciler.Grace`, default 2m, capped at `settle`) for a nearer event to arrive; the same rule decides `Late`.
  Items that list `relatedEvents` behave as before. When one event carries several items on the same property, `state_change` and the
  revert diff are the net (earliest previous, latest updated, by capture time) rather than whichever item was merged last.

## [0.40.2] - 2026-11-11

### Fixed

- **A change undone later, by one change or several, resolves as `reverted`, in any pass.** A console user added two rules to a
  security group and removed both with one `RevokeSecurityGroupIngress`; Clearance recorded three `out-of-band` exceptions, all
  `still-live`, though the group was back as it was. Three causes: (1) the pipeline folded reverts only among the transactions
  closed in one pass, and an apply and its undo are emitted in different passes; (2) the revert window was 15 minutes; (3) matching
  was one-to-one on hashes, and the diff pointers are positional (both adds were `IpPermissions.0`, the revoke named `.0` and `.1`).
- The pipeline now keeps a **revert memory** across `Flush`es (per resource, by event time, bounded to 64 changes per resource and
  10000 in all, expired by the window), and matches an undo by **values** as well as by hash: the most recent *k* unreverted
  changes, followed by one change that removes exactly what they added and adds back exactly what they removed (multisets, names
  ignored; smallest *k*). The folded exception lists every event, so the collector posts `reverted` for each (the AWS collector
  now passes its Config diff to the pipeline as `RawEvent.Delta`; the Kubernetes collector posts `reverted` for every folded change
  but the undo). An empty diff never matches; a monitoring operation and a refused attempt are never folded away.
- **`correlate.revert_window` defaults to 1h** (was 15m), in the rule set and both charts' `attribute.yaml`. The collector's
  `settle` stays 15m. The rule set digest changes with it, so the golden replay reports carry the new digest.
- The packet reads the newest resolution by seq (as before); a test now pins that a later `reverted` replaces `still-live`.

## [0.40.1] - 2026-11-11

### Fixed

- **A monitoring flip to blind is cleared only by a healthy record.** A successful `StopLogging` flips the account blind through
  the core, and the collector's routine `degraded` report a minute later (the trail was still stopped) ended the blind window.
  The statement, `/v1/coverage` and the packet now hold a core-written flip until a record from the collector with state
  `healthy`; a degraded or blind record in between counts as the worse of its own state and the flip's.
- **observe-aws: a console change carries a diff when AWS Config is slow.** With no Config diff joined, the event's own request
  is the `state_change` (`{before: {}, after: <request, secrets stripped, bounded>, source: "cloudtrail-request"}`) and the
  created id (`sg-...`) is the resource id with the name kept. The core accepts `state_change.source`. The default `settle` is
  15 minutes (chart `settle`), and late Config items and request diffs are counted in a new `config-join` health check. A Config
  item that arrives after its event was posted is still not attached (a new record kind would be needed); this is the
  documented limit.
- **observe-aws: AWS Config's first discovery is a baseline, not an unexplained change.** A `ResourceDiscovered` item with no
  related event whose `resourceCreationTime` is more than an hour before its capture is counted as baseline and not posted;
  a resource really created without a CloudTrail event stays a `config.item-without-event` exception.
- **observe-aws: every real digest failed `digest-signature-invalid`.** The signed string put `digestEndTime` in the compact
  `yyyymmddThhmmssZ` form; AWS signs the end time exactly as the digest writes it (`2026-11-10T21:33:00Z`). Checked against
  a digest AWS signed for the Hangar lab account: the old form does not verify, the new one does.

## [0.40.0] - 2026-11-10

### Added

- **The packet shows a resolution's note.** Exception and observed-change rows carry the newest resolution's `note` as
  `resolution_note` (in full in `packet.json`; cut to 200 characters in `exceptions.csv`, `observed-changes.csv` and the
  PDF), so a ratified exception reads with its reason, not only who ratified it.

- **observe-k8s: a controller's writes to what a grant created are not exceptions.** A rollout under a correctly cleared grant used to
  leave about 54 `out-of-band-detected` rows in two minutes and about 170 an hour at rest (hangar-prod, last 6 h: 1154 rows, 1016
  before the release). Three changes, all keeping a person's, a `kubectl` client's and a refused write out-of-band:
  - **Settle window for an unknown grant** (`--grant-settle`, chart `grantSettle`, default 3m). A write that names a grant the
    collector's lookups (the `ClearanceGrant` objects the Argo CD agent keeps) do not know yet is held, the grants are re-read when
    the window is over, and then it is decided. Held events are kept with the queue cursor.
  - **Derived objects are attributed to their parent's grant.** New attribution signals `owner-grant` (a controller writing an object
    whose ownerReferences chain reaches an object a valid grant lists: ReplicaSet of a Rollout, Pod of a ReplicaSet or Job),
    `listed-grant` (a controller writing the status of a listed object) and `grant-annotation+unchanged` (a controller's bookkeeping on a
    granted object that leaves it as it was before). The stamp hash now ignores controller-owned annotations and labels
    (`annotations.controller_owned`, `controller_labels`: `rollout.argoproj.io/*`, `notified.notifications.argoproj.io`, ...), as
    well as status. A delete's `DeleteOptions` body is no longer taken for the kind. The chart watches Rollouts for the before-state;
    a deployment that overrides `watch.resources` should add `argoproj.io/v1alpha1 rollouts`.
  - **Exact noise rules for routine writers**: Calico's CNI plugin (pod status), the Clearance Argo CD agent (its `ClearanceGrant`s,
    both kind spellings), Crossplane (its composite `RolloutWatch`es and the resources it composes for them, values-driven), the
    disruption controller (PDB status), External Secrets (ExternalSecret status) and the Job controller (the PreSync wait Job).
    Rules version 2026.11.5; new values `rules.grantAgentSubject`, `externalSecretsSubject`, `crossplaneSubject`,
    `crossplaneCompositeKinds`, `crossplaneComposedKinds`, `annotations.controllerOwned`, `annotations.controllerLabels`.

- A person (an admin, or a delegate naming one) can record a resolution on a gate exception, the way they can on an
  observation: `POST /v1/observations/{seq}/resolution` now also takes the seq of a `deploy.exception` of kind
  out-of-band, drift, untraced-apply or digest-mismatch (attempted-refused and monitoring-protection stay 404). The
  resolution is scoped to the exception's destination (cluster, else workspace `backend/key#name`), is append-only
  and names the person. The packet's Exceptions row shows the newest resolution instead of "none recorded", and a
  provider's `resolution` about such an exception is accepted in that scope. `contract/clearance-core.json` changes
  (route text only).

### Fixed

- **observe-aws: `digests-validating` failed on every real digest (`digest-malformed`), and `event-selectors` on the lab's data trail.**
  First live read, hangar-dev, 2026-11-10. (1) S3 serves CloudTrail objects with `Content-Encoding: gzip`; the collector's S3 client
  did not set `Accept-Encoding`, so Go's transport asked for gzip itself and handed back the decompressed body, which `digest.Gunzip`
  then rejected. `S3.Get` now sets `Accept-Encoding: gzip` (the stored bytes arrive as stored) and the trail reader uses the new
  `digest.Content`, which decompresses a gzip body and takes any other body as already-decompressed content (bounded by `MaxFile`),
  for digests and log files alike. Every hash AWS records is over the uncompressed content, so verification is unchanged and a
  tampered body still fails. (2) The data buckets' events may now be recorded by any logging trail with log file validation in the
  observed account (read with the observed-account role; new `Control.DataTrails`) or by the main trail, not only the main trail:
  hangar-infra's `observe-data` trail records the state bucket and the organization trail cannot be read from the lab account.
  Optional `trail.dataTrail` (config `dataTrail`) names the account trail expected; empty searches all. A bucket whose trail is not
  logging, or has validation off, fails `event-selectors` and names the trail ("data trail observe-data is not logging"); the detail
  lists each trail. The lab read role needs `cloudtrail:DescribeTrails`, `GetTrailStatus`, `GetEventSelectors`
  (hangar-infra `observe/lab/role.tf`).

- **The Argo CD agent no longer sends creates the API server refuses.** Writing a grant, the agent POSTed it, got 409
  AlreadyExists for a grant that was already there, then PATCHed it, so every pass left an `attempted-refused` row in the
  Kubernetes audit collector (215 in 6 hours on hangar-prod). It now creates only a grant it listed as absent, patches one
  that exists and differs (no create first), writes nothing for an equal grant, and writes its state ConfigMap by a patch
  (a create only after a 404). A create that loses a race reads the grant and writes only if it differs. The `Kube`
  interface's `ApplyGrant` is replaced by `CreateGrant` and `UpdateGrant`.
- **An applied change stays valid for its stamps until its successor applies.** A new pushed head superseded the older
  change for the same app, environment and cluster even when that change was already applied, and revoked its token, so
  its `ClearanceGrant` left the cluster and the Argo CD agent raised a false `deploy.exception` ("hash listed by no
  grant") for the live objects until the new head applied. Now a superseded change that has an applied `deploy.outcome`
  keeps its token in the signed grant feed, as no clearance (the old head still cannot render as cleared), and is revoked
  when a later change for the same app, environment and cluster applies. A change that was never applied is revoked on
  supersede as before. The feed's shape and signature are unchanged.

## [0.39.3] - 2026-11-10

### Added

- **observe-aws renders its own rule set.** The chart builds the collector's rule set from `ruleset.applyRoles`,
  `ruleset.ssoAdminRoles` and `ruleset.governedAccounts` (default: the observed account), with the pipeline's default
  attribution, classification and monitoring operations. Before, an empty `rules_bundle` left the collector on the
  documentation-style default, which governs no real account. `ruleset.applyRoles` is required unless `rules_bundle` is set.

## [0.39.2] - 2026-11-10

### Fixed

- **observe-k8s reports `still-live`.** The collector now posts its own first resolution, `still-live`, for each observation of
  a change that landed and was not put back, as `docs/evidence.md` says. Packet rows no longer read `none recorded` until a
  person acts. Refused events, including a refused event in a transaction with a landed one, and break-glass windows get none.

## [0.39.1] - 2026-11-10

### Fixed

- **observe-k8s false exceptions from controllers.** An API server restart made Tekton's webhooks and Kyverno's cleanup controller
  rewrite their own webhook configurations, which flipped health to blind: each is now a named exemption limited to its own
  names. The chart adds exact-identity noise rules for kubelet and controller-manager token minting, status writes by the
  Deployment, ReplicaSet and ApplicationSet controllers, the Prometheus operator's kubelet Service, and CRDs Crossplane's
  revisions own. New value `rules.kubeletNodes`; rules version 2026.11.4; the collector's memory limit is 384Mi.

## [0.39.0] - 2026-11-10

### Added

- **O-5: coverage in the packet, a person's resolution, and the trail's verification** (clearance side; the Tower tab, banner
  and alert follow). The packet prints each scope's three-part statement (cleared and verified, seen not cleared, could not
  see), its health summary and how many observations had their source verified, from the same `observe.Build` that `GET
  /v1/coverage` runs; exceptions rows carry the newest resolution and who set it; the freeze and incident views gain an
  `observed_changes` section. `clearance-verify` rebuilds each scope's statement from the carried records, so a packet that
  calls a stopped collector's scope healthy and clean fails ([docs/packet.md](docs/packet.md), [docs/verify.md](docs/verify.md)).
  `POST /v1/observations/{seq}/resolution` on the core: an admin (or a delegate naming one) sets a resolution state and, for
  `reverted`, one of the seven causes; it is a `resolution` record naming the person, append-only, newest wins
  ([docs/gate.md](docs/gate.md)). New `observation.verification` kind (evidence revision 6, additive): the AWS collector's
  S3 trail copy of an event the EventBridge copy recorded first is no longer dropped as a duplicate; it reaches the evidence
  as a verification record about the observation, counted once, never a second observation or exception. **Rollout:** add
  `observation.verification` to the observe-aws provider's registered `kinds`; until then the collector counts and logs
  the core's refusal and the observations stay `sourceVerified: false`. The evidence record schema is `x-clearance-revision` 6.

### Fixed

- **observe-k8s: the collector no longer caches CustomResourceDefinitions.** The chart's default `watch.resources` listed
  `customresourcedefinitions`, and the watch cache keeps whole objects: about 470 CRDs on hangar-dev was 68 MB of JSON and the
  collector was OOMKilled at its 256Mi limit. CRDs are out of the default watch list; `CustomResourceDefinition` stays in
  `rules.governedKinds`, so a CRD write is still observed through its audit event, with no before-object and no watch-based
  gap detection ([docs/observe-k8s.md](docs/observe-k8s.md)).
- **observe: controllers that maintain their own webhooks no longer keep the feed blind.** Every write to a validating or
  mutating webhook configuration was monitoring-protection (tier 3, health blind), and Kyverno's admission controller and
  cert-manager's cainjector write theirs continually. New rule key `monitoring.kubernetes_exempt`: named entries (exact subject,
  verbs, webhook kinds only, name globs, validated at load). A succeeded write matching one is routine noise, counted as
  `monitoring-exempt:<name>`: no alert, no flip, no exception. Defaults: `kyverno-admission-controller` update/patch on
  `kyverno-*`, `cert-manager-cainjector` patch on any name. Anything else stays monitoring-protection, including a refused
  attempt, other verbs or names, and the audit-policy ConfigMap. Trade-off: a compromised named controller can change its own
  webhook without an alert ([docs/observe-pipeline.md](docs/observe-pipeline.md)).

## [0.38.0] - 2026-11-09

### Added
- **The AWS collector, observe-aws** (O-4; `providers/observe-aws`, [docs/observe-aws.md](docs/observe-aws.md)). Three feeds
  through one normalizer and the O-2 pipeline: CloudTrail writes and AWS Config items from an EventBridge queue, and the S3
  trail read in batches with log-file integrity validation (each digest's RSA signature, its link to the previous digest
  and each log file's hash, verified before extraction; the result is `integrity.sourceVerified`). A Config item and the
  event that caused it are one exception (a correlation key, tested in both arrival orders). First-release scope is a
  filter with tests; what is not evaluated is named in the health record. Per-account health. G-TF-5's untraced-apply and
  drift detectors are now stages of it and the `terraform-detector` command is removed (same exceptions, same
  once-only rule). Chart `clearance-observe-aws`, image `clearance-observe-aws`. Unverified against a real trail, queue and
  Config recorder (see the doc).
- **O-3: the Kubernetes audit collector (`providers/observe-k8s`), its image (`clearance-observe-k8s`) and chart
  (`clearance-observe-k8s`).** The webhook receiver for the API server's audit backend (mutual TLS with a name allowlist,
  Secret bodies cut before anything is written, acknowledged only after an fsynced append to a durable queue on a
  volume); the processor (pipeline, observation and assessment records, reverted resolutions, lookups over the grants and
  break-glass windows, a watch cache for the object before each change); audit-gap records for a watch change no audit
  event reported; a health record per minute (a heartbeat and a canary Secret through the live policy, the queue, the
  watches, the gaps) that makes a stopped collector blind, not clean; readers for EKS, GKE and AKS exports (fixture-tested
  only). The audit policy ships as a template with a build-failing test that no rule records a Secret body
  (`observe-k8s policy render|check`). The packet folds the Argo CD agent's `deploy.exception` and the collector's
  observation of the same object into one exception row, and prints the pipeline's `filtered: N events under rule X`
  counts from the collectors' health records. `pipeline.ObjectGrants` resolves an object-less Argo write (a Secret, a
  prune) through the grants' object lists. Docs: `docs/observe-k8s.md`, `docs/observe-k8s-runbook.md`.

## [0.37.0] - 2026-11-09

### Fixed
- **The Argo agent no longer tries to read namespaces the gate does not protect.** A protected project can hold an
  environment that is not gated, such as a staging beside a gated prod. The agent has no read in such a namespace, so
  every list logged a 403. It now reports only Applications whose destination namespace is labelled protected.

### Added
- **O-2: the observation pipeline (`internal/observe/pipeline`) and `clearance observe replay`.** Six stages over raw
  Kubernetes audit events and CloudTrail records: normalize, scope, noise, attribute, classify, correlate. The rules are
  CEL in a versioned bundle (`clearance.observe-rules/v1`) compiled once at load under a cost limit and named in every
  assessment; a rule that does not compile, is over the limit, or is a blanket noise rule (anything from a service
  account) makes the bundle refuse to load. Attribution is an ordered signal list per provider; a burst is one change
  transaction; an apply-and-revert is one exception; an operation on monitoring is tier 3, alerts and flips the scope's
  health. The packet carries the per-rule `filtered: N events under rule X` counts when a collector supplies them
  (`packet.Params.Filtered`). Documented in `docs/observe-pipeline.md`. Wired to no collector yet (O-3, O-4).
## [0.36.1] - 2026-11-09

### Fixed
- **The Argo gate's exception scan no longer reports its own PreSync wait Job as out-of-band.** The Job carries no stamp
  and no grant lists it, so every release held for people added a false `deploy.exception`. The agent now recognises a
  Job that is exactly what the plugin injects, using the same field allowlist as the admission policy's exemption and
  the pinned image, core URL and host alias (`waitJob` in the `clearance-argocd-agent` chart). A Job that only copies
  the name or label is still reported. With `waitJob.image` empty, behaviour is unchanged.

## [0.36.0] - 2026-11-09

### Added
- **C-4: the offline verifier, `clearance verify` (also the standalone `clearance-verify`).** Checks an evidence packet
  with no network and no call to Clearance: every record re-hashed from its original (an altered line is named, and so
  is the record on either side of a broken `prev_hash` link), the checkpoint's log signature and the witnesses'
  countersignatures against keys the verifier's user supplies (the packet's own copies are used only when none is
  given, and the output says **SELF-VOUCHED**; a checkpoint signed by the log alone, which is what a truncated or
  re-signed log looks like, fails; retired keys listed after the one in use keep old entries verifiable), an inclusion
  proof for every record under the checkpoint, the packet's counted figures recounted, every attestation's Sigstore
  signature, Rekor entry and inclusion proof under a TrustedRoot (from the bundle's own material; nothing is fetched),
  and a local note of checkpoints seen that names a fork. A packet with no witnessed checkpoint reports NOT
  CHECKPOINTED, not a pass. Exit 0 verified, 1 failed, 2 not fully established. The signing side of attestations
  (`Attestor`, `BuildStatement`) moved from `internal/attest` to `internal/attestor` so the verifier's dependencies hold
  no store or database. See [docs/verify.md](docs/verify.md).
- **C-5: the evidence packet, `clearance packet`.** A date range and scope to one canonical JSON document, CSV projections
  and a PDF (standard library only), with the originals an offline verifier (C-4) needs: the stored records as hashed,
  an inclusion proof for each under the witnessed checkpoint, the checkpoint with its countersignatures, the public keys
  and the change attestation bundles; with the ledger off it says the records are not checkpointed. Sections: header,
  coverage statement (every coverage and assurance state, degraded windows, per-scope observation health from the same
  function `GET /v1/coverage` uses: "no exceptions detected" is printed only for a window whose feeds were all verified
  healthy; a scope with no collector prints blind), control assertions (resting on verified fields only), changes (Argo
  CD manifest trees and Terraform plans side by side, who reported each outcome), human-cleared changes
  (`token.ApproversStatement`), AI identities, exceptions in seven classes, policy changes, verification and acceptances (the signed receipts from assurance recipients, P-1: none recorded yet, so the section says so).
  `--view freeze` and `--view incident` are scoped views. Control mappings are data (`soc2/2017` CC8.1 and
  `soc2/2027-draft` CC7.1 first), published as an OSCAL component definition, signed as a DSSE envelope on request
  (`clearance packet oscal`). New in `internal/ledger`: `Tree` (inclusion proofs from the chain's record hashes alone,
  tested equal to `Log.Prove`) and `ParseCheckpointNote`. See [docs/packet.md](docs/packet.md).
- **I-1: the operational class.** Beside the tier (the customer's policy), every `deploy.*` record about a registered
  change carries `operational_class` (one or more of `availability`, `privilege`, `data-integrity`,
  `security-boundary`, `credential-exposure`, or `["none"]` when nothing operational changed, such as release stamps
  only) and `class_mapping` (`opclass/1`), computed from the rendered diff or the plan by a mapping shipped as data
  (`internal/gate/opclass.json`) and stored on the change. Additive: `x-clearance-revision` 5, same schema file.
  A Secret rotation is `credential-exposure`, an IAM policy change `privilege`, a Deployment image bump `availability`.
  Tiers, requirements and verdicts are unchanged. The packet prints both later (C-5).
- **The Terraform gate and the Argo CD gate pass the provider conformance suite** (G-TF-7, G-ARGO-9). Two further
  flows for a deployment provider (`info.flow`: `terraform-plan`, `pushed-tree`; `info.stamps`), and an adapter per gate
  in its own tests: `terraform-ci` (`clearance hold`, `release`, `report`) and `argocd-agent` (the plugin's `Generate` and
  the agent's outcome handling behind a fake Argo CD). The suite's assertions are unchanged (`clearance-conformance/v1`).
- **O-1: `clearance.evidence/v1.1`, observations.** Additive: the schema file is the same (`x-clearance-revision` 4),
  and a record says v1.1 only when it is an observation kind or its coverage is new; every other record is still v1.
  Two new coverage states (`break-glass`, `attempted-refused`); five new kinds: `observation` (the normalized event,
  with `integrity` splitting `sourceVerified` from `completenessClaimed`), `assessment`, `resolution` (with a cause on a
  revert), `observation.health` (healthy, degraded or blind, with the checks) and the core's `observation.audit-gap`.
  `deploy.exception` gains `attempted-refused` (does not move a change) and `monitoring-protection`.
  Secrets are observed at Metadata only and an observation cannot carry a Secret body. An operation on monitoring
  (`CLEARANCE_MONITORING_PROTECTION_OPS`, chart `vocabulary.monitoringProtectionOps`, default none) is tier 3 whether or
  not it succeeded and flips its scope's health. A provider writes the observation kinds only when its `kinds` name them.
- **`POST /v1/records` de-duplicates** a provider's own event by provider, kind, `source.name` and `source.event_id`: a
  repeat answers 200 with the first record's reference and `duplicate: true` and writes nothing (closes the R-9 line).
  New indexes `clearance_evidence_event` and `clearance_evidence_observed` (created on start).
- **clearance-api** (auditors): `GET /v1/observations`, `GET /v1/observations/health` and `GET /v1/coverage?scope=&from=&to=`,
  the three-part statement (cleared and verified; seen, not cleared; could not see) with the health summary. A stale or
  missing health record makes the window `blind`, and a blind window is never clean.
- The core contract and the Python client models are regenerated (`duplicate` on the record reference).
- **The evidence ledger (C-3), off unless configured.** A Tessera log of the evidence chain's record hashes, checkpointed
  and countersigned by a witness Clearance does not operate; a record's assurance state moves from
  `recorded-not-checkpointed` to `checkpointed` when its hash is under a witnessed checkpoint. A witness that rejects a
  checkpoint (a truncated, rewritten or forked log) stops its publication; an altered row is named; a lost volume is
  rebuilt from the chain and must reach the root a witness signed, or the core does not serve. The outage knob
  `CLEARANCE_LEDGER_TIER3_WAIT` (default on) makes a tier 3 change wait while evidence cannot be checkpointed
  (`evidence_wait` on the change; it clears when the ledger recovers). `GET /readyz` reports `ledger`. Set
  `CLEARANCE_LEDGER_DIR` (chart `ledger.enabled`) to turn it on; nothing changes without it. See
  [docs/core.md](docs/core.md#the-evidence-ledger-c-3).
- `clearance-witness`, the ledger's witness, in its own binary, image and chart (`charts/clearance-witness`), and
  `clearance ledger keygen`.
- The local anchored `Checkpoint` and `clearance chain verify --anchor` stay: they are the only protection against
  truncation while the ledger is off.
- **The HCP Terraform run task** (G-TF-6; `internal/hcprun`, `POST /v1/terraform/run-task`;
  [docs/terraform-gate.md](docs/terraform-gate.md#the-hcp-terraform-run-task-g-tf-6-built-not-live-verified)). Verifies
  HCP Terraform's `X-TFC-Task-Signature` (HMAC-SHA512, constant time, per-organization key from a file), reads the plan
  JSON with the run's access token, registers the terraform-plan subject, and reports `running`, then `passed` or
  `failed` to the run task callback. Off unless `CLEARANCE_HCP_RUN_TASK_CONFIG_FILE` is set. The plan and callback URLs
  are restricted to the configured HCP Terraform host. Contract tests use HashiCorp's published payload; not
  verified against a real organization. Targeted plans are not detectable from the payload. Atlantis and Spacelift
  adapters are deferred.
- **Tier 3 approvers are people (C-14, rule `GATE-APPROVER-001`).** The clear route refuses an approver that is
  automation (a service account, GitHub Actions, a bot account, an ID-JAG agent identity, or a delegate naming one) with
  `DG-APPROVER-AUTOMATION` 403, and a second approval that resolves to the same subject, alias or session with
  `DG-APPROVER-SAME` 409. Approvals record and carry `kind: person` (change, token, `deploy.clear`, attestation).
  Patterns are configuration: `CLEARANCE_AUTOMATION_SUBJECTS`, `CLEARANCE_AUTOMATION_ISSUERS`,
  `CLEARANCE_APPROVER_ALIASES`. A non-person principal calling clear without naming a person now gets
  `DG-APPROVER-AUTOMATION`, where it got `DG-PERSON`.

### Changed
- **The outcome of a terraform-plan change names the provider its caller is registered as.** `POST
  /v1/clearances/{id}/outcome` writes the `deploy.outcome` on the caller's behalf; when the caller's principal matches a
  `CLEARANCE_PROVIDERS` entry (say `terraform-ci`) the record's verified `provider` is that entry, not `clearance`. No
  entry, no change. The core's own findings (a `digest-mismatch` exception) keep the core's name.

## [0.35.0] - 2026-11-09

### Changed
- **What a release stamps on its objects is no longer a change.** `CLEARANCE_GATE_RELEASE_STAMPS` (chart
  `vocabulary.gateReleaseStamps`) lists the JSON pointers; the default is the `app.kubernetes.io/version` label, on the
  object and its pod template. An object whose only changes are stamps on its own metadata is tier 0 (`release-stamp`),
  whatever its kind, and an image change plus stamps is still `image-bump`. Before, a chart that moves its version label
  made every release tier 3, through the label on the ServiceAccount. A stamp in a pod template restarts pods, so alone it
  stays tier 2.

## [0.34.2] - 2026-11-08

### Fixed
- **The release install test runs on `ubuntu-24.04`.** `ubuntu-latest` moved to 26.04, where `kind load` fails on the
  pulled multi-arch image, so v0.34.1's images and chart published but its GitHub Release did not. 0.34.2 carries
  0.34.1's fixes and is the version to deploy.

## [0.34.1] - 2026-11-08

### Fixed
- **A catalog owner written `namespace/name` is that group.** `spec.owner: default/admins` became
  `group:default/default/admins`, a group nobody is in, so a tier 3 hold's owner slot could not be filled. It is now
  `group:default/admins`.
- **A holding change takes the owner of its latest registration**, in `owner` as well as the requirement, so the
  correction reaches a hold already open the next time it is registered.

## [0.34.0] - 2026-11-07

### Added
- **`clearance trust-root build`** (C-2a; [docs/core.md](docs/core.md#trusted-root-c-2a), Built): a Sigstore TrustedRoot JSON
  from public Fulcio chains and Rekor keys, each with a validity window. **`clearance attest verify --trust-root`
  accepts it** (Rekor's key comes from the document, picked by the entry's log id and its signed time), so one trust root
  verifies the legacy root's attestations and the new Hangar PKI's through a cutover. The PEM form is unchanged.
- **The Fulcio and Rekor URLs may be `http` for an in-cluster Service name** (`<svc>.<ns>.svc`, `.cluster.local`), beside
  https and loopback. The platform's Fulcio and Rekor serve plain HTTP inside the cluster; any other host stays https.
- **The release-record join (G-ARGO-6)** ([docs/gate.md](docs/gate.md#the-release-record-join-g-argo-6-built)). A
  `deploy.outcome` names its release in the record's own `release {id}` (`ProviderEvent.release`; `change.release.id`
  is still accepted and copied), and the attestation's `predicate.release.id` reads either. The change's `outcome`
  (record `seq` and `hash`, applied, matched, digest, release, provider) is set when the provider's outcome is recorded
  and shows in `GET /v1/clearances/{id}` on the core and clearance-api (with the attestation and Rekor index). The Argo
  CD agent sends `release {id}` and reads the CMP's new `clearance.hangar.io/release` stamp first; the CMP stamps it on
  every object from the chart's `hangar.io/release-id` or the values' `releaseTracking.releaseId`. Wire change:
  `plan_digest` is now omitted from a manifest change's outcome (it was never set there); the Python client is
  regenerated.
- G-ARGO-2: the `ClearanceGrant` CRD (`clearancegrants.clearance.hangar.io/v1`) and the admission policies
  `clearance-protected-writes` and `clearance-grant-writer` (`providers/argocd/crd/`), shipped in Warn mode, with an
  envtest suite (`test_admission.py`, CI job `admission-policy`). docs/gate.md "G-ARGO-2".
- **The lab Terraform workflow** (G-TF-4, docs only; the workflow lives in jfillman/hangar-infra,
  [docs/terraform-gate.md](docs/terraform-gate.md#the-lab-workflow-g-tf-4-draft)): `network/lab` plans on a pull
  request and applies on merge through `terraform/action.yml`, behind the `lab` environment's Clearance protection rule.
- **Terraform exception detection** (G-TF-5; `providers/terraform/detect`, `terraform-detector`;
  [docs/terraform-gate.md](docs/terraform-gate.md#exception-detection-g-tf-5-built-not-deployed)). A scheduled drift
  check (`terraform plan -detailed-exitcode`) and an untraced-apply check (S3 state versions against `deploy.outcome`,
  CloudTrail for the principal) file `deploy.exception` kind `drift` and `untraced-apply`. SigV4 over the standard
  library, no AWS SDK. The core's report check now accepts `destination.workspace` {backend, key, name} in place of
  cluster and environment, so a Terraform plan's exception is no longer refused (`internal/gate/exception.go`).

## [0.33.0] - 2026-11-07

### Fixed
- **A terraform-plan change registered by a workflow can be released and reported by another job of that repository**
  (G-TF-4; `gate.SameRepoWorkflow`; [docs/terraform-gate.md](docs/terraform-gate.md)). The plan job and the
  environment job have different OIDC subjects, so `release` and `report` got 403. Same repository, still a verifier;
  other change kinds stay exact-registrant.

### Added
- **`objects[].op: "unchanged"`** on a change request: an object in the rendered tree that the diff does not touch. It
  is accepted, never tiered, and is in the token with `changed: false`, so Glidepath's clearance-gate can register every
  rendered object (grants need the whole tree). Glidepath sends it, so it needs a Clearance release with this first.
- **The release workflow builds the Argo CD gate's images and the agent chart** (`.github/workflows/release.yaml`): on a
  tag, `clearance-argocd-agent`, `clearance-cmp` and `clearance-wait` are built (linux/amd64 and linux/arm64, SBOM and
  provenance), signed keyless and pushed to `ghcr.io/jfillman/<name>:vX.Y.Z`, and `charts/clearance-argocd-agent` is
  packaged and pushed to `oci://ghcr.io/jfillman/charts` and signed; the Release notes list each digest. The agent
  chart's default image tag is now `v<appVersion>`, matching the published tag.
- **The change attestation signer (C-2)** (`internal/attest`, `cmd/clearance/attest.go`;
  [docs/core.md](docs/core.md#change-attestations)). After a deploy reports an applied outcome for a cleared change,
  the core signs an in-toto Statement v1 (predicate `https://clearance.hangarplatform.dev/change-attestation/v1`,
  [schema](schemas/change-attestation.schema.json)) in a DSSE envelope, logs it in Rekor, appends `deploy.attestation`
  with the envelope digest and keeps the Sigstore bundle (new table `clearance_attestations`). No attestation for an
  approved change that never synced, a mismatched apply, or a change never cleared. Backends: keyless (Fulcio + Rekor;
  tested against fakes, not yet against a real Fulcio) and static key (`CLEARANCE_ATTEST_KEY_FILE`, labs). With neither
  configured attestations are off and `/readyz` says so (`attestation`).
- clearance-api: `GET /v1/clearances/{id}` adds `attestation`; `GET /v1/clearances/{id}/attestation` is the bundle.
- `clearance attest verify`: checks a bundle offline (signature, certificate chain and identity, Rekor's signed entry
  timestamp, subjects).
- Config `CLEARANCE_ATTEST_KEY_FILE`, `CLEARANCE_ATTEST_FULCIO_URL`, `CLEARANCE_ATTEST_REKOR_URL`,
  `CLEARANCE_ATTEST_OIDC_TOKEN_FILE`; chart `attestation.*`.

- **The Argo CD plugin and the PreSync wait** (G-ARGO-4, G-ARGO-5; `providers/argocd/cmp`, `providers/argocd/wait`;
  [docs/gate.md](docs/gate.md#the-argo-cd-plugin-and-the-presync-wait-g-argo-4-and-g-argo-5-built-not-deployed)).
  `clearance-cmp` is a Config Management Plugin sidecar for argocd-apps' repo-server: it renders the chart at its pinned
  tag (recording the peeled commit), hashes the tree with the manifest-tree digest, registers the change as a verifier
  and emits the manifests stamped `clearance.hangar.io/{rendered,tree,grant}` (cleared), with an injected PreSync Job
  (held for people), or fails the render (denied, outage hold). `clearance-wait` is the Job's image: it long-polls
  `GET /v1/clearances/{id}/wait` and exits 0 on clear, non-zero on deny or timeout. Both have a Dockerfile. Apron's `clearance.gate.enabled` wires them (off by default).
- `POST /v1/clearances` with `pr: 0` and a bound manifest-tree digest answers the **cleared, unexpired change of the
  same app, environment, cluster and tree** and records nothing (Argo CD syncs the merge commit, not the PR head);
  otherwise it registers as before. The stores gain `ChangesCleared(app, env)`.
- **The Argo CD agent** (`providers/argocd/agent`, G-ARGO-3; [docs/gate.md](docs/gate.md#the-argo-cd-agent-g-argo-3-built)):
  one controller on the protected cluster. Grant sync (every 30 s: verifies the signed grant feed and each token,
  writes `ClearanceGrant`s, one active per namespace, expires them through `status.valid`), outcomes (watches
  Applications, posts `deploy.outcome` per operation with the applied tree digest from the stamps), exceptions (posts
  `deploy.exception` for objects with no grant annotation, a hash no grant lists, or content that differs from its
  stamp, and for a sync the admission policy refused). Own image (`providers/argocd/agent/Dockerfile`) and chart
  (`charts/clearance-argocd-agent`). Fails closed; touches no workload.
- The grant feed carries an **`epoch`** (the hash of the chain's first record), and `token.FeedOptions.Epoch` applies
  `MinSeq` within one epoch: a rebuilt core starts again at seq 1 without an operator resetting readers; the same
  epoch's lower seq is still `ErrFeedReplay`. Additive: a reader that ignores `epoch` behaves as before.
- **The plain-CI Terraform adapter (G-TF-3)** (`cmd/clearance/terraform.go`, `internal/tfplan`, `terraform/action.yml`;
  [docs/terraform-gate.md](docs/terraform-gate.md)). `clearance hold` computes a terraform-plan subject locally (plan,
  redacted plan JSON and variable-set digests, resources, summary; no secret value and no plan upload), registers it
  and waits (exit 0 cleared, 3 holding, 1 denied, 2 usage); `clearance release` proves the plan file is the cleared
  digest before the apply; `clearance report` posts `terraform apply -json`'s outcome to
  `POST /v1/clearances/{id}/outcome`. The composite action `jfillman/clearance/terraform` runs the three steps and
  is linted in CI.

### Changed
- A pushed commit (`pr: 0`) whose tree an earlier change already cleared no longer supersedes that change: the same
  tree is the same change. A push of a new tree supersedes as before.

## [0.32.0] - 2026-11-04

### Added
- **agent-unattested: AI co-author trailers** (`internal/provenance`, `internal/vocab`, `internal/githubapp`;
  [docs/provenance-app.md](docs/provenance-app.md#ai-co-author-trailers-agent-unattested-built)). A PR Clearance has
  no record of, with no `<prefix>*` trailers and no agents' login, whose head commit carries an AI coding agent's
  `Co-Authored-By` (or `Assisted-by`, `Generated-by`) trailer is `unattested` on both verdicts: `ok: true`, no rule,
  `agent_pr: true`, and `coauthor: {commit, trailer}`. Warn-only (user decision 2026-11-04): the App's
  `Clearance / agent-identity` and `agent-scope` checks conclude **neutral**, never failure, and say the PR was
  co-authored by an AI agent outside Clearance; `provenance.verify` records `identity:unattested scope:unattested`.
  Forged trailers (AI001), the agents' login (AI002) and a record still win.
- `CLEARANCE_AI_COAUTHORS` (chart `vocabulary.aiCoauthors`): the matchers, `<email>` or `Name <email>`. Default:
  Claude Code (`noreply@anthropic.com`), OpenAI Codex (`noreply@openai.com`), GitHub Copilot CLI
  (`223556219+copilot@users.noreply.github.com`), Cursor (`cursoragent@cursor.com`), aider (`aider@aider.chat`);
  `none` (chart `[]`) turns it off.
- `POST /v1/provenance` takes an optional `coauthors: [{commit, trailer}]` (at most 200). Callers that send none, as
  Glidepath's `agent-gates-` does today, get the verdicts they got before.

### Changed
- The deployment gate accepts `provenance: unattested` wherever it accepts `not-agent`, so the verdict never changes
  a tier or a decision.

Additive on the wire, with one exception for strict clients: a verdict's check may carry `coauthor`, so a Go client of
an earlier release that decodes verdicts strictly refuses an unattested one; take this release's clients.

## [0.31.1] - 2026-11-03

### Fixed
- A terraform-plan change to an environment the deployment does not protect (cleared at tier 0 by
  `CLEARANCE_PROTECTED_ENVIRONMENTS`) held the gitops 7 days, so its token could be re-issued for a week; it now keeps
  the plan's 24 hours on that path too (`unprotected()` applies the plan TTL; PR Lens on #60, fixed in #62).

## [0.31.0] - 2026-11-03

C-1: the clearance token. Additive on the wire, with one exception for strict clients: a change's view gains
`task_id`, and its approvals gain `sub` and `iss`, so a Go or Python client of an earlier release that decodes gate
answers strictly refuses them; take this release's clients (or `AllowUnknownFields`). Nothing changes for a
deployment that sets no signing key, except that records and views carry the new fields.

C-6: protected environments, the outage policy, the clearance state machine, exceptions and break-glass. Two
behaviour changes on the gate: a deployment that sets no `CLEARANCE_PROTECTED_ENVIRONMENTS` protects every
environment (as before; set the list to let the rest clear at tier 0), and `protected: false` on a registration is
now refused (`DG-PROTECTED`; no caller sends it). A new head now moves a cleared older head to `superseded` (it
stayed `cleared` with a revoked token), and a pushed commit supersedes only its own app, environment and cluster.
Additive on the wire for strict clients of this release's models: a change gains `outage` and `ended`, the policy
view `outage`, `ProviderEvent` `exception` and `outage`; take this release's clients.

### Added
- **The clearance token** (`internal/token`, `internal/gate/token.go`; [docs/core.md](docs/core.md#the-clearance-token)).
  On `deploy.clear` the core signs a short-lived token bound to the subject: a DSSE envelope
  (`application/vnd.clearance.token.v1+json`) and its JWT projection (ES256), one set of claims (`clearance.token/v1`:
  subjects, per-object rendered hashes with `changed`, target, tier, policy ref and verdict, provenance level and
  `task_id`, approvals, `iat`, `exp`, `nonce`). Standard-library ECDSA P-256 only. Tokens are re-issued with the
  same nonce while the change stays cleared, up to its horizon (the gate TTL after the clear); a new head on the pull
  request revokes the older head's token (`deploy.revoke`); a signing failure rolls the clear back. Verification
  (`token.Verify`, `token.VerifyJWT`, `Claims.Covers`, `token.NonceCache`, `gate.Service.CheckNonce`) is offline
  against the published keys; the parsers are fuzzed.
- `CLEARANCE_SIGNING_KEY_FILE` (a PEM P-256 key), `CLEARANCE_TOKEN_TTL` (default 15m), `CLEARANCE_TOKEN_ISSUER`
  (default `clearance`), and `CLEARANCE_SIGNING_KMS`, reserved (the core refuses to start with it until a KMS signer
  exists). Chart: `signing.existingSecret` and `signing.key` (an existing Secret, never created by the chart,
  mounted for the core only), `signing.kms`, `token.ttl`, `token.issuer`.
- The core's `GET /v1/clearances/{change_id}`: the state and live token, for registered providers and the verifier
  that registered the change. `GET /v1/keys` (the core and clearance-api, public): the verification keys, a JWKS.
- clearance-api: `cluster` on `GET /v1/clearances`; `cluster=<c>&state=cleared` is the grant feed (the cluster's
  cleared changes with live tokens, each with its token); `GET /v1/clearances/{id}` adds `token`; a `feed` role
  (`CLEARANCE_API_FEED_READERS`, chart `api.feedReaders`) that reads only its clusters' feed.
- Tables `clearance_tokens` and `clearance_signing_keys` (created on start, no migration step).
- Approvals name the person at their identity provider: `sub` and `iss` (the ID token's, or the person and
  `delegate:<delegate>` through a delegate). `deploy.clear` records carry `approvals`, `cleared_by` and `token`; the
  GitHub App's `deploy.request` and `deploy.answer` records carry `approvals` and `cleared_by` once the change is
  cleared, so they name the people (or `policy`), not only `app:<installation>`.
- `taskId` on `POST /v1/clearances` (kept as `task_id`, on every `deploy.*` record and in the token).
- `provider.conformance`: a `CLEARANCE_PROVIDERS` entry's `conformance` (`clearance-conformance/v1@<date>`) is stamped
  on every record that provider writes.
- Go client `Clearance`, `Keys`; Python client `get_clearance`, `keys` (models regenerated).
- Flight recorder fields and cost accounting (A-4: AP-C1, AP-C2); evidence schema revision 3, additive. A model
  call's outcome (`POST /v1/decisions/{id}/outcome`) takes `model_version` (the model that answered) and `usage`
  (`input_tokens`, `output_tokens`, `cache_creation_input_tokens`, `cache_read_input_tokens`, `charged_tokens`: what
  the gateway's model proxy charged the session), refused on any other tool's outcome. A run's provider records
  (`session.open`, `run.launch`, `run.finish`, `run.delete`) take `model_version` and `preflight` {result
  pass|fail|not-run, definition, cases}, and `run.finish` takes `cost` (the run's summary: tokens, model and tool
  calls, wall seconds, compute class). All claimed. The Go client and the Python client (`clearance-core-client`)
  carry the new fields (`Usage`, `Preflight`, `Cost`).
- clearance-api `GET /v1/evidence/counts?by=cost&per=task|session|agent|principal`: the model-call outcomes'
  usage and the run.finish records' runs and wall seconds summed per task tree, run, agent or principal, with the
  list's filters and scoping; each item carries `cost`, the answer `per` and the summed `cost`.
- Subject kind `model-call` (evidence schema revision 3): a `model.call` record's derived subject is
  `{kind: model-call, name: <target, the model alias>, digests: {sha256: args_sha256}}`, from `tool`, `target` and
  `args_sha256`, for records written from now on (the decision and its outcome). A stored v0-draft row is still
  projected with its `tool-call` subject.
- Postgres: the partial index `clearance_evidence_cost` on the records that carry `usage` or `cost` (created by the
  core's migration, `CREATE INDEX IF NOT EXISTS`).
- C-9, the Traefik Hub adapter (**Unverified**: built against the published record format, no live Hub yet).
  `internal/federate/traefikhub` and `clearance federate traefik-hub` read Traefik Hub's Sovereign Trust Plane
  decision records (Hub log) and access records, and join them on `trace_id`. A `task_id` comes from a kept
  `X-Clearance-Task-Id` header, or from a trace table. Each decision is posted as a claimed `federated.decision`
  record, provider `traefik-hub`. Coverage is always `observed-not-attributed`, because Hub's PDP decided, not
  Clearance. A correlated record keeps its `task_id` as a claim and sets `source.correlated: true`. A `--state`
  file keeps re-runs from posting a line twice. The recorded-format tests run on Traefik's
  published examples. Includes the `FuzzIngest` fuzz target.
- `POST /v1/records` takes a new kind, `federated.decision` (core contract, Go client and Python client
  `RECORD_KINDS`). The core holds it to observation: no rule, tier, effect, outcome, change or tool, and
  coverage `observed-not-attributed` only (`authorized-and-verified` is refused).
- docs/federate-traefik-hub.md: the record mapping, how to run the adapter, its sources, and the finding that
  Hub cannot use `POST /access/v1/evaluation` as its PDP today. Clearance lacks the AuthZEN metadata endpoint,
  a request profile for a foreign PEP, and an auth path Hub can refresh (Unverified).
- C-8: every deployment decision records its policy. Each `deploy.*` record carries a `policy` group:
  `ref` (`clearance.yaml@<commit>`, `clearance.yaml@sha256:<digest>` or `baseline`), `version` (the gate baseline
  plus the `clearance.yaml` digest), and the offline admission result the verifier sent: `engine`
  (`kyverno/<version>`, or `none`), `verdict` (`pass`, `warn`, `fail`, `skipped`, `error`, or `not-evaluated`) and
  `bundle` (the rule set, `<repo>//<path>@<commit>`). `POST /v1/clearances` takes `policyCommit` and
  `admission {engine, verdict, bundle, deny, warn}` (`checks.admission` must agree with the verdict); the change
  keeps `policy_ref` and `admission` (optional in the contract: older rows have neither). The verdict is recorded,
  not enforced. The evidence schema's `policy` gains `verdict` and `bundle` (docs/gate.md "The policy in the record").
- The clearance token's `policy` claim is the record's policy group (C-8): `{ref, version, engine, verdict, bundle}`,
  so the token attests what its `deploy.clear` record says. It replaces C-1's `{ref, repo_policy_digest, engine:
  "clearance-gate", engine_version, verdict: "clear" | "hold"}`: the gate's decision stays in `clearance.cleared_by`
  and `tier`, and the `clearance.yaml` digest is in `version`. Not yet released, so no token in the field carries
  the old shape.
- `docs/gate.md`, "Phase 2 design pass" (G-ARGO-1, Draft): the Argo CD gate's chosen shapes, each spiked on hangar-dev
  in Warn mode. The CMP replaces the tenant Application's Helm source; grants match the stamped
  `clearance.hangar.io/rendered` annotation; admission is a native ValidatingAdmissionPolicy (not Kyverno), one
  active grant per protected namespace, objects as a map; the agent watches Application status for outcomes; the CMP
  and the agent reach the core as more hangar-prod foreign workloads. Also the release-record cross-reference the
  owner decided on 2026-11-03 (Clearance's signed record is the authority; Glidepath's release record points at it by
  `releaseId` and change id) and the card changes the spikes call for.
- `docs/spikes/g-argo-1/`: the spike plugin, manifests and scripts (hangar-dev only), a CEL cost measurement with
  the API server's own admission CEL evaluator (`celcost`, its own module), and `prod-plan.md`, the two hangar-prod
  measurements prepared for the user.
- `internal/authn`: a test that several service accounts of one foreign cluster authenticate as separate principals
  (`TestSeveralServiceAccountsOfOneForeignCluster`).
- **C-10: clearance-api for the gates.**
  - **The signed grant feed** (`token.Feed`, `internal/gate/feed.go`; [docs/gate.md](docs/gate.md#the-signed-grant-feed-c-10-built)):
    per cluster, a DSSE envelope (`application/vnd.clearance.grant-feed.v1+json`, the token key) over every live
    token with a per-cluster `seq`, `iat`/`exp` (5 minutes), the chain's `records_seq` and each token's payload
    digest, so a grant-sync agent can tell a whole, fresh feed from a trimmed or replayed one (`token.VerifyFeed`,
    `Feed.Match`, fuzzed). The core signs it in every transaction that writes the cluster's tokens and re-signs every
    2 minutes; clearance-api serves it at `GET /v1/grant-feeds/{cluster}` (feed readers of the cluster, auditors).
  - **The core's wait route** `GET /v1/clearances/{change_id}/wait?state=&timeout=` for every provider: long-polls
    up to 60 s and answers the state and token as soon as the state changes, woken by an in-process notifier on the
    gate's commit (no database polling); at most 512 waits; Go client `Wait`.
  - **`GET /v1/stream`** (clearance-api): server-sent events of new records and gate state changes, `id` = record
    seq, resumable with `Last-Event-ID`, scoped as the reads (a feed reader: its clusters' clearance events only);
    one head poller per replica, 64 streams per replica and 8 per caller, a 10 s write deadline per event, 15 s
    keep-alives, 10-minute streams.
  - **`GET /v1/github/installations`** and **`installation=<id>`** on `/v1/evidence`, `/v1/evidence/counts`,
    `/v1/provenance` and `/v1/receipts`, from the records the GitHub App writes (`app:<installation>`).
  - Chart: `networkPolicy.kubeAPIServer.ciliumEntity` (default false) renders a CiliumNetworkPolicy to the
    `kube-apiserver` entity for the core and the api (on Cilium an ipBlock never matches the API server).
  - Store: table `clearance_feeds` and index `clearance_evidence_app`, created on start.

- **Protected environments** (`CLEARANCE_PROTECTED_ENVIRONMENTS`, chart `gate.protectedEnvironments`):
  `<cluster glob>/<env glob>` entries. Empty protects every environment (fail closed); a change to an environment not
  listed is cleared at tier 0 with the reason `unprotected` and recorded. `ChangeRequest.protected` is no longer
  trusted: `false` is refused 400 `DG-PROTECTED`, `true` decides nothing.
- **The outage policy**: the platform baseline (tiers 0 and 1 `allow-and-record`, 2 and 3 `hold`) and a tighten-only
  `outage:` block in `clearance.yaml` (`DG-POLICY` when it loosens); `outage` in `GET /v1/clearance-policy` and on
  each change.
- **The state machine** (`gate.Transitions`): side states `degraded` and `exception` beside `holding`, `cleared`,
  `denied`, `expired`, `superseded`; every edge tested, any other refused; a token is live only while its change is
  cleared (every edge out of cleared revokes it, `deploy.revoke`).
- **`deploy.exception` as a first-class record**: `exception.kind` `out-of-band`, `drift`, `untraced-apply`,
  `digest-mismatch`, each with what it must carry; the core sets the coverage from the kind and moves a named holding
  or cleared change to `exception`.
- **`deploy.degraded`**, a provider's report on recovery of what it did while the core was unreachable
  (`coverage-unavailable`, `outage` {from, to}); the core records `outage_policy` {action, source, conforms} and
  moves a named holding change it let through to `degraded`.
- **Break-glass**: `POST /v1/breakglass` (admins, or a delegate naming one; reason, TTL at most
  `CLEARANCE_BREAKGLASS_MAX_TTL`, never over 4h; cluster and env), recorded as `breakglass.open` before it answers;
  `POST /v1/breakglass/{id}/close`; `GET /v1/breakglass` for providers and admins; reconciled at its TTL by the expiry
  loop into `breakglass.close` listing what the record store knows changed in the window and what it cannot know.
  Exceptions inside a window carry its id. Refusals `DG-BREAKGLASS`, `DG-BREAKGLASS-TTL`, `DG-BREAKGLASS-SCOPE`,
  `DG-BREAKGLASS-OPEN`. Table `clearance_breakglass`.
- clearance-api `GET /v1/exceptions`: the packet's exceptions (the four tools above and every `coverage-unavailable`
  record), on the partial index `clearance_evidence_exceptions`.
- Evidence schema revision 3: `exception`, `outage`, `outage_policy`, `breakglass`, `window`, `changes`, `reported`,
  `truncated`, `limitations`.
- A fuzz target for provider reports (`FuzzProviderReport`); `tools/fuzz-all.sh` caps input minimization at 5s
  (`FUZZ_MINIMIZE_TIME`) so a short run does not end "context deadline exceeded".

### Changed
- **`contract/clearance-api.json` is OpenAPI 3.1** (info.version 1.1.0), still generated from the route table: each
  operation carries `x-clearance-roles`, its query parameters and its answers' schemas; `/v1/stream` is
  `x-clearance-stream`. The pre-OpenAPI document (`api`, `version`, `notes`, `operations`) is gone, and
  `GET /v1/contract` names the core and gateway as `x-clearance-core` and `x-clearance-gateway`. Breaking for a
  reader of the old shape: the Backstage backend reads both.

### Added (G-TF-1)
- G-TF-1, the terraform-plan subject: `POST /v1/clearances` takes `subject: {kind: terraform-plan, planDigest,
  planJsonDigest, workspace: {backend, key, name}, versions: {terraform, providers}, summary: {create, update,
  replace, destroy, destroyedAddresses}, targeted, variableSetDigest, resources}` from a verifier or a GitHub Actions
  workflow (DG-REPO still applies). The Terraform baseline: destroy or replace in a protected workspace is tier 3; a
  change to an IAM, security-group, network-ACL, KMS or database type is tier 3; a tag-only or description-only
  update is tier 1; `-target` or `-replace` is one tier up with a floor of 2; everything else is tier 2. Reasons name
  the resource addresses, and the decision's result names the workspace and what set the tier. The summary must
  match the resources. A placeholder plan digest is refused (`DG-UNBOUND`). No variable value is sent or stored: the
  record carries the redacted plan JSON's digest and the variable set's hash (docs/gate.md).
- `clearance.yaml` `workspaces:` (tighten-only): `protected` (globs on the state key or workspace name),
  `tiers.3.types` and `tiers.2.types`. Anything looser is `DG-POLICY`.
- Every change on record carries `subject` (`manifest-tree`, `definition` or `terraform-plan`, with its digests), and
  every `deploy.*` record carries it as the evidence subject, so clearance-api lists `subject.kind`. A change stored
  earlier reads back as `manifest-tree`. `GET /v1/clearance-policy` adds `terraform`.
- `schemas/change-request.schema.json` (clearance.change-request/v1), the request's schema; a test holds it to the
  parser. The contracts and the Go and Python clients are regenerated (`client.PlanSubject`, `client.ChangeSubject`).
- `CLEARANCE_GATE_UNBOUND_TREE` (chart `gate.unboundTree`): `flag` (default) or `refuse` for a manifest change whose
  `treeDigest` is a placeholder (64 copies of one digit, or sha256 of nothing). Flagged, it is registered with
  reason `tree:unbound`, `subject.flags: ["unbound-tree"]` and a subject bound to the commit only; refused, it is
  `DG-UNBOUND`. Flag is the default for this release for backward compatibility; refuse is planned to become it.

### Changed (G-TF-1)
- The manifest-tree digest is defined (docs/gate.md): sha256 over the sorted lines
  `apiVersion/kind/namespace/name:<sha256 of the object's canonical JSON>`, joined with newlines. `clearance register`
  now computes this, which is what Glidepath's `clearance-gate-` check already computed for the same render (it
  hashed the canonical documents themselves before, so the two differed). Changes registered earlier keep their
  digest.
- `clearance register` refuses an `--after` that is not a directory or holds no manifests (exit 2) instead of
  registering an empty tree; the README's example now renders into directories.

### Added (G-TF-2)
- G-TF-2, hold, release and outcome for a plan
  ([docs/gate.md](docs/gate.md#hold-release-and-outcome-for-a-plan-g-tf-2-built)):
  `POST /v1/clearances/{change_id}/outcome` takes a cleared terraform-plan change's apply result, once, from the
  principal that registered it: `{applied, planDigest, changes, startedAt, finishedAt, error}` (`changes` from
  `terraform apply -json`; strictly decoded, 4 MiB cap). The core records `deploy.outcome` with `matched` (verified:
  the applied plan digest is the cleared one) and, on a mismatch, a `deploy.exception` of kind `digest-mismatch`
  (C-6's shape: `expected`, `observed`, `coverage: out-of-band-detected`), and keeps `outcome {seq, applied,
  matched, plan_digest, at, exception}` on the change. A mismatch moves the change from `cleared` to `exception`
  (C-6's state machine; `ended` names the exception) and revokes its token (`deploy.revoke`) in the same transaction. A second outcome, or one for a change that is not cleared, is
  `DG-STATE` (409); another caller is `DG-FORBIDDEN`; a manifest change is `DG-SUBJECT`. Go client `ChangeOutcome`,
  Python client `record_change_outcome`; contracts and models regenerated; a fuzz target for the route.
- A plan waits on C-10's `GET /v1/clearances/{id}/wait` like any change, and wakes cleared with a token bound to
  its plan digest (tested end to end on the core).
- `GET /v1/clearance-policy` adds `terraform.ttlHours`.

### Changed (G-TF-2)
- A terraform-plan change holds **24 hours** (`DefaultPlanTTLDays = 1`), not the gitops 7 days, then expires with
  `deploy.expire` ("not cleared within 24 hours"); a `clearance.yaml` `ttlDays` still only shortens it. Gitops
  changes keep 7 days.
- A terraform-plan change's id is derived from (repo, workspace backend, key and name, plan digest) instead of
  (repo, pr, head): registering the same plan again returns the same change, and two workspaces planned at one
  commit are two changes (they shared an id before). (G-TF-1 is unreleased, so no stored plan change carries the old id.) A
  strict Go or Python client of an earlier release refuses the new `outcome` field on a change; take this release's.

## [0.30.0] - 2026-11-03

R-3: the Python package is gone. Breaking for anyone who installs `clearance` from this repository with pip (or
`uv`), imports it, or runs its `clearance` console script: there is no Python `clearance` any more. Clearance is the
Go module and its one binary; the gateway half of the old package is Autopilot's. Nothing deployed changes: hangar-dev
has run the Go core and clearance-api, and the Autopilot gateway's own copies of the gateway modules, since the
cutover of 2026-11-03.

### Removed
- `src/clearance`, the Python package (last at v0.29.0), its tests (`tests/*.py`), `pyproject.toml` and `uv.lock`.
  Where each module went:
  - **To Autopilot** (`src/autopilot/engine/`, R-3a to R-3c): the MCP surface (`server.py`), sessions, the run tree,
    budgets and spend (`dispatch.py`, `session.py`, `limits.py`), the tool registry (`tiers.py`; the tier vocabulary
    stays shared), the model proxy (`modelproxy.py`), the backend protocols (`backends.py`), agent definitions and
    their schema (`profile.py`, `schemas/agent-definition.schema.json`, `definitions.py`'s loader), the runtime
    catalog (`runtimes.py`), the human inbox (`inbox.py`), person controls (`control.py`), run results
    (`results.py`), trigger history (`events.py`), artifacts and the gateway's tables (`pg.py`'s runtime half,
    `src/autopilot/engine/pg.py`), and the runtime's reads of `api.py` (`src/autopilot/read_api.py`, served by
    `autopilot-gateway api`).
  - **To the Go core** (this repository): policy, scope and the CEL rules (`policy.py`, `scope.py` to
    `internal/decide`, `internal/scope`), the evidence record and recorder (`audit.py`, `pg.py`'s evidence half to
    `internal/evidence`, `internal/store`), the deployment gate (`gate.py` to `internal/gate`), definition review
    and pins as a gate subject (`review.py`, `definitions.py` to `internal/review`, `internal/definitions`,
    `internal/profile`), provenance (`provenance.py` to `internal/provenance`), the GitHub App (`github_app.py` to
    `internal/githubapp`), who is calling (`auth.py` to `internal/authn`, `internal/directory`), Clearance's reads
    (`api.py` to `clearance api`, `internal/api`) and `clearance register` (`register.py` to
    `cmd/clearance/register.go`).
  - **To a policy bundle** (R-5): packs (`pack.py`, `packs/hangar`) are policy bundles a deployment loads; Hangar's
    ships with Autopilot (`policy/hangar/bundle.json`).
- The Python recorders that imported the package: `tools/golden/export_bundle.py`, `record.py`,
  `golden_recorder.py`, `test_fixture_calls.py`, `tools/api-golden/golden_py.py` and
  `internal/evidence/testdata/python_chain.py`. What they recorded stays as frozen fixtures (the golden corpus, the
  evidence chains, the API answers); they are at v0.29.0 for anyone who needs to re-record against the Python engine.
  `tools/golden/gen_vectors.py` and `internal/canon/testdata/gen_vectors.py` stay (standard library and PyYAML only).
- The `test` workflow (the pytest job) and the release's `clearance` wheel.

### Changed
- `register/action.yml` builds the Go `clearance` binary from the action's own checkout at its ref (`actions/setup-go`
  with the repo's `go.mod`) and runs `clearance register`, instead of pip-installing the Python package. Its inputs and
  outputs are unchanged. `args` reaches the Go command, which refuses `--paths-from-git` (only the Python command had
  it). A workflow pinned to an older tag (for example `@v0.24.1`) keeps installing that tag's Python package.
- The release version is the `VERSION` file (was `pyproject.toml`'s `[project].version`): `tools/pyclient` reads it for
  the Python client's `_version.py`, and the release workflow checks the tag against it.
- The release notes come from `go run ./tools/releasenotes` (was `tools/release_notes.py`), which also checks the tag
  (`-check-tag`); `internal/release`'s test is the changelog check `tests/test_release.py` was.
- The release ships the Python client's wheel and sdist (`clearance_core_client-X.Y.Z`) with `SHA256SUMS`, and checks
  the client was generated at the tag's version.
- The agent-definition schema check (`internal/profile`) compares the embedded copy with Autopilot's
  (`CLEARANCE_AGENT_SCHEMA`; CI checks out jfillman/autopilot), not with the Python package's.

### Added
- `internal/boundary`: the core holds no session store, MCP server or tool dispatch. `go list -deps` of the core names
  no MCP or model-provider SDK; no package is named for a gateway part; no identifier is a session store, dispatcher,
  MCP handler, tool registry, model proxy or inbox; no literal is the `/mcp` endpoint, an MCP method or a model API
  route. R-5's check that the core names no Hangar product (`tests/test_boundary.py`) is ported here, unchanged in
  what it checks.
- CI: a `register-action` job builds and dry-runs the register action.

## [0.29.0] - 2026-11-03

R-5: policy bundles and Hangar's vocabulary out of the core. Breaking for a deployment of the Go
core: `CLEARANCE_PACKS`, `CLEARANCE_FLIGHT_REGISTRIES` and `TOWER_*` are gone (set, the first two stop the start).

### Added
- Policy bundles (`clearance.policy/v1`, [docs/core.md](docs/core.md#policy-bundles)): a deployment's tools, CEL rules,
  CEL context (vars, argument checks, the recorded app) and document field scope (`internal/docscope`), loaded from
  `CLEARANCE_BUNDLES` by the core and clearance-api. A bundle's sources (for example a CI system's `GET /v1/contract`)
  are fetched at start from `CLEARANCE_BUNDLE_SOURCES` (HTTP(S) with a projected token, or a file), with a
  compatible-version check (a version the bundle does not list fails the start). No fallback copy: a source that
  does not answer within `CLEARANCE_BUNDLE_SOURCE_WAIT` (default 10s) leaves its bundle degraded. Its tools and the
  checks that need the source are denied R000 naming the bundle, with no denial charged. `/readyz` names it in
  `degraded`, still 200, and the gate and records keep working. A background loader retries with backoff (2s to
  60s) and loads it whole once the source answers; the load is logged and named in later decisions
  (`policy.bundles[].status`).
- Every decision names its policy: `context.policy.bundles` (each bundle's name, version, digest and the sources it
  read), and each decision record carries `policy: {ref, version, engine}` (the evidence schema's Decision group).
- The deployment's vocabulary as configuration (`internal/vocab`): `CLEARANCE_ON_BEHALF_OF_HEADER`,
  `CLEARANCE_TRAILER_PREFIX`, `CLEARANCE_RUN_IDENTITY_NAMESPACE`, `CLEARANCE_BASELINE_DENY_PATHS`,
  `CLEARANCE_BASELINE_DENY_FIELDS`, `CLEARANCE_GATE_OUTSIDE_GROUPS`, `CLEARANCE_GATE_OWNER_FALLBACK`,
  `CLEARANCE_V0_PROVIDER`, and the environment naming `CLEARANCE_ENV_*`; chart values `policy.*` and `vocabulary.*`.
- The Go client's `Options.OnBehalfOfHeader` and the Python client's `on_behalf_of_header`.
- `tests/test_boundary.py`: a data-level check that the Go core's source names no Hangar product.

### Changed
- The Hangar pack (`internal/decide/packs/hangar`, its vendored Glidepath scope) is gone from the Go core. Its policy
  is a bundle (Autopilot's `policy/hangar/bundle.json`); the corpus replays identically with it
  (`testdata/bundles/hangar` is the test fixture).
- Defaults are product-neutral: on-behalf-of header `X-Clearance-On-Behalf-Of` (was `X-Hangar-On-Behalf-Of`), trailer
  prefix `Clearance-` (was `Hangar-`), run namespace `agent-runs` (was `autopilot-runs`), baseline deny paths
  `CODEOWNERS`, `**/CODEOWNERS`, `.github/**` (the Tekton, AppProject and release-file globs and the deny fields are
  Hangar's to set), no outside group or owner fallback (was `group:default/admins`), no `AGENT_LOGINS` (was
  `hangar-autopilot-agents[bot]`), v0 rows projected as `unrecorded` (was `autopilot-gateway`), and the environment
  naming knows only `dev`, `development`, `sandbox`, `scratch` (the `pr-`/`agent-` prefixes, `-lower` projects and
  `gitops-` repos are Hangar's to set).
- `CLEARANCE_FLIGHT_REGISTRIES` is `CLEARANCE_TRUSTED_REGISTRIES` (chart `gate.trustedRegistries`, gate policy
  `trustedRegistries`, rule `image:not-trusted-registry`); `TOWER_*` are `CLEARANCE_FOREIGN_*` (chart
  `foreignCluster.*`).

## [0.28.0] - 2026-11-03

What the Autopilot gateway needs of the core before the hangar-dev cutover (R-3e).

### Added
- `POST /v1/records` takes the kinds the gateway held in its outbox: `run.finish`, `session.end`, `trigger.release`,
  and `tool.call` with `coverage: coverage-unavailable`, the outage policy's replay of a T0 read the gateway ran
  while the core was unreachable (`tool` names a T0 tool the core knows; no rule, subject, effect or outcome; all
  claimed). Required fields are what the Python gateway recorded for each at v0.26.1
  ([docs/provider-protocol.md](docs/provider-protocol.md#record-kinds)).
- `PUT /v1/definitions` (operation `publishDefinitions`): the provider registered with `"definitions": true` in
  `CLEARANCE_PROVIDERS` (at most one) publishes its cluster-pinned agent definitions, its Agent XR loader's pins and
  rejections. The core decides each pin again with its own schema (`definitions.FromPin`, `internal/profile`),
  replaces the stored set and records each change once through `definitions.Service.Apply` (`definition.load`,
  `definition.unload`, `definition.reject`, sealed by the core with `caller`; the pin's fields claimed). Provenance
  reads the published set at once and a restarted core reads it back. Go client `PublishDefinitions`, Python client
  `publish_definitions`.
- A person's run on `session.open`: `action.properties.run` and `via` (the delegate). The record is Gateway.run_agent's
  at v0.26.1: `args_sha256({"via": ...})` and `opened to run[ via <delegate>]`.
- An outcome may carry `refusal: {rule, message}`, a handler's refusal after the core allowed the call, recorded as
  `refusal` (claimed) beside the decision's own `decision` and `rule`. Evidence schema `x-clearance-revision` 2.
- `CLEARANCE_MAX_CLOCK_SKEW` (a Go duration, default `5m`, at most `24h`; chart value `core.maxClockSkew`) and
  `clearance core --max-clock-skew`. `0` turns the check off and is accepted only with `--memory`.
- `clearance core --memory --insecure-dev-auth` serves the in-memory chain at `GET /v1/dev/records` (dev only, not
  in the contract), so autopilot's tests run against the unmodified binary instead of a `go build -overlay` test
  core.

### Changed
- `definition.load`, `definition.unload` and `definition.reject` are the core's records only: `POST /v1/records`
  refuses them (it never accepted them).

## [0.27.1] - 2026-11-03

### Added
- Chart values `core.hostAliases` and `api.hostAliases` (a portal hostname with no DNS, as Hangar's lab reaches Tower).

### Fixed
- `GET /v1/clearances/counts` refuses an unknown `state` or a non-ISO `since` with 400, as `GET /v1/clearances` does (#45).

## [0.27.0] - 2026-11-03

### Added
- `CHANGELOG.md` (this file) and a release workflow: a `v*` tag on `main` builds the wheel and publishes a GitHub
  Release with this file's section for the version as its notes, and fails when the section is missing.
- Clearance's own image and Helm chart (R-2): `Dockerfile` (static `CGO_ENABLED=0 -trimpath` build onto
  `gcr.io/distroless/static-debian12:nonroot` pinned by digest, uid 65532) and `charts/clearance` (the core as one
  `Recreate` replica, clearance-api with 2 replicas and a PodDisruptionBudget, Services, default-deny NetworkPolicy,
  optional CloudNativePG cluster with a read-only role, ExternalSecrets and HTTPRoutes, `helm test` chain verify,
  a value for every core variable). The release workflow now pushes `ghcr.io/jfillman/clearance:vX.Y.Z` (amd64 and
  arm64, SPDX SBOM, keyless signature) and `oci://ghcr.io/jfillman/charts/clearance`, and reruns the install test on
  them. Chart CI (`.github/workflows/chart.yaml`): lint, render tests (`tools/charttest`), kubeconform, and an install
  test on kind (`tools/chart-install-test`, `tools/installtest`). See [docs/install.md](docs/install.md).
- `clearance api` (R-2b): Clearance's read API in Go (`internal/api`), on the read-only Postgres store: evidence
  (filters, `seq` cursor, chain verify, counts), receipts and provenance verdicts, the gate's changes and policy, the
  policy as data and the dry-run explainer (`decide.(*Engine).Trace`), and the new `GET /v1/definitions`. Same paths,
  parameters, answers and codes as api.py for every route kept, identical on the 612-record hangar-dev chain; the
  runtime's reads move to the gateway (R-3). Counts exclude the core's outcome records by default (`outcomes`).
  `contract/clearance-api.json` is now generated from the Go handlers, and `tools/gen_api_contract.py` is gone
  ([docs/clearance-api.md](docs/clearance-api.md)).
- `CLEARANCE_FLIGHT_REGISTRIES` (chart value `gate.flightRegistries`): the image prefixes a tier-1 image bump may come
  from; unset, the default, is any registry. Hangar sets `ghcr.io/riley-roooo/` from the R-4 cutover.
- `tools/release_notes.py`: print one version's section (the workflow's notes; exits 1 when there is none).
- The Go core (R-1): one `clearance` binary (`core [--memory]`, `chain verify`, `register`, `conformance`, `version`); the
  decision engine on cel-go with a golden corpus replayed from the Python engine; the Postgres store extending the
  same chain byte for byte; the deployment gate, provenance and GitHub App ported; `POST /access/v1/evaluation`,
  `POST /v1/decisions/{id}/outcome`, `POST /v1/records` for registered providers (`CLEARANCE_PROVIDERS`);
  `contract/clearance-core.json`; Go (`client/`) and Python (`clients/python`) clients; the provider protocol and
  `clearance conformance` ([docs/core.md](docs/core.md)). Built, not deployed.
- Evidence record v1 (R-6): `schemas/evidence.schema.json`, `clearance.evidence/v1`, with `provider` and `subject`;
  v0-draft rows are projected on read by clearance-api ([docs/evidence.md](docs/evidence.md)).

### Changed
- `clearance.__version__` comes from the installed package's metadata (pyproject's version), not a hard-coded
  `0.1.0.dev0`.
- The durable evidence log (`pg.PgAuditLog`) verifies the chain at start through a server-side cursor, 1000 rows a
  round trip, instead of loading every record into memory.
- A `Gateway` given an inbox refuses `human.request` or `human.request.get` handlers too (for example
  `core_handlers(human=...)`): the inbox used to replace them silently. Pass one or the other.

### Fixed
- Docs status: `docs/index.md`, `catalog-info.yaml`, and the status lines of `docs/gate.md` and
  `docs/provenance-app.md` say what is built at v0.26.1 (the gate's core, the GitHub App phases 1, 2a and 2b),
  not "designed" and "not built".

## [0.26.1] - 2026-11-02

### Changed
- `catalog.read`: the tool description says which query form filters (#41).

## [0.26.0] - 2026-11-01

### Added
- Model proxy: streaming Messages. Server-sent events are relayed as they arrive and their usage is charged when
  the stream ends, however it ends; Claude Code and the Agent SDK always stream (#40).

### Changed
- The client's `anthropic-beta` header is forwarded, less OAuth's betas (#40).

## [0.25.0] - 2026-11-01

### Added
- Run results: an in-cluster run hands back its answer with `run_finish`, kept 30 days (`results.py`); sessions keep
  their `input` and `outcome`, and clearance-api serves `GET /v1/sessions/{id}/result` (#39).

## [0.24.2] - 2026-11-01

### Fixed
- GitHub Actions OIDC: match the immutable-ID subject by repository name (#38).

## [0.24.1] - 2026-11-01

### Changed
- `clearance register` sends its own User-Agent and says when a refusal did not come from Clearance (#37).

## [0.24.0] - 2026-11-01

### Added
- Hangar pack: glidepath live, release-run, evidence, tests, events and previews tools (#36).

## [0.23.0] - 2026-11-01

### Added
- `clearance register`: a workflow registers its deployment with the gate, authenticated by its GitHub Actions OIDC
  token, for its own repository only (provenance App phase 2b, #34).
- Agent definitions carry a one-line `description`, and `runs_in` follows from the runtime (`cluster` or `client`);
  a person's Run (#35).

### Changed
- `run_agent`: the person's input is the runtime's prompt, with the definition's instructions (#35).

### Fixed
- CI: the wheel check names the vendored `glidepath-scope.json` (renamed in v0.20.3).

## [0.22.0] - 2026-11-01

### Added
- The deployment protection rule: the GitHub App answers GitHub Actions deployments from the deployment gate's
  change: approved, rejected, or waiting on people (provenance App phase 2a, #33).
- The Clearance logo, for the GitHub App (#32).

### Changed
- Hangar's App is named "Hangar Clearance": "Clearance" is taken on GitHub (#32).

## [0.21.0] - 2026-11-01

### Added
- The Clearance GitHub App, phase 1: signature-checked PR webhooks, a one-repo read-only installation token, and
  Clearance's own `Clearance / agent-identity` and `Clearance / agent-scope` check runs (#31).
- `docs/provenance-app.md`: decisions 1 and 2 (#30).

## [0.20.3] - 2026-10-31

### Changed
- Vendor only the scope section of Glidepath's contract, as `packs/hangar/vendor/glidepath-scope.json` (#28).
- `docs/provenance-app.md`: the provenance App design pass (#29).

## [0.20.2] - 2026-10-31

### Changed
- Re-vendor Glidepath's contract 0.9.0 after glidepath#213 (#27).

## [0.20.1] - 2026-10-31

### Changed
- Re-vendor Glidepath's contract after glidepath#208 (glidepath-api 0.8.0) (#26).

## [0.20.0] - 2026-10-31

### Added
- Definition review: validate a definition, tier its change and gate its release through the deployment gate
  (`review.py`) (#25).
- The runtime catalog: the deployment's agent images, allowed for `runtime.image` and listed at `GET /v1/runtimes`
  (#25).

## [0.19.0] - 2026-10-31

### Added
- The deployment gate's core: a change to a protected environment classified 0 to 3 from its rendered diff, cleared
  by policy or by people, recorded in the deployment boundary (`gate.py`) (#24).
- TechDocs: `mkdocs.yml` over `docs/`, a home page, and the catalog Component (#22).
- `docs/gate.md`: decisions 1 to 5 recorded (#22, #23).

### Changed
- Re-vendor Glidepath's contract after glidepath#207 (the clearance-gate guardrail).

## [0.18.0] - 2026-10-31

### Added
- Definitions pinned by `Agent` XRs: the live set, `from_pin`, evidence per change, and `source` and `rejected` in
  the API (`definitions.py`) (#20, #21).
- `docs/gate.md`: the deployment gate design pass (#18).

### Changed
- Re-vendor Glidepath's contract after glidepath#202 (cicd validations endpoint).

## [0.17.0] - 2026-10-31

### Added
- Person controls: freeze and end a session, hold and release an agent's triggers, through the delegate model
  (`control.py`) (#17).

## [0.16.0] - 2026-10-31

### Added
- `glidepath.cicd.validate` and `glidepath.cicd.propose`: a cicd.yaml change as a PR tool (#19).

## [0.15.0] - 2026-10-31

### Added
- Event history: what the trigger bridge received and did, served as `GET /v1/events` (`events.py`) (#16).

## [0.14.0] - 2026-10-31

### Added
- clearance-api: the policy as data, a dry-run explainer (`Policy.trace`) and evidence counts (#15).

## [0.13.0] - 2026-10-30

### Added
- clearance-api phase 1: the read API as a separate read-only process, `app` on every record that names one, and
  its contract `contract/clearance-api.json` (#13, #14).

## [0.12.0] - 2026-10-30

### Added
- Human inbox: a non-blocking `human.request`, `human.request.get` and the people API (#12).
- `ForeignWorkloadAuthenticator`: another cluster's service accounts verified by its public issuer (Tower as a
  delegate).

## [0.11.0] - 2026-10-30

### Added
- `PgArtifacts`: `artifact.put` and `artifact.get` on Postgres, per task, bounded and expiring (#11).

### Changed
- Re-vendor Glidepath's contract (the agent-gates release guardrail, glidepath#198).

## [0.10.0] - 2026-10-30

### Added
- OIDC sign-in only for the allowed people (#9).

### Changed
- Re-vendor Glidepath's contract (glidepath-api release records and events) (#10).

## [0.9.0] - 2026-10-30

### Added
- PR provenance: receipts on `repo.pr.open` and `POST /v1/provenance` for the agent gates (#8).

### Changed
- Re-vendor Glidepath's contract (glidepath 977ed7c, P6b).

## [0.8.0] - 2026-10-29

### Changed
- Token efficiency: cached tokens weighted in the model budget; `repo.file.get` lists the repository root (#7).

## [0.7.0] - 2026-10-29

### Changed
- `tools_list(session)`: only the tools the caller's own session may run (#6).

## [0.6.0] - 2026-10-29

### Added
- `repo.file.get`: a T0 read of a file or directory in an allowed repository (#5).

## [0.5.0] - 2026-10-29

### Added
- Runs act as their session; the model proxy forwarder (#4).
- Agent definitions: `runtime.instructions`, passed in a run's input; Glidepath event triggers.

### Changed
- Re-vendor Glidepath's contract 0.4.0 (#4).

## [0.4.0] - 2026-10-29

### Added
- `Gateway.expire`: delete expired sessions' runs, with a record each (Hangar D20) (#3).

## [0.3.0] - 2026-10-29

### Added
- The durable store and evidence sink on Postgres (`pg.py`, AP-A2) (#2).

## [0.2.0] - 2026-10-29

### Added
- HTTP transport and interim authentication (AP-A2) (#1).

## [0.1.0] - 2026-10-29

### Added
- Clearance as its own repository (Hangar decision D16), with its history from the `clearance` package in
  jfillman/autopilot: the Hangar-free core, packs and the boundary test (AP-A2); tiers and tripwires, path and field
  scope, narrow-only limits, CEL policy, sessions, the hash-chained audit log and the gateway; the Hangar pack's
  `glidepath.*` and `airframe.*` tools over glidepath-api and a GET-only Kubernetes adapter.

[Unreleased]: https://github.com/jfillman/clearance/compare/v0.69.0...HEAD
[0.69.0]: https://github.com/jfillman/clearance/compare/v0.68.2...v0.69.0
[0.68.2]: https://github.com/jfillman/clearance/compare/v0.68.1...v0.68.2
[0.68.1]: https://github.com/jfillman/clearance/compare/v0.68.0...v0.68.1
[0.68.0]: https://github.com/jfillman/clearance/compare/v0.67.0...v0.68.0
[0.67.0]: https://github.com/jfillman/clearance/compare/v0.66.0...v0.67.0
[0.66.0]: https://github.com/jfillman/clearance/compare/v0.65.0...v0.66.0
[0.65.0]: https://github.com/jfillman/clearance/compare/v0.64.0...v0.65.0
[0.64.0]: https://github.com/jfillman/clearance/compare/v0.63.0...v0.64.0
[0.63.0]: https://github.com/jfillman/clearance/compare/v0.62.0...v0.63.0
[0.62.0]: https://github.com/jfillman/clearance/compare/v0.61.0...v0.62.0
[0.61.0]: https://github.com/jfillman/clearance/compare/v0.60.0...v0.61.0
[0.60.0]: https://github.com/jfillman/clearance/compare/v0.59.0...v0.60.0
[0.59.0]: https://github.com/jfillman/clearance/compare/v0.58.0...v0.59.0
[0.58.0]: https://github.com/jfillman/clearance/compare/v0.57.3...v0.58.0
[0.57.3]: https://github.com/jfillman/clearance/compare/v0.57.2...v0.57.3
[0.57.2]: https://github.com/jfillman/clearance/compare/v0.57.1...v0.57.2
[0.57.1]: https://github.com/jfillman/clearance/compare/v0.57.0...v0.57.1
[0.57.0]: https://github.com/jfillman/clearance/compare/v0.56.0...v0.57.0
[0.56.0]: https://github.com/jfillman/clearance/compare/v0.55.0...v0.56.0
[0.55.0]: https://github.com/jfillman/clearance/compare/v0.54.0...v0.55.0
[0.54.0]: https://github.com/jfillman/clearance/compare/v0.53.0...v0.54.0
[0.53.0]: https://github.com/jfillman/clearance/compare/v0.52.2...v0.53.0
[0.52.2]: https://github.com/jfillman/clearance/compare/v0.52.1...v0.52.2
[0.52.1]: https://github.com/jfillman/clearance/compare/v0.52.0...v0.52.1
[0.52.0]: https://github.com/jfillman/clearance/compare/v0.51.0...v0.52.0
[0.51.0]: https://github.com/jfillman/clearance/compare/v0.50.0...v0.51.0
[0.50.0]: https://github.com/jfillman/clearance/compare/v0.49.0...v0.50.0
[0.49.0]: https://github.com/jfillman/clearance/compare/v0.48.0...v0.49.0
[0.48.0]: https://github.com/jfillman/clearance/compare/v0.47.1...v0.48.0
[0.47.1]: https://github.com/jfillman/clearance/compare/v0.47.0...v0.47.1
[0.47.0]: https://github.com/jfillman/clearance/compare/v0.46.0...v0.47.0
[0.46.0]: https://github.com/jfillman/clearance/compare/v0.45.0...v0.46.0
[0.45.0]: https://github.com/jfillman/clearance/compare/v0.44.1...v0.45.0
[0.44.1]: https://github.com/jfillman/clearance/compare/v0.44.0...v0.44.1
[0.44.0]: https://github.com/jfillman/clearance/compare/v0.43.0...v0.44.0
[0.43.0]: https://github.com/jfillman/clearance/compare/v0.42.1...v0.43.0
[0.42.1]: https://github.com/jfillman/clearance/compare/v0.42.0...v0.42.1
[0.42.0]: https://github.com/jfillman/clearance/compare/v0.41.4...v0.42.0
[0.41.4]: https://github.com/jfillman/clearance/compare/v0.41.3...v0.41.4
[0.41.3]: https://github.com/jfillman/clearance/compare/v0.41.2...v0.41.3
[0.41.2]: https://github.com/jfillman/clearance/compare/v0.41.1...v0.41.2
[0.41.1]: https://github.com/jfillman/clearance/compare/v0.41.0...v0.41.1
[0.41.0]: https://github.com/jfillman/clearance/compare/v0.40.3...v0.41.0
[0.40.3]: https://github.com/jfillman/clearance/compare/v0.40.2...v0.40.3
[0.40.2]: https://github.com/jfillman/clearance/compare/v0.40.1...v0.40.2
[0.40.1]: https://github.com/jfillman/clearance/compare/v0.40.0...v0.40.1
[0.40.0]: https://github.com/jfillman/clearance/compare/v0.39.3...v0.40.0
[0.39.3]: https://github.com/jfillman/clearance/compare/v0.39.2...v0.39.3
[0.39.2]: https://github.com/jfillman/clearance/compare/v0.39.1...v0.39.2
[0.39.1]: https://github.com/jfillman/clearance/compare/v0.39.0...v0.39.1
[0.39.0]: https://github.com/jfillman/clearance/compare/v0.38.0...v0.39.0
[0.38.0]: https://github.com/jfillman/clearance/compare/v0.37.0...v0.38.0
[0.37.0]: https://github.com/jfillman/clearance/compare/v0.36.1...v0.37.0
[0.36.1]: https://github.com/jfillman/clearance/compare/v0.36.0...v0.36.1
[0.36.0]: https://github.com/jfillman/clearance/compare/v0.35.0...v0.36.0
[0.35.0]: https://github.com/jfillman/clearance/compare/v0.34.2...v0.35.0
[0.34.2]: https://github.com/jfillman/clearance/compare/v0.34.1...v0.34.2
[0.34.1]: https://github.com/jfillman/clearance/compare/v0.34.0...v0.34.1
[0.34.0]: https://github.com/jfillman/clearance/compare/v0.33.0...v0.34.0
[0.33.0]: https://github.com/jfillman/clearance/compare/v0.32.0...v0.33.0
[0.32.0]: https://github.com/jfillman/clearance/compare/v0.31.1...v0.32.0
[0.31.1]: https://github.com/jfillman/clearance/compare/v0.31.0...v0.31.1
[0.31.0]: https://github.com/jfillman/clearance/compare/v0.30.0...v0.31.0
[0.30.0]: https://github.com/jfillman/clearance/compare/v0.29.0...v0.30.0
[0.29.0]: https://github.com/jfillman/clearance/compare/v0.28.0...v0.29.0
[0.28.0]: https://github.com/jfillman/clearance/compare/v0.27.1...v0.28.0
[0.27.1]: https://github.com/jfillman/clearance/compare/v0.27.0...v0.27.1
[0.27.0]: https://github.com/jfillman/clearance/compare/v0.26.1...v0.27.0
[0.26.1]: https://github.com/jfillman/clearance/compare/v0.26.0...v0.26.1
[0.26.0]: https://github.com/jfillman/clearance/compare/v0.25.0...v0.26.0
[0.25.0]: https://github.com/jfillman/clearance/compare/v0.24.2...v0.25.0
[0.24.2]: https://github.com/jfillman/clearance/compare/v0.24.1...v0.24.2
[0.24.1]: https://github.com/jfillman/clearance/compare/v0.24.0...v0.24.1
[0.24.0]: https://github.com/jfillman/clearance/compare/v0.23.0...v0.24.0
[0.23.0]: https://github.com/jfillman/clearance/compare/v0.22.0...v0.23.0
[0.22.0]: https://github.com/jfillman/clearance/compare/v0.21.0...v0.22.0
[0.21.0]: https://github.com/jfillman/clearance/compare/v0.20.3...v0.21.0
[0.20.3]: https://github.com/jfillman/clearance/compare/v0.20.2...v0.20.3
[0.20.2]: https://github.com/jfillman/clearance/compare/v0.20.1...v0.20.2
[0.20.1]: https://github.com/jfillman/clearance/compare/v0.20.0...v0.20.1
[0.20.0]: https://github.com/jfillman/clearance/compare/v0.19.0...v0.20.0
[0.19.0]: https://github.com/jfillman/clearance/compare/v0.18.0...v0.19.0
[0.18.0]: https://github.com/jfillman/clearance/compare/v0.17.0...v0.18.0
[0.17.0]: https://github.com/jfillman/clearance/compare/v0.16.0...v0.17.0
[0.16.0]: https://github.com/jfillman/clearance/compare/v0.15.0...v0.16.0
[0.15.0]: https://github.com/jfillman/clearance/compare/v0.14.0...v0.15.0
[0.14.0]: https://github.com/jfillman/clearance/compare/v0.13.0...v0.14.0
[0.13.0]: https://github.com/jfillman/clearance/compare/v0.12.0...v0.13.0
[0.12.0]: https://github.com/jfillman/clearance/compare/v0.11.0...v0.12.0
[0.11.0]: https://github.com/jfillman/clearance/compare/v0.10.0...v0.11.0
[0.10.0]: https://github.com/jfillman/clearance/compare/v0.9.0...v0.10.0
[0.9.0]: https://github.com/jfillman/clearance/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/jfillman/clearance/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/jfillman/clearance/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/jfillman/clearance/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/jfillman/clearance/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/jfillman/clearance/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/jfillman/clearance/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/jfillman/clearance/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/jfillman/clearance/releases/tag/v0.1.0
