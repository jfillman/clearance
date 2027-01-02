---
summary: "Release records and their join to the Clearance record, the signed grant feed, the Go port, the policy in the record and the operational class."
brief: >-
  Clearance's signed record is the authority for what was cleared and what was released. The page covers the
  release-record join that a test walks end to end, the card changes the design pass recommended and how to
  reproduce its spikes on a test cluster. It then describes the signed grant feed the Argo CD agent reads every 30
  seconds, the gate's port to Go, the two policies stored in the record behind a decision, and the operational
  class that lets a tenant tighten a tier. Several live checks are listed as pending.
audience: [author, operate, audit]
depth: 3
component: gate
---

# The deployment gate: release records, the grant feed and the policy in the record

## Release records and the Clearance record (decided 2026-11-03)

The decision: **Clearance's signed record is the authority for what was cleared and what
deployed; a release pipeline's release record cross-references it by `releaseId` and the change id.** The release record is
a pointer, never evidence; when the two disagree, the signed record wins and the disagreement is a finding.

What each carries today:

| Record | Where, who writes | Carries |
| --- | --- | --- |
| `release.yaml` `releaseTracking` | the gitops repo, inside the rendered tree; the release pipeline's PR step | `releaseId` (`<chainId>:<cluster>/<env>`), `cluster`, `appNamespace`; the deployment chart renders `releaseId` onto the Rollout as `example.com/release-id` |
| the release-tracking record (`release-tracking-<chainId>`), served by the pipeline API's `GET /v1/apps/{app}/releases/{chainId}` | the pipeline's own store; its PR, merge, relay and ITSM steps | PR, image, state machine, facts, drift, the change request |
| the release log, `releases/<app>@<tag>.yaml` | the gitops repo, outside the tree; the portal, once final | guardrails (every check's result), change request, test evidence, promotion attestation (Rekor `logIndex`), release mode and sign-off, outcome |
| Clearance's change and `deploy.*` records | the core's chain | the change (repo, PR, head, tree digest, objects, tier and why, approvals), outcome, and the signed attestation |

The overlap is the decision about the change (the sign-off block, the guardrail list) and the outcome; the
release log already holds a promotion attestation by Rekor index, which is the pattern to follow.

**The fields.**

| Record | New fields | Written by, when |
| --- | --- | --- |
| Clearance change row and its `deploy.request` | `release: {id}`, the `releaseId` | the registering provider. The CMP reads it from the rendered object's annotation named by `CLEARANCE_RELEASE_ANNOTATION` (for example `example.com/release-id`; unset, none is read), else the values file's `releaseTracking.releaseId` whenever no configured annotation supplies a release id (with a Rollout or without; two objects with conflicting annotation values give no release, and the fallback is not used then). An annotation id is inside the tree and bound by the tree digest; the values-file fallback is not, only claimed. The clearance-gate check sends the same value from `release.yaml` |
| `deploy.outcome` | `release: {id}` beside `change: {id, tree}` (Built) | the agent, from the objects' `clearance.hangar.io/release` stamp (else the annotation `CLEARANCE_RELEASE_ANNOTATION` / `applicationAnnotations.releaseId` names, if set) and the object's `clearance.hangar.io/grant` |
| the attestation predicate | `release: {id}` | the core's signer, copied from the change |
| the release-tracking record | `clearanceId`, `clearanceTree`, `clearanceRequestSeq`, `clearanceRequestHash` | the pipeline's `clearance-gate` step, right after `POST /v1/clearances` answers (the answer gains the `deploy.request` record's `seq` and `hash`) |
| the pipeline API's `GET /v1/apps/{app}/releases/{chainId}` | `clearance: {id, tree, request: {seq, hash}}` | the pipeline's API, from the release-tracking record |
| the release log `releases/<app>@<tag>.yaml` | `clearance: {id, tree, state, request: {seq, hash}, outcome: {seq, hash}, attestation: {digest, rekorLogIndex}}` | the portal, when it writes the final outcome, read from clearance-api `GET /v1/clearances/{id}`; `request` is the answer's `request: {seq, hash}` (the change's first `deploy.request`) |
| `release.yaml` `releaseTracking` | **nothing new** | it is inside the rendered tree: a change id written there would change the tree it names, so it carries only `releaseId`, as today |

**Following the link.**

- *From Clearance to the release.* A `deploy.request` or `deploy.outcome` names `release.id`. The verifier splits it
  into the chain id and `<cluster>/<env>`, reads the release (the pipeline API's `GET /v1/apps/{app}/releases/{chainId}`,
  or the release log file after the sweep), and checks that its `clearance.id` is this change and its `clearance.tree`
  is this tree digest.
- *From the release to Clearance.* The release log's `clearance.request.seq` and `hash` name a record: the verifier
  reads it (`GET /v1/evidence/{seq}` on clearance-api, or the packet offline), checks the hash, checks that the chain
  verifies through it, and checks that the record's `release.id` and tree are this release's. The attestation is
  checked with `cosign verify-attestation` against the tree digest and the Rekor index the log names.
- A pointer that does not round-trip is a finding (`deploy.exception`-style, raised by `clearance verify` and shown by
  the portal), never a reason to trust the release record over the chain.

**What changes where.**

- **The plugin (CMP):** read `releaseId` from the rendered tree and send `release.id` with the registration.
- **The agent:** put `release.id` and `change.id` on every `deploy.outcome`.
- **The core:** store `release_id` on the change; `GET /v1/clearances?release=<releaseId>`; return the
  `deploy.request` record's `seq` and `hash` in the registration answer and in `GET /v1/clearances/{id}`; the signer
  copies `release.id` into the predicate.
- **The release pipeline's PR step:** nothing new in `release.yaml`, deliberately. It keeps writing
  `releaseTracking.releaseId` into the tree (that is how the CMP learns the release), and the release-tracking
  record it creates gains the four `clearance*` keys, empty until the gate step fills them.
- **The pipeline's `clearance-gate` step and its API:** the step sends `release.id` and writes the four keys; the API
  returns them (the release join already names `clearanceId` and `treeDigest`).
- **The portal:** writes the `clearance:` block into the release log with the final outcome.
- Clearance stays installable without a release pipeline: `release` is an optional, opaque identifier on the change, and the
  annotation it is read from is deployment vocabulary (for example `example.com/release-id`), not product code.

## The release-record join (Built) {#the-release-record-join-g-argo-6-built}

What is built of the design above, and the chain a test walks end to end (`internal/server/release_join_test.go`):
pull request, change, grant, outcome, attestation, release record, joined by ids and nothing else.

| Link | Carries | Where |
| --- | --- | --- |
| the PR's change | `id`, `tree_digest`, `pr`, `head` | `POST /v1/clearances`; the pipeline's `clearance-gate` step |
| the release record | `clearanceId`, `clearanceTree` | the release pipeline's release-tracking record, written by its `clearance-gate` step; its API returns `clearance: {id, tree}`; the release log has `clearance_id`, `clearance_tree` |
| the grant | the change id, in the cleared token and on every object as `clearance.hangar.io/grant` | the CMP, the agent |
| the outcome | `release: {id}` and `change: {id, tree}` | the agent's `deploy.outcome` on `POST /v1/records` |
| the change's view | `outcome: {seq, hash, applied, matched, digest, release, provider, at}` | `GET /v1/clearances/{id}` on the core and clearance-api |
| the attestation | `predicate.release.id`, `predicate.outcome.seq`; the row's Rekor log index | `GET /v1/clearances/{id}` (`attestation`), `GET /v1/clearances/{id}/attestation` |

- **One path for the release id.** A `deploy.outcome` names its release in the record's own `release {id}`
  (`ProviderEvent.release`; a non-empty string, `id` only, a `deploy.outcome` field). A provider that still sends
  `change.release.id` (the Argo CD agent before this change) is accepted: the core copies the id to `release` and
  keeps `change` as sent. The signer reads `release.id`, else `change.release.id`, so older outcome records still
  attest with their release. The agent now sends `release {id}` and no `change.release`.
- **The outcome on the change.** The core sets the change's `outcome` in the same transaction that appends the
  provider's `deploy.outcome` (`gate.Service.RecordOutcome`); the latest outcome stands, since an Application can sync
  more than once. Only a cleared change takes it, and only an outcome for the change's own destination (cluster, environment) and app: a registered provider naming another app's change, or an unknown change, is recorded with `unattached` saying so. Only a cleared change takes it: for a holding, denied, expired or otherwise not-cleared change the
  outcome is still recorded, with `unattached` saying why, and neither the change's `outcome` nor an attestation follows. `seq` and `hash` are the record's, so a reader finds it on the chain (`GET /v1/evidence/{seq}`) and
  checks the hash. `matched` is whether the applied digest is the cleared tree; a record with no digest is
  `matched: false`, with `digest` empty. Everything in it is the provider's claim; the core did not observe the target.
  A terraform-plan change keeps its own outcome route.
- **Which app and environment.** Changes are registered under the release pipeline's app and environment names (`my-app`, `prod`). A tenant-onboarded Application is named `<app>-<env>` and carries the labels the agent is configured to read (`applicationLabels.app` / `CLEARANCE_APP_LABEL`, `applicationLabels.env` / `CLEARANCE_ENV_LABEL`; set them to the labels your pipeline uses, for example `example.com/app` and `example.com/env`), so the agent reports its outcomes (and refused-sync exceptions) under those labels. With a setting empty it falls back to the Application's name (app) or the namespace's environment (env); the outcome attaches only when they equal the change's.
- **The stamp.** A deployment chart can render its release id onto the Rollout as an annotation (for example `example.com/release-id`; set `applicationAnnotations.releaseId` / `CLEARANCE_RELEASE_ANNOTATION` to that name to read it; empty reads none), so that id is inside the tree and
  bound by the tree digest. An app with no Rollout has none, so the CMP now copies the release id to every object as
  `clearance.hangar.io/release`: the one the objects' configured release annotation agrees on, else `releaseTracking.releaseId`
  of the value files (not rendered output, so the digest does not bind that fallback: it is claimed). Two objects naming different releases get no stamp. It is a gate annotation: never hashed, removed
  before the agent recomputes an object's digest, and a tenant-written one is replaced or removed, never trusted. The
  agent reads the stamp first, then the configured release annotation (a stamp on an object wins over it, so settings that disagree only affect objects without a stamp; configure the agent and the sidecar alike); objects that disagree report no release and
  `mixed_stamps`.

Not built: registering the release id on the change (`GET /v1/clearances?release=<releaseId>`), and the
`deploy.request` record's `seq` and `hash` in the registration answer, with the pipeline's `clearanceRequestSeq` and
`clearanceRequestHash` keys. The join above runs from the release record to the change by id, and from the outcome and
attestation back to the release by `release.id`.

**The live check on a workload cluster** (Unverified until run). For one real release of a protected app, with `<chainId>`
from its release PR and `<app>` its name:

1. `GET <release-api>/v1/apps/<app>/releases/<chainId>`: `clearance.id` is `ch-...`, `clearance.tree` is the PR's tree
   digest.
2. `GET <clearance-api>/v1/clearances/<clearance.id>`: `state` is `cleared`; `outcome.release` is
   `<chainId>:<cluster>/<env>`, `outcome.applied` and `outcome.matched` are true, `outcome.digest` equals the tree
   digest from step 1; `attestation.outcome_seq` equals `outcome.seq` and `attestation.rekor_log_index` is set.
3. `GET <clearance-api>/v1/evidence/<outcome.seq>`: the record's `hash` equals `outcome.hash` and its `release.id`
   equals step 2's.
4. `GET <clearance-api>/v1/clearances/<id>/attestation | clearance attest verify --subject sha256:<tree digest>`:
   passes, and the statement's `predicate.release.id` is the same release id.
5. The live Rollout (`kubectl -n <ns> get rollout -o jsonpath='{.metadata.annotations}'`) carries
   `clearance.hangar.io/release` (needs the CMP of this change) and `clearance.hangar.io/grant` equal to the change id.
   (Illustrative: the annotation keys shown are the legacy default names until a product domain is set, see product-domain.md.)

## Card changes this pass recommends

| Part | Change |
| --- | --- |
| The admission policy | objects as a map keyed `<group>/<kind>/<name>` (a list may stay for display); exactly one active grant per namespace; `status.valid` set by the agent; the Warn toggle also flips `parameterNotFoundAction`; typed `auditAnnotations` |
| The agent | the grant sync keeps a feed epoch with its seq (the signed feed's seq restarts on a rebuilt database); the outcome source is the watch, keyed by operation; expiry and the active label are the agent's; the exception scan hashes Argo's `last-applied-configuration` |
| The plugin | the plugin replaces the Helm source; one generating source per protected app; chart fetched by tag and recorded by peeled commit; namespace set before hashing; lookup by tree digest for the merge commit; `release.id` from the tree |
| The release join | the release-record fields above, in both directions |
| The core and clearance-api | registration without `pr` (by app, env and tree); the grant-feed reader role on clearance-api; `release` on the change; record `seq`/`hash` in answers |
| The install | the route's `Exact /v1/records`, the hostAlias and egress on the workload cluster, the three foreign-list entries |

## Reproducing the spikes (a test cluster only)

The spike files are at commit 50d1f93e ([docs/spikes/g-argo-1/](https://github.com/jfillman/clearance/tree/50d1f93ec46c8543b9609f568f967de9476ff660/docs/spikes/g-argo-1/)). `up.sh` installs a namespaced Argo CD 3.5.0 with the spike plugin in `clearance-spike-argo`
(deploying into `clearance-spike-prot`), `kubectl apply -f manifests/40-apps.yaml` creates the four Applications,
`manifests/20-grant-crd.yaml`, `30-vap.yaml`, `31-kyverno.yaml` and `32-mutating.yaml` the CRD and policies (Warn),
`run-c.sh` and `run-d.sh` run spikes c and d, `celcost` (`go test -v ./...` in that directory) measures the CEL cost,
and `down.sh` removes everything. The scripts refuse any context but the test cluster's. The spike plugin is not the real plugin:
it registers nothing and keeps no cache.

## The signed grant feed (Built) {#the-signed-grant-feed-c-10-built}

What the grant-sync agent reads, every 30 s, from clearance-api as a feed reader:
`GET /v1/grant-feeds/{cluster}`. The token list (`GET /v1/clearances?cluster=<c>&state=cleared`) stays, but it is a
page of tokens, each good on its own: a reader cannot tell it the whole set from a page someone trimmed, nor today's
from last hour's replayed. A grant-sync that removes grants for what is missing needs both, so the core signs the
set.

**The document** (`internal/token/feed.go`, `token.Feed`): a DSSE envelope, payloadType
`application/vnd.clearance.grant-feed.v1+json`, signed with the token key (the same Signer, keyid and `GET /v1/keys`),
over

```json
{"_type": "clearance.grant-feed/v1", "iss": "clearance", "cluster": "workload",
 "epoch": "<hex: the hash of the chain's first record>", "seq": 41, "iat": 1762200000, "exp": 1762200300, "records_seq": 1093,
 "entries": [{"change_id": "ch-...", "nonce": "...", "exp": 1762200800, "payload_sha256": "<hex>"}]}
```

- `epoch`: names the database `seq` counts in, the hash of the evidence chain's first record (no two databases share
  it; a rebuilt or restored one has another). A reader keeps it beside the highest `seq` it accepted.
- `seq`: the cluster's feed number within the epoch, one more than the feed it replaces, never reused.
- `iat`, `exp`: NumericDate; `exp` is `iat` + 5 minutes (`gate.FeedTTL`; a feed may claim at most 15).
- `records_seq`: the evidence chain's last seq when it was signed; every `deploy.*` record at or below it is reflected.
- `entries`: every token live on the cluster at `iat`, by `change_id` ascending (at most 2000). `payload_sha256` is the
  SHA-256 of that token's DSSE payload (the claims bytes as signed), so it names one issuance: a refreshed or altered
  token does not match.

**When the core signs it.** In the same transaction as any write to one of the cluster's tokens (a clear issues one,
a refresh re-issues, a new head or the horizon revokes), so the stored feed always matches the stored tokens; and
at least every 2 minutes otherwise (`gate.FeedResign`, the core's own minute ticker, whatever
`CLEARANCE_EXPIRE_SECONDS` is), so a feed past its `exp` means the core, or the path to it, is down. A cluster gets
its first feed with its first token, and an empty feed (no entries) once its last token is revoked: that is how its
grants get removed. A cluster with more than 2000 live tokens is not re-signed (its feed goes stale and grant-sync
stops: fail closed), and the core logs it every minute
([Grant feed limit](../core/configuration.md#grant-feed-limit)). The row (`clearance_feeds`, one per cluster) keeps the
envelope and the tokens it lists side by side; clearance-api serves it as it is and holds no key.

**What grant-sync does with it** (in this order; any failure means: change nothing, keep the grants it has, and
let them expire on their own `exp`):

1. Keys: `GET /v1/keys` (cache it up to its `max-age`; refetch on an unknown keyid).
2. `token.VerifyFeed(feed, keys, {Issuer, Cluster: <its own>, MinSeq: <the highest seq it accepted>, Epoch: <the
   epoch that seq belongs to>})`: the signature, strict decoding, the issuer, this cluster (`ErrFeedCluster`), `seq`
   not below the last accepted **of the same epoch** (`ErrFeedReplay`; the same seq is the same feed read again; a
   new epoch is a rebuilt core and starts at 1), and fresh (`exp`, with 30 s leeway).
3. `feed.Match(tokens)`: the tokens beside it are exactly the entries, each the issuance named
   (`ErrFeedIncomplete` otherwise).
4. Each token: `token.Verify` with `Expect{Cluster}` (signature, expiry, binding). No nonce check is needed: the
   feed is the revocation list. An entry can be a replaced change: the version that still runs, or one that
   [may be in use](exceptions.md#the-state-machine). Its objects may be live, but it is no clearance to deploy.
5. Then create or update a ClearanceGrant per entry, delete the grants no entry names, and remember `seq`.

A reader that persists its `MinSeq` survives restarts; one that does not accepts any fresh feed after a restart,
which is still bounded by `exp`. A restored or rebuilt core database starts `seq` again at 1 **with a new `epoch`**:
the agent takes the new epoch from seq 1 without an operator resetting anything, and still refuses
the same epoch's lower seq. What an epoch cannot tell is a rolled-back database that keeps its first record from a
rebuilt one that does not exist yet: a restored backup has its old epoch and a lower seq, which is refused until it
passes the stored seq. A feed older than the agent's last (another epoch, signed earlier) is bounded only by its `exp`
(5 minutes).

**Faster than 30 s.** `GET /v1/stream` gives a feed reader the clearance events of its clusters as they are
recorded; it is a cue to re-read the feed, never a substitute for it.

**For the gate providers that wait** (the Terraform run task; the PreSync hook): the core's
`GET /v1/clearances/{change_id}/wait?state=&timeout=` ([core.md](../core/binary-api.md#the-api)) holds the call until the change
leaves the state the caller knows, or up to 60 s, and answers the state and the token. It is the same for every
subject kind.

## The Go core (Built) {#the-go-core-r-1c-built}

The gate is ported to Go with behaviour unchanged: `internal/gate` (classification, the change record,
`POST /v1/clearances`, `.../{id}/clear`, `.../{id}/deny`, expiry and the GitHub deployment answers), `internal/review`
(`POST /v1/definitions/review`), `internal/definitions` (the pinned-definition set and its `definition.*` records) and
`internal/gate/render` (`clearance register`'s manifest diff, reading YAML the way PyYAML's SafeLoader does). Each gate
operation is one store transaction: the change row and its `deploy.*` records commit together. One tightening: an unknown
field in a request body is refused (400) where the Python core ignored it.

**Who is in a group (Built).** The Go core reads the owner group and people's groups from a Backstage
catalog, as the earlier Python implementation did (`internal/directory/backstage`). A person `user:<login>`'s groups are the `memberOf` relations of
`user:default/<login>` (`GET /api/catalog/entities/by-name/user/default/<login>`), cached 60 s; a change registered
without an owner gets its app's Component `spec.owner` (`.../by-name/component/default/<app>`), a bare name read as
`group:default/<name>`, `<namespace>/<name>` as `group:<namespace>/<name>`, and a user owner ignored, cached 300 s. Configuration, the same variables the Python implementation used so existing values carry over:

| Variable | Meaning |
| --- | --- |
| `CLEARANCE_DIRECTORY_URL` (deprecated alias `BACKSTAGE_URL`) | a Backstage catalog (http or https), the `backstage` kind of [group directory](../directory.md). Unset, with no directory file: no directory and no owner lookup, so nobody is in any group and **no person can clear a tier-2 or tier-3 change**; the core logs this at startup |
| `CLEARANCE_DIRECTORY_TOKEN_FILE` (deprecated alias `BACKSTAGE_TOKEN_FILE`) | the bearer token, re-read on every call (default `/var/run/clearance/backstage-token`, a projected service-account token for the `backstage` audience). Never logged |

It fails closed for clearing: Backstage down, refusing, slow (10 s deadline per call), redirecting, answering more
than 1 MiB or answering something that is not an entity is no groups and no owner, cached for the TTL like any
answer, so a person cannot clear until it answers again; an unknown owner falls back to the owner
fallback, or to the first outside group when none is set, and nobody is in either while Backstage is down. Differences from the Python transport: the per-call deadline is 10 s
(was 30 s; the Go gate asks inside its lock and the operation's transaction), redirects are not followed (the token
stays with the configured URL), the answer is capped at 1 MiB (was 16 MiB), a malformed answer is no groups where
Python raised, and each cache holds at most 4096 entries.

## The policy in the record (Built; live check pending) {#the-policy-in-the-record-c-8-built-live-check-pending}

Two policies stand behind a deployment decision: Clearance's own tier policy (the baseline, tightened by the repo's
`clearance.yaml`), which the core applies, and the target cluster's admission policies, which the verifier evaluates
offline over the rendered tree before it registers the change. Every `deploy.*` record about a change
(`deploy.request`, `deploy.clear`, `deploy.deny`, `deploy.expire`, a GitHub deployment's `deploy.request`) carries a
`policy` group, in the evidence schema's Decision group, that names both:

```json
"policy": {
  "ref": "clearance.yaml@9f2c...e1",
  "version": "baseline-2026-10-31+sha256:3905e609...e3e5",
  "engine": "kyverno/1.19.0",
  "verdict": "pass",
  "bundle": "https://github.com/my-org/gitops-policy.git//30-policy@4b1d...07"
}
```

| Field | What it is | Where it comes from |
| --- | --- | --- |
| `ref` | `clearance.yaml@<commit>`: the commit that last changed the repo's `clearance.yaml` at the change's head. `clearance.yaml@sha256:<digest>` when the verifier sent the file without its commit; `baseline` when the repo has none | the request's `policyCommit` (else the digest of `policy`) |
| `version` | the gate baseline's version, plus `+sha256:<digest>` of the `clearance.yaml` that tightened it. With the core's baseline this reproduces the tier decision | the core |
| `engine` | the admission engine and its version, `kyverno/1.19.0`; `none` when no admission result was sent | the request's `admission.engine` |
| `verdict` | `pass`, `warn` (Audit/Warn findings only, or a rule offline evaluation could not decide), `fail` (a Deny/Enforce policy fails: the cluster would refuse the sync), `skipped` (no admission policy to evaluate), `error` (the evaluation could not run); `not-evaluated` when none was sent | the request's `admission.verdict` |
| `bundle` | the admission rule set it ran: `<repo>//<path>@<commit>`. With the rendered tree (`subject`) and `engine`, it reproduces the admission verdict | the request's `admission.bundle` |

A decision with no change on record (a GitHub deployment of an unregistered commit, `DG-UNREGISTERED`) records
`{ref: baseline, version: <baseline>, engine: none, verdict: not-evaluated}`. The group is **claimed**: the verifier
reports the commit and the verdict; the core fills `version` from what it applied. The runtime boundary's records keep
their own `policy` group (`clearance-core+<bundle>@<version>`, the bundle digest, `engine: cel-go`), unchanged. The clearance token signed on `deploy.clear` carries the same group as its `policy` claim, field for field ([core.md](../core.md) "The clearance token"): the token attests what the record says.

**The request.** `POST /v1/clearances` takes two optional fields beside `policy` (all strictly decoded, unknown keys
refused):

- `policyCommit`: the 40-hex commit that last changed `clearance.yaml` at the head. Refused without `policy`.
- `admission`: `{engine, verdict, bundle, deny, warn}`; `engine` is `<name>/<version>` (lowercase name), `verdict` one
  of the five above, `bundle` at most 512 printable characters, `deny` and `warn` the blocking and warning finding
  counts. It is a check result: `checks.admission` becomes its verdict, and a request whose `checks.admission` says
  something else is refused (400).

The change keeps `policy_ref` and `admission` (clearance-api serves them on `GET /v1/clearances/{id}`; a change
registered before 0.31.0 has neither, and its records name `clearance.yaml@sha256:<digest>` or `baseline`). A
re-registration of a holding change takes the new admission result, so the `deploy.clear` that follows records the
verdict it cleared on.

**Recorded, not enforced.** The tier rules do not read the verdict: a separate required policy-validation check in the
CI system is the gate for an admission failure, and phase 2's grant-match admission is the hard one. Making a tier-1 clear by
policy wait for `admission` in (`pass`, `warn`, `skipped`) is a one-line change to the checks a tier-1 change needs,
left as a design choice (it would turn every verifier that sends no admission result into tier 2).

**Who sends it.** A CI check evaluates each protected environment's rendered head with the
Kyverno CLI against the target cluster's policy bundle, the same evaluation a policy-validation gate makes, and sends
`admission` and `policyCommit`.
Argo CD's config management plugin (the Argo CD gate) sends the same `admission` object from its own offline evaluation of the
tree it rendered; `clearance register` sends none today (`not-evaluated`).

## The operational class (Built) {#the-operational-class-i-1-built}

The tier is the customer's policy: a tenant can tighten it, so tier 2 in one tenant is not tier 2 in another. The
**operational class** is what the change does, computed from the rendered diff or the plan with a fixed mapping. It is
the only axis a cross-tenant comparison may use. The packet's Changes section prints both (later); the field is
in the record now.

| Class | What it means | Examples |
|---|---|---|
| `availability` | can take a service down or change its capacity | a Deployment image bump, a Service, an HPA, `aws_instance`, `aws_lb` |
| `privilege` | changes who may do what | Role, RoleBinding, ServiceAccount, `aws_iam_*`, an agent definition's authority |
| `data-integrity` | can lose or corrupt stored data | PersistentVolumeClaim, StatefulSet, `aws_db_*`, `aws_s3_bucket` |
| `security-boundary` | moves a network, admission or trust boundary | NetworkPolicy, Ingress, webhook configs, security groups |
| `credential-exposure` | touches a secret or key | Secret, ExternalSecret, `aws_secretsmanager_*`, `aws_kms_*` |
| `model-change` | changes the model a serving object runs (opclass/2) | a KServe InferenceService, ServingRuntime or LLMInferenceService |
| `none` | nothing operational changed (see below) | release stamps only, a plan that changes nothing |

A change carries one or more of the six, sorted, in `operational_class`; `class_mapping` is the mapping's version
(`opclass/2`). Both are in the Decision group of every `deploy.*` record about a registered change (the request, clear,
deny, expire, revoke, answer, outcome, exception and degraded records), verified (the core computes them from the diff
it holds) and stored on the change, so a record says which mapping computed it.

**The mapping is data**: `internal/opclass/opclass.json`, embedded, versioned. It holds the Kubernetes kinds, field
pointers (`securityContext`, `secretKeyRef`, `volumeClaimTemplates`, ...), path globs and Terraform resource-type
globs, each with its classes. Changing it bumps `version`; the tier rules (classify.go, terraform.go) are untouched.
A changed or added or removed object of a kind the mapping does not name is `availability` (the fallback): a
change to a running thing is never classless. A field rule adds a class to the kind's (a Deployment whose
`envFrom` changed is `availability` and `credential-exposure`). A Terraform resource of an unmapped type that
changes is also `availability`. A change of a kind loaded from a pack has the classes its fired rules name, and
`availability` when it has items and no fired rule names one.

**A change with no operational effect is `["none"]`, never empty**, and `none` never appears beside another class. That
covers: a change of only release stamps or other metadata fields (the `release-stamp` and `metadata-only` reasons), a
manifest change with no object changed (non-runtime paths only), a plan with no resource change, a described change with no
items whose fired rules name no class, a tag-only or
description-only update of a type that is unmapped or only an availability concern (a tag on an IAM role or a database keeps
its class: a tag can drive access), and an agent definition whose reasons carry no change in
authority (provenance notes only). An agent definition that changes authority is `privilege`. `none` is a class a
reader can aggregate on; an empty list would read as "not classified".

**Not classified**: a deployment request with no change on record (`DG-UNREGISTERED`) has no diff, so its record
carries neither field. A change registered before operational classes has none stored; its records compute the classes from what the
change stores, under the baseline, so they are still present. The classes never move the tier, the requirement or any
verdict.
