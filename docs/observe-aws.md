---
summary: "The AWS collector reads CloudTrail, AWS Config and Terraform state and reports observations and untraced-apply or drift exceptions. Run against one lab account."
brief: >-
  The collector reads AWS and never writes it, apart from consuming its own SQS messages. Three feeds,
  CloudTrail events and AWS Config changes through EventBridge to SQS, and an S3 organization trail whose
  digests and log files are verified, go through one normalizer and the pipeline, then to POST /v1/records.
  Detector stages, absorbed from the Terraform gate, read the state bucket and a scheduled plan to raise
  untraced-apply and drift exceptions. The page covers the first-release scope, health per account, deployment,
  onboarding an account through a reader role with an external id, and what is not done. It is built, tested with fixtures and fakes, and was run against one
  lab account.
audience: [operate]
depth: 3
component: observe
ids: [O-4]
---

# The AWS collector

Status: **Built**, tested with fixtures and fakes (the digest chain with a generated key, the queue, the reconciler in both
arrival orders, the whole path through a real in-memory core), and **run against one lab account** (2026-11-11): a security group changed in the
console was recorded with the person and the diff, and its removal closed it. The signature check was also run on one digest that AWS signed, from a real organization trail (2026-11-10).
Not tried live, as far as our records show: the collector on an organization with several accounts. Code: `providers/observe-aws`. It reads AWS and never writes
it (SQS consumption is the one write, the collector's own messages).

```
CloudTrail --(management + data events)--> EventBridge rule --> SQS --\
AWS Config --(configuration item changes)--> EventBridge rule --> SQS ---> drain -> scope filter -> reconciler -> pipeline -> POST /v1/records
S3 trail (organization trail, logging account) --> digests verified --> log files hash-checked --/   (observation, assessment, resolution)
state bucket versions + scheduled plan --> detector stages --> deploy.exception (untraced-apply, drift)
```

## The three feeds, one normalizer

All three become CloudTrail records (or Config items) the observation pipeline normalizes; the collector supplies events and
lookups and re-implements no attribution ([observe-pipeline.md](observe-pipeline.md)).

| Feed | What | `sourceVerified` | `integrity.method` |
| --- | --- | --- | --- |
| EventBridge to SQS | CloudTrail writes (`readOnly: false`, identity not `AWSService`) and data events on the state, artifact and secrets buckets; Config configuration item changes | false: delivered, not signed | `eventbridge-delivery`, `config-item` |
| S3 trail | the organization trail's hourly digests and the log files they cover | true when the digest, its link and the file hash verified | `cloudtrail-digest-chain` |

`completenessClaimed` is true on every observation; the core decides `completeness_supported` from the account's latest
health record ([evidence.md](evidence.md)). Both event feeds report under one `source.name` (`observe-aws`), so the core's
de-duplication on (provider, source, event id) makes a change reported by both feeds one record, and the ledger is
append-only, so the observation the EventBridge copy created is never rewritten and keeps `integrity.sourceVerified: false`.
The trail's verification of the same event reaches the evidence as a record of its own: an
**`observation.verification`** about the observation's seq (`verification` {`method`: `cloudtrail-digest-chain`,
`verified`: true}, `source.event_id` = `<event id>/verification`, so a redelivery is one record). Three cases, all tested:

| What arrives | What is posted |
| --- | --- |
| The trail's copy while the EventBridge copy of the event is still waiting in the reconciler | One observation, posted with the trail's copy (`sourceVerified: true`); nothing more |
| The trail's copy after the event was posted (the usual order: the digest comes an hour later) | An `observation.verification` about the posted observation. Never a second observation or assessment, so the population and the exceptions are unchanged |
| An event only the trail has (EventBridge dropped it) | An observation with `sourceVerified: true`; no verification record |

The coverage statement and the packet read the two together and count each observation **once**: *source verified, N of M
observations (by the delivery's own verification, or by a later verification of the same event)*
([packet.md](packet.md#sections)). A trail copy whose digest chain did not link is not verified and posts nothing. The
collector must be registered for the new kind (below); a collector registered before it keeps working: the core refuses the
verification (403), the collector counts it (`verifications_refused`) and logs once, and the observation stays unverified.

### Digest-chain validation (`digest`)

Per AWS's description of log file integrity validation: each digest carries an RSA signature (SHA256withRSA, in the S3 object
metadata) over `<digestEndTime exactly as the digest writes it, e.g. 2026-11-10T21:33:00Z> \n <bucket>/<key> \n <sha256 of the digest file> \n <previous digest's
signature>`; the key is found by the digest's fingerprint (`cloudtrail:ListPublicKeys`). The collector verifies, in this order:

1. the digest's signature (a tampered digest fails here and nothing of it is extracted);
2. the link to the previous digest (key, file hash, signature). A digest that verifies but does not link (one is missing or was
   replaced) is extracted with `sourceVerified: false` and fails `digests-validating`;
3. each log file's sha256 against the hash the digest lists, **before** any record is parsed (a tampered file is not extracted).

The first digest of a run is linked to the previous digest object, fetched for the purpose. S3 stores these objects gzipped with `Content-Encoding: gzip`, and Go's HTTP transport decompresses such a response unless the
request sets `Accept-Encoding`; `S3.Get` sets it, and `digest.Content` also accepts a body that is already decompressed. Every hash
AWS records (a log file's `hashValue`, `previousDigestHashValue`, the hash in the digest's signed string) is over the
**uncompressed** content, so it is computed over the same bytes either way. The signing string was checked on
2026-11-10 against a digest AWS signed (a real organization trail's digest, verified with the key
`ListPublicKeys` returned for its fingerprint): the end time is signed as the digest writes it (RFC 3339), not in the compact
`yyyymmddThhmmssZ` form the first build used, which made every live digest `digest-signature-invalid`.

### The reconciler: one change, one exception

A Config item is the effect of a CloudTrail event when the item lists the event (`relatedEvents`, AWS Config's own pointer), or,
when it lists none, when the same account's item resource is a resource the event names and the item was captured within
15 minutes after it. An item that lists related events joins every event it lists and never one it does not. An item that lists
none is the effect of **one** event, the nearest: the pending (or already emitted) event with the latest event time no later than
a minute after the item's capture (ties: the smaller event id). Without that rule a rule added and removed ten minutes later had
the removal's item attached to the add as well, overwrote the add's diff, and the pair could not fold as a revert. A nearer event
could still be on its way, so such an item is not joined until it has waited `grace` since it arrived (a `Reconciler` field, default 2
minutes, capped at `settle`); an event a not-yet-eligible item could join is held for it, so an event's wait can run up to `grace` past
`settle`. An item whose nearest event was already posted is the late case below; one with a pending event nearer joins that event.
When one event carries several items that touch the same property, the diff is the net: items ordered by capture time, the earliest
previous value and the latest updated value per property (a property changed and changed back stays listed, with equal before and
after). The join is made when an entry is due over everything pending, so arrival order does not matter. An event waits `settle` (default 15 minutes; AWS Config took longer than ten for a security group in the live gate) for its item and for
the apply outcome that clears it; an item waits `settle` for its event. The merged change is one observation whose
`state_change` is the Config diff, one assessment (the detail names the changed properties and the quoted actor) and one
resolution. An item no event explains is reported alone, observed-not-attributed, signal `config.item-without-event`: an effect
the trail did not report. An item that arrives after its event was posted cannot be attached and is counted (`Late`, shown in the health record's
`config-join` check); it is not posted as a record of its own, because that would be a second exception for one change, and
a new observation kind for it would have to be registered on every collector.

**The diff when no Config item joins.** An event's own request is the diff: `state_change` is `{before: {}, after: <the
event's requestParameters>, source: "cloudtrail-request"}`, so a console change shows what was asked for even when Config is
slow, or (for a CREATE, whose configuration item lists no changed properties) says nothing. The request is not a verified
result, which `source` says. Secret-bearing parameters keep their key and lose their value (`[redacted]`): names that contain
`password`, `secret`, `privatekey`, `passphrase`, `credential` or `token`, and `userData`, `keyMaterial`, `plaintext`,
`ciphertextBlob`, `secretString`, `secretBinary`, `environment` and `variables` (a Lambda's), at any depth; Secrets Manager is
second-wave and not evaluated, and its parameters are on the list so that nothing has to be remembered the day it is. A
request over 48 KiB keeps only its parameter names. A Config diff, when one joins, replaces the request. When the response
names the resource the call created (`groupId`, `instanceId`, `vpcId`, ...), that is `resource.id` and the name the request
used stays in `resource.name` (`sg-...` and `test-sg`). The core accepts the `source` key in `state_change` from
0.40.1 on: update the core before the collector.

**Config's first discovery is a baseline, not a change.** When the recorder starts, Config emits an item for every resource
that already exists. AWS Config uses `configurationItemStatus: ResourceDiscovered` for both such a first discovery and a
newly created resource, so the status alone cannot tell them apart. An item is baseline when its status is
`ResourceDiscovered`, it lists no related CloudTrail event, and its `resourceCreationTime` is more than one hour before its
capture time; it is counted (`baseline`, in the `config-join` check) and not posted. A created resource Config reports with no
CloudTrail event (a recent creation time) stays the `config.item-without-event` exception it is, and so does an item that
carries no creation time, since nothing then tells a discovery from a creation.

### Attribution inputs

`userIdentity.type` (Root is always an exception), `sessionIssuer.arn` (the apply role or the SSO admin role),
`sourceIdentity` as the actor the record quotes (`actor.subject`; the ARN stays in `actor.attributes.arn` and the chain), the
self-reported session name and user agent (`TF_APPEND_USER_AGENT="clearance/grant=clr_...;plan=sha256:..."`), and `errorCode` for
refused attempts. The lookups behind the correlation hierarchy are made from the chain's `deploy.outcome` records
(`EvidenceLookups`): a recorded apply names its change (the grant), its plan digest and its apply window, which back the two
weakest signals (plan digest, apply window; both require the apply role). The stronger ones (a signed execution attestation, a
verified run and its session) need records the chain does not carry yet and fall through. A user agent claim no recorded
apply backs does not clear anything (`TestUnbackedClaimIsNotCleared`).

## First-release scope (`scope`)

Evaluated: IAM, CloudTrail and Config configuration, security groups, S3 bucket policies and public access, KMS, EventBridge
rules (the collector's own feed), and the data events (`PutObject`, `DeleteObject`, ...) of the configured buckets.
Second release (named as not evaluated until `secondWave` is set): VPC routing, Secrets Manager, Lambda configuration, EKS
access, RDS. Never evaluated: SSM session contents, database content, S3 data events of other buckets, and every service
outside the list (partially covered). Counts per area are kept, and the health record's `scope-not-evaluated` check carries
the statement, so a coverage statement reads what was not looked at beside what was.

## Health, per account

One `observation.health` record per account every 5 minutes: `trail-enabled`, `regions-covered`, `event-selectors` (management
events, writes included, data events for the configured buckets, log file validation on, no delivery error),
`digests-arriving`, `digests-validating` (a failure holds for 24 hours: a tampered file does not heal), `recorder-running`,
`rules-enabled`, `collector-current`, `scope-not-evaluated`, and `role-assumed` when `aws.reader` is set
([below](#when-the-role-cannot-be-assumed)). State: **blind** when the trail is not enabled or unreadable,
digests stopped arriving, the queue is not being drained or the reader role cannot be assumed; **degraded** for any other failing check; healthy otherwise. A
successful `StopLogging` (and the other operations on monitoring) flips the account to blind through the core, a refused
one to degraded ([evidence.md](evidence.md)); only the collector's next **healthy** record clears it (a degraded record in between does not: the window stays
blind), and the pipeline's own flip is cleared with it. The live W5 gate saw a routine degraded report 54 seconds after a
`StopLogging` end the blind window; the rule above is the fix.

**Where the data events come from.** The main trail (`trail.name`, the organization trail, read with the trail role in the
management account) carries the management events and `trail-enabled`. A data bucket's events may be recorded by that trail or by
a trail the observed account owns (an `observe-data` trail, say), read with the observed-account role: each bucket needs one
logging trail with log file validation on that records it. `trail.dataTrail` names the account trail expected (empty: any).
A trail that records a bucket and is not logging, or has validation off, fails `event-selectors` with the trail named (for
example "data trail observe-data is not logging"), so a `StopLogging` on it shows on the next health record; with `dataTrail`
set, that trail not logging fails even when another trail covers the bucket. The detail lists each trail and its buckets. The
account role needs `cloudtrail:DescribeTrails`, `GetTrailStatus` and `GetEventSelectors`.

## Detector stages (absorbed from the Terraform detector) {#detector-stages-absorbed-from-g-tf-5}

The untraced-apply witness (state-bucket versions no `deploy.outcome` window explains, with the CloudTrail principal) and the
scheduled plan as the drift detector (`terraform plan -detailed-exitcode`) are `internal/providers/observe-aws/detect`, unchanged and with
their tests. Exceptions `drift` and `untraced-apply` are raised once (a drift per distinct set of addresses within seven days;
an untraced version once). The drift stage needs the terraform binary and a checkout, so it runs as `observe-aws --stage drift`
in a scheduled workflow, or in the collector where a terraform binary is on the PATH.

The drift stage runs `terraform` with the process's environment, so with `aws.reader` set the binary gets the collector's **own
identity**, not the reader's. The module's AWS provider and its S3 backend each need their own `assume_role` (role and external
id) to reach the observed account. The stages' own reads (state versions, CloudTrail lookups) do use the reader.

## Deployment

Chart `charts/clearance-observe-aws`, image `ghcr.io/jfillman/clearance-observe-aws`, one replica per account, no Kubernetes
RBAC, no Secret. Two projected service-account tokens are its whole credential: audience `clearance` (to the core) and audience
`sts.amazonaws.com` (assumed per run into two roles: one in the observed account, one in the logging account; or into one role
of your own that assumes those two, see [Onboarding an account](#onboarding-an-account)). Register it:

```json
{"name": "observe-aws", "version": "0.1.0", "principals": ["<namespace>/clearance-observe-aws"],
 "kinds": ["observation", "assessment", "resolution", "observation.health", "observation.verification", "deploy.exception"]}
```

and give it the auditor role on clearance-api (outcomes). The Terraform for the AWS side (trail, buckets, roles, the Config aggregator) is yours to write; the roles and permissions it needs are listed in this page.

### The rule set

The collector's rule set (`clearance.observe-rules/v1`) is rendered from `files/observe-rules.yaml` and mounted from the
`<release>-rules` ConfigMap (`--rules`). It is the pipeline's default (`internal/observe/pipeline/default.yaml`) with the
deployment's identities and scope; the attribution orders, classification and monitoring list are the default's, and a chart
test fails if they drift. No AWS noise rules are defined yet. Values under `ruleset`:

| Value | Meaning |
|---|---|
| `ruleset.name`, `ruleset.version` | The rule set's reference, recorded with each decision. |
| `ruleset.applyRoles` | **Required** (unless `ruleset.override` is set). Exact CloudTrail session-issuer ARNs of the gated apply roles: a change made under one, inside a recorded apply window, is attributed. |
| `ruleset.ssoAdminRoles` | Session-issuer ARN globs of the SSO admin roles (console and CLI people). |
| `ruleset.governedAccounts` | Account ids governed (fnmatch). Empty: the observed `account`. |
| `ruleset.override` | A complete rule set that replaces the rendered one whole. |

### Customer precondition: the logging account

The trail and the Config aggregator must deliver into an account production administrators cannot write to (a separate
account in the organization, with no production principal able to modify the bucket policy, the trail or the aggregator). The
collector reads that account with a read-only role; Clearance monitors it too (the trail, its selectors, its digests). A trail
delivered into an account the administrators control proves nothing against them: the same people who change the system can
change its record. Where an organization trail already delivers to such an account's bucket, reuse it.

### Onboarding an account

There are two ways for the collector to reach the account it observes.

| | The account trusts the cluster | The account trusts a role (beta) |
| --- | --- | --- |
| Values | `aws.roleARN` | `aws.roleARN` and `aws.reader` |
| In the observed account | An IAM OIDC identity provider for the cluster, and the role | The role only |
| `aws.roleARN` is | The read role in the observed account | The collector's **own identity**: a role in the account you run the collector from |
| Use it for | One account | Many accounts watched from one cluster |

The logging account has the same choice: `aws.trailRoleARN`, or `aws.trailReader` in its place (not both).

Readers work in the commercial AWS Regions only (ARNs that start with `arn:aws:`). AWS GovCloud (US) and the China Regions are not
supported, and a reader role there is refused.

**1. Generate an external id**, a new random value for each account: run `uuidgen` once for each. Never reuse one, copy one from an
example, or pick something that can be guessed, such as `changeme` or a company name. You, who run the collector,
choose it; the account's owner does not. It stops someone else who can get your collector to use a role ARN from having it
read an account that did not agree to it. It is an identifier, not a secret: it sits in the chart's values and the ConfigMap. The
collector leaves it out of logs, errors and records. It is 2 to 1224 characters of `A-Z a-z 0-9 _+=,.@:/-`, and not the id of the role's account.

**2. The own identity**, in your account (`999988887777` here). Its trust policy names the cluster's identity provider and the
collector's service account:

```json
{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRoleWithWebIdentity",
  "Principal": {"Federated": "arn:aws:iam::999988887777:oidc-provider/<issuer>"},
  "Condition": {"StringEquals": {"<issuer>:aud": "sts.amazonaws.com",
    "<issuer>:sub": "system:serviceaccount:<namespace>:<serviceAccount.name>"}}}]}
```

Its only permission is to assume the named readers:

```json
{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
  "Resource": ["arn:aws:iam::111122223333:role/observe-reader", "arn:aws:iam::444455556666:role/observe-trail-reader"]}]}
```

**3. The reader**, in the observed account. Give the account's owner the own identity's ARN and the external id. The trust policy:

```json
{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
  "Principal": {"AWS": "arn:aws:iam::999988887777:role/observe-own"},
  "Condition": {"StringEquals": {"sts:ExternalId": "<the external id>"}}}]}
```

Its permissions are what `aws.roleARN` needs without a reader:

| Role | Permissions |
| --- | --- |
| `reader` | `sqs:ReceiveMessage` and `sqs:DeleteMessage` on the queue; `config:DescribeConfigurationRecorderStatus`; `events:DescribeRule` on the rules. With `dataBuckets`: `cloudtrail:DescribeTrails`, `GetTrailStatus` and `GetEventSelectors`. With `workspaces`: `cloudtrail:LookupEvents`, and `s3:ListBucketVersions` on the state buckets |
| `trailReader`, in the logging account, with the same form of trust policy and an external id of its own | `s3:ListBucket` and `s3:GetObject` on the trail's bucket and prefix (and `kms:Decrypt` when the trail is encrypted with a KMS key); `cloudtrail:DescribeTrails`, `GetTrailStatus`, `GetEventSelectors` and `ListPublicKeys` |

**4. Test once that the external id is enforced.** A trust policy without the condition works just as well for the collector, so
nothing else shows that it is missing. Take the own identity by hand and try the reader **without** the external id:

```bash
aws sts assume-role-with-web-identity --role-arn arn:aws:iam::999988887777:role/observe-own --role-session-name setup-test \
  --web-identity-token "$(kubectl create token <serviceAccount.name> -n <namespace> --audience sts.amazonaws.com)"
# export the three credentials it prints, then:
aws sts assume-role --role-arn arn:aws:iam::111122223333:role/observe-reader --role-session-name setup-test
```

The second command must fail with `AccessDenied`. Add `--external-id <the external id>` and it must succeed. If the first
form succeeds, the role's trust policy lacks the `sts:ExternalId` condition: have it fixed before you go on.

**5. Set the values:**

```yaml
account: "111122223333"
serviceAccount:
  name: observe-aws-111122223333
aws:
  roleARN: arn:aws:iam::999988887777:role/observe-own
  reader:
    roleARN: arn:aws:iam::111122223333:role/observe-reader
    externalId: "<the external id>"
```

`<the external id>` is the value you generated for this account in step 1; the chart refuses the placeholder itself.

The chart, and the collector at start, refuse a role without an external id, an external id without a role, an id or ARN of the
wrong form, an external id that is the id of the role's account, a role outside the commercial Regions, a `reader` in an account
other than `account`, and `trailReader` together with `trailRoleARN` or without `trail.bucket`. The chart also refuses a misspelt
`aws.reader` or `aws.trailReader`, such as `aws.readers`. The image must be the
chart's release or newer: an older image ignores `reader` and reads with its own identity, so check `image.tag` if you pin it.

Sessions last 15 minutes, are kept in memory only and are renewed two minutes before they expire, with one STS call for each
role. STS is called in `region`.

#### One release for each account

Install the chart once for each observed account, all in one cluster, each with its own release name and `serviceAccount.name`.
A bad value, a crash or a lost role then stops one account and not all of them, each account's health record counts only its own
events, and each release has its own [records rate](provider-protocol/protocol.md#the-records-rate) at the core. Add each service account
to the own identity's trust policy. One provider entry registers them all, with a glob as its principal:
`"principals": ["<namespace>/observe-aws-*"]`.

#### Rules in more than one region

An EventBridge rule sees the events of its own region only, and the events of global services such as IAM arrive in `us-east-1`
only. So an account used in several regions has the rules in each of them, forwarding to the event bus in `region`, where the
one queue is drained; that forwarding is yours to set up. List those regions in `eventRuleRegions` (beta), `region` included when it
holds the rules too:

```yaml
region: us-east-1
eventRuleRegions: [us-east-1, eu-west-1]
```

`rules-enabled` then needs every rule in `eventRules` enabled in each region, and `recorder-running` a Config recorder recording in
each. A failure names the region (`eu-west-1: observe-aws-config is DISABLED`), and a region that cannot be read fails the check
while the others are still read. Empty, the default, checks `region` alone.

#### When the role cannot be assumed

The collector never reads with its own identity instead: with no reader session it makes no AWS read at all. The next health
record has `role-assumed` failing and the account **blind**. The detail says which step failed, with STS's error code only:

| Detail | Look at |
| --- | --- |
| `the reader role <arn> was refused: AccessDenied` | The reader's trust policy (principal, external id) and the own identity's `sts:AssumeRole` permission |
| `the collector's own identity could not be taken: <code>` | `aws.roleARN`, its trust policy, and the cluster's identity provider |
| `STS could not be reached to ...` | Egress to `sts.<region>.amazonaws.com` |

`rules-enabled` and `recorder-running` say `not read: the role could not be assumed`. The check passes again after the next
assume that works. A `trailReader` that cannot be assumed fails `trail-enabled`, which is blind too.

#### When a role's trust is removed

AWS does not end a session when the trust policy changes. The collector keeps reading with the session it holds until it renews
it, up to 13 minutes later. The renewal is refused, and the next health record, up to 5 minutes after that, reports the account
blind: about 18 minutes in all.

To end the access at once, the owner of the account first removes the trust (otherwise the collector can assume the role again),
and then revokes the role's active sessions: in the IAM console, **Roles**, the reader role's name, the **Revoke sessions** tab,
**Revoke active sessions**, and confirm. This takes `iam:PutRolePolicy` on the role. IAM attaches an inline policy,
`AWSRevokeOlderSessions`, that denies everything to every session of the role issued before then, and for about 30 seconds after
([AWS: Revoke IAM role temporary security credentials](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_use_revoke-sessions.html)).
Do it on the reader role itself. AWS then refuses the collector's reads, so checks such as `rules-enabled` fail on the next health
record; `role-assumed` still passes until the renewal is refused.

## Not done in this build

- Reading Config through the aggregator API (`BatchGetAggregateResourceConfig`) as a sweep; the aggregator exists in Terraform
  and Config items arrive through EventBridge.
- The packet's "filtered: N events under rule X" counter: the pipeline's `Stats` are in memory; persisting them for the packet
  is the Kubernetes collector's work and is not duplicated here.
- A persisted trail cursor: a restart re-reads the last three hours and the core's de-duplication absorbs it.
- Lookups from signed attestations, verified runs and sessions; the plan resource-change set (digest-only plans for now).
- Many accounts in one process (an `accounts` list): [one release for each account](#one-release-for-each-account) is the way to
  watch many. The IAM roles are yours to create; there is no StackSet or Terraform module for them here.
