---
summary: "The Go gate SDK, sdk/gate (beta): what a gate implements, and the registration, waiting, verification, outage rule and outbox it gets."
brief: >-
  A deployment gate implements two methods, Describe and Provenance, and optionally Apply. The sdk/gate package
  does the rest with the core's own code: canonical hashing and merkle/1 roots held to the golden vectors,
  registering manifest-tree and terraform-plan changes, a resumable wait where a timeout is never a decision,
  token and grant-feed verification against the core's keys, and sign-in with a service-account token, GitHub
  or GitLab OIDC. While the core is unreachable, a change of unknown tier is held, and a known tier gets
  the stricter of the gate's tighten-only action and the change's own; a gate with a pinned key or a required token
  holds every tier, unless it already holds a valid signed token for that exact change. Every deploy.exception and
  deploy.degraded report goes through a durable, ordered outbox. sdk/gate/example is a whole gate, and
  sdk/gate/gatetest runs the conformance suite's gate role from go test. The package is Beta.
audience: [author]
depth: 2
component: sdk
---

# The Go gate SDK (`sdk/gate`, SDK-3)

Status: **Built, Beta** ([consumers.md](consumers.md#stability)). The package's exported API may change in a minor
release with a CHANGELOG entry and no deprecation period.

<figure class="clr-diagram" markdown>
![The life of a change](visuals/life-of-a-change.svg)
<figcaption>The life of a change that a gate takes part in. The gate's <code>Describe</code> is the describe step, <code>Runner.Register</code> registers the change, <code>Runner.Wait</code> waits while it holds, and <code>Apply</code>, when the gate lands changes itself, is the apply step.</figcaption>
<details class="clr-diagram-text"><summary>The diagram in words</summary>
A change is described when a CI check or the Argo CD plugin registers it. Clearance gives it a tier from 0 to 3. Tiers 0 and 1 whose checks hold are cleared by policy at once; tiers 2 and 3, or a failed check, hold the change until the people the tier asks for clear it. A person may deny it, its time to live (7 days by default) may pass, or a new head may supersede it, and policy denies some changes outright. A cleared change is applied by Argo CD, its outcome is reported, and the core signs an attestation. Every step is a record in the evidence chain.
</details>
</figure>

A deployment gate stands between a change and where it lands: it says what the change is, asks Clearance, and lets
the change through only when Clearance cleared it. `github.com/<owner>/clearance/sdk/gate` is everything such a gate
shares with every other gate, so its author writes only what is particular to the gate:

- **what the change is** (`Describe`) and **where it came from** (`Provenance`): the `Gate` interface;
- optionally **landing it** (`Apply`): the `Applier` interface.

The package owns the rest, and it is the core's own code, not a copy: the description types are aliases of the
core's, the hashing calls the core's reference canonicalization, and token and feed verification call the core's
verifier.

| What | How |
| --- | --- |
| The change description | `Description`, `Subject`, `Target`, `Item`, ... are the core's types ([change-description.md](change-description.md)) |
| Canonical hashing | `Canonical`, `CanonicalJSON`, `ItemDigest`, `FactsDigest`, `Root` (the `merkle/1` root), `Description.ProveItem` and `VerifyItem`, held to `schemas/vectors/` byte for byte |
| Registering | `Runner.Register`: `POST /v1/clearances` |
| Waiting | `Runner.Wait`: the resumable long-poll; a timeout or a lost connection is never a decision |
| The token | `Runner.VerifyToken`: signature against `GET /v1/keys` (cached; refetched once for an unknown key id), issuer, expiry, the live nonce, the change id, commit, target, root and repository |
| The grant feed | `Runner.VerifyFeed`: the core's feed verification (epoch, sequence, freshness) with the same keys ([gate.md](gate/release-records.md#the-signed-grant-feed-c-10-built)) |
| Workload sign-in | `ServiceAccountToken`, `GitHubActionsToken`, `GitLabCIToken` |
| The outage rule | the client's outage policy, then the gate's action for a known tier and **hold** for an unknown tier, or for every tier with a pin or `RequireToken`, unless it already holds a valid signed token for that exact change |
| Reports | `OutOfBand`, `Drift`, `UntracedApply`, `DigestMismatch` (`deploy.exception`) and `deploy.degraded`, through a durable outbox |

## A gate, end to end

```go
r, err := gate.New(gate.Config{
	Core: gate.ClientOptions{
		BaseURL:  "https://clearance.example.com",
		Token:    gate.ServiceAccountToken(""), // /var/run/secrets/tokens/clearance, re-read per request
		Provider: "db-gate",                    // the registered provider the gate reports as
	},
	OutboxDir: "/var/lib/db-gate/outbox", // required: the outbox cannot be disabled
})
if err != nil {
	return err
}
res, err := r.Run(ctx, myGate)
switch {
case errors.Is(err, gate.ErrNoDecision): // ctx ended before the core decided: nothing may land
case err != nil:                         // refused, malformed, or the token did not verify: nothing may land
case res.Proceed:                        // cleared, or allowed by the outage rule; Apply already ran
default:                                 // decided and not cleared: res.State
}
```

`Run` sends what the outbox holds, calls `Describe` and `Provenance`, registers the change, waits for the decision,
verifies the token of a cleared change and, when the gate is an `Applier`, calls `Apply` with the `Grant`: the change
id, the tier and the verified claims. `sdk/gate/example` is a whole gate built from this package alone, and its test
runs it against `clearance core --memory`: it registers a change, waits while CI is pending, applies it once cleared,
and reports a digest mismatch when the deploy applied something else.

The provider needs a `CLEARANCE_PROVIDERS` entry naming its principal, and that principal must be in
`CLEARANCE_VERIFIERS` to register changes ([core.md](core.md)).

## What the core registers today

The core loads kind packs (SDK-2) and takes a description of a loaded kind as `description` on `POST /v1/clearances`
([change-description.md](change-description.md#kind-packs-sdk-2-beta)). A description of any kind but the two
built-in ones is registered that way (SDK-8): the description is the registration, its target and source are the
request's app, env, cluster, repo, pr, head and base, and the request carries no `treeDigest` (the client leaves the
key out beside a description). A kind the core has not loaded is refused there (`DG-UNBOUND`), never cleared. A
description of `manifest-tree` or `terraform-plan` is registered through the request those kinds take, built with the
core's own mapping from items back to objects and resource changes, so it describes back to the same description (a
test holds this over the core's whole subject corpus). `ErrKindNotRegistrable` is deprecated: nothing returns it.

Before anything is sent the description is validated as the core validates it, and a `merkle/1` root is recomputed:
a description whose root is not its items' is refused locally.

`Provenance` carries what a registration says beside the description: the proposer and its kind, the provenance
reason and unvouched commits, the people behind the change, the agent and task, and the verifier's check results
(`ci`, `provenance`, `render`, `admission`; [gate.md](gate.md)).

## Waiting, and what is never a decision

`Wait` long-polls `GET /v1/clearances/{id}/wait` and returns when the change leaves `holding`. A long-poll that ends
with nothing new is asked again; a connection failure, a timeout, a 5xx, a rate limit, an answer that does not decode
or a token source that fails is waited out (100 ms doubling to 5 s, with jitter) and the long-poll resumed. Only the
caller's context ends a wait without the core: the error is then `ErrNoDecision`, and the gate lets nothing land. A
4xx (the change is unknown, or not this caller's) ends it with that error.

## The outage rule

The client's outage policy comes first (`ClientOptions`: 250 ms per attempt, one retry, a breaker after five
failures, as package `client` documents it). A 429, an answer that does not decode, and a 503 with a `Retry-After` (the
core is busy and wrote nothing) are answers, not an outage: the gate waits and asks again, and the rule below does not
start. When the core is still unreachable:

| The gate knows | Action |
| --- | --- |
| no tier (the core never answered the registration) | **hold** |
| any tier, and the gate pins the core's key or sets `RequireToken` | **hold**, unless it already holds a valid signed token for that exact change: without one the tier is only the core's word ([trust-model.md](gate/trust-model.md#when-the-core-does-not-answer)) |
| the tier, with neither setting | the stricter of the gate's configured action for the tier (`Config.Outage`) and the change's own `outage` from the core |

`Config.Outage` starts from the platform baseline (tiers 0 and 1 `allow-and-record`, tiers 2 and 3 `hold`) and may
only tighten it: `allow-and-record` for tier 2 or 3 is refused by `New`, and so is `allow-and-record` for
any tier beside a pin or `RequireToken`. An action the gate does not know holds.

**A token already held.** The core can answer with a cleared change and its token and then go silent. `Run` goes ahead
when that token verifies without the core: its key is in `Config.TrustedKeys`, or the Runner read the core's keys in the
last five minutes. It is a normal `Grant`, not a degraded one. If the key would have to be read from the core, or the
token has expired, `Run` returns the error and nothing lands. A Runner keeps no token from one `Run` to the next.

Only a change the core has not refused may land under the rule: one it last said was `holding`, or `cleared` with the
token not read yet. The tier is the one the core last gave: when it re-classified the change while it held, the new
tier's configured action applies (and the change's own action again once it is back at its registered tier).

- **allow-and-record**: `Run` puts a `deploy.degraded` report with `decision: allow` in the outbox first (if it cannot,
  nothing lands), then calls `Apply` with a `Grant` whose `Degraded` is true and whose `Claims` are nil.
- **hold**: `Run` keeps waiting. If its context ends while the core is still unreachable, it puts a `deploy.degraded`
  report with `decision: deny` in the outbox and returns `ErrNoDecision`.

The report's outage window is from the first failure the gate saw to the moment it acted. The core adds
`outage_policy` and says whether the gate conformed ([gate.md](gate/exceptions.md#degraded-mode-reports-deploydegraded)).

## The outbox

Every report is written to the outbox before it is sent: one file per report (`<seq>-<nonce>.json`: a counter that only
grows and a random nonce), written to a temporary file, fsynced, linked into place and the directory fsynced. `New` fails
when `OutboxDir` is empty, missing, not a directory or not writable. There is no option to turn it off.

**`OutboxDir` must outlive the job.** A report waits there until the core has it, and the one that matters most, the
`deploy.degraded` report of a change applied under allow-and-record, is made exactly when the core cannot be reached.
On a one-shot CI runner, put `OutboxDir` on a volume or in a CI cache that the next run of the same gate restores; a
directory on the runner's ephemeral disk loses every report not yet sent when the job ends. The path itself must be
durable too: create it (and fsync its parent) before `New`; `New` fsyncs the directory and tries its parent, but a
parent it cannot open is not an error.

`Flush` sends the reports in the order they were written. `Run` flushes at its start, whenever the core answers again
after an outage, and once more before it returns (even when its context has ended, and only when the outbox holds
something); each exception helper flushes after queueing; a long-running gate should also flush at start and from time
to time. That last flush can take up to 7 seconds: when the core could not be reached, the client sends nothing until its
breaker's cooldown ends (`BreakerCooldown`, 5 seconds by default), so `Run` waits for that and tries once. If the core still
does not answer, or the cooldown is 7 seconds or more, the report stays in `OutboxDir` for the next run. A report leaves the outbox once the core recorded it. Each report carries its own
`source.event_id` (with `source.name`, the provider), so a report the core recorded before a crash removed its file is
recorded once: the core answers the replay with the first record ([evidence.md](evidence.md)). A report the core
refuses for good (a 4xx other than 429) is moved to `rejected/` in the outbox, kept for a person, and named in the
error of that flush; the reports after it still go. A pending file that does not decode as a report is moved there
too. An outage, a rate limit or the context ending stops the flush and leaves the rest for the next one. The flushes
`Run` makes return nothing to its caller, and a later `Flush` does not name a report already moved: watch `rejected/`
(a file there is a report the core will never have), and log the error of every `Flush` the gate calls itself.

One runner should own an outbox directory. Two may share one without losing a report: names carry a random nonce and
a file is linked into place only under a name no other file has, so neither overwrites or removes the other's
reports, pending or rejected. But order holds only within each runner's own reports (the counters are each runner's
own), and two flushing at once may both send a report, which the core records once (`source.event_id`).

## Reports

| Helper | `exception.kind` | Carries |
| --- | --- | --- |
| `OutOfBand(ctx, rep, objects)` | `out-of-band` | the objects with no grant (at least one) |
| `Drift(ctx, rep, addresses, objects)` | `drift` | what drifted (at least one address or object) |
| `UntracedApply(ctx, rep, actor)` | `untraced-apply` | the principal behind the write; `rep.Addresses` when set |
| `DigestMismatch(ctx, rep, expected, observed)` | `digest-mismatch` | the change (`rep.ChangeID`) and both digests; `rep.Addresses` when set |

`Outcome(ctx, OutcomeReport{ChangeID, Description, Applied, Digest, Extra})` reports what an apply did as a
`deploy.outcome` record, through the same outbox: the record names the change, its subject (kind and root) and its
destination and app from the cleared description, and `outcome {applied, digests {sha256}}`, with `Digest` the
digest of what was applied (the description's root when empty). The core attaches it to the change and sets
`matched` when that digest is the cleared one; a gate that sees a difference also reports `DigestMismatch`. `Extra`
adds members to `outcome` (the CLI gate sends `mode` and `exit_code`); like every member, they are claimed.
`Clearance(ctx, changeID)` reads a change's state and live token, retried through an outage until ctx ends. When the answer has
no token, compare its `App`, `Env`, `Cluster` and `Repo` with your own target before you act on `cleared`, and stop if any
differs. This applies to `Wait` too; `Run` does it for you by registering its own target.
`AppliedChanges(ctx, scope, env, kind, since, until)` (SDK-11, experimental) lists the target's changes recorded
applied in the window, in outcome order, with `Complete` false when the core's answer was cut: what a readback folds
([cli-gate.md](cli-gate.md#readback-and-drift-sdk-11-experimental)). The core answers a principal its provider's
`protection` entries name for the scope.
`Readback(ctx, ReadbackReport{ChangeID, Description, At, Values, Failed})` (experimental) records what a readback checked, as
`deploy.readback` through the same outbox. `Values` are `CheckedValue{Type, ID, Pointer, Matched}`; `Failed` is one of the
`Readback...` reasons, with no values. The change is of a kind loaded from a pack: the built-in kinds declare no values. There is no field for a value, a digest or an error's text: log those on the runner. The
helper finds which fields are sensitive in the description, refuses a value the description does not declare, and cuts a long
list, differences first. Whatever error `Readback` returns, such as
the refusal of a core that does not take the record, treat it as a warning and never as a failed apply.

`Report` is what every exception carries: principal, target, result, app, the destination (a cluster and
environment, or a Terraform workspace) and optionally the change, a detail, when it was detected and `Addresses`
(Terraform addresses or a readback's items, at most 4000). The record types
and what the core does with them are in [gate.md](gate/exceptions.md#exceptions-deployexception). A helper returns nil once the
report is on disk, sent or waiting for the core; it returns an error when the report could not be written or the core
refused it. Only the report's own outcome is returned (also when another flush, running at the same time, sent it): an older
report the core refuses during the same flush is moved to `rejected/`, not named by this call.

## Tokens and the grant feed

`VerifyToken(ctx, changeID, description, token)` checks the token the core served for a change against what the gate
described: the signature (against the trusted keys, below), the issuer (`Config.Issuer`, default `clearance`), expiry
with 30 s leeway, the nonce (the one the core served beside the token, the clearance's live issuance), the change id,
the commit (but see below), the target (scope, environment, app), the subject kind and its root (`tree_root` for `manifest-tree` and
for a kind loaded from a pack, `plan_digest` for `terraform-plan`), and the repository (compared without case). No
token is `ErrNoToken`. `Run` calls it for every cleared change. The `Grant`'s tier is the token's: `Run` refuses a
change whose answered tier is not the one its token is signed for.

For a `manifest-tree` described without a pull request (`source.pr` 0, such as a pushed merge commit) the commit is not
compared: the core answers with the change that cleared the same tree on its pull request, and that token names the
pull request's head. The tree, target and repository still have to match. A placeholder root (one repeated digit, or
the digest of nothing) keeps the commit check. In this case `Claims.Subjects.Commit` in the `Grant` is the pull
request's head, not the commit described: apply the content the gate described, and do not check out the token's commit.

**The trusted keys** (Beta, SDK-19, [trust-model.md](gate/trust-model.md)). Without a pin they are the keys the core
serves at `GET /v1/keys`: a substituted core could serve its own. `Config.TrustedKeys` (read with
`LoadTrustedKeys(path)` from a PEM or JWKS file, as `clearance keys thumbprint --out` writes one) and
`Config.TrustedThumbprints` (RFC 7638 thumbprints) pin them: a held key is used directly, a fetched key only when its
thumbprint, recomputed from the key, is pinned, and a token or feed signed by any other key is `ErrUnpinnedKey` (it
also matches `ErrUnknownKey`). A pin also requires a token, as `Config.RequireToken` does. `Runner.RequireToken` says
so (true when either is set) to a gate that could otherwise proceed without one; `Run` already refuses a cleared change
without a verified token.

The key set is fetched and kept for 5 minutes. A token or a feed signed with a key id the cached set does not hold
refetches it at once (concurrent misses share one fetch): a core that rotated its signing key is followed, and a
token of a key the core no longer publishes is refused (`ErrUnknownKey`) from the next fetch on, at most 5 minutes
after the core dropped the key.

`VerifyFeed(ctx, raw, opts)` checks a signed grant feed, as `GET /v1/grant-feeds/{cluster}` serves it, with the same
trusted keys (pinned or not): the signature, the issuer, the cluster, the sequence against the highest one the reader accepted in the same
epoch (`opts.MinSeq`, `opts.Epoch`), and freshness. `Feed.Match` then checks the tokens served beside it. The steps a
reader follows are in [gate.md](gate/release-records.md#the-signed-grant-feed-c-10-built).

A token in the feed says that its objects may be live on the cluster. It does not say that the change is a clearance to deploy now. The
feed also lists replaced changes: the version that runs until its successor is applied, and one that may be in use while the core
asks the cluster's agent. So use the feed for what is already on the cluster, such as an admission check or a drift check. Before
you deploy a change, read its clearance from the core: for a replaced one the core serves no token.

## Workload sign-in

| Source | Token |
| --- | --- |
| `ServiceAccountToken(path)` | a projected Kubernetes service-account token, audience-bound, re-read on every request; `""` is `/var/run/secrets/tokens/clearance` |
| `GitHubActionsToken(audience)` | the job's OIDC ID token from the runner's endpoint (`ACTIONS_ID_TOKEN_REQUEST_URL`, `_TOKEN`; the job needs `permissions: id-token: write`), kept until a minute before its `exp` |
| `GitLabCIToken(variable)` | the job's OIDC ID token from the variable its `id_tokens:` entry declares; `""` is `CLEARANCE_ID_TOKEN` |

The core trusts each issuer only by its own configuration ([gate.md](gate/subjects.md#register-from-gitlab-ci-os-9-built-live-check-not-run)).
Cloud workload identities are not here yet.

## The test kit, `gatetest`

Status: **Built, Beta** (SDK-4). `sdk/gate/gatetest` runs the gate role of the conformance suite
([provider-protocol.md](provider-protocol/conformance.md#gate-sdk-4), what `clearance conformance --role gate` runs) against a gate
built on this package, from `go test`: the suite's in-memory core (it signs tokens with a key of its own), a fake
environment, an outage (the core drops every connection) and a slow core (the read routes stop answering). The report
names the level the gate reached, L1 or L2, and `gatetest.Run` fails the test below `Options.Level` (default L2).

The kit hands the gate one change at a time, as an `Env`, and a `Flow` puts it through the way the gate does in
production: it builds the gate's input from `Env.Change` (the core's own description of the change, its provenance and
the artifact), runs the gate with `Env.Runner` (the kit's Runner: the suite's core, an outbox that lasts the run,
`Options.Outage`), deploys with `Env.Deploy` (which answers the digest the environment observed) and reports the
outcome with `Env.Runner.Outcome` ([Reports](#reports)).

```go
func TestConformance(t *testing.T) {
	gatetest.Run(t, gatetest.Options{Name: "db-gate", Kind: gate.KindManifestTree},
		func(ctx context.Context, env *gatetest.Env) error {
			g := newGate(env) // Describe gives env.Change.Description; Apply reads env.Artifact() again,
			                  // refuses a digest that is not the cleared root, then env.Deploy
			if env.Change.Wait > 0 { // the suite bounds the wait: its end is not a decision
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, env.Change.Wait)
				defer cancel()
			}
			res, err := env.Runner.Run(ctx, g)
			if err == nil && res.Applied && !res.Grant.Degraded {
				d := env.Change.Description
				err = env.Runner.Outcome(context.WithoutCancel(ctx), gate.OutcomeReport{
					ChangeID: res.Grant.ChangeID, Description: &d, Applied: true, Digest: g.observed})
			}
			return err
		})
}
```

What a gate must do to pass, beyond what `Runner.Run` already does: read its artifact again before it applies and
refuse one whose digest is not the cleared root (`Env.Artifact` is the changed artifact when the suite changed it),
report a `digest-mismatch` (`Runner.DigestMismatch`) when the environment observed another digest, and honour
`Change.Wait`. The applied state is whether the flow called `Env.Deploy`. A change landed under the outage rule has
no outcome to report: its `deploy.degraded` report is in the outbox.

`Options.Roots` (beta) lets the suite check the gate's root function, which the core cannot recompute. It maps `tree/1`
or `plan/1` to a function from the artifact's bytes to the bare hex root. Give it the function the gate uses in
production. The suite runs the [golden vectors](change-description.md#canonicalization-and-the-golden-vectors) of the
kind's function through it (`gate.root-vectors`). Unset, the root is not checked.

```go
opt := gatetest.Options{Name: "db-gate", Kind: gate.KindManifestTree,
	Roots: map[string]func([]byte) (string, error){"tree/1": treeRoot}}
```

`sdk/gate/example/main_test.go` runs the example gate this way to L2 (`TestTheExampleGateConformance`), and a broken
copy that deploys when its wait ends, which fails `gate.wait-timeout-not-a-decision` and reaches no level
(`TestABrokenGateFailsConformance`).

## Importing the module

The SDK is a package of the root module, so a gate's `go.mod` lists the module's requirements; Go builds only the
packages the gate imports. It imports the module's internal packages, which are not part of any surface: what is
stable or beta is the exported API of `sdk/gate`, described here.
