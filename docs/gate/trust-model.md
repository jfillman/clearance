---
summary: "What a gate trusts when it acts on a cleared change, and how pinning the core's key and requiring a verified token narrow it."
brief: >-
  By default a gate trusts the core it calls over TLS: it believes the change's state and, when it checks the
  clearance token, the keys that same core serves at GET /v1/keys. A substituted core, or anything in the path that
  answers for it, could therefore clear a change. A gate can pin the core's token signing key (a public key file or
  RFC 7638 thumbprints) so that only a token signed by a pinned key counts and a missing token refuses, or require a
  verified token without a pin. The page covers what each option adds, how to get the pin, how to rotate it,
  the Argo CD agent's metrics for its trusted keys, and the default that changes at 1.0. The options are Beta and off by default in 0.77.0.
audience: [operate, author]
depth: 3
component: trust
---

# What a gate trusts

**Status: Beta, off by default.** The Terraform gate (`clearance hold`, `clearance release`), `clearance register`,
the CLI gate (`clearance gate hold`, `release` and `run`, [cli-gate.md](../cli-gate.md)), their GitHub actions, the Go
gate SDK (`sdk/gate`) and the Argo CD plugin, its wait Job and the Argo CD agent
([below](#argo-cd-the-plugin-the-wait-job-and-the-agent)) take the options below.

## By default: the core it calls

A gate asks the core whether a change may proceed. Out of the box it trusts the answer of whatever answers at the URL
it was given, over TLS:

- The Terraform gate and `clearance register` proceed on the change's state (`cleared`) and its digest (the plan file's
  or the rendered tree's), as the core reports them. They do not check the clearance token.
- The CLI gate and the Go gate SDK check the clearance token, but against the keys the same core serves at
  `GET /v1/keys`. The CLI gate proceeds on the change's state and root, and on `release` its target, when the core issues no token.

Either way, a substituted core, or anything in the path that can answer for the core (a misissued certificate, a
proxy that is not what it claims), can clear a change: it reports `cleared` and, if asked, serves its own key and a
token signed with it.

A command with neither option keeps today's behaviour: the Terraform gate, `release` included, and `register` do not
verify the token, and the CLI gate verifies it against the core's own keys. It prints one line on stderr saying the
token is not pinned or required, with a link to this page; its exit codes and stdout are unchanged. Verifying by default is a later step, proposed for 1.0 (below).

## What a pin adds

A pin is the core's token signing key, held by the gate and set out of band:

| Option | Flag | Environment | Action input | `sdk/gate` |
| --- | --- | --- | --- | --- |
| A public key file (PEM `PUBLIC KEY` blocks or a JWKS), used directly | `--trusted-key-file` | `CLEARANCE_TRUSTED_KEY_FILE` | `trusted-key-file` | `Config.TrustedKeys` (`LoadTrustedKeys`) |
| RFC 7638 thumbprints (repeatable) | `--trusted-key-thumbprint` | `CLEARANCE_TRUSTED_KEY_THUMBPRINTS` (comma separated) | `trusted-key-thumbprint` (comma separated) | `Config.TrustedThumbprints` |
| Require a verified token | `--require-token` | `CLEARANCE_REQUIRE_TOKEN` (`true` or `false`) | `require-token` (`true` or `false`) | `Config.RequireToken` |

A flag replaces its environment variable. An action input that is empty passes no flag, so a job's environment
still applies. A key file that does not read, a private key given as a pin, a thumbprint that is not 43 characters
of unpadded base64url, or a `CLEARANCE_REQUIRE_TOKEN` that is not a boolean is a usage error (exit 2). A typo never
falls back to no pin. A key of a JWKS file that is of [a kind the gate does not know](../core/tokens.md#verifying) does not count: the gate
names it on stderr, and a file with no other key is an error.

With a pin, a token verifies only against a pinned key:

- a key from the key file is used directly, and the core's key set is not read when every pinned thumbprint has its
  key in the file;
- a key the core serves at `GET /v1/keys` counts only when its thumbprint, **recomputed from the key** and not read
  from its `kid`, is pinned.

A token signed by any other key is refused, even when the core serves that key (`not signed by a pinned key`;
`ErrUnpinnedKey` in the SDK). So a substituted core, or its `/v1/keys`, cannot clear a change the real core never
cleared ([what a pin does not prove](#what-a-pin-does-not-prove) has the limit). The SDK applies the same rule to the
signed grant feed (`VerifyFeed`).

The token is then checked as the SDK always checked it: the issuer (`clearance`), expiry, the nonce the core served
beside it, the change id, the subject kind and its root. The root is the one the gate computed itself: the plan file's
digest for `release`, the plan's digest for `hold`, the rendered tree's root for `register`, the description's root for
`clearance gate`.

What else the token must be for depends on what the command knows:

- `clearance hold` and `clearance register` require the token's app, environment, cluster, repository and commit to be
  the ones they registered, not the ones in the core's answer. So a genuine token for the same content cleared for
  another target is refused. One exception: `register` without a pull request (`--pr 0`, a pushed commit) does not
  compare the commit, because the core may answer with the change that cleared the same tree for the same target and
  repository on its pull request.
- `clearance gate` requires them to be its own description's, the commit included.
- `clearance release` knows only the plan file and the change id. It requires the token's app, environment, cluster and
  commit to equal what the core says of the change, so the target is the core's word there. The plan file's digest and
  the change id are what bind it.

## Pin, require, or both

| | No token (a core with no signing key) | A token that does not verify, or from an unpinned key | A token that verifies |
| --- | --- | --- | --- |
| Neither option | proceeds, as before (one line says the token is not pinned or required) | not checked (Terraform gate, `register`); refused (CLI gate, SDK) | proceeds |
| A pin | **refused**, exit 1 | **refused**, exit 1 | proceeds |
| `--require-token` | **refused**, exit 1 | **refused**, exit 1 | proceeds (checked against the core's keys when there is no pin) |
| Both | **refused**, exit 1 | **refused**, exit 1 | proceeds |

Use a pin. It implies `--require-token`, because a substituted core that cannot sign with the pinned key could
otherwise send no token at all; `--require-token=false`, or `CLEARANCE_REQUIRE_TOKEN=false`, does not undo that.
A command given that flag beside a pin says on stderr that it has no effect. `--require-token` alone still trusts the keys the core serves. A gate with a pin therefore needs a core that has a
signing key. The SDK's `Run` and `VerifyToken` already refuse a cleared change without a verified token;
`Runner.RequireToken` (true with a pin, or with `Config.RequireToken`) is there for a gate built on the SDK that could
otherwise proceed on the state alone.

Where each command checks:

- `clearance release` checks before it says the plan may be applied. This is the check that matters: the apply runs
  after it.
- `clearance hold` checks once the change is cleared, so a wrong pin fails at hold and not at the apply. A plan held
  for people is checked at `release`, after they clear it.
- `clearance register` verifies a token **only for a change cleared at registration** (exit 0). It does not wait, so it
  never sees a held change cleared: a change held for people (exit 3) is not checked by `register`. The GitHub App's
  deployment protection rule, which runs in the core, decides it later, and the gate's pin does not reach that answer.
- `clearance gate release` checks on every run, like `clearance release`. `clearance gate hold` checks once the change is
  cleared; with either option that includes `--no-wait`, which otherwise leaves the check to `release`. `clearance gate
  run` does both and starts the apply only after the check passes. `clearance gate report` checks no token.

## Argo CD: the plugin, the wait Job and the agent

Without a trusted key the plugin acts on the state the core answers, and prints one warning on each run. The agent checks
signatures, but with the keys that clearance-api, which also serves the feed, gives it. Set the same keys on both.

| | Setting | With a trusted key |
| --- | --- | --- |
| Plugin sidecar | `CLEARANCE_TRUSTED_KEY_FILE` (a read-only mount) or `CLEARANCE_TRUSTED_KEY_THUMBPRINTS`; `CLEARANCE_TOKEN_ISSUER` when the core sets one | a cleared change is acted on only with a token that a trusted key signed, for the tree the plugin has just rendered and its own app, environment, cluster and repository. The tier and the expiry are the token's |
| Wait Job | nothing: the plugin passes it the thumbprints, and the tree and target to check | it ends only on such a token for the change it waits for |
| Agent chart | `trustedKeys.configMap` (and `key`) or `trustedKeys.thumbprints` | a grant is written only from a feed and tokens that a trusted key signed |

- **The tree and not the commit.** A token names the pull request's head and Argo CD syncs the merge commit, so the rendered
  tree is what binds the two. A merge commit whose tree was cleared on its pull request still syncs.
- **No token, or one that does not verify**: the plugin writes no manifests and fails with `CMP-REFUSED-TOKEN`, so Argo CD
  shows a ComparisonError and syncs nothing. The last-known-good render never answers it.
- **What the plugin remembers** is kept with its token and checked again on every use. A remembered render is used only when
  its manifests still hash to the cleared tree.
- **A change cleared more than 7 days ago** that is not the running version (its
  [horizon](../core/tokens.md#nonce-replay-and-a-new-head)), or before the core had a signing
  key, has no live token, but its app is still rendered. For it the core answers the plugin's registration with a signed statement
  that this tree is cleared for this target and may be rendered (`render`). It is not a clearance token: the wait Job, the agent and
  the other gates refuse it, and no grant follows from it.
  On a cluster without the agent and its [admission rule](argo-agent.md), rendering is applying: Argo CD syncs what the plugin
  writes. There, a change that was cleared and never applied can still be applied after its 7 days, with or without a trusted
  key, as in earlier releases. The agent and the admission rule are what stop it.
- **While the core is unreachable** a tree already cleared is served only while its token is valid (`CLEARANCE_TOKEN_TTL`, 15
  minutes by default) and only at tiers 0 and 1. After that Argo CD shows `CMP-REFUSED-OUTAGE-HOLD` and syncs nothing
  new. Running workloads are not touched.
- `CLEARANCE_REQUIRE_TOKEN=true` without a trusted key checks the token with the keys the core serves. It catches a mix-up and
  proves nothing about who answered. The wait Job and the agent do not take it.

With or without a trusted key, the plugin refuses an answer about another app, environment, cluster, repository or tree
than it asked about (`CMP-REFUSED-ANSWER`), serves only tiers 0 and 1 in an outage, and serves nothing the core last
confirmed more than 24 hours ago.

The agent counts the feeds it refuses because no trusted key signed them ([its metrics](#the-agents-metrics)).
`clearance-cmp doctor` warns when no trusted key is set, and fails when the core signs with a key that is not trusted.
The order to turn it on is in [upgrade.md](../upgrade/notes-0-76-to-0-77.md#0770-trusted-keys-for-argo-cd).

### The agent's metrics

Off by default. `metricsListen` (the agent's `--metrics-listen`, `CLEARANCE_AGENT_METRICS_LISTEN`), a `host:port` such as `:9103`, serves
`/metrics` over plain http on the agent's pod, with no authentication. The chart renders a PodMonitor for it only with `alerts.enabled`
and `optIn.enabled` also set; otherwise scrape the container port `metrics`, or set `podAnnotations`.

| Metric | Type | Meaning |
| --- | --- | --- |
| `clearance_agent_trusted_keys` | gauge | The keys the feed must be signed by (`trustedKeys`). 0: any key clearance-api serves is taken |
| `clearance_agent_feed_reads_total` | counter | Reads of the grant feed since the agent started, by `result` (below) |
| `clearance_agent_feed_verified_timestamp_seconds` | gauge | When the feed last verified. Absent until it has once |
| `clearance_agent_unadopted_applications` | gauge | Applications created in the [adoption form](annotation-opt-in.md#a-new-application-held-from-its-first-version) that the last pass did not adopt, by `reason`: `waiting_for_core` (the core has not taken the pair) or `blocked` (anything else; the agent's status says what). Only with the opt-in on |

`result` is `verified`; `untrusted_key` (signed by a key that is not trusted, or that clearance-api does not serve); `refused` (any other failed
check: expired, replayed, incomplete, another cluster's); or `unavailable` (the feed or the keys could not be read). Every result but
`verified` leaves the grants as they are, and they run out. `verified` is about the feed only: grants can still not be written
([when the protected namespaces cannot be listed](argo-agent.md#a-clearance-must-fit-the-namespace)). A rise of `untrusted_key` after the core's key was replaced means the new key
is not in `trustedKeys` yet; at any other time, find out what answers at `apiURL`. With `ha.enabled` only the replica that holds the
Lease reads the feed and counts the Applications, so take the sum of the counter and the maximum of the gauges over the pods.

## When the core does not answer

While the core cannot be reached a gate gets no new token to check. The baseline [outage policy](../gate-sdk.md#the-outage-rule)
lets an SDK gate (`Run`) apply tiers 0 and 1 and record them. It goes by the tier the core last gave, and no signature
covers that: something in the path that can answer for the core and then stop answering could name a low tier.

- **With a pin or `Config.RequireToken`, an SDK gate holds every tier, unless it already holds a valid signed token for
  that exact change.** `New` refuses a `Config.Outage` that says `allow-and-record` beside either one.
- **When a gate already holds one**: the core answered with the cleared change and its token, and then went silent. The
  gate goes ahead if the token verifies without the core. A pinned key file is enough. With thumbprints, or with
  `Config.RequireToken` alone, the key comes from the core, so it must have been read in the last five minutes. If the
  key cannot be read, or the token has expired, the gate refuses. It keeps no token from one run to the next.
- **With neither**, tiers 0 and 1 still go through and are recorded (`deploy.degraded`), and tiers 2 and 3 hold.
- The CLI gates land nothing without the core's answer, whatever the options.

The cost is availability: a pinned SDK gate without such a token stops applying low-tier changes for as long as the core
is down.

## Getting the pin

Take the pin from the source, not from the core the gate checks:

- **From the key file, before deploy (preferred)**: `clearance keys thumbprint --key-file signing.pem` prints the
  thumbprint; `--out core-key.pem` writes the public key, which is what `--trusted-key-file` takes. Commit the public
  key or the thumbprint next to the workflow; neither is secret.
- **From a running core, once, out of band**: `clearance keys thumbprint --url https://<core>`, from a place you
  already trust and never from the gate's own path.

`GET /readyz` reports `tokenSigning.keyId`, the thumbprint the core signs with. Compare it with the pin you hold; it is
a report and not a pin. See [Getting the pin](../core/tokens.md#getting-the-pin).

## Rotation

1. Make the new key. Pin both thumbprints (`--trusted-key-thumbprint old --trusted-key-thumbprint new`, or both keys in
   the key file).
2. Roll the core onto the new key. Tokens signed by either key verify.
3. Once no change cleared under the old key is still waiting to be applied, drop the old thumbprint.

A gate pinned to the old key alone refuses every change once the core signs with the new one. That is the point of
the pin, and the reason to pin both keys while you rotate.

## What a pin does not prove

- **That a clearance is still live.** A pin proves the core issued the token, not that the clearance still stands. The
  nonce a gate compares comes in the same answer as the token, and no signature covers that answer. So whatever can
  answer for the core can present a token again after the core revoked it (a newer head superseded the change, for
  example), until the token expires. It works only for the change the token names: the same change id, content and
  target. `CLEARANCE_TOKEN_TTL` (15 minutes by default, 24 hours at most) bounds one token's life; keep it short.
- **That a report reached the core.** A gate keeps each report in its outbox until the core accepts it, and no
  signature covers that acceptance. Whatever can answer for the core can accept a report the core never sees, and the
  gate then stops sending it. The core's own record is the one to check: a deployment the core has no record of needs
  a look, even when the gate's log says it was reported.

## At 1.0

In 0.77.0 both options are off by default. A change of the default at 1.0 is proposed and not decided: a gate would
refuse to proceed without a pin and a verified token unless the operator opts out (`--require-token=false`, with a
warning on every run). Set the options now and such a change would not affect you.

## Not built

- The CLI gates accept the default issuer `clearance` only. A core run with another `CLEARANCE_TOKEN_ISSUER` cannot be
  used with these options from the CLI yet. The SDK takes `Config.Issuer`.
