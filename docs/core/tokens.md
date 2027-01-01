---
summary: "Fresh sign-in for person writes, the clearance token's format, claims and verification, and change attestations with trusted roots."
brief: >-
  Person writes need a fresh sign-in and name the delegate who acts. The clearance token is a DSSE envelope with a
  JWT projection: the page gives its claims, how approvals name the person, nonce and replay handling, how to
  verify it and the key. Change attestations are signed after a deploy outcome; the static backend is tested, the
  keyless path only against fakes. It also covers the trusted root and what keyless signing needs.
audience: [operate, author, audit]
depth: 3
component: core
---

# The Go core: sign-in, the clearance token and attestations

## Fresh sign-in and the surface (G3, G4)

Two additions to every **person write** (clear, deny, resolution and bulk resolution, break-glass open and close).

### Fresh sign-in (G3)

A person's write may be refused when the sign-in behind it is too old. The core evaluates it from the ID token it
verified, so it holds from every surface (the CLI, a portal, a Slack action) and cannot be skipped by a client.

- **The sign-in time** is the token's `auth_time` when the IdP sends it (the moment the person authenticated), else its
  `iat`, the moment the token was made, if you [accept that](#sign-in-time-not-sent). Both are
  verified by the authenticator. A token with neither integer, or one dated in the future beyond the 30 s leeway, is not
  fresh.
- **The limits**, per action class, each a Go duration from `1m` to `24h`, **unset by default: no requirement** (a
  deployment that has not chosen sees no change):

| Variable | Applies to |
|---|---|
| `CLEARANCE_FRESH_AUTH_TIER2` | clearing a tier 2 change. **Recommended `8h`** |
| `CLEARANCE_FRESH_AUTH_TIER3_BREAKGLASS` | clearing a tier 3 change, and opening or closing break-glass. **Recommended `15m`**, once [the test of a new sign-in](../install/settings.md#how-old-a-sign-in-may-be) has passed. When unset, a tier 3 clear falls back to the tier 2 limit (a higher tier is never less strict than a lower one) and break-glass has none |

  Deny, resolutions, and clearing tier 0 and 1 (by policy) have no class. The check runs after the person is identified
  and the admin check (break-glass) has passed, before any state is read for the write, so a refused write records
  nothing.
- **The refusal** is `401`, `{"error": "your sign-in is 22m0s old; this action needs one at most 15m0s old", "rule":
  "DG-AUTH-NOT-FRESH", "max_age": "15m0s", "age": "22m0s", "hint": ...}`. The CLI turns it into "sign in again
  (`clearance login --fresh`)" and exit 4; the person signs in again and repeats the action. A provider that still has a session may
  put the old `auth_time` in the new token of a plain `clearance login`; [`--fresh`](../cli/commands.md#login-fresh) asks it for a new
  sign-in, and needs one redirect address registered at the provider. Only Keycloak was tried. With a provider that sends no
  `auth_time`, such as Dex, `--fresh` fails. With [`accept`](#sign-in-time-not-sent), run plain `clearance login` and repeat the action.
- **Delegates.** A delegate (a portal's backend) names the person; it holds the person's session, not their ID token, so it
  cannot prove their `auth_time`. By default (`CLEARANCE_FRESH_AUTH_DELEGATES=exempt`) a delegate-named write is **not**
  checked: the limits apply to direct person tokens only, and nothing about the delegate path is weakened. With
  `require`, the delegate must forward the person's sign-in time in `X-Clearance-Auth-Time` (unix seconds) and it is
  checked against the same limits; a write without it is refused the same way (no `age` in the answer). That time is the
  delegate's word, trusted exactly as far as the delegate already is for naming the person. a portal's backend may not send
  it yet; turning `require` on before it does would refuse every delegated tier 2/3 clear.
- `core --memory --insecure-dev-auth` tokens have no age: a dev person token just signed in, so the limits never refuse it.

### When the provider does not say when a person signed in {#sign-in-time-not-sent}

Beta. A provider that keeps a session can make a new token without asking the person anything. If that token has no `auth_time`,
the core sees only `iat`, and an old sign-in looks new. `CLEARANCE_FRESH_AUTH_TOKEN_TIME` (chart: `gate.freshAuthTokenTime`) says
what such a token is worth where a limit applies. Without a limit it does nothing.

| Value | A person's token without `auth_time` |
|---|---|
| `accept` | its `iat` is checked against the limit |
| `refuse`, or unset | the action is refused, `DG-AUTH-NOT-FRESH`, with `"sign_in_time": "not-sent"` and no `age` in the body. Signing in again does not help, and the CLI and the web UI do not ask for it |

Before 0.82.0, unset was as `accept`. While a limit is set and such a token is refused, the core logs one warning at every start, with a
link to [the check](#sign-in-time-check). It cannot know whether your provider sends `auth_time`, so the warning is there even when
all is well. It never stops the start.

> **This can close break-glass too.** With a provider that sends no `auth_time`, nobody can then clear a change with their own token
> when a limit applies to it, and with `gate.freshAuthTier3Breakglass` set **nobody can open or close break-glass** that way. A window
> that is open still ends at its time limit. A write through a delegate is not affected: it follows `CLEARANCE_FRESH_AUTH_DELEGATES`.
> When you set a limit, [check with a real sign-in that `auth_time` is there](#sign-in-time-check). The way back is the setting: an
> operator sets `accept`, and the core restarts.

**Which providers send it.** Keycloak was tried, and Dex 2.45.1 (it sends none). The others are from their own documents or source, not tried:

| Provider | `auth_time` in the ID token |
|---|---|
| Keycloak | yes |
| Okta | yes, in every ID token |
| Dex | from 2.46, and only with its experimental sessions on (`DEX_SESSIONS_ENABLED`). Without sessions Dex asks at its own provider each time, and an install sets `accept` |
| Microsoft Entra ID | only after you add it to the app as an optional claim |
| Auth0 | when the sign-in asks for a new one, as `clearance login --fresh` and the web UI do. For a plain `clearance login` its page does not say |
| Google | only when the request asks for the claim, which Clearance does not do |

### Check whether your provider sends the sign-in time {#sign-in-time-check}

The record of each write that a limit was checked for (`deploy.clear`, `breakglass.open`,
`breakglass.close`) says in `sign_in_source` where the time came from: `auth_time`, `iat`, `delegate` (a delegate forwarded it) or
`dev`.

1. Sign in, and make one write that has a limit: clear a change, or open break-glass and close it again.
2. If it is refused with `"sign_in_time": "not-sent"`, the provider does not send `auth_time`. Make it send it, or set `accept`.
3. If it passes, read `sign_in_source` in its record. `auth_time` is what you want. `iat` means that it passed only because of `accept`.
4. Do it once for each way your people sign in: `clearance login` and the web UI can get different tokens.

Do this before you need break-glass. It has its own limit, so a clear that passes without one proves nothing about it.

### Who a delegate may name (G8)

The core applies its **admin check** (`CLEARANCE_ADMINS`) to the person a delegate names, for break-glass and
resolutions, and the approver rules (owner or outside group from the directory, not the proposer or a source author, merger or promoter, not twice) for clears,
exactly as for a person who signs in themselves (`TestG8TheCoreChecksThePersonADelegateNames`). It did **not** apply the
OIDC allowlist (`CLEARANCE_OIDC_ALLOWED_USERS`): that runs in the authenticator, on a token, and a delegate-named person
never presents one. `CLEARANCE_DELEGATE_PERSON_ALLOWED` closes that: globs (`user:<login>`) the named person must match,
else `403 DG-PERSON-ALLOWED`. It is **unset by default** (any `user:<name>` a delegate says, as before) because the name a
delegate sends (a Backstage user entity) need not have the shape of the OIDC claim the allowlist matches (an email), and
turning it on blindly could lock the portal out. Set it to the names the portal actually sends.

### The surface (G4)

Any person write may say where it came from, in two headers: `X-Clearance-Via` (`cli`, `web`, `slack`, `api`, or a name in
`CLEARANCE_VIAS_EXTRA`; else `400 DG-VIA`) and `X-Clearance-Surface-Ref` (printable text, at most 512 bytes, such as a Slack permalink; needs a
`via`, else `400 DG-SURFACE-REF`). The core records them as a **claimed** `surface` {`via`, `ref`} on the evidence record
([evidence.md](../evidence/fields-by-revision.md#the-surface-of-a-persons-write-revision-7-g4)): `deploy.clear`, `deploy.deny`, every
`resolution` of a call, `breakglass.open` and an early `breakglass.close`. Nothing verifies it; the verified identity is
the person. The CLI sends `cli`; a portal's backend names itself in `CLEARANCE_VIAS_EXTRA` and
sends that name for the person it names; a Slack service sends `slack` with the message permalink.

A clear may also carry `{"reason": "..."}` (at most 4000 characters), recorded as the claimed `reason` of `deploy.clear`.

## The clearance token

**Status: Built** (C-1), first released in v0.31.0 (v0.30.0 does not have it). It signs only once the signing key
exists ([install.md](../install/chart.md#the-clearance-token-signing-key)). The Argo CD grant sync (G-ARGO-3), the Config
Management Plugin (G-ARGO-4), the PreSync wait (G-ARGO-5) and the Terraform gate (G-TF-2) are its consumers, all built.

When the deployment gate clears a change (`deploy.clear`, by policy or when the last person needed approves), the
core signs a short-lived token that says so and what it is bound to. Package `internal/token`; the gate's side is
`internal/gate/token.go`.

### Format: a DSSE envelope, with a JWT projection

Decided in the build spec (section 14, C-1) and kept here: one set of claims, signed twice with one key.

- **The DSSE envelope** (`payloadType` `application/vnd.clearance.token.v1+json`): the payload is the claims JSON,
  the signature is ECDSA over SHA-256 of DSSE's pre-authentication encoding, ASN.1 DER, as Sigstore writes it. This
  is the format the attestation signer (C-2) uses, so one signing path serves tokens and attestations, and any
  DSSE verifier checks it.
- **The JWT projection**: a compact JWS, header `{"alg": "ES256", "kid": <key id>, "typ": "clearance-token+jwt"}`,
  the same claims as its payload. For the PreSync hook and anything else that speaks JWT.

Both carry the same claims. A verifier may check either one and gets the same answer.

### Claims

| Claim | What it is |
|---|---|
| `_type` | `clearance.token/v1` |
| `iss` | `CLEARANCE_TOKEN_ISSUER` |
| `sub` | the clearance (change) id |
| `iat`, `exp` | NumericDate seconds. `exp` is at most `iat` + `CLEARANCE_TOKEN_TTL`, never past the change's horizon (below) unless its target runs the change, and never more than 24 hours after `iat`, whoever signed it |
| `nonce` | 128 random bits, base64url: this clearance's issuance (below) |
| `clearance` | `{id, cleared_by: "policy" \| "people", decided_at}` |
| `subjects` | `{kind: "manifest-tree", repo, pr, commit, base, tree_root, images}`: the binding is `tree_root` (a Terraform change's is `plan_digest`, from G-TF-1); `commit` and `images` (every image the objects name, sorted) are cross-references |
| `objects` | each object the change touches: `{apiVersion, kind, namespace, name, rendered, changed, op}`; `rendered` is its rendered hash as the verifier reported it |
| `target` | `{cluster, env, app}` |
| `tier` | 0 to 3 |
| `policy` | `{ref, version, engine, verdict, bundle}`: the deploy.* record's `policy` group, field for field, so the token attests what the record says ([gate.md](../gate.md) "The policy in the record"). `ref` is the tier policy (`clearance.yaml@<commit>`, `clearance.yaml@sha256:<digest>` or `baseline`); `version` the gate baseline plus the `clearance.yaml` digest; `engine`, `verdict` and `bundle` the offline admission result the verifier sent (`kyverno/<version>`, `pass` \| `warn` \| `fail` \| `skipped` \| `error`, and the rule set `<repo>//<path>@<commit>`), or `none` and `not-evaluated` (no `bundle`). The gate's own decision is `clearance.cleared_by` and `tier` |
| `provenance` | `{level, check, proposer, proposer_kind, agent, task_id}`: `level` is the evidence schema's (`confirmed-agent` for an agent PR the agent gates confirmed, `probable-agent` for another agent PR, `confirmed-human` for a person's PR the gates found no agent in, else `unknown`); `proposer_kind` is the registration's (`person`, `agent`, `system` or `unknown`, [gate.md](../gate/people.md#proposer-kinds)); `task_id` is the run's, when the registration names it (`taskId`) |
| `approvals` | each person: `{sub, iss, person, via, role, at}` (below); empty when policy cleared it |

A decoded payload (a tier-2 change one person cleared through a portal):

```json
{
  "_type": "clearance.token/v1",
  "iss": "clearance",
  "sub": "ch-5f0c2a9e1d3b7a41",
  "iat": 1793707200,
  "exp": 1793708100,
  "nonce": "q0bUo8m1V3m6l2b0kJ8m3A",
  "clearance": {"id": "ch-5f0c2a9e1d3b7a41", "cleared_by": "people", "decided_at": "2026-11-03T12:00:00+00:00"},
  "subjects": {"kind": "manifest-tree", "repo": "example-org/my-app-deploy", "pr": 7,
               "commit": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "base": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
               "tree_root": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc", "images": []},
  "objects": [{"apiVersion": "argoproj.io/v1alpha1", "kind": "Rollout", "namespace": "app-gate-api-prod",
               "name": "gate-api", "rendered": "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd",
               "changed": true, "op": "changed"}],
  "target": {"cluster": "prod-cluster", "env": "prod", "app": "my-app"},
  "tier": 2,
  "policy": {"ref": "clearance.yaml@9f2c00000000000000000000000000000000e1e1", "version": "baseline-2026-10-31+sha256:3905e6096876f604915034458c354e7c01ca4266dde97b4fcd23efdfe3eee3e5",
             "engine": "kyverno/1.19.0", "verdict": "pass",
             "bundle": "https://github.com/example-org/deploy-prod.git//30-policy@4b1d00000000000000000000000000000000a7a7"},
  "provenance": {"level": "confirmed-human", "check": "not-agent", "proposer": "user:dana", "proposer_kind": "person"},
  "approvals": [{"sub": "user:erin", "iss": "delegate:prod-cluster/portal/backstage", "person": "user:erin",
                 "via": "prod-cluster/portal/backstage", "role": "owner", "at": "2026-11-03T12:00:00Z"}]
}
```

### Approvals name the person

An approval names the person at their identity provider, and the delegate it came through, never only the service
that relayed it:

- **A person signed in themselves** (their OIDC ID token at the core): `sub` and `iss` are the token's subject and
  the configured issuer, as signed.
- **Through a delegate** (a portal's backend, naming the person in the on-behalf-of header): `sub` is the person as
  the delegate named them, `iss` is `delegate:<the delegate's principal>`, and `via` names the delegate. The core
  verified the delegate, not the person: the delegate is the issuer of that assertion. When a delegate forwards the
  person's own ID token instead, the approval will carry the IdP's subject and issuer (the token-forwarding work).
- **Policy**: no person. `approvals` is empty and `cleared_by` is `policy`.

The change view's approvals (`GET /v1/clearances/{id}`, both APIs) carry `sub` and `iss`; approvals recorded before
C-1 have neither, and the token names them `sub: <person>`, `iss: unattested`. The `deploy.clear` record carries
`approvals` (the schema's `{sub, iss, via, at}`, plus `person` and `role`), `cleared_by`, and `token` (the nonce)
when it issued one. The GitHub App's `deploy.request` and `deploy.answer` records, written as `app:<installation>`,
carry the same `approvals` and `cleared_by` once the change is cleared, so a record of the App approving a
deployment names who cleared it, or says `policy`.

### Nonce, replay and a new head

- **Issue.** A token is issued in the transaction that clears the change; its row (`clearance_tokens`) holds the
  nonce. If signing fails, the clear rolls back: a change is never cleared without its token.
- **Refresh.** While the change stays cleared, the core re-issues the token before it expires (when under half its
  life is left: on the expiry loop's tick, `CLEARANCE_EXPIRE_SECONDS`, and on a read through the core), with the
  same nonce. A token signed by a key the core no longer uses is re-issued at once.
- **Horizon.** A cleared change may wait to be deployed until its horizon: as long after it was cleared as it could have
  held (the gate TTL, 7 days by default, or the repo's tighter `ttlDays`). Past it the token lapses and is revoked, and
  the change must be registered again on a new head to deploy. The change itself stays cleared: a registration of it
  answers with a signed render statement (`render`, payload type `application/vnd.clearance.render.v1+json`) in place of
  a token, which only the Argo CD plugin takes and only to render the same tree again.
- **The running version keeps its token.** Once a `deploy.outcome` says that a change was applied before its horizon,
  the change keeps its token for as long as it is the last one applied to its application, environment and cluster. So
  its grant does not end under a running application, and the same version can be synced again. A later sync of it
  that fails changes nothing. When another change is applied, the older one has its horizon again: it can be rolled
  back to within its 7 days, and a rollback in that time makes it the running version. An outcome that belongs to no
  change does the same when its objects carry one tree and that is not the running version's. An apply of objects
  without any stamp ends nothing, because it does not say what runs. A change first applied after its horizon gains no
  token, and when an exception ends the running version, no older one comes back. This holds for manifest trees. A
  Terraform plan keeps its 24 hours, and a kind loaded from a pack keeps its horizon. One of these that was applied and
  then superseded keeps its token until another change is applied to its application, environment and cluster.
- **A new head invalidates it.** Registering a new head on the same pull request (for a pushed commit, `pr` 0: the
  same app, environment and cluster) revokes the older head's token, recorded as `deploy.revoke` (`token`: the
  nonce, result `token revoked: superseded by <head>`). The grant feed stops listing it at once. Two cases differ: the
  version that runs keeps its token until another one is applied, and one that may be in use keeps it until the cluster's agent
  has said whether it is ([exceptions.md](../gate/exceptions.md#the-state-machine)). Neither is a clearance any more: the core
  serves no token for them and `CheckNonce` refuses it. They are only in the grant feed.
- **The signed grant feed** (C-10). In the same transaction as any write to a cluster's tokens, and at least every
  2 minutes, the core signs that cluster's feed: a DSSE envelope over every token live there, with a per-cluster
  `seq`, a 5-minute `exp` and each token's payload digest (`token.Feed`, `token.SignFeed`, `token.VerifyFeed`,
  `Feed.Match`; [gate.md](../gate/release-records.md#the-signed-grant-feed-c-10-built)). Stored in `clearance_feeds`, served by
  clearance-api. `FuzzVerifyFeed` fuzzes its parser.
- **Replay.** A token is acted on only while its nonce is the clearance's live one: the core's check
  (`gate.Service.CheckNonce`) refuses a token whose clearance has another nonce, a revoked one, or no longer
  cleared. A one-shot consumer (the PreSync hook) keeps `token.NonceCache`, which accepts a nonce once until its
  token expires and fails closed when full. An offline grant sync verifies signature, expiry and binding, and relies
  on the feed for revocation.

### Verifying

`token.Verify` (the envelope) and `token.VerifyJWT` check: the key (`GET /v1/keys`), the signature, strict
decoding of what was signed (an unknown claim is refused), `iss`, `exp` and `iat` (30 s leeway), the lifetime cap,
the binding the caller expects (`Expect`: clearance id, tree root, plan digest, commit, cluster), and the nonce
when a checker is given. `Claims.Covers(apiVersion, kind, namespace, name, rendered)` is admission's question: is
this object listed with this rendered hash. The parsers are fuzzed (`FuzzVerifyEnvelope`, `FuzzVerifyJWT`,
`FuzzParseJWKS`).

**A key set may hold a kind of key that a verifier does not know**, and it skips that key (RFC 7517, section 5). The Go verifiers and
the Python client decide it in the same way, from `kty`, `crv`, `alg` and `use` alone (`schemas/vectors/jwks-v1.json` tests both):

| The entry | What the verifier does |
| --- | --- |
| `kty` `EC`, `crv` `P-256`, `alg` absent or `ES256`, `use` absent or `sig` | uses it, after its checks: the coordinates, the point on the curve, and a `kid` that is the key's thumbprint. One that fails refuses the whole set |
| any other `kty`, `crv`, `alg` or `use` | skips it and reads nothing else of it: its `kid` counts for nothing |
| no JSON object, or no `kty` that is text | refuses the whole set |

When a set holds only keys it does not know, no token verifies, and the refusal names their `kty`. A key file with no usable key is an
error, and a command or gate that skips a key of a file names its `kid` on stderr: of two pinned keys, only the other one counts then.
Releases before 0.82.0 refuse a set with an unknown kind of key.

### The key

**ECDSA P-256 (ES256), from a file.** Chosen over Ed25519 because every consumer and signer in the path takes it:
ES256 is the JWS algorithm every JWT library and Kubernetes' own OIDC verification support (the core already accepts
it for people's ID tokens); Sigstore's DSSE tooling and cosign keys default to ECDSA P-256; and every KMS a customer
might hold the key in signs ECDSA P-256 with SHA-256 and returns DER (AWS KMS `ECC_NIST_P256`, Google Cloud KMS
`EC_SIGN_P256_SHA256`, Azure Key Vault `ES256`, Vault transit `ecdsa-p256`), while Ed25519 support across them is
uneven. The signature code is the standard library's (`crypto/ecdsa`); there is no custom crypto.

- **A PEM file**: a PEM file from a Secret the deployment names (`token.signingKey.existingSecret`), mounted read-only for the
  core only. The chart never creates it, the api never mounts it, and it is never logged.
- **Publication**: at start the core writes the public key to `clearance_signing_keys` and retires the one it used
  before. `GET /v1/keys` (the core and clearance-api) serves the key in use and keys retired in the last 24 hours,
  each `kid` its RFC 7638 thumbprint, so verifiers check tokens offline and a rotation does not strand tokens in
  flight.
- **Rotation**: replace the Secret's key and restart the core. Its first refresh re-signs every live token with the
  new key; verifiers that cache keys refetch on an unknown `kid`.
- **Revoking a retired key** (a key that leaked, not a routine rotation): `clearance keys revoke <kid> --reason R` (`POST /v1/keys/{kid}/revoke`, an
  admin). Rotate first: the key in use is refused. `GET /v1/keys` then omits the key, packet credentials it signed stop verifying, and the core refuses
  to start with it again ([assurance.md](../assurance.md#one-of-the-cores-token-keys)).
- **KMS**: `CLEARANCE_SIGNING_KMS` is the core's reference for a KMS-held key. The KMS signer is not built: the core
  refuses to start with it set, and the chart has no setting for it. The interface it implements is `token.Signer` (`KeyID()`,
  `Public()`, `Sign(ctx, sha256 digest) -> DER`), which is what the KMS signing APIs above take and return; the
  token code does not change for it. A hosted Clearance (C-13) needs it.

### Getting the pin

A verifier that pins the core's key (a gate, SDK-19) needs the key's RFC 7638 thumbprint, the same value as its `kid`
in `GET /v1/keys`. Take it from the source, not from the core being checked:

- **From the key file, before deploy (preferred)**: `clearance keys thumbprint --key-file signing.pem` prints the
  thumbprint of a PEM public or private key; add `--out core-key.pem` to write the public key as PEM, the form a gate
  pins as a key file.
- **From a running core, once, out of band**: `clearance keys thumbprint --url https://<core>` reads `GET /v1/keys`
  and prints the thumbprint of each key, recomputed from the key itself and not copied from `kid`. A `kid` that is not
  its key's thumbprint is reported as a `MISMATCH` and the command exits 1. A kind of key that the command does not know is
  listed on stderr as `not checked: <kty>` and does not fail it, unless the core serves no key that it knows. Do it from a place you already trust,
  never from the gate's own path to the core. `--out` needs exactly one key.
- **What the core says**: a successful `GET /readyz` (200) carries `tokenSigning: {enabled, keyId}`, `keyId` the
  thumbprint of the key this core process signs with, fixed at its start (the 503 answers do not carry it). A core with no
  signing key reports `enabled: false` with no `keyId` and stays ready. Replicas of one core must share one signing key;
  after a rotation, restart them all before relying on the value. It is a report, not a pin: compare it with the pin you
  already hold.

## Change attestations

**Status: Built** (C-2), tested against fakes and run in one lab. The static backend and the whole path (outcome, statement, DSSE,
Rekor, the record, the bundle, offline verify) run in tests against a fake Rekor and a fake Fulcio. The keyless backend
has also run against a lab's own Fulcio and Rekor (2026-11-09, for an applied Terraform plan); it needs a signing PKI and an OIDC identity for
the core (C-2a, [below](#what-keyless-needs-from-c-2a)). It has not run against the public Sigstore services.

After a deploy provider reports a change's outcome, the core signs an **in-toto Statement v1** about the change and
keeps it with the change. Anyone with the bundle, the trust root and the change's digests can check, offline, that
Clearance cleared this change and a deploy applied it.

**When.** One attestation per change, for the first `deploy.outcome` that *applied* what was cleared:

- from a provider's `POST /v1/records` (an Argo CD agent's sync), or
- from `POST /v1/clearances/{id}/outcome` (a terraform apply that matched).

**When not.** A change gets **no attestation** when it was never cleared; when its outcome says nothing was applied
(`applied` false: an approved change that never synced); when the applied digest is not the cleared one (that is a
`deploy.exception`, and the change leaves `cleared`); or when it is in `exception` or `denied`. Nothing is recorded
for these. An outcome with no digest is attested with `matched: null` and a limitation that says so.

**Where.** The signer is the core's `internal/attest`, never a provider or a CMP. A provider's POST is answered
before signing starts: the outcome is queued after its commit and signed off the request path, retried with a
doubling delay (5 s to 5 min, 12 attempts) when Fulcio or Rekor is down (a bundle already signed and logged whose storing failed is kept in memory and stored on the retry, not signed and logged again; a restart between the log and the store costs one extra Rekor entry), and found again after a restart (the core
looks back over the last 2000 records for outcomes with no attestation). A signing failure never fails or delays an
outcome.

**The statement.** `_type` `https://in-toto.io/Statement/v1`; `predicateType`
`https://clearance.hangarplatform.dev/change-attestation/v1`; the schema is
[`schemas/change-attestation.schema.json`](https://github.com/jfillman/clearance/blob/main/schemas/change-attestation.schema.json).

| Part | Carries |
|---|---|
| `subject[0]` | the cleared binding: `manifest-tree:<repo>/<app>/<env>` with the tree root's `sha256`, or `terraform-plan:<repo>/<app>/<env>` with the plan's |
| `subject[...]` | `commit:<repo>` with `gitCommit`; each image the change names **with a digest** (`<ref without digest>`, `sha256`) |
| `predicate.clearance` | `id`, `cleared_by` (`policy` or `people`), `decided_at` |
| `predicate.target`, `tier` | cluster, env, app; the tier |
| `predicate.policy` | `ref`, `version`, `engine`, `verdict`, `bundle`: the policy the change was decided under, the same group the `deploy.*` records carry |
| `predicate.approvals` | each approval: IdP `sub` and `iss`, `person`, `via`, `role`, `at` |
| `predicate.provenance` | `level` (confirmed-agent, probable-agent, confirmed-human, unknown), the check, the proposer, the agent and task |
| `predicate.cleared` | what the clearance bound: kind, repo, PR, commit, base, tree root or plan digest, images (the clearance token's subjects) |
| `predicate.outcome` | the `deploy.outcome` it rests on: `seq`, `provider`, `applied` (always true), `matched` (the applied digest is the cleared one; null when none was reported), `digest`, `observed_revision`, `at` |
| `predicate.release` | `id`, when the outcome record names a release (copied, not interpreted) |
| `predicate.coverage` | the outcome record's coverage |
| `predicate.limitations` | what this does **not** establish; never empty. Always: it attests the decision and the provider's own recorded outcome, not the live state of the target after the deploy, and the core did not observe the target. Added: a non-verified coverage, an outcome with no digest, images with no digest |

**Signing.** The statement is the payload of a DSSE envelope (`payloadType` `application/vnd.in-toto+json`, the PAE
and ES256 signature of [the clearance token](#the-clearance-token), one signing path), stored in a **Sigstore bundle**
(`application/vnd.dev.sigstore.bundle+json;version=0.2`) with its verification material. Postgres keeps the bundle
(`clearance_attestations`, one row per change) and so does the memory store. The backend is an interface
(`attest.Backend`); config selects it:

| Backend | Selected by | What it does |
|---|---|---|
| **keyless** | `CLEARANCE_ATTEST_FULCIO_URL` + `CLEARANCE_ATTEST_REKOR_URL` | per attestation: an ephemeral P-256 key (memory only, never stored), a proof of possession over the OIDC token's `sub`, Fulcio's short-lived certificate for it, the signature, a Rekor `dsse` entry (verifier: the certificate), the key discarded. The bundle carries the certificate chain and the Rekor entry |
| **static** | `CLEARANCE_ATTEST_KEY_FILE` (+ optional `CLEARANCE_ATTEST_REKOR_URL`) | a key file mounted like the clearance token's (`internal/token.LoadKeyFile`), for tests and labs. The bundle names the key by its RFC 7638 thumbprint (`kid`); Rekor entries are optional |
| off | neither set | attestations are not made and `GET /readyz` says so: `"attestation": {"enabled": false, "detail": "off: set ..."}`. Nothing else changes. Both set, or Fulcio without Rekor, stops the start |

`/readyz` reports `attestation: {enabled, backend, detail}`; off is not unready.

**The record.** The signer appends **`deploy.attestation`** to the chain (principal `policy`, `boundary: deployment`,
the change named): `attestation: {digest, backend, outcome_seq, rekor_log_index, rekor_uuid, key_id}`. `digest` is
`sha256:` of the DSSE envelope as `attest.EnvelopeDigest` serializes it (`payloadType`, `payload`, `signatures`), so the
chain ties the stored bundle to the moment the core signed it. The record and the stored bundle commit in one
transaction.

**Reading it** (clearance-api, same visibility as the change):

- `GET /v1/clearances/{id}` adds `attestation`: `{digest, backend, key_id, rekor_log_index, rekor_uuid, outcome_seq,
  record_seq, created_at}`, or `null`.
- `GET /v1/clearances/{id}/attestation` is the bundle (404 until the change has one).
- `GET /v1/clearances/{id}/attestation/verify` verifies the stored bundle server-side with `attest.Verify`, against the
  trust clearance-api is configured with, and `GET /v1/attestations` lists them ([clearance-api.md](../clearance-api/reference.md#change-history-and-attestations)).

**Verifying.** `clearance attest verify` checks, offline: the payload type; the signature (static: a key in `--key`;
keyless: the leaf certificate chains to `--trust-root` at **Rekor's integrated time**, with `--identity` as its SAN and
`--issuer` as its OIDC issuer extension); Rekor's signed entry timestamp against `--rekor-key`, and that the entry
logs this payload and signature; the statement's shape (the predicate is closed: unknown fields are refused); and
each `--subject` among the statement's subjects. A keyless bundle is refused without a trust root, an identity, an
issuer and Rekor's key, because a certificate that lives ten minutes proves nothing without the log's time. It does
**not** check Rekor's inclusion proof or checkpoint (the bundle keeps them); the signed entry timestamp is what it
relies on. `cosign verify-blob-attestation`-style tools read the same bundle.

### Trusted root (C-2a)

`clearance trust-root build` writes the document verifiers read: a Sigstore TrustedRoot (`application/vnd.dev.sigstore.trustedroot+json;version=0.1`)
with every Fulcio chain (intermediate first, root last) and every Rekor key, each with its `validFor` window. Cosign,
your pipeline's verify steps and `clearance attest verify --trust-root` all read it.

```sh
clearance trust-root build \
  --fulcio fulcio-chain.pem,start=2026-11-10T00:00:00Z \
  --fulcio legacy-fulcio-root.pem,end=2026-11-10T00:00:00Z \
  --rekor rekor.pub,start=2026-11-10T00:00:00Z --rekor rekor-legacy.pub,end=2026-11-10T00:00:00Z \
  --fulcio-uri http://fulcio-server.fulcio-system.svc --rekor-url http://rekor-server.rekor-system.svc --out trusted-root.json
```

With a TrustedRoot, `attest verify` takes the Rekor key from the entry's log id (the SHA-256 of the key's DER), requires
the entry's signed time inside that key's window, and verifies the certificate against each chain whose window holds
that time. A bundle signed under a retired root therefore verifies while its window was open and not after. Identity and
issuer are still pinned. A chain root is trusted only as the self-signed certificate of its chain. Everything in the
input is public material.

### What keyless needs from C-2a

The keyless backend goes live when a signing platform provides all of these. Nothing here is in this repo.

| Need | Detail |
|---|---|
| **Fulcio** | the URL for `CLEARANCE_ATTEST_FULCIO_URL` (chart `attestation.keyless.fulcioURL`): a Fulcio whose CA is ECDSA P-256, signed by the root from the owner's key ceremony. The core calls `POST <url>/api/v2/signingCert`; the Fulcio must serve v2 and issue code-signing certificates |
| **OIDC issuer** | an issuer Fulcio trusts, configured in its `config.oidc-issuers`: the cluster's Kubernetes service account issuer (or the one that mints the core's token), with a type whose certificate identity is the token's **`sub`** (the core's proof of possession signs `sub`). The core's identity is `clearance-recorder@<cluster>` (C-2a); verifiers pin it with `--identity` and the issuer with `--issuer` |
| **OIDC audience** | the audience Fulcio's issuer config expects (`sigstore` by default). Chart `attestation.keyless.audience` sets the projected service account token's audience (mounted at `/var/run/clearance-attest/oidc-token`, 10 minutes, rotated by the kubelet); the core re-reads it per signing |
| **Rekor** | the URL for `CLEARANCE_ATTEST_REKOR_URL` (chart `attestation.rekorURL`): a Rekor v1 API (`POST /api/v1/log/entries`, `dsse` entries) |
| **Trust root** | for verifiers: the Fulcio root and intermediate certificates (PEM, `--trust-root`) and **Rekor's public key** (PEM, `--rekor-key`), or one [TrustedRoot JSON](#trusted-root-c-2a) holding both with their windows (`--trust-root`). They are public and belong in the repo or the cluster's trust bundle, not in the core's config: the core does not verify its own bundles |
| **Network** | the core's NetworkPolicy egress to Fulcio and Rekor (chart `networkPolicy.extraEgress`) |
| **Env and chart values** | `CLEARANCE_ATTEST_FULCIO_URL`, `CLEARANCE_ATTEST_REKOR_URL`, `CLEARANCE_ATTEST_OIDC_TOKEN_FILE` (set by the chart to the projected path); chart `attestation.keyless.fulcioURL`, `attestation.keyless.audience`, `attestation.keyless.tokenExpirationSeconds`, `attestation.rekorURL`. No Secret: the keyless backend holds no key |
| **autopilot** | after a clearance release carries this, the autopilot version bump that pins it |
