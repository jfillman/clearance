---
summary: "The decision engine, policy bundles, database authentication, workload authentication and the signing key sets of other issuers."
brief: >-
  The runtime decision is a pure function from an AuthZEN evaluation to a decision with a rule id, name and fix
  hint, and anything that fails to evaluate denies. A policy bundle is a JSON file that carries a deployment's
  policy. The page then covers CLEARANCE_DB_AUTH and what iam refuses, how in-cluster callers authenticate with
  projected tokens (jwks and tokenreview), key refresh and discovery, and the key sets of other issuers.
audience: [operate, author]
depth: 3
component: core
---

# The Go core: the decision engine, policy bundles and authentication

## The decision engine (`internal/decide`)

The runtime decision is a pure function. It takes an AuthZEN evaluation to a decision with its rule id, name,
message, hint, tier, the spend the caller must apply, and the record fields to write. The request's context carries
every piece of state the decision reads, and `now`, so `Decide` does no I/O and reads no clock. The package
documentation (`internal/decide/doc.go`) has the request and response shapes and the four actions.

- **Rules are data.** The core's live in `internal/decide/core.json`, exported from the Python rule set (by
  `tools/golden/export_bundle.py`, at v0.29.0 and before), so rule text and hints match the Python character for
  character. It is now the source: a change to a core rule is an edit to `core.json`. A deployment's
  own rules are a [policy bundle](#policy-bundles) it loads. They are compiled once at load with cel-go against typed variables. A rule that does not
  compile, is not a bool, reads an undeclared field, or has a worst-case cost over `MaxRuleCost` (100,000) fails the
  load. Each evaluation is also cut off at that cost. Anything that fails to evaluate denies with R000.
- **Python semantics are reproduced exactly** where a decision depends on them: dict order and key equality,
  `True == 1 == 1.0`, `repr` in messages, `str.lower`, `strip` and `len`, `$` in `re.match`, fnmatch,
  `posixpath.normpath`, PyYAML's YAML 1.1 `safe_load`, and `json.dumps` lengths. They live in `internal/pycompat` (one
  home for every Python behaviour the core reproduces), `internal/pyyaml` (the core's one YAML loader, also used by
  `clearance register` and the definition loader) and `internal/scope` (`scope.py`). Each has vectors that Python
  generated (`tools/golden/gen_vectors.py`, standard library and PyYAML only, so it still runs: `python3 -I
  tools/golden/gen_vectors.py` with PyYAML installed).
- **Where cel-python and cel-go differ** is listed in
  [`internal/decide/CEL_DIFFERENCES.md`](https://github.com/jfillman/clearance/blob/main/internal/decide/CEL_DIFFERENCES.md).
  No rule evaluates differently for a request the API can carry. The only differences are for ill-typed contexts
  that a typed request cannot reach, and for inputs where the Python engine raises and the Go engine fails closed.
- **The golden corpus.** `testdata/golden/corpus.jsonl` was recorded from the Python engine over the whole Python
  test suite plus the fixture agents' calls (`tools/golden/test_fixture_calls.py`). It replays through the Go engine
  (`internal/decide/golden`), with the policy bundle the corpus deployment loads (`testdata/bundles/sample`, or the
  file `CLEARANCE_GOLDEN_BUNDLE` names), with identical decisions, rule ids, names, messages, hints, tiers, problems, spend,
  grants and record fields. The same package benchmarks the decide path against its budget of 2 ms p99 in-process.

The corpus is frozen: the Python engine it was recorded from left the repository in v0.30.0, and its recorders
(`tools/golden/export_bundle.py`, `record.py`, `golden_recorder.py`, `test_fixture_calls.py`) went with it. They are
at the v0.29.0 tag, with the package they import, for anyone who needs to re-record against that engine. The corpus
is now a regression fixture for the Go engine: the replay fails if the embedded core rules, or the fixture bundle's
tools and rules, drift from the export on the corpus's first line, so a deliberate rule change updates the corpus
lines it changes in the same PR.

### An agent's field lists (R020) {#field-lists}

A definition's `repos.fieldAllow` and `repos.fieldDeny`, and the deployment's `CLEARANCE_BASELINE_DENY_FIELDS`, name fields of the
files in a pull request call as JSON pointer patterns. An agent with at least one of them sends two texts for each YAML or JSON
file (`.yaml`, `.yml`, `.json`): `before`, the current content or `""` for a new file, and `content`.

| A file of the call | Answer |
|---|---|
| a YAML or JSON file without `before` or `content` as text, or one that does not parse as YAML (a Helm template) | refused, R020 |
| a denied field that is added, changed or removed, alone or with the part around it | refused, R020 |
| a changed place that no allowed field covers | refused, R020 |
| several documents in one file | compared, the first with the first and so on; an extra one with nothing |
| a text past 200,000 values (a long one counts as one more for every 64 characters), or with a date that does not exist or an integer of more than 4,300 characters | refused, R000 |
| files that together pass 1,000,000 values, counted for every check that reads them, or whose field names, each with all the names above it, together pass 64 MiB in one check | refused, R000 |
| a file with another name | the denied fields are looked for when the content is a YAML map or list; the allowed fields count when both texts are |

- List entries are compared by position: an entry put in front of one that holds a denied field is refused, although that field
  did not change.
- For files that are not YAML or JSON, use `repos.denyPaths`.
- Clearance compares the two texts that the call sends and cannot know whether `before` is what the repository holds. The program
  that opens the pull request must check that before it writes.

## Policy bundles

Built (v0.29.0). A deployment's policy is a **policy bundle**: a JSON file (`apiVersion: clearance.policy/v1`) that
the core and clearance-api load from configuration (`CLEARANCE_BUNDLES`) and name, with its version, in every
decision. Nothing about any deployment is compiled into Clearance: the core's source carries no platform's names
(`internal/boundary` checks every string literal and identifier of the Go core and every line of its embedded
data). The format is published as a JSON Schema, [`schemas/policy.schema.json`](https://github.com/jfillman/clearance/blob/main/schemas/policy.schema.json) (`$id`
`https://clearancehq.dev/schemas/policy/v1.json`, under the product domain since 0.75.0), with a
minimal worked bundle in [`docs/examples/policy-bundle.json`](../examples/policy-bundle.json). The schema follows
`decide.ParsePolicyBundle` (an unknown key is an error at every level) and states each shape the loader checks; what it
cannot state (a name used twice, a document naming a source the bundle does not list, CEL that does not compile) the
loader still refuses at load. A bundle holds:

| Field | What it is |
|---|---|
| `name`, `version`, `description` | The bundle's identity. Decisions name it as `clearance-core+<name>`, and `policy.bundles` lists `{name, version, digest, sources}`. |
| `tools` | The tools its rules govern (name, tier, required args, GitHub cost, target, propose-only, writes files, reads repo, receipt). The gateway's tool registry names the same tools; the core needs them to tier and type-check. |
| `pr_tools` | Tools whose receipt is a pull request (provenance looks them up by PR). |
| `profile_sections` | Definition profile sections whose `apps` list scopes an agent (a definition review reads that list; a change to any other field of the section, or one that leaves it with no app listed, is tier 2). |
| `sources` | Documents read at load, each `{name, version_pointer, compatible}`: the version at `version_pointer` must be one of `compatible`, or the load fails. Where each is read from is the deployment's `CLEARANCE_BUNDLE_SOURCES`. |
| `vars` | `ctx.<name>` variables, `{name, type: bool or int, expr}`, CEL over the call, in order. |
| `arg_checks` | `{when, checks}`: for a call `when` selects, each check that is true is one bad argument (R008). |
| `documents` | Field scope over a file a file-writing tool carries (`internal/docscope`): the file name, pointer rules (inline, or from a source at a JSON pointer; scopes `open`, `tighten`, `human` and `propose`, the last optionally only for some kinds of change, `proposeOn`), the rule id and hint of each finding class (`whole_file`, `human`, `loosened`, and `propose`, required when a rule is propose: a change to a propose field is one only a person's merge may land, which a file-writing tool cannot mark, so the check refuses it and its hint names the tool that can), and structural invariants (a keyed collection whose attribute may not change and whose protected items may not change at all; counted items per entry that may not decrease). A `tighten` field compares numbers by value; a new value that is not on its order, `null` included, is refused, and so is every change from such a value, which a person makes; an old `null` counts as an unset field. A key that is in a keyed list more than once is refused unless its items stay as they are. A file without `before` is refused whole: send its current content, or `""` for a new file. So is one with an `op`: `content` is the file's whole new content. `ctx.<name>` is its finding count. |
| `app` | CEL string over the call alone (no `ctx.*`): the application a call acts on, recorded as `app`; if the expression errors, the record has no `app`. |
| `rules` | Deny-if rules (`id, name, expr, message, hint, order`, optional `problems` naming a document) placed among the core's by `order`. A rule with `problems` decides with that document's findings: the first finding's rule id and hint, every message, all of them as `problems`. |

**Context expressions** (vars, arg checks, app) are CEL, compiled and type-checked once at load like the rules,
over `tool.name`, `tool.known`, `tool.tier`, `tool.writes_files`, `tool.reads_repo`, `args` (the call's
arguments as sent) and `profile` (the definition's profile as written), with cel-go's strings extension and a
small library of total functions: `py.get`, `py.strlist`, `py.strip`, `py.len`, `py.utf8len`, `py.json_len`,
`py.trim_prefix`, `path.norm`, `path.base`, `glob.match`, `glob.any` (`internal/decide/celctx.go`). None of them fails
on a value of the wrong shape, so an expression with `type()` guards decides on any input. An integer outside int64
is neither `int` nor `double`. Each evaluation is cut off at `MaxContextCost`; an error is R000.

**Why the context is in the bundle, not in the caller.** The gateway sends the call as it is, and the core
computes everything the rules read: the argument checks, the app allowlists, the document scope. The decision
stays the core's, and a deployment changes it with a bundle, not a Clearance release. A context the gateway
computed would put part of the policy in the enforcement point. A compiled-in pack selected by configuration would
keep the deployment's names in the core.

**Sources are read live, at start.** A source such as a CI system's published contract (`GET /v1/contract`) is
fetched over HTTP(S) with the pod's projected service-account token (`tokenFile`), or read from a file. There is
no fallback copy.

- **A source that does not answer** (no connection, a timeout, a non-200 status, an unreadable token file) is
  retried every 2 s for `CLEARANCE_BUNDLE_SOURCE_WAIT` (default 10 s). Then the core starts with that bundle
  **degraded** (decided 2026-11-03):
  - Every call to one of the bundle's tools is denied **R000** with "policy bundle `<name>` is unavailable: its
    source `<source>` could not be read".
  - So is any call carrying a file one of the bundle's documents checks with rules from that source (an agent's
    cicd.yaml).
  - These denials charge nothing: no denial is counted and no breaker trips. It is a platform fault, not the
    agent's.
  - Every other call decides as usual. Records, the deployment gate, provenance, the GitHub App and clearance-api
    keep working.
  - The degraded bundle is named in every decision (`policy.bundles[].status: "unavailable"`, with the reason in
    `unavailable`) and in `/readyz` (`degraded`). The core and the api still answer **200**, deliberately: the core
    is one replica that also serves the gate, records and the webhook, and a 503 would take all of that out of its
    Service. Monitor `degraded` instead.
- **Meanwhile** the loader keeps fetching in the background (`bundles.Watch`), with backoff from 2 s doubling to
  60 s. When the source answers, it loads the bundle whole and swaps the policy in at once. Each load is logged
  (`policy bundle loaded`, with each source's location, version and digest), and later decisions name it
  (`status: "loaded"` and a new policy version).
- **A source that answers with a document that does not parse, or a version the bundle does not list** in
  `compatible`, is a configuration error, not an outage. At start it fails the start. Found later by the
  background loader, it is logged and the bundle stays degraded.

A changed source document (a new scope rule) changes the policy version in every decision after the next start
or load.

**Environments.** R012 (a lower-target tool pointed at an upper environment) reads the deployment's naming:
`project` ending in a `CLEARANCE_ENV_LOWER_PROJECT_SUFFIXES` entry is lower (any other project upper); else an
`env` in `CLEARANCE_ENV_LOWER_NAMES` or starting with a `CLEARANCE_ENV_LOWER_PREFIXES` entry is lower (any other env
upper); else a `repo` whose name starts with a `CLEARANCE_ENV_UPPER_REPO_PREFIXES` entry is upper (any other repo
lower).

**Records.** Each decision record carries `policy: {ref, version, engine}`: `ref` is `clearance-core` plus
`+<bundle>@<version>` for each bundle, `version` the digest over the core rules, the bundles, their source documents
and the environment naming, `engine` is `cel-go`.

The chart mounts each bundle from a ConfigMap (`policy.bundles`), configures its sources (`policy.sources`, with a
projected token and `policy.egress` for the NetworkPolicy), the environment naming (`policy.environments`) and the
vocabulary (`vocabulary.*`): see [install.md](../install.md).

## Database authentication

`CLEARANCE_DB_AUTH` (chart: `database.auth`) chooses how the Postgres pools authenticate. The same switch covers the
core's DSN (`CLEARANCE_DSN`), clearance-api's read-only DSN (`CLEARANCE_API_DSN`, which stays
`default_transaction_read_only`) and clearance-slack's pool.

- **`password`** (the default) is what Clearance has always done: the DSN carries the password. Nothing in this mode
  changed, and a chart render with the default values is byte-identical to the previous release's.
- **`iam`** keeps no password anywhere. A `BeforeConnect` hook mints a short-lived token for **every new physical
  connection** and sets it as the password. A token is never cached, written or logged; minting is local signing with the
  ambient credentials. Pooled connections live at most 10 minutes, so reads move onto fresh tokens and role changes.

### What `iam` refuses

A token is a credential, so `iam` refuses at start (before any connection) every DSN that could send one to a server that
was not verified, or that could let a password stand in for it. Each refusal names the setting, never the DSN.

| Refused | Why |
|---|---|
| A password in the URL, in a `password=` keyword, in `PGPASSWORD`, in a passfile (`passfile=`, `PGPASSFILE`) or found in a service file or `~/.pgpass` | There is no password to leak, rotate or scan for. |
| A unix socket, or no host | A token is sent only over verified TLS to a named host. |
| More than one host (no fallbacks) | A fallback host would receive the token on a connection the first host refused. |
| Any `sslmode` except `verify-full` (including unset, which libpq reads as `prefer`) | The certificate chain and the name must both be verified before a token is sent. |
| No pinned CA | See below. |
| No region (a host name that carries none, and no `CLEARANCE_DB_IAM_REGION`) | A token is scoped to a region. |

### The pinned CA

`CLEARANCE_DB_SSL_ROOT_CERT_FILE` (or `sslrootcert=` in the DSN) names a PEM bundle, and with `iam` it is **required**. It is
the **only trust root**: the system trust store is not consulted, so a public CA cannot impersonate the database. The TLS
`ServerName` is the DSN host, and the minimum version is TLS 1.2. Clearance embeds no CA bundle: a list baked into a
release goes stale and would be a second thing to patch. The chart mounts the bundle from a ConfigMap
(`database.tls.caConfigMap`, key `ca.pem`) at `/etc/clearance/db-ca/ca.pem`.

### Providers

The token mechanism is the `TokenSource` interface in `internal/store/pg/iamauth`
(`Token(ctx, endpoint, region, user)`), chosen by `CLEARANCE_DB_IAM_PROVIDER`. One is built:

- **`aws-rds`**: a SigV4-presigned `connect` request (a 15-minute token) from the AWS SDK's RDS token builder and its
  default credential chain, which includes pod-level role bindings. The region comes from `CLEARANCE_DB_IAM_REGION`, else
  from the endpoint host name. The role the token maps to should own only its database.
  Credentials that are still valid go on being used when their source cannot be reached. No token is signed with expired
  ones: the connection fails with `the AWS credentials expired at <time> and could not be refreshed`, and the log has the
  reason. When AWS STS refuses the role itself, for example with `AccessDenied`, the connection fails with that error at
  the first refresh, also while the old credentials are still valid. A source outside this refresh logic, such as
  `credential_process`, fails with its own error once its credentials have expired.

`iamauth` is the only package that imports the AWS SDK (a test fails if another does), and the SDK is reached only when
`CLEARANCE_DB_AUTH=iam`. Another provider is another `TokenSource`; the pool code does not change.

### The writer's lock connection

The core holds its advisory writer lock on one dedicated connection. A token authenticates only the handshake, so that
connection outlives its token and is not recycled. When it drops, the reconnect mints a fresh token and retakes the lock
(and so does an index build's connection). A failed mint is a failed reconnect (`ErrWriterLost`, the core goes not ready
and retries), never a fallback to a password.

### Chart

With `database.auth: iam` the chart renders `CLEARANCE_DSN` and `CLEARANCE_API_DSN` as plain env values built from
`database.connection.{host,port,name,user,readerUser}` with `sslmode=verify-full` (no Secret holds them), mounts the CA, and
sets `CLEARANCE_DB_AUTH`, `CLEARANCE_DB_IAM_PROVIDER` (`database.iam.provider`) and the region (`database.iam.region`). It
fails the render if `database.existingSecret`, `database.reader.existingSecret`, `cnpg.enabled` or
`externalSecrets.database.dsn` is set. The `helm test` chain-verify pod is not rendered in this mode (it has no workload
identity). clearance-slack still reads its DSN from `slack.existingSecret`; with `iam` that DSN must hold no password.
The pods need the credentials the provider reads (for `aws-rds`, a role bound to the ServiceAccount) and a network path to
whatever the SDK calls to resolve them.

## Workload authentication

An in-cluster caller (a provider, a verifier, a delegate, an agent) sends its projected service-account token as the bearer
token, for the audience `CLEARANCE_AUDIENCE`. `CLEARANCE_WORKLOAD_AUTH` (chart: `auth.workload.mode`) chooses how the core and
clearance-api check it. The caller is the same principal either way, `<namespace>/<serviceaccount>`, so providers,
verifiers, delegates and admin globs work unchanged.

- **`tokenreview`** (the default) posts the token to the API server's `TokenReview`, authorizing that call with the pod's
  own token. `create` on `tokenreviews` is a cluster-scoped permission, which is why the chart binds the core's and the
  api's service accounts to the built-in `system:auth-delegator` ClusterRole with a ClusterRoleBinding. Nothing in this
  mode changed, and a chart render with the default values is byte-identical to the previous release's.
- **`jwks`** verifies the token **locally**, as a JWT, against this cluster's own service-account issuer keys, and calls no
  authentication API at all. The keys come from the API server's issuer discovery endpoints
  (`/.well-known/openid-configuration` and `/openid/v1/jwks`), fetched with the pod's own token and the cluster CA. Kubernetes'
  default RBAC lets every service account read those two paths (the built-in `system:service-account-issuer-discovery`
  binding), so this needs **no RBAC at all**: the chart renders no ClusterRole and no ClusterRoleBinding, and a
  namespace-scoped install authenticates callers.

### What `jwks` checks

Signature (RS256 or ES256, never `none` or HMAC), `iss` equal to `CLEARANCE_WORKLOAD_ISSUER`, `aud` containing
`CLEARANCE_AUDIENCE`, `exp`, `iat` and `nbf` (30 seconds of clock skew), and a `sub` of exactly
`system:serviceaccount:<namespace>:<name>`. An unknown `kid` refreshes the key set at most once a minute. The keys are
read with the one issuer-to-key-set derivation in [`pkg/issuerkeys`](https://github.com/jfillman/clearance/blob/main/pkg/issuerkeys/issuerkeys.go) (below); this mode
adds no second one.

| Variable (chart value) | Meaning |
|---|---|
| `CLEARANCE_WORKLOAD_AUTH` (`auth.workload.mode`) | `tokenreview` (default) or `jwks`. |
| `CLEARANCE_WORKLOAD_ISSUER` (`auth.workload.issuer`) | Required with `jwks`: this cluster's service-account issuer exactly as its tokens carry it in `iss`, an https URL (`kubectl get --raw /.well-known/openid-configuration`, field `issuer`). Pinned: the core never takes it from a discovery response. Refused with `tokenreview`. |
| `CLEARANCE_WORKLOAD_MAX_TOKEN_AGE` (`auth.workload.maxTokenAge`) | `jwks` only: the longest `exp - iat` a token may have, a Go duration above 0 and up to 24h. Default `1h`. |
| `CLEARANCE_WORKLOAD_KEY_REFRESH` (`auth.workload.keyRefresh`) | `jwks` only: how often the cluster's signing keys are fetched again, a Go duration from 1m to 1h. Default `5m`. |
| `CLEARANCE_WORKLOAD_KEY_MAX_STALE` (`auth.workload.keyMaxStale`) | `jwks` only: how long after their last successful fetch the keys are still trusted, a Go duration from the refresh up to 24h. Default `1h`. |

### The difference from `tokenreview`

`TokenReview` also asks the API server whether the token's bound object (the pod) still exists, so the token of a deleted
pod is refused at once. A JWT check cannot see that. `jwks` keeps the difference small instead of hiding it: it requires
expiring tokens, and refuses a token with no `exp` or with `exp - iat` over `CLEARANCE_WORKLOAD_MAX_TOKEN_AGE`, so a stolen
token of a deleted pod works for at most its remaining lifetime plus the 30 seconds of clock skew `exp` is checked with. That is the same exposure as a token from another cluster
(`CLEARANCE_FOREIGN_*`) and of every federated caller. **An install that needs instant revocation of pod tokens stays on
`tokenreview`.** Callers must project tokens no longer-lived than `CLEARANCE_WORKLOAD_MAX_TOKEN_AGE`
(`serviceAccountToken.expirationSeconds` at most that many seconds, 3600 with the default): a token with a longer life,
including a legacy token with none, is refused. The chart's own callers (`grc`, `slack`) project 3600 seconds, so with
either enabled the chart refuses a `maxTokenAge` below `1h` at render, where the alternative is a 401 at run time.

### Signing key refresh

A key the cluster has removed must stop being accepted, so the cluster's signing keys are not trusted for ever once cached.
Two settings bound it (the chart validates both like `maxTokenAge`: a string of hours, minutes and seconds, each part at most
5 digits, within the bounds below):

- `CLEARANCE_WORKLOAD_KEY_REFRESH` (`auth.workload.keyRefresh`, 1m to 1h, default **5m**): the keys are fetched again at
  least this often, **by a timer that runs for as long as the core or the api does, with no token or probe needed**, and
  also when a lookup or a readiness probe finds them due, even while every token names a key already cached. A successful
  fetch replaces the set, so a retired key is refused from then on: **within the refresh plus one fetch while the API server
  answers.** After a failed fetch the timer asks again no sooner than a minute later.
- `CLEARANCE_WORKLOAD_KEY_MAX_STALE` (`auth.workload.keyMaxStale`, from the refresh up to 24h, default **1h**): while the
  API server cannot be reached, the last good keys stay in use for this long after their last successful fetch, and a
  warning is logged ("signing key refresh failed: the last good key set is still in use", with the key set's age and the limit)
  after each failed fetch, which is at most once a minute however many requests arrive. **After that no workload token is
  accepted and `/readyz` is 503 (`workload authentication not ready`) until a fetch succeeds**, which a readiness probe
  starts by itself, so the pod comes back when the API server answers, with no traffic needed.

A principal the authentication cache holds (60 seconds at most, and never past the token's own `exp`) is not served once the
keys are past `keyMaxStale`: a cache hit for a workload consults the verifier's readiness first, so the fail-closed rule has no
60-second exception.

So a retired key is accepted for at most `keyRefresh` plus one fetch when the API server is up, and for at most
`keyMaxStale` after its last answer when it is down. A shorter refresh costs one request a minute at the floor; a longer
`keyMaxStale` keeps callers authenticated through a longer API server outage but trusts old keys for longer.

A key is usable only if it can verify a signature: an RSA key needs an odd modulus of at least 2048 bits and an odd exponent,
an EC key must be on P-256. A fetch that fails, or returns a set with no usable key (a set of only invalid keys included),
leaves the keys in use as they were, and does not count as a fetch for the freshness clock; an unknown `kid` still fetches
at once, at most once a minute. A lookup of a cached key never waits for a fetch, and a caller waiting for one gives up when its
own deadline passes. Every other issuer's key set is kept the same way, with its own settings: see
[Signing key sets of the other issuers](#signing-key-sets-of-the-other-issuers).

### Discovery, readiness and a shared issuer

The core and the api check the cluster's discovery document before they authenticate a workload: its `issuer` must equal
`CLEARANCE_WORKLOAD_ISSUER` and the key set must hold a usable key. Until both are true every workload token (a token
that no other configured issuer owns; people's OIDC, GitHub Actions and foreign-cluster tokens go to their own verifiers
and are not held back) is refused and
`/readyz` answers 503 (`workload authentication not ready`), so a discovery failure takes the pod out of service and never
opens it. The check is retried at most every 5 seconds and remembered once it passes; one check runs at a time, and a
caller waiting for it (a `/readyz` probe, a request) gives up when its own deadline passes, not when the check ends. The key
set that made the check pass is the one in use.

The token's `sub` carries no cluster. Two clusters that share one issuer therefore cannot be told apart, and each would
accept the other's callers: **a shared issuer is not supported.** For the same reason the core refuses a
`CLEARANCE_WORKLOAD_ISSUER` that is also the people's OIDC issuer, GitHub Actions or a foreign cluster's issuer.

### One issuer-to-key-set derivation

`pkg/issuerkeys` (importable by other modules) is the only place an issuer becomes the URL of its key set:

| Issuer | Key set |
|---|---|
| An EKS issuer (`https://oidc.eks.<region>.amazonaws.com/id/<hex>`) | `<issuer>/keys` |
| A people's OIDC issuer, as a default (type `keys`, kept for this default; new consumers use `eks`, `oidc`, `kubeadm` or an explicit URL) | `<issuer>/keys` with no discovery (Dex): the default of `CLEARANCE_OIDC_JWKS_URL` |
| A generic OIDC provider (type `oidc`) | its discovery document: `<issuer>/.well-known/openid-configuration`, then `jwks_uri` (`issuerkeys.Issuer.Resolve`; the document's `issuer` must equal the issuer) |
| A kubeadm or in-cluster API server (type `kubeadm`) | `<issuer>/openid/v1/jwks` |
| A public issuer whose key set is published by hand (type `published`, kept for the foreign default likewise) | `<issuer>/jwks.json`: the default of `CLEARANCE_FOREIGN_JWKS_URL` and of a `CLEARANCE_FOREIGN_CLUSTERS` entry with no `jwksURL` |
| An explicit URL | itself, always, whatever the type |
| Any other type, or no type on a non-EKS issuer, or type `explicit` with no URL | refused |

`jwks` mode uses the `kubeadm` rule on the API server's address, and the core's other default key set URLs (people's OIDC,
another cluster's) come from the same derivation, with the URLs they have always had (a test pins them). A key set URL that
is configured explicitly is used as given.

### Chart

With `auth.workload.mode: jwks` the chart sets the three variables on the core and the api, requires
`auth.workload.issuer`, and does not render the `system:auth-delegator` ClusterRoleBinding. `auth.workload.authDelegator` is unset
(null) by default, which means bound with `tokenreview` and not bound with `jwks`; setting it to `true` with `jwks` fails the
render, so the unnecessary grant cannot be left behind. The pods keep their service-account token and the NetworkPolicy
keeps its API-server egress rule (discovery uses the same endpoint). A render test asserts that the chart renders no
cluster-scoped object with `jwks`, alone and together with `database.auth: iam` and `ledger.key.source: minted`.

## Signing key sets of the other issuers

Every signing key set the core and the api read is kept by the rule of the workload keys ([Signing key
refresh](#signing-key-refresh)): fetched again every refresh by a timer with no traffic needed, kept for at most the stale limit
after the last successful fetch while its issuer cannot be reached (with a warning, at most once a minute), and then refused. This
makes the retired-key bound the same for all of them: **a key its issuer has removed is accepted for at most the refresh plus one
fetch while the issuer answers, and for at most the stale limit after its last answer when it does not.**

| Key set (name in `/readyz`) | Refresh | Stale limit | Needs |
|---|---|---|---|
| The people's OIDC issuer (`people-oidc`) | `CLEARANCE_OIDC_KEY_REFRESH` (`oidc.keyRefresh`) | `CLEARANCE_OIDC_KEY_MAX_STALE` (`oidc.keyMaxStale`) | `CLEARANCE_OIDC_ISSUER` |
| GitHub Actions (`github-actions`) | `CLEARANCE_GITHUB_OIDC_KEY_REFRESH` (`githubActions.keyRefresh`) | `CLEARANCE_GITHUB_OIDC_KEY_MAX_STALE` (`githubActions.keyMaxStale`) | `CLEARANCE_GITHUB_OIDC_AUDIENCE` |
| Another cluster (`foreign-<cluster>`) | `CLEARANCE_FOREIGN_KEY_REFRESH` (`foreignCluster.keyRefresh`, a [deprecated](../deprecations.md) block) | `CLEARANCE_FOREIGN_KEY_MAX_STALE` (`foreignCluster.keyMaxStale`) | `CLEARANCE_FOREIGN_ISSUER` |
| Each entry of `CLEARANCE_FOREIGN_CLUSTERS` (`foreignClusters`; `foreign-<cluster>`) | the entry's `keyRefresh` | the entry's `keyMaxStale` | the entry |
| Each entry of `CLEARANCE_CI_ISSUERS` (`ci-<name>`) | the entry's `keyRefresh` | the entry's `keyMaxStale` | the entry |
| The workload keys (`workload`) | `CLEARANCE_WORKLOAD_KEY_REFRESH` | `CLEARANCE_WORKLOAD_KEY_MAX_STALE` | `CLEARANCE_WORKLOAD_AUTH=jwks` |

Defaults are **5 minutes** and **1 hour** for every set. The refresh is from 1m to 1h and the stale limit from the refresh up to
24h, as Go durations in the core and as strings of hours, minutes and seconds in the chart (a numeric value is refused, each part
has at most 5 digits, and the stale limit may not be below the refresh). A setting for an issuer that is not configured is
refused at start.

**Each set fails closed for its own issuer only.** Past its stale limit, the tokens of that issuer are refused (a person's
token, a GitHub Actions token, another cluster's token) until a fetch succeeds, and nothing else changes: a stale people's set
does not refuse workload tokens, and a stale workload set does not refuse people's. The authentication cache obeys the same
rule: a principal is cached for 60 seconds at most, and a cache hit consults the key set of the token's issuer, so no cached
principal is served past it either. A cache hit also checks that the key the token was verified with is still the issuer's key
for that `kid`, so a key a refresh removed or replaced ends its principals' cache life at once: **the retired-key bound above holds
for cached tokens too, with no allowance for the cache's 60 seconds.** (The hit that arrives after the refresh was due but before
it finished is served once, which the bound's "plus one fetch" already covers.)

**`/readyz` lists every set** in `key_sets` (core and api): `name`, `state` (`unfetched` before the first token needs it, `ok`,
`stale` past its refresh and still trusted, `expired` past its stale limit), `age_seconds`, `refresh_seconds` and
`max_stale_seconds`, never a URL. Only the workload set expiring makes the service unready (503): the pod would otherwise be taken
out of service for everyone because one issuer is down, which is the opposite of failing closed for that issuer alone. Any other
set expiring is visible in `key_sets` and in the log, and its issuer's tokens are the only ones refused. The log carries a warning
when a set passes its stale limit ("signing key set expired: tokens of this issuer are refused until a fetch succeeds", with the
set's name, its age and the limit), once for the transition however many requests see it, and an info line when a fetch succeeds
again ("signing key set recovered"); the refresh-failed warning before that is separate and comes once per failed fetch.

The same key-validity rules apply to every set: an RSA key needs an odd modulus of at least 2048 bits and an odd exponent, an EC
key must be on P-256, and a fetch that returns no usable key leaves the keys in use as they were. Not covered: the web server's and
clearance-slack's own identity-provider key sets (their sign-in flows), which keep fetching on an unknown `kid`.
