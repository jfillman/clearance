---
summary: "Reference for the Go core, the single clearance binary: subcommands, API routes, configuration, tokens, attestations, ledger, sync, decision engine, policy bundles and store."
brief: >-
  The core is one static Go binary that decides and records, enforces nothing and holds no session; it replaced
  the Python package in 0.30.0. The page covers every subcommand and the core's routes, among them POST
  /access/v1/evaluation, POST /v1/records and the gate's /v1/clearances routes, then configuration and metrics.
  It describes fresh sign-in, the clearance token (built; its consumers are still being added), change
  attestations (keyless tested against fakes only), the evidence ledger with its witness and key rotation, the
  sync sender and receiver, and the hosted-recorder mode. It ends with the CEL decision engine, policy bundles,
  database and workload authentication, other issuers' key sets, the Postgres store with its one writer and
  chain-suspect state, and building and testing. A KMS signer is not built.
audience: [operate, author, audit]
depth: 3
component: core
---

# The Go core (`clearance`)

**Status: Built and deployed.** The Go core is the only Clearance there is. It was written in this repository (R-1
of the Clearance and Autopilot build) and has served the decision and record path of a live deployment since the cutover of
2026-11-03 (v0.29.0, Deployments `clearance-core` and `clearance-api`). The Python package
that came before it (`src/clearance`) is gone from v0.30.0: the gateway half moved to Autopilot (R-3), and the core
half is this module. [CHANGELOG.md](https://github.com/jfillman/clearance/blob/main/CHANGELOG.md) (0.30.0) says
where each module went.

The core decides and records. Any gateway that registers as a provider (Autopilot's is one) or a gate provider (the Argo CD sync, the GitHub App, `clearance
register`) asks it for a decision and writes its records through it; the core enforces nothing itself and holds no
session. It is one Go module, `github.com/jfillman/clearance`, built as one static binary.

## The binary

`clearance <subcommand>`. Each subcommand is one file under `cmd/clearance` that registers itself (`internal/cli`).

| Subcommand | What it does | Status |
|---|---|---|
| `clearance core` | Serves the core over HTTP (the API below) from the environment. `--memory` runs it on an in-memory store (tests and local runs; nothing is kept). `--insecure-dev-auth`, with `--memory` only, accepts `Bearer <principal>` as that principal and serves the chain at `GET /v1/dev/records` (below). `--listen` overrides `CLEARANCE_LISTEN`. `--max-clock-skew` overrides `CLEARANCE_MAX_CLOCK_SKEW`; `0` (off) is accepted only with `--memory`. SIGTERM shuts it down gracefully (20 s for requests in flight). | Built |
| `clearance attest verify` | Verifies a change attestation bundle offline ([Change attestations](#change-attestations)): `--file` (the bundle, or `-` for stdin), `--subject <alg>:<hex>` (repeatable: digests the statement must name), and either `--key` (a static key's public half, PEM, or the core's JWKS) or `--trust-root`, `--identity`, `--issuer` and `--rekor-key` (keyless; `--trust-root` may be a Sigstore TrustedRoot JSON, which carries Rekor's keys, so no `--rekor-key`). Exit 0 verified, 1 not. | Built |
| `clearance trust-root build` | Builds the Sigstore TrustedRoot JSON from public PEM chains and Rekor public keys, each with its validity window: `--fulcio <chain.pem>[,start=..,end=..,uri=..]` and `--rekor <key.pem>[,start=..,end=..,url=..]`, repeatable, `--out`. Checks each chain (one chain, ends self-signed) and orders it, so the same inputs give the same bytes. See [Trusted root](#trusted-root-c-2a). | Built |
| `clearance chain verify` | Verifies an evidence chain from genesis, from a JSONL dump (`--file`, `-` for stdin) or a read-only Postgres connection (`--dsn`, default `$CLEARANCE_DSN`). `--anchor <count>:<head>` checks that a checkpoint taken elsewhere is still held, which catches truncation. | Built |
| `clearance chain clear-suspect` | Clears the chain-suspect markers after an investigation (`--dsn`, default `$CLEARANCE_DSN`; `--reason`, required; `--by`, default the OS user). The core's next start records each clear in the chain as an `audit.event` (only at a start that succeeds with no uncleared marker left) and re-runs the check ([The store](#the-store-internalstore)). | Built |
| `clearance packet` | The evidence packet job (C-5): a date range and scope to canonical JSON, CSV projections and a PDF, with the originals an offline verifier needs (the records as hashed, an inclusion proof for each under the witnessed checkpoint, the checkpoint with its countersignatures, the attestation bundles). `--dsn` (read-only) or `--file`, `--out`, `--from`/`--to`/`--days`, `--scope`, `--view packet\|freeze\|incident`. `clearance packet oscal` writes the control mappings as a (signed) OSCAL component definition. See [packet.md](packet.md). | Built (C-5) |
| `clearance ledger keygen` | Makes a signing key for the evidence ledger's log (`--name <origin>`) or a witness (`--witness`): the secret key goes to `--out` (a new file, mode 0600; an existing file is never replaced) and only the public key is printed. See [The evidence ledger](#the-evidence-ledger-c-3). | Built (C-3) |
| `clearance register` | A customer's CI registers what it deploys with the deployment gate (the diff of two rendered manifest directories), authenticated by the workflow's GitHub Actions OIDC token, a trusted CI issuer's token (GitLab CI: `id_tokens`, [Register from GitLab CI](gate.md#register-from-gitlab-ci-os-9-built-live-check-not-run)) or `--token-file`. The flags of the Python command it replaced (v0.29.0 and before), except that `--paths-from-git` with a base is refused, because the binary does not shell out. The `register/action.yml` GitHub Action builds this binary at its own ref. Without it, the paths are the files that differ between `--before` and `--after`. | Built |
| `clearance conformance` | `--provider <url> --role runtime\|deployment`: starts an in-memory core and a fake target, drives the provider through a fake call or a fake change, and proves hold, clear, release and an outcome whose digest matches the cleared subject, one PASS or FAIL line per rule ([provider-protocol.md](provider-protocol.md)). | Built (R-1f) |
| `clearance version` | Prints the build version (`-ldflags "-X main.version=vX.Y.Z"`, else the module version). | Built |

## The API

The contract is [`contract/clearance-core.json`](https://github.com/jfillman/clearance/blob/main/contract/clearance-core.json)
(OpenAPI 3.1). It is generated from the server's route table and its Go request and response types
(`internal/server`, `tools/contract`), and a test fails when the committed file drifts.

| Route | Who may call | What it does |
|---|---|---|
| `POST /access/v1/evaluation` | a registered provider | Decide one AuthZEN 1.0 access evaluation (`tool.call`, `session.spawn`, `session.open`, `model.call`) and record the decision, sealed by the core. A provider registered with `profile: foreign` sends a plain AuthZEN request instead and always gets a 200 ([the foreign profile](#the-foreign-profile-gw-2)). |
| `GET /.well-known/authzen-configuration` | anyone | AuthZEN 1.0 PDP metadata: `policy_decision_point` and `access_evaluation_endpoint`, from `CLEARANCE_AUTHZEN_PUBLIC_URL` (404 when it is unset). Beta. See [the foreign profile](#the-foreign-profile-gw-2). |
| `POST /v1/decisions/{id}/outcome` | the provider that asked for the decision | The call's result, effect (a pull request's receipt) and receipt, once per allowed decision. |
| `POST /v1/records` | a registered provider | One of the provider's own records: `session.open`, `run.launch`, `run.delete`, `run.finish`, `human.answer`, `session.freeze`, `session.end`, `trigger.hold`, `trigger.release`, `tool.call` (an outage read, `coverage-unavailable`), `deploy.outcome` (with `release: {id}`, and the gate sets the named change's `outcome`: [gate.md](gate.md#the-release-record-join-g-argo-6-built)), `deploy.exception`, `deploy.degraded` (the last two checked and acted on by the gate, C-6: [gate.md](gate.md#protected-environments-the-outage-policy-states-exceptions-and-break-glass-c-6-built)), `federated.decision` (another gateway's PDP decision, observed by a federated source such as the [Traefik Hub adapter](federate-traefik-hub.md); Unverified), and, for a provider registered for them, the observation kinds `observation`, `assessment`, `resolution`, `observation.health` ([evidence.md](evidence.md#observations-clearanceevidencev11-o-1)) and `grc.push`, `grc.report` (what the [GRC push](grc-push.md) sent to a hub; claimed). A record that names its own event (`source.event_id`) is de-duplicated: a repeat answers `200` with the first record's reference and `duplicate: true`. |
| `PUT /v1/definitions` | the provider registered with `definitions: true` | The provider's whole set of cluster-pinned agent definitions replaces the core's; its optional `bundled` list is the definitions that ship with the provider itself. The core decides each pin and records each change once (`definition.load`, `definition.unload`, `definition.reject`). |
| `POST /v1/clearances`, `/v1/clearances/{change_id}/clear`, `/v1/clearances/{change_id}/deny` | a verifier; a person or a delegate | The deployment gate ([gate.md](gate.md)), at the Python core's paths. A registration may carry `source` (`{authors, mergers, promoter}`): the people behind the change, none of whom (nor the proposer) can clear it; a verifier only, grow-only across re-registrations and same-tree changes ([gate.md](gate.md#the-people-behind-a-change-built)). |
| `GET /v1/clearances/{change_id}` | a registered provider, or the verifier that registered the change | The change's state and its live [clearance token](#the-clearance-token) (`null` when it has none). A token with under half its life left is re-issued first. People read changes through clearance-api. |
| `POST /v1/clearances/{change_id}/outcome` | the principal that registered the change | G-TF-2: a cleared terraform-plan change's apply result, once: `deploy.outcome` with `matched` (verified), and `deploy.exception` (digest-mismatch) when the applied plan is not the cleared one. A second is `DG-STATE` ([gate.md](gate.md#hold-release-and-outcome-for-a-plan-g-tf-2-built)). Go client `ChangeOutcome`, Python `record_change_outcome`. |
| `GET /v1/clearances/{change_id}/wait` | the same callers | Long-poll (C-10): the same answer plus `changed`, as soon as the change's state is not `state` (default: its state when the call arrived), or after `timeout` seconds (1 to 60, default 30) with `changed: false`. Subject-kind neutral: the Terraform run task (G-TF-2) and the PreSync hook (G-ARGO-5) wait on it. The gate is the one writer, so an in-process notifier wakes the call on the commit itself; nothing polls the database. At most 512 waits open at once (503 past it); this route alone gets a deadline past the server's write timeout. Go client `Wait`. |
| `POST /v1/breakglass`, `POST /v1/breakglass/{id}/close` | an admin (`CLEARANCE_ADMINS`), or a delegate naming one | Open (or close early) a break-glass window on one protected environment, recorded before the answer; reconciled at its TTL ([gate.md](gate.md#break-glass)). |
| `GET /v1/breakglass` | a registered provider, or an admin | The break-glass windows open now (`?cluster=`). |
| `GET /v1/keys` | anyone (no token) | The token verification keys, a JWKS: the key in use and keys retired in the last 24 hours, never a revoked one. |
| `POST /v1/keys/{kid}/revoke` | an admin (or a delegate naming one) | Revoke a **retired** token signing key: `token.key.revoke`, written with the key's revoked flag before the answer. The key in use is 409 (rotate first). [assurance.md](assurance.md#one-of-the-cores-token-keys). |
| `POST /v1/packets`, `POST /v1/packets/{id}/deliveries` | an admin (or a delegate naming one) | P-1: publish an evidence packet (a bundle of the `clearance packet` directory, id = content address of its manifest) and open it to a registered assurance provider for a window; the answer carries the time-boxed credential, once. `packet.publish` and `packet.deliver` records. [assurance.md](assurance.md). |
| `POST /v1/packets/{id}/deliveries/{delivery}/revoke` | an admin (or a delegate naming one) | Revoke a delivery: `packet.revoke`, written before the answer; every later read, sample and new receipt under it is refused `PK-REVOKED`. Idempotent; never undone. [assurance.md](assurance.md#revocation). |
| `POST /v1/assurance/recipients/{recipient}/keys/{kid}/revoke` | an admin (or a delegate naming one) | Revoke a key a recipient registered, as of a time: `assurance.key.revoke`; a receipt signed with it is refused at submit, and `clearance verify` fails one signed at or after the as-of time. |
| `GET /v1/packets/{id}` | the packet credential the delivery minted (not an authenticator token; always credentialed, never public) | P-1: the recipient reads the packet (or one part). Every answer is a `packet.fetch` record, written before the answer; an expired, not-yet-good or wrong-scope credential is refused with its rule and the refusal is a record. |
| `GET /v1/packets/{id}/sample` | the same packet credential, with both parts in its scope | P-2: a sample of the packet's cleared changes (`n`, required `seed`, `stratify`), each with its clearing record and an inclusion proof against the packet's checkpoint, and the population it was drawn from. Reproducible from the seed. Recorded as `packet.sample` before the answer; the same request again writes nothing; 20 distinct samples per delivery. [sampling.md](sampling.md). |
| `POST /v1/packets/{id}/receipts` | a recipient's signature (a key registered for it) | P-1: the recipient's signed acceptance receipt (DSSE), checked against the registered key and the packet's digest, mappings and checkpoint, recorded as `packet.receipt`. Carried by the next packet's Acceptances section. |
| `PUT /v1/protection/{cluster}` | a provider whose `protection` list pairs the caller's principal with the cluster | The app and environment pairs one cluster's agent reports as protected (G-ARGO-10c): the whole set replaces what the core holds for that cluster and adds to `CLEARANCE_PROTECTED_ENVIRONMENTS`. A changed set is one `protection.report` record naming the pairs added and removed; an unchanged one records nothing and renews the report's time. [gate.md](gate.md#protected-pairs-from-the-agent). |
| `GET /v1/protection` | the agent that reports a cluster (its own cluster, and the static list), or an admin; any other provider 403 | The pairs each cluster reported, how old each report is and whether it is stale (older than 15 minutes). Staleness is shown only: the core keeps acting on the last report. |
| `PUT /v1/targets/{source}` | a provider registered with `targets` naming the source | The targets one source (a cluster's rendered manifests, an account's bootstrap) declares for the Map: the whole set replaces what the core holds for that source. Validated strictly; a changed set is one `targets.load` record with its digest. [Publishing declared targets in the provider protocol](provider-protocol.md#publishing-declared-targets). |
| `POST /v1/definitions/review` | a verifier, a person, or a delegate naming one | Would Clearance load this agent definition, and how much more may its agent do (the definition-change tier). Stateless, unrecorded. |
| `POST /v1/clearance-policy/explain` | a person, or a delegate naming one (the readers of `GET /v1/clearance-policy`) | Beta. What the baseline tier rules make of a change description (`manifest-tree` or `terraform-plan`): the tier and every rule that set one, with what each fired on. Stateless: nothing is registered, recorded or cleared, and a hosted recorder answers 501; not `GET /v1/policy/explain`, which dry-runs an agent's tool call. A repository's `clearance.yaml`, the changed paths, the proposer and the checks are not part of it. Another kind is `DG-UNBOUND` until kind packs load. [change-description.md](change-description.md#explain-lint-and-test-beta). |
| `POST /v1/provenance` | a verifier | The agent-identity and agent-scope verdicts for a pull request, recorded as `provenance.verify`. |
| `POST /v1/github/webhook` | GitHub (HMAC signature, no bearer token) | The Clearance GitHub App ([provenance-app.md](provenance-app.md)). |
| `GET /healthz`, `GET /readyz` | anyone | Up; the store answers and the policy is loaded. `/readyz` also reports `indexes` `{warm, revocations, receipts, failed_attempts}`: the packet routes answer 503 until the indexes they rely on are read, but the core stays ready ([assurance.md](assurance.md#revocation)). |

Every request has a body cap per route (`Content-Length` checked first, then `MaxBytesReader`; 8 MiB for an
evaluation, 64 KiB by default). The core's own routes decode JSON strictly (unknown fields and trailing data are
errors). Errors are `{"error": ...}`. The access log line carries no bodies, headers or tokens, and a panic answers a
bare 500. The server sets read-header, read, write and idle timeouts, and each handler is cut off at 25 s.

### Registered providers (`CLEARANCE_PROVIDERS`)

A JSON array (at most 64 KiB), strictly decoded. Without it no caller may evaluate or record.

```json
[{"name": "autopilot-gateway", "version": "0.3.27", "principals": ["autopilot-system/clearance"],
  "definitions": true},
 {"name": "argo-gate", "version": "0.1.0", "principals": ["prod-cluster/argocd/clearance-sync"],
  "kinds": ["deploy.outcome", "deploy.exception"]}]
```

- `name` is the record's `provider.name` (the evidence schema's pattern). It may not be `clearance`, which is the
  core's own name.
- `version` is `provider.version`, 1 to 64 characters.
- `principals` are fnmatch globs on the authenticated principal. A caller is the first provider whose globs match.
- `kinds` narrows which `POST /v1/records` kinds the provider may write. Absent, it is all of them but the observation kinds, which a provider writes only when it names them. `"kinds": []` is none: the spelling for a provider that only publishes `targets` (or `definitions`) and must write no record; such an entry needs `targets` or `definitions`, else the config is refused. An entry with `targets` and no `kinds` is still every kind: absence is never read as none, so an entry registered before `[]` existed keeps what it had.
- `routes` is `["sync.entries"]` for a registered appender of [`POST /v1/sync/entries`](sync.md#the-entries-receiver) (C-24); `kinds` must then list `audit.event`, and `audit.event` is accepted nowhere else (it is not a `POST /v1/records` kind). A provider with only those two is an appender and nothing else.
- `intent_capture` is `redacted` (the default) or `full`, for its records' intent text.
- `definitions: true` lets the provider publish its cluster-pinned agent definitions (`PUT /v1/definitions`). At
  most one provider has it, because a publish replaces the whole set: two publishers would undo each other.
- `targets` is a list of source names (fnmatch globs) whose declared targets the provider may publish
  (`PUT /v1/targets/{source}`): `["prod-cluster"]`, or `["*"]`. A publish replaces only its own source's set, so several
  providers may publish; a source belongs to the first provider that lists it.
- `protection` is a list of `<principal glob>=<cluster>` entries: which principal may report which cluster's protected app/environment pairs (`PUT /v1/protection/{cluster}`, G-ARGO-10c). The cluster is exact. A principal reports only for the clusters its own entries name, so an agent on one cluster cannot change what is protected on another; a cluster belongs to the first provider that lists it; each entry's glob must match one of the provider's `principals`. Absent: the provider reports no protection. An entry with `"kinds": []` and `protection` is a provider that does something.
- `conformance` is the conformance suite the provider passed and when, as `<suite>/v<n>[@YYYY-MM-DD]`
  (`clearance-conformance/v1@2026-11-03`; `clearance conformance` prints the suite). The core stamps it on every
  record the provider writes as `provider.conformance`, the field the v1 schema reserved. Records written before
  the field was set, and the core's own records, have none. The registration says it; the core does not run the
  suite.
- `profile` is `native` (the default) or `foreign`: the request profile of `POST /access/v1/evaluation` for this
  provider ([the foreign profile](#the-foreign-profile-gw-2)). `subjects` are the globs of the agent identities a
  `foreign` provider may assert as `subject.id`; it is required with `foreign` and refused without it. Each glob begins
  with a literal `spiffe://<trust-domain>/` with no wildcard in the trust domain (an identity is accepted only from the
  trust domains the provider names), or, for an identity that is not a SPIFFE ID, with a literal that is not the start of
  `spiffe://` (`agent:*`, `alice`); a glob that begins with a wildcard (`*`, `**`, `?*`, `spiffe://*`) fails start-up. An
  assurance provider has neither. Beta.

### The foreign profile (GW-2)

Beta; [ADR 0009](adr/0009-foreign-enforcement-points.md) is the design. A gateway that keeps no session state, and
cannot hold a call open for a person (an Envoy ext\_authz adapter, an AuthZEN 1.0 policy enforcement point), asks
`POST /access/v1/evaluation` with a plain AuthZEN request. The provider is registered with `"profile": "foreign"` and
`subjects`; the decision function is the one the native profile uses.

```json
{"subject": {"type": "identity", "id": "spiffe://example.org/ns/agents/sa/bot"},
 "action": {"name": "tools/call", "properties": {"args": {"query": "up"}, "args_truncated": false}},
 "resource": {"type": "tool", "id": "catalog.read"},
 "context": {"agent": "anything the gateway maps"}}
```

- **The request** is read leniently: `subject.type` is any string and is not used, a field the core does not know is
  ignored, there is no `context.now`. `subject.id`, `action.name` and `resource.id` are required. `action.name` is
  `tools/call` (the MCP form) or `tool.call`; the tool is `resource.id`. The call's arguments, a JSON object, are
  `action.properties.args` or, for a gateway whose mapping puts them there, `context.args`; `args_truncated: true`
  (same two places) says the gateway sent only part of them.
- **The agent.** `subject.id` is the agent's identity as the gateway verified it, and the record says the gateway
  asserted it (`principal` is claimed; the verified `caller` names the gateway). It must match one of the provider's
  `subjects` globs, and a SPIFFE ID's trust domain must be the one that glob names (`subject-not-permitted` otherwise, so
  `spiffe://other.example/ns/a/sa/b` never resolves to the local `a/b`). The core resolves it to a loaded agent definition: a SPIFFE ID `spiffe://<trust-domain>/ns/<ns>/sa/<sa>`
  to the definition whose `identity.serviceAccount` is `<ns>/<sa>`, and any other identity to the definition whose
  `identity.subjects` (a new optional list of exact strings in the agent-definition schema) lists it.
  No definition, or two, is a deny (`unknown-agent`, `ambiguous-agent`). The agent's kind, tier ceiling, tools, repository
  and path scope and profile sections come from the definition; the clock is the core's.
- **What is not evaluated.** The rules that read a gateway's session are skipped: `R001` (whose session it is: the
  decision's session is made for the call, so the check would always pass), `R004` (session expiry), `R005`
  (breaker), `R009` (tool-call budget), `R010` (GitHub budget) and `R011` (pull-request budget). The record lists each
  in `skipped_rules` with the reason `foreign-profile`. Tiers, tripwires, tool grants, path, repository, service and
  field scope, policy bundles and their documents apply as for any call. A bundle's own rule that reads session state
  reads a session with the definition's limits and nothing used.
- **A call that needs a person is refused**, as `approval-required`: a gateway that cannot wait cannot hold the call.
  `approval-required` is returned only for tools that wait on a person; today that is `human.request`, and the core
  escalates no other tool call to a person, so a gateway should not expect it anywhere else.
- **A truncated body.** When `args_truncated` is true and the tool depends on its arguments (it has required arguments,
  reads a repository, writes files or targets an environment), the decision is a deny, `args-truncated`. The record's
  `args_complete` says `false` either way.
- **The answer always decides.** Once the caller is authenticated, every refusal is HTTP 200 with
  `{"decision": false, "context": {"reason": "...", "rule": "...", "message": "...", "hint": "..."}}`, including a request
  the core cannot parse (`unparsable-request`). The `reason` is one of `unparsable-request`, `unsupported-action`,
  `subject-not-permitted`, `unknown-agent`, `ambiguous-agent`, `args-truncated`, `approval-required`, `not-recorded` (the
  decision could not be recorded, so it is a deny), or the name of the rule that refused (`tool-not-permitted`,
  `above-ceiling`, ...), which also gives `rule` (`R006`). An authentication failure stays 401 or 403: it is not a
  decision, and the gateway's own fail-closed setting applies. The answer carries `decision_id` and `record` as the
  native one does; `context.spend` is empty.
- **The record** is the native decision record plus `profile: foreign`, `skipped_rules`, `reason` (a refusal's code),
  `args_complete` (claimed: the gateway's statement), `outcome_state: not-observed` (the gateway sees only the request)
  and no session or task. Every refusal is recorded, an unknown agent and an unparsable request included
  (`tool: foreign.unparsable`). The new fields are evidence-schema revision 10
  ([evidence.md](evidence.md#the-foreign-profile-fields-revision-10-gw-2-oc-1)).
- **Discovery.** `GET /.well-known/authzen-configuration` needs no authentication and answers
  `{"policy_decision_point": "<url>", "access_evaluation_endpoint": "<url>/access/v1/evaluation"}` with `<url>` the
  `CLEARANCE_AUTHZEN_PUBLIC_URL` (chart `authzen.publicURL`): an `https` base URL with no path, query or credentials; a
  value that is not one stops the core starting. Unset, the route is 404. Nothing is taken from the request (no `Host`, no
  `X-Forwarded-Proto`).
- **Operator note: the records rate.** An unparsable foreign request is recorded (a native one is a 400 with no record), so
  an authenticated gateway adds records at the rate it sends requests. The body is capped (8 MiB) and the caller is a
  registered provider, but there is no per-provider limit on this route yet.
- **Not in this release.** Authentication by client certificate (`CLEARANCE_CLIENT_CA_FILE`, ADR 0009 decision 2) is its
  own work package, GW-5. A foreign gateway authenticates as any provider does, with a workload token the core accepts; the Envoy adapter does so for you
  ([the ext\_authz adapter](#the-ext_authz-adapter-gw-3)).

### The ext\_authz adapter (GW-3)

Beta; [ADR 0009](adr/0009-foreign-enforcement-points.md) decision 2. `clearance-extauthz` is an image of its own, built
from its own Go module (`extauthz/`, with its own `go.mod`), so the core's binary and `go.mod` take no Envoy or gRPC
dependency. It serves `envoy.service.auth.v3.Authorization/Check`, maps each `CheckRequest` to the foreign profile above,
asks the core, and maps the answer back. It keeps no state and holds no key; it authenticates to the core as a provider
with a projected workload token, like the Slack and GRC services. The chart turns it on with `extauthz.enabled` (default
`false`) and registers it at the core as a `foreign` provider whose `subjects` are `extauthz.subjects`.

- **The answer.** An allow is `OK` with the response header `clearance-record: <decision_id>`. A deny is
  `PERMISSION_DENIED` with HTTP status 403 and a JSON body `{"decision": false, "reason", "rule", "message", "hint",
  "decision_id"}`; the `clearance-record` header is on a denial that was recorded, too.
- **Every failure is a deny.** An error, a timeout (`extauthz.timeout`, 2s), an unreachable core, a refused workload
  token, a non-200 answer, an answer that is not a decision and an allow with no `decision_id` are all `PERMISSION_DENIED`
  with the reason `core-unavailable`, and nothing is recorded (the core was not reached). Set the gateway filter's
  `failure_mode_allow` to `false` as well; the adapter never relies on it.
- **The agent.** `subject.id` is, in order: the ext\_authz context extension `clearance.agent`
  (`extauthz.agentExtension`, set in the gateway's own route configuration, so a client cannot choose it), else the
  downstream certificate's principal (`attributes.source.principal`), else, only when `extauthz.agentHeader` is set, that
  request header. With none of them it is `unidentified`, which the core refuses and records (`subject-not-permitted`).
- **An MCP `tools/call`.** A body that is a JSON-RPC object maps to `action.name` = the JSON-RPC `method`, `resource` =
  `{type: tool, id: params.name}` and `action.properties.args` = `params.arguments` (when it is a non-null value). Any
  method other than `tools/call` (`initialize`, `tools/list`, ...) keeps its name as the action, which the core refuses as
  `unsupported-action` and records. A body that does not parse maps to action `unknown`, which the core refuses the same way.
- **A model call.** A request whose path is one of `extauthz.modelPaths` (default `/v1/chat/completions`,
  `/v1/completions`, `/v1/embeddings`, `/v1/messages`, `/v1/responses`) and whose body is not JSON-RPC maps to
  `action.name` = `model.call`, `resource` = `{type: model, id: <the body's "model">}` and `args` = `{"path": <the request
  path>}`. The prompt is never sent. The core's foreign profile decides `tools/call` and `tool.call` only, so today it
  refuses a model call as `unsupported-action`; the mapping is in place for the profile to decide it.
- **A truncated body.** When the gateway sent a partial body (Envoy adds `x-envoy-auth-partial-body: true` to the
  `CheckRequest` when the body is cut at the filter's `max_request_bytes`, and a `content-length` longer than the body
  is taken as the same), the adapter sends `args_truncated: true` and no arguments, reading only the method and the tool
  name from the part that arrived. The core records `args_complete: false` and denies a call to a tool that needs its
  arguments (`args-truncated`). Configure the filter with `with_request_body` and `allow_partial_message: true`: without
  `allow_partial_message` Envoy itself fails the request when the body is over the limit.
- **The calling gateway.** When `extauthz.tls.secretName` and `extauthz.tls.clientCAConfigMap` are set, the adapter
  requires and verifies a client certificate (mTLS) and sends its URI SAN, else its common name, as `context.gateway`.
  That is the gateway's own claim and feeds no rule; today the core's record names the adapter as the verified caller and
  does not store `context.gateway` (it needs an evidence field, which the revision of GW-2 did not add).
- **Chart values.** `extauthz.enabled`, `.subjects` (required), `.port` (9191), `.replicas`, `.timeout`,
  `.agentExtension`, `.agentHeader`, `.modelPaths`, `.tls.{secretName,clientCAConfigMap,caConfigMap}`, `.image`, and
  `networkPolicy.extauthz.from` (the gateway's pods or namespace; empty admits none). The gateway filter dials the Service
  `<release>-clearance-extauthz:9191`.

```yaml
# Envoy ext_authz filter
- name: envoy.filters.http.ext_authz
  typed_config:
    "@type": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz
    transport_api_version: V3
    failure_mode_allow: false
    grpc_service:
      envoy_grpc: {cluster_name: clearance-extauthz}
      timeout: 3s
    with_request_body: {max_request_bytes: 65536, allow_partial_message: true}
```

### Decisions, outcomes and records

- **Decision id.** A recorded decision's id is its evidence record's `seq`, as a decimal string. It is unique and
  stable, and one indexed read finds it again. The answer carries `decision_id` and `record` (`seq`, `hash`). A
  decision with no record (a model call to a deployment without model routes) has `decision_id: null` and takes no
  outcome.
- **The decision record** names its `caller` (`{provider, principal}`), and that field is verified because the
  core authenticated it. Its `ts` is the evaluation's `context.now`, which must be within 5 minutes of the core's
  clock (`CLEARANCE_MAX_CLOCK_SKEW`, `--max-clock-skew`). A caller cannot move it.
- **A person's run.** A `session.open` with `run: true` is Gateway.run_agent: a person (a portal's Run button, or their own
  token) opens a session to launch a task agent. It asks for no limits and is not triggered. `via` names the
  delegate the person acted through. The record is the Python gateway's: `args_sha256` of `{"via": <delegate or
  null>}` and result `opened to run`, or `opened to run via <delegate>`. The delegate is the provider's word: the
  core verifies the provider, not the delegate.
- **Outcome.** Only the provider that asked for the decision may report its outcome, once, and only for an allowed
  decision. It is recorded as the decision's tool and linked by `outcome_of`. The identity fields are copied from the
  decision record (verified); what the provider reports is claimed. A second outcome is refused without a chain scan:
  the server indexes `outcome_of` at start and keeps the index while it is the one writer. A handler that refused
  the call after the core allowed it (the gateway's launch R004 and R001, the inbox's HR-*, artifacts' ART-*) sends
  `refusal: {rule, message}`. The record keeps the decision's `decision` and `rule` (verified) and adds `refusal`
  (claimed), so the handler's rule is in the chain as the Python deny record had it. A refusal carries no effect.
  A model call's outcome may carry `model_version` (the model that answered) and `usage` (the provider's token
  counts and `charged_tokens`, the call's weighted charge; A-4), both claimed and refused on any other
  tool's outcome ([evidence.md](evidence.md#the-flight-recorder-fields-revision-3-ap-c1-ap-c2)).
- **Provider records.** Sealed with the provider's name and version. Only `provider` and `ts` are verified;
  everything else is claimed. Each kind has its required fields and its boundary (`internal/server/records.go`;
  [provider-protocol.md](provider-protocol.md#record-kinds) lists them). A `tool.call` record is the outage
  policy's replay of a T0 read the provider ran while the core was unreachable: its `tool` is the tool called (a T0
  tool the core knows), its coverage is `coverage-unavailable`, and it carries no rule, effect or outcome. Its
  subject is the tool-call digest, claimed. It is never a decision. A run's records (`session.open`, `run.launch`,
  `run.finish`, `run.delete`) may carry `model_version` and `preflight`, and `run.finish` its `cost` (A-4).
- **The records rate per sender.** `POST /v1/records` holds each sender to a rate: a token bucket per authenticated
  sender (the principal a registered provider is matched by, never the client's address), refilled at
  `CLEARANCE_RECORDS_RATE` records a second (default 50) up to `CLEARANCE_RECORDS_BURST` (default 500). It is charged
  once the caller has been matched to the provider its body names, before the record is checked or looked up. Over it,
  the answer is **429** with `Retry-After` (whole seconds, at least 1) and the usual error body naming the limit
  (`over this sender's records rate limit (50 records a second, burst 500): retry after 1 s`), and **nothing is
  written**. Send the same record again after the wait: a sender must honour `Retry-After`
  ([provider-protocol.md](provider-protocol.md#the-records-rate)). Every refusal counts in
  `clearance_records_rejected_total{source, reason="sender-rate"}`. One sender over its rate never slows another; the
  limit is there so that one runaway sender cannot fill the single writer and starve the gate. The default is a quarter of
  what one core wrote cleanly in the load runs (100 a second; 200 near its limit), so raise it only with the measured
  peak of a real sender (`sum by (source) (rate(clearance_records_written_total[5m]))`) well under it. `0` turns the limit
  off. The table of buckets is bounded: a bucket idle long enough to have refilled is dropped, and past 4096 live senders
  a new one shares an overflow bucket.
- **Writes in flight.** `POST /v1/records` bounds how many writes are in the duplicate lookup and the append at once,
  whoever sends them: one core has one writer, and past what it can write, every request that queues behind it only waits
  longer. A write takes one of `CLEARANCE_RECORDS_INFLIGHT` slots (default 64) once it has passed the checks above,
  waiting for one at most `CLEARANCE_RECORDS_INFLIGHT_WAIT` (default `2s`; less when the request's own context ends
  first). With no slot free in that time the answer is **503** with `Retry-After: 1` and the usual error body saying the
  core is busy (`the core is busy: no write slot came free within 2s; nothing was written: retry after 1 s`), and
  **nothing is written**: send the same record again after the wait, as for a 429
  ([provider-protocol.md](provider-protocol.md#the-records-rate)). A 503 **without** `Retry-After` is still the store
  failing, which may or may not have written. The wait for the event lock (the step that makes the duplicate check and
  the append one) also ends with the request's context: a request that gave up while it waited (for a slot or for the
  lock) leaves without a lookup; it is not load, so it is not counted as busy. Each busy refusal counts in `clearance_records_rejected_total{source, reason="busy"}`, and
  `clearance_records_inflight` shows the slots in use. The per-sender rate keeps one sender in check; this bound keeps
  all of them together from collapsing the write rate: in a load run with no bound, at four times what one core could
  write, each refused write waited the whole 25 s handler deadline and the core wrote less than it did at the lower rate.
  `0` slots turns the bound off. **Sizing.** The defaults come from one 4-core runner. Watch
  `clearance_records_inflight` against the slot count and the `busy` refusals: a core that refuses while
  `rate(clearance_records_written_total[5m])` is well below what it wrote before has slots enough and is writing at its
  limit (add capacity, not slots); a larger core (more CPU, a faster database) can take more slots, raised in steps while
  the write rate still rises. Keep the wait short: it is how long a sender waits to be told to come back, and it must stay
  well under the 25 s handler deadline (at most `20s` is taken).
- **Publishing declared targets.** `PUT /v1/targets/{source}` takes the targets a source declares for the Map
  (`{"targets": [...]}`; each target's `id`, `name`, `kind`, `group`, `env`, `app`, `owner`, `registry`, `scope`, `gates`
  and `observers`: [clearance-api.md](clearance-api.md#the-coverage-map-and-the-target-registry)). The provider must be
  registered with `targets` naming the source. The core validates strictly (names, kinds, modes, the sizes: at most 2000
  targets per source, 32 gates and 16 observers per target, 4 MiB), sorts the set by id and addresses it by the sha256 of its
  canonical JSON. A set with the digest the core already holds changes and records nothing; a different one replaces the
  source's row in `clearance_targets` and is one `targets.load` record, in one transaction, whose `result` carries
  `sha256:<digest>` (and the digest it replaced) and whose `target` is `targets:<source>`. An empty list withdraws the source.
  The core records what was declared, never that it is true: the Map reconciles the declaration with the records.
- **Protected pairs.** `PUT /v1/protection/{cluster}` takes `{"pairs": [{"app", "env"}], "reason"?}`: every app and environment an agent on that cluster has opted in, as a whole set. The core protects a pair when `CLEARANCE_PROTECTED_ENVIRONMENTS` names its environment (or is empty) or the cluster's agent reported it; a report can add protection, never take away what the list gives. A changed set is one `protection.report` record (`target` `protection:<cluster>`, `args_sha256` the set's digest, `result` the pairs added and removed, a removed pair the list still protects marked, and the agent's reason as claimed text), in one transaction with the row in `clearance_protection`; an unchanged one records nothing and only renews `reported_at`. A report never expires: an agent that stops reporting leaves its last set in force, and `GET /v1/protection` says how old it is. Removing a pair needs a report that leaves it out. A report carries a number (`seq`) that only goes up per cluster: one that is not above the held number and carries another set is refused 409 (recorded once as `protection.refused`); a set change is recorded at most 30 times per cluster per hour (429 beyond); a report with a `reason` is recorded even when the set did not change. `GET /v1/protection` returns each cluster's held `seq`.
- **Published definitions.** `PUT /v1/definitions` takes the provider's Agent XR loader's pins (each with its
  document, source and XR owner) and rejections. The core decides every pin itself with its own schema
  (`definitions.FromPin`, `internal/profile`): the agent-definition schema, the name is the XR's, the owner is the
  XR's, a workload identity is `autopilot-runs/<name>`, the name is not a bundled one. A pin it refuses becomes a
  rejection with the core's reason. The set then replaces the stored one (`definitions.Service.Apply`, one
  transaction), and each change is one record: `definition.load` (new or re-pinned), `definition.unload`,
  `definition.reject`, sealed by the core with `caller`. The pin's own fields (principal `pin:<ns>/<xr>`, agent,
  target, args_sha256) are claimed, because the core did not fetch the file. Publishing the same set records
  nothing. Provenance (AS002 to AS004) reads the published set at once, and a restarted core reads it back from
  `clearance_definitions`. The core is the only writer of `definition.*` records; `POST /v1/records` refuses them.
  The same request may carry `bundled`, the definitions that ship with the provider itself (name, build version,
  document; Autopilot's gateway image `agents/`): decided with the same schema, held beside the pins as source kind
  `provider` (never shadowed by a pin), recorded the same way (principal `provider:<provider>`), and read by
  provenance and the read API. Absent keeps the provider's earlier set. Without it, an agent that is not pinned and
  not in `CLEARANCE_AGENTS_DIR` fails `Clearance / agent-scope` with AS004 ("not in this deployment").
- **The dev chain read.** `clearance core --memory --insecure-dev-auth` also serves `GET /v1/dev/records?from=<seq>&limit=<n>`
  (at most 10,000, a bearer token required): the in-memory chain, so another package's tests (autopilot's) read what
  the core recorded from the unmodified binary. It is not in the contract, and `core.Build` refuses it on a kept
  store; clearance-api is the reader of a kept chain.

### Clients

`client` (Go, the standard library only) and `clients/python` (generated from the contract, released with each tag)
call this API. Both report an unreachable core as a distinct error (`client.ErrCoreUnavailable`) that the caller's
outage policy acts on: by default, fail closed. The Python client (`clearance_client.CoreClient`) is what a gateway
written in Python calls (Autopilot's does, R-3); in tests, `clearance core --memory` stands in for a deployed core (R-1e).

Record fields and the verified and claimed tags are the clearance.evidence/v1 shape ([evidence.md](evidence.md)).
Arguments are stored only as a hash (`args_sha256`, `canon.ArgsDigest`).

## Configuration

All configuration comes from the environment. An empty variable counts as unset.

| Variable | Meaning |
|---|---|
| `CLEARANCE_DSN` | The Postgres DSN. Required unless `--memory`. |
| `CLEARANCE_DIRECTORY_KIND`, `CLEARANCE_DIRECTORY_URL`, `CLEARANCE_DIRECTORY_TOKEN_FILE`, `CLEARANCE_DIRECTORY_TOKEN_AUDIENCE` | The [group directory](directory.md#kinds-and-settings)'s kind (`backstage`, `file`, or unset: taken from what is set) and the `backstage` kind's catalog URL, token file (default `/var/run/clearance/backstage-token`) and token audience (logged, not checked). `BACKSTAGE_URL` and `BACKSTAGE_TOKEN_FILE` are deprecated aliases (`D-backstage-env`): the new names win, and the old ones log one warning at start. |
| `CLEARANCE_DIRECTORY_FILE`, `CLEARANCE_DIRECTORY_POLL_SECONDS` | The [group directory file](directory.md) (OS-13): the gate's groups and app owners without Backstage. The core refuses to start when it and a catalog URL (`CLEARANCE_DIRECTORY_URL` or `BACKSTAGE_URL`) are both set, or when the file is invalid. The file is re-read every `CLEARANCE_DIRECTORY_POLL_SECONDS` (default 10) without a restart; a valid new file is recorded as `directory.load`, an invalid one is refused and the last good one stays in force. |
| `CLEARANCE_DB_AUTH` | `password` (default: the DSN's password, exactly as before) or `iam` (a token minted for each connection, no stored password). [Database authentication](#database-authentication). |
| `CLEARANCE_DB_IAM_PROVIDER`, `CLEARANCE_DB_IAM_REGION`, `CLEARANCE_DB_SSL_ROOT_CERT_FILE` | `iam` only: the token provider (default `aws-rds`), its region (default: read from the database host name), and the pinned CA bundle (required). Setting one without `CLEARANCE_DB_AUTH=iam` is an error. The same variables apply to clearance-api, `clearance-slack` and the `chain verify` and `packet` commands. |
| `CLEARANCE_LISTEN` | Listen address (default `:8080`). |
| `CLEARANCE_METRICS_LISTEN` | `host:port` of a separate listener that serves `/metrics` (Prometheus text): Go runtime memory (`go_memstats_heap_alloc_bytes`, `_heap_inuse_bytes`, `_heap_idle_bytes`, `_heap_released_bytes`, `_sys_bytes`, `_next_gc_bytes`), `go_goroutines`, GC cycles and pause, the verify-progress gauges `clearance_core_verify_records` and `clearance_core_verify_total_records`, and the chain, ledger and gate series; every one is listed under [Metrics](#metrics). The listener opens with the service port, before the chain is verified, so a scrape during a long start shows the verification advance (the gauges are the records verified and the chain length). **Unset (the default): no listener.** **Unauthenticated numbers** (no memory contents, no request data), so the network is the control: bind to the pod IP or `:PORT` only together with a NetworkPolicy that names who may scrape. Never on the service port; only `/metrics` is served there. A value that is not `host:port`, or a port in use, stops the core at start. See [Install](install.md) for the chart values. |
| `CLEARANCE_TLS_LISTEN`, `CLEARANCE_TLS_CERT_FILE`, `CLEARANCE_TLS_KEY_FILE` | An optional https listener beside the plain one (all three or none); the certificate is re-read when its files change. `CLEARANCE_LISTEN=off` drops plain http and needs it. [tls.md](tls.md). |
| `CLEARANCE_PROVIDERS` | The registered providers (above). |
| `CLEARANCE_BUNDLES` | Comma-separated [policy bundle](#policy-bundles) files. Default none: the core rules only. (`CLEARANCE_PACKS` is gone; setting it is an error.) |
| `CLEARANCE_BUNDLE_SOURCES` | JSON object, source name to `{"url": "http(s)://...", "tokenFile": "..."}` or `{"file": "..."}`: where each source a bundle names is read at start. |
| `CLEARANCE_BUNDLE_SOURCE_WAIT` | How long the start keeps retrying a source that does not answer before it goes on with that bundle degraded (Go duration, default `10s`). |
| `CLEARANCE_ENV_LOWER_NAMES`, `CLEARANCE_ENV_LOWER_PREFIXES`, `CLEARANCE_ENV_LOWER_PROJECT_SUFFIXES`, `CLEARANCE_ENV_UPPER_REPO_PREFIXES` | How arguments name an environment tier, for R012 (below). Defaults: lower names `dev,development,sandbox,scratch`, no prefixes or suffixes. |
| `CLEARANCE_VERIFIERS` | Principal globs that may register changes and ask for provenance. |
| `CLEARANCE_VERIFIER_APP_BINDING` | `off` lets a verifier named `app-<app>-cicd/<sa>` register manifest-tree changes for any app. Default (enforcing): it registers for `<app>` only (`DG-VERIFIER-APP`, 403), so it cannot add names to another app's tree. Verifiers that are not named that way (OIDC workflows are bound to their repository instead) are not narrowed by it. |
| `CLEARANCE_DELEGATES` | Principal globs that may act for a person they name (in `CLEARANCE_ON_BEHALF_OF_HEADER`). |
| `CLEARANCE_ADMINS` | Principal globs (`user:<login>`) that may deny any held change and break glass. |
| `CLEARANCE_PROTECTED_ENVIRONMENTS` | Comma-separated `<cluster glob>/<env glob>` entries: the environments the gate protects. **Unset: every environment is protected** (fail closed). A change to any other is cleared at tier 0, reason `unprotected` ([gate.md](gate.md#protected-environments)). |
| `CLEARANCE_BREAKGLASS_MAX_TTL` | The longest break-glass window, a Go duration from `1m` to `4h` (default `4h`, the ceiling). |
| `CLEARANCE_FRESH_AUTH_TIER2` | The longest sign-in age that may clear a tier 2 change, a Go duration from `1m` to `24h`. **Unset (the product default): no requirement.** [Fresh sign-in](#fresh-sign-in-and-the-surface-g3-g4). |
| `CLEARANCE_FRESH_AUTH_TIER3_BREAKGLASS` | The same limit for clearing a tier 3 change and for opening or closing break-glass. Recommended `15m` where tier 3 or break-glass is used. Unset: a tier 3 clear uses the tier 2 limit; break-glass has none. |
| `CLEARANCE_FRESH_AUTH_DELEGATES` | `exempt` (default) or `require`: whether a delegate-named person's write must forward the sign-in time (`X-Clearance-Auth-Time`, unix seconds). |
| `CLEARANCE_VIAS_EXTRA` | Surface names a person's write may claim in `X-Clearance-Via` beside `cli`, `web`, `slack` and `api`: the deployment's portal (comma-separated lowercase words). |
| `CLEARANCE_DELEGATE_PERSON_ALLOWED` | Globs (`user:<login>`) a person a delegate names must match, the delegate path's counterpart of `CLEARANCE_OIDC_ALLOWED_USERS`. Unset: any `user:<name>` the delegate says (the behaviour before it existed). |
| `CLEARANCE_EXPIRE_SECONDS` | How often holding changes past their TTL are expired (default 60, at most 86400). |
| `CLEARANCE_VERIFY_LISTEN` | The hosted verify page's own listen address (P-3, [statement.md](statement.md)). **Unset (the default): no listener, no public page.** Not to be set before the security review pass. Its settings (`CLEARANCE_STATEMENT_*`, `CLEARANCE_VERIFY_*`) are refused without it |
| `CLEARANCE_STATEMENT_LOG_KEYS_FILE`, `CLEARANCE_STATEMENT_WITNESS_POLICY_FILE`, `CLEARANCE_STATEMENT_INDEPENDENT_WITNESSES` | The trust inputs of the statement checks and the witnesses you assert you do not run (default none: no statement can say it is independently witnessed). [statement.md](statement.md) |
| `CLEARANCE_VERIFY_PUBLIC_URL`, `CLEARANCE_VERIFY_RATE_PER_CLIENT`, `CLEARANCE_VERIFY_BURST_PER_CLIENT`, `CLEARANCE_VERIFY_RATE_GLOBAL`, `CLEARANCE_VERIFY_BURST_GLOBAL`, `CLEARANCE_VERIFY_TRUSTED_PROXY_HOPS`, `CLEARANCE_VERIFY_DIRECT_EXPOSURE`, `CLEARANCE_VERIFY_MAX_CHECKS`, `CLEARANCE_VERIFY_RESULT_CACHE` | The verify page's base URL, limits, trusted proxy hops and concurrent checks (defaults 30/10 and 600/100 requests a minute and burst, 0 hops, 2 checks). [statement.md](statement.md) |
| `CLEARANCE_RECORDS_INFLIGHT`, `CLEARANCE_RECORDS_INFLIGHT_WAIT` | `POST /v1/records`' writes in flight: slots in the duplicate lookup and the append (default `64`, `0` to 100000; `0` is no bound) and how long a write waits for one, a Go duration (default `2s`, `0s` to `20s`). Without a slot a write is 503 with `Retry-After: 1` and writes nothing ([Writes in flight](#decisions-outcomes-and-records)). Chart `core.recordsInflight.max` and `.wait`. |
| `CLEARANCE_RECORDS_RATE`, `CLEARANCE_RECORDS_BURST` | `POST /v1/records`' limit per authenticated sender: records a second (default `50`, `0` to 1000000; `0` is no limit) and the burst (default `500`, at least 1). Over it a write is 429 with `Retry-After` and writes nothing ([The records rate per sender](#decisions-outcomes-and-records)). Chart `core.recordsRateLimit.perSecond` and `.burst`. |
| `CLEARANCE_PACKET_READS_PER_HOUR` | Allowed reads of one packet delivery the core serves and records an hour (default `60`, 1 to 100000); past it `GET /v1/packets/{id}` is 429 with `Retry-After` and writes no record. [assurance.md](assurance.md). |
| `CLEARANCE_MAX_CLOCK_SKEW` | How far an evaluation's `context.now` may be from the core's clock, a Go duration (default `5m`, at most `24h`). `0` turns the check off, and `clearance core` refuses that without `--memory`: a decision record's `ts` is the evaluation's `now` and is verified, so a kept chain never takes an unbounded one. A test core on a fixed clock runs `clearance core --memory --insecure-dev-auth --max-clock-skew 0`. |
| `CLEARANCE_VERIFY_INTERVAL` | The wait between two background passes that re-verify the whole evidence chain, a Go duration (default `24h`, at least `1h`; a smaller value is refused at start). The wait starts when a pass ends, so the time from one pass's start to the next is the interval plus the pass's own length. A pass also runs at once after a start from a checkpoint and about a minute after a start from genesis. A bad record puts the core in the chain-suspect state; a restart re-runs the check and does not clear it (below). |
| `CLEARANCE_AGENTS_DIR` | Bundled agent definitions (`*.yaml`). Default none. |
| `AGENT_LOGINS` | GitHub logins agents open PRs as. Default none: an agent PR is known by its Clearance record or its trailers. |
| `MODEL_ROUTES` | `alias=upstream,...`: the model aliases a definition release may name. When unset they are not checked. |
| `RUNTIME_IMAGES_EXTRA` | Globs a definition's `runtime.image` may match. |
| `CLEARANCE_TRUSTED_REGISTRIES` | Comma-separated image prefixes, each ending in `/`, that a tier-1 image bump may come from; an image bump from anywhere else is tier 2 (`image:not-trusted-registry`) and held for the owner group. Unset: any registry (the product default). |
| `CLEARANCE_GATE_UNBOUND_TREE` | `flag` (default) or `refuse`. A manifest-tree registration whose `treeDigest` is a placeholder (64 copies of one hex digit, or sha256 of nothing) is registered and flagged (`tree:unbound`, `subject.flags: ["unbound-tree"]`, the record's subject carries the commit only), or refused `DG-UNBOUND` (400). Planned: `refuse` becomes the default one release after this flag ships ([gate.md](gate.md#the-manifest-tree-digest-built)). |
| `CLEARANCE_SIGNING_KEY_FILE` | The [clearance token](#the-clearance-token) signing key: a PEM ECDSA P-256 private key (SEC 1 `EC PRIVATE KEY` or PKCS #8 `PRIVATE KEY`), read once at start. Unset: no tokens are issued, and the core logs a warning. |
| `CLEARANCE_SIGNING_KMS` | A KMS key reference. Reserved: the KMS signer is not built, and the core refuses to start with it set. |
| `CLEARANCE_TOKEN_TTL` | Each token's life, a Go duration (default `15m`; `1m` to `24h`, and at least four times `CLEARANCE_EXPIRE_SECONDS`, the refresh interval). |
| `CLEARANCE_TOKEN_ISSUER` | The tokens' `iss`, which verifiers check (default `clearance`). |
| `CLEARANCE_GITHUB_APP_ID`, `CLEARANCE_GITHUB_APP_KEY_FILE`, `CLEARANCE_GITHUB_APP_WEBHOOK_SECRET_FILE` | The Clearance GitHub App. Set all three or none. The key and secret are read from files. |
| `CLEARANCE_HCP_RUN_TASK_CONFIG_FILE` | The HCP Terraform run task (G-TF-6): a JSON file of installations `{organization, host, hmacKeyFile, environment}` ([docs/terraform-gate.md](terraform-gate.md#the-hcp-terraform-run-task-g-tf-6-built-not-live-verified)). Unset: `POST /v1/terraform/run-task` answers 404. Needs `hcp-run-task:*` in `CLEARANCE_VERIFIERS`. |
| `CLEARANCE_GITHUB_APP_COMMENTS` | `off` (default) or `agent-failures`. |
| `CLEARANCE_GITHUB_API` | The GitHub API base (default `https://api.github.com`). |
| `CLEARANCE_AUDIENCE` | The audience of this cluster's workloads' tokens (TokenReview, or the `aud` of a `jwks` check), and the audience of the foreign cluster's tokens (default `clearance`). |
| `CLEARANCE_WORKLOAD_AUTH`, `CLEARANCE_WORKLOAD_ISSUER`, `CLEARANCE_WORKLOAD_MAX_TOKEN_AGE`, `CLEARANCE_WORKLOAD_KEY_REFRESH`, `CLEARANCE_WORKLOAD_KEY_MAX_STALE` | `tokenreview` (default) or `jwks`: verify callers' service-account tokens locally against the cluster's own issuer keys, with no cluster-scoped binding. See [Workload authentication](#workload-authentication). |
| `CLEARANCE_OIDC_ISSUER`, `CLEARANCE_OIDC_AUDIENCE` | People's OIDC issuer and their ID tokens' audience. Set both or neither. |
| `CLEARANCE_OIDC_JWKS_URL` | Default `<issuer>/keys`. |
| `CLEARANCE_OIDC_KEY_REFRESH`, `CLEARANCE_OIDC_KEY_MAX_STALE` | How often the issuer's signing keys are fetched again (1m to 1h, default 5m) and how long they are trusted after the last good fetch (up to 24h, default 1h). The same two settings exist for GitHub Actions (`CLEARANCE_GITHUB_OIDC_KEY_*`) and another cluster (`CLEARANCE_FOREIGN_KEY_*`). See [Signing key sets of the other issuers](#signing-key-sets-of-the-other-issuers). |
| `CLEARANCE_OIDC_USER_CLAIM` | Default `email`. |
| `CLEARANCE_OIDC_ALLOWED_USERS` | Comma-separated globs on that claim. Required with an issuer, because a valid token from an issuer that federates GitHub could belong to anyone with a GitHub account. |
| `CLEARANCE_FOREIGN_ISSUER`, `CLEARANCE_FOREIGN_CLUSTER`, `CLEARANCE_FOREIGN_SERVICE_ACCOUNTS`, `CLEARANCE_FOREIGN_JWKS_URL` | Another cluster's service-account issuer, its name, the `<namespace>/<sa>` globs it may use, and its JWKS (default `<issuer>/jwks.json`). These were `TOWER_*` before v0.29.0. |
| `CLEARANCE_AUTHZEN_PUBLIC_URL` | The `https` base URL (no path, query or credentials) that `GET /.well-known/authzen-configuration` names as the policy decision point; unset, that route is 404 and the core never takes the address from a request. A value that is not such a URL stops the core starting. Chart: `authzen.publicURL`. |
| `CLEARANCE_FOREIGN_CLUSTERS` | Several other clusters, as a JSON list: `[{"cluster":"prod-cluster","issuer":"https://oidc.example.com/prod-cluster","serviceAccounts":["clearance-system/clearance-argocd-agent","argocd-apps/argocd-apps-repo-server"]}]` (an entry may add an `https` `jwksURL`; it defaults to `<issuer>/jwks.json`). Each entry needs `cluster`, an `https` `issuer` and `serviceAccounts`; the core refuses to start on an entry missing one, an issuer or `jwksURL` that is not `https`, an issuer that is `CLEARANCE_OIDC_ISSUER` or the GitHub Actions one, text after the list, two entries with the same issuer or the same cluster name, or an entry that repeats the issuer or cluster of the single `CLEARANCE_FOREIGN_*` form above (which keeps working, beside the list). A caller is `<cluster>/<namespace>/<sa>` whichever form named its cluster, and a service account that only one cluster allows is refused when it arrives under another cluster's issuer (when both allow it, each issuer's token authenticates as that cluster's own principal). JSON, as `CLEARANCE_PROVIDERS` is: an entry has several fields and a list of globs, which a comma-separated variable cannot hold. Chart: `foreignClusters`. |
| `CLEARANCE_GITHUB_OIDC_AUDIENCE` | GitHub Actions tokens' audience. GitHub Actions callers are off when it is unset. |
| `CLEARANCE_GITHUB_OIDC_ALLOWED` | Comma-separated globs on the token's `sub` (default `repo:*`). |
| `CLEARANCE_CI_ISSUERS` | Other CI systems whose OIDC ID tokens are trusted as a repository identity (CI identity support, GitLab CI first; a contract addition). A JSON list: `[{"name":"gitlab","issuer":"https://gitlab.example.com","audience":"clearance","allowed":["repo:gitlab.example.com/acme/*"]}]`. An entry may add `jwksURL` (default: the `jwks_uri` of `<issuer>/.well-known/openid-configuration`, `https` only), `repositoryClaim` (default `project_path`; GitHub Enterprise Server says `repository`), `refClaim` (default `ref`), `pipelineClaim` (default `pipeline_id`), `keyRefresh` and `keyMaxStale`. GitHub Actions is the built-in entry and keeps `CLEARANCE_GITHUB_OIDC_*`; an entry that names its issuer is refused. The core refuses to start on an entry without `audience` or `allowed` (an issuer signs a token for every project on its host), an issuer that is not `https`, a reserved `name` (`github`, `user`, `system`), a repeated name or issuer, an issuer another route owns, unknown fields or text after the list. A verified token is the principal `<name>:repo:<host>/<path>` (`gitlab:repo:gitlab.example.com/acme/shop`), kind `ci-identity`, where `<host>` is the configured issuer's host, so two hosts cannot collide; its `repository` claim is `<host>/<path>` lower-cased and the gate's `DG-REPO` binds the caller to it, exactly as for GitHub (whose principal stays `github:repo:<owner>/<name>:...` and whose repository stays `<owner>/<name>`). `allowed` globs match `repo:<host>/<path>`, and `*` crosses `/`, so `repo:gitlab.example.com/acme/*` covers subgroups. Like every workflow principal it can register changes only when `CLEARANCE_VERIFIERS` lists it (`gitlab:repo:gitlab.example.com/acme/*`). Chart: `ciIssuers`. |

The deployment's vocabulary: names that belong to the platform Clearance is deployed in, each with a
product-neutral default (`internal/vocab`).

| Variable | Meaning | Default |
|---|---|---|
| `CLEARANCE_ON_BEHALF_OF_HEADER` | The header a delegate names a person in. | `X-Clearance-On-Behalf-Of` |
| `CLEARANCE_TRAILER_PREFIX` | The prefix of the commit trailers an agent's commit carries (`<prefix>Task:`, `Session:`, `Run:`, `Agent:`). | `Clearance-` |
| `CLEARANCE_RUN_IDENTITY_NAMESPACE` | The namespace a workload agent's service account must live in (`<ns>/<agent>`). | `agent-runs` |
| `CLEARANCE_BASELINE_DENY_PATHS` | Path globs every agent is denied, whatever its definition says. | `CODEOWNERS,**/CODEOWNERS,.github/**` |
| `CLEARANCE_BASELINE_DENY_FIELDS` | JSON pointers every agent is denied. | none |
| `CLEARANCE_GATE_OUTSIDE_GROUPS` | The gate baseline's outside groups (group refs). | none |
| `CLEARANCE_GATE_OWNER_FALLBACK` | The owner group of a change nobody names an owner for, when there is no outside group. | none |
| `CLEARANCE_V0_PROVIDER` | `name/version` that rows written before providers were recorded are projected with. | `unrecorded/unrecorded` |
| `CLEARANCE_ATTEST_KEY_FILE` | Change attestations, **static** backend (tests, labs): a PEM ECDSA P-256 private key, read once at start. Never with `CLEARANCE_ATTEST_FULCIO_URL`. | unset |
| `CLEARANCE_ATTEST_FULCIO_URL` | Change attestations, **keyless** backend: the Fulcio base URL (https; http only for loopback or an in-cluster Service name, `<svc>.<ns>.svc`). Needs `CLEARANCE_ATTEST_REKOR_URL`. | unset |
| `CLEARANCE_ATTEST_REKOR_URL` | The Rekor v1 log: required with Fulcio, optional with a static key (unlogged without). | unset |
| `CLEARANCE_ATTEST_OIDC_TOKEN_FILE` | Keyless: the core's OIDC identity token, re-read on every signing and never cached. | `/var/run/clearance/attest-oidc-token` |
| `CLEARANCE_AUTOMATION_SUBJECTS` | Comma-separated patterns (`*` the only wildcard, case-insensitive) on an approver's name or subject that mark automation: a bot account, a service or agent identity. A match is refused `DG-APPROVER-AUTOMATION` ([gate.md](gate.md#tier-3-approvers-are-people-c-14-built)). `none` empties the list. | `*[bot]`, `*-bot`, `bot-*`, `agent:*`, `system:*`, `svc-*`, ... (see gate.md) |
| `CLEARANCE_AUTOMATION_ISSUERS` | The same on an approver's issuer when they sign in themselves. | Kubernetes, GitHub Actions and ID-JAG issuers |
| `CLEARANCE_APPROVER_ALIASES` | Groups of names that are one person, `a=b=c;d=e`. Two approvals resolving to one group are `DG-APPROVER-SAME`. | none |
| `CLEARANCE_AI_COAUTHORS` | Comma-separated matchers, `<email>` or `Name <email>` (case-insensitive), on the `Co-Authored-By`, `Assisted-by` and `Generated-by` trailers an AI coding agent outside Clearance leaves. A PR with no record and no other agent signal where any of its commits carries one is `unattested`, a warning that never fails a check ([provenance-app.md](provenance-app.md#ai-co-author-trailers-agent-unattested-built)). `none` turns it off. | Claude Code, OpenAI Codex, Copilot CLI, Cursor, aider (by email) |

The evidence ledger is **off unless `CLEARANCE_LEDGER_DIR` is set** ([The evidence ledger](#the-evidence-ledger-c-3)):

| Variable | Meaning | Default |
|---|---|---|
| `CLEARANCE_LEDGER_DIR` | The Tessera volume: a mounted, writable, single-writer directory. Setting it turns the ledger on and requires the next two. Any other `CLEARANCE_LEDGER_*` variable (the key source, store, prefix and origin too) without it is refused (it would silently do nothing). | unset: off |
| `CLEARANCE_LEDGER_KEY_SOURCE` | `file` or `minted`: where the log's signing key comes from ([Keys](#keys)). | `file` |
| `CLEARANCE_LEDGER_KEY_FILE` | Source `file`: the log's signing key, a signed-note Ed25519 secret key, read from the file at start and never printed. Its name is the log's origin. Refused with `minted`. | required with `file` |
| `CLEARANCE_LEDGER_KEY_STORE` | Source `minted`: where the core keeps the private half. `secret` (a Kubernetes Secret in the core's own namespace) is the only store. Refused with `file`. | `secret` |
| `CLEARANCE_LEDGER_KEY_SECRET_PREFIX` | Source `minted`, store `secret`: the name prefix of the key Secrets (generation N is `<prefix>-N`). The chart sets it. | required with `minted` |
| `CLEARANCE_LEDGER_ORIGIN` | Source `minted`: the log's name, the key name of its signed notes. No spaces or `+`. Refused with `file` (the key file names the log). | `clearance-ledger` |
| `CLEARANCE_LEDGER_WITNESS_POLICY_FILE` | The witness policy: `witness <name> <vkey> <url>` per witness (the vkey is the witness's cosignature key, type 0x04), `group <name> <n\|any\|all> <members...>`, and `quorum <name>`. At least one witness; `quorum none` is refused. | required |
| `CLEARANCE_LEDGER_RETIRED_KEYS_FILE` | Source `file`: vkeys of the log's retired signing keys (same name, other keys), one per line. Refused with `minted` (the key table is the one source of truth). | none |
| `CLEARANCE_LEDGER_CHECKPOINT_INTERVAL` | A Go duration, 1s to 1h: how often a grown log is checkpointed and sent to the witnesses, and how often the witnesses are asked again when it has not grown. | `1m` |
| `CLEARANCE_LEDGER_TIER3_WAIT` | `true` or `false`: a tier 3 change waits while evidence cannot be checkpointed. | `true` |
| `CLEARANCE_LEDGER_STALL_AFTER` | A Go duration: how long records may wait for a witnessed checkpoint before the ledger counts as stalled. | three intervals plus the 20 s witness timeout |
| `CLEARANCE_SYNC_SEND` | `true` turns the [sync sender](#the-sync-sender-c-26) on. Every other `CLEARANCE_SYNC_SEND_*` variable with it off is an error. | off |
| `CLEARANCE_SYNC_SEND_URL`, `CLEARANCE_SYNC_SEND_STREAM` | The receiver's base URL (https, or http on a loopback address) and the stream id it registered this chain under. Required with the sender. | |
| `CLEARANCE_SYNC_SEND_BINDING` | `checkpoint` (needs the ledger) or `none`. | `checkpoint` |
| `CLEARANCE_SYNC_SEND_TOKEN_FILE` | The audience-bound token, read on every request. | `/var/run/secrets/clearance-sync/token` |
| `CLEARANCE_SYNC_SEND_CURSOR_FILE` | Where to keep the receiver's head between runs, for a start when the receiver cannot be asked. | none |
| `CLEARANCE_SYNC_SEND_MAX_RECORDS`, `CLEARANCE_SYNC_SEND_MAX_BODY` | Records per batch (at most 2000) and bytes per request (at most 16 MiB). | 500, 4 MiB |
| `CLEARANCE_SYNC_SEND_MAX_RECORD_BYTES` | The largest canonical record the sender sends (at most 256 KiB). A record above it stops the sender with that reason; a receiver with a smaller limit refuses what it cannot take. | 256 KiB |
| `CLEARANCE_SYNC_SEND_INTERVAL`, `CLEARANCE_SYNC_SEND_MAX_BACKOFF` | How often an idle sender looks for new records (1s to 1h) and the longest wait between failed attempts (1s to 6h). | `5s`, `15m` |

The source of truth is the package documentation of `internal/core`, `internal/bundles`, `internal/vocab` and
`authn.EnvVars`. `clearance register`
reads `CLEARANCE_URL` and GitHub Actions' `GITHUB_EVENT_PATH`, `GITHUB_REPOSITORY`, `GITHUB_SHA` and
`GITHUB_ACTOR`.

## Metrics

With `CLEARANCE_METRICS_LISTEN` set (chart `core.metricsListen`) the core serves `/metrics` in the Prometheus text format
on its own listener. These are every series it writes. **The names, the label names and the label values are a
contract** (Beta, [consumers.md](consumers.md)): a release never renames one; a replacement is added and the old one
deprecated through the deprecation counter below. No label carries unbounded values (no change ids, names, addresses
or free text).

| Metric | Type | Labels | Meaning |
|---|---|---|---|
| `go_goroutines` | gauge | | Goroutines that exist now. |
| `go_memstats_alloc_bytes`, `go_memstats_heap_alloc_bytes`, `go_memstats_heap_inuse_bytes`, `go_memstats_heap_idle_bytes`, `go_memstats_heap_released_bytes`, `go_memstats_heap_sys_bytes`, `go_memstats_stack_inuse_bytes`, `go_memstats_sys_bytes`, `go_memstats_next_gc_bytes` | gauge | | The Go runtime's memory, in the names the Go client's collector uses. |
| `go_memstats_mallocs_total`, `go_memstats_alloc_bytes_total`, `go_gc_cycles_total`, `go_gc_pause_seconds_total` | counter | | Heap objects and bytes allocated, GC cycles, total GC pause. |
| `clearance_core_verify_records` | gauge | | Records of the chain verified so far at start. |
| `clearance_core_verify_total_records` | gauge | | Records the chain held when the start verification began. |
| `clearance_chain_verified_count` | gauge | | Records the last clean background verification covered (0 before the first). |
| `clearance_chain_verified_timestamp_seconds` | gauge | | When that pass ended, Unix seconds (0 before the first; kept in memory, so 0 again after a restart). |
| `clearance_chain_suspect` | gauge | | 1 in chain-suspect (writes refused), else 0. |
| `clearance_deprecated_use_total` | counter | `item` (a deprecation id from [deprecations.md](deprecations.md)) | Uses of a deprecated item; no series until one is used. |
| `clearance_records_written_total` | counter | `kind`: the record kind (a closed list: the kinds `POST /v1/records` takes and the core's own; every record of a tool call, whatever its tool, is `tool.call`). `source`: the name of the provider that wrote the record, as registered in `CLEARANCE_PROVIDERS`, or `core` for the core's own records | Records appended to the evidence chain since the core started, counted once their transaction commits. A repeat the core de-duplicates writes nothing and is not counted. `source` is never read from a request, and a series appears with its first record. |
| `clearance_records_rejected_total` | counter | `source`: the registered provider's name, as for `clearance_records_written_total`. `reason`: `sender-rate` (the sender was over `CLEARANCE_RECORDS_RATE`, 429) or `busy` (no write slot within `CLEARANCE_RECORDS_INFLIGHT_WAIT`, 503 with `Retry-After`; a request that ended on its own while it waited is not counted) | Writes `POST /v1/records` refused with nothing written. `source` is never read from a request; a series appears with its first refusal. |
| `clearance_records_inflight` | gauge | | Writes of `POST /v1/records` in the duplicate lookup and the append now: the slots in use, at most `CLEARANCE_RECORDS_INFLIGHT` (with the bound off, the same count without a ceiling). |
| `clearance_ledger_state` | gauge | `state`: `current`, `checkpointing`, `witness-unavailable`, `witness-rejected`, `stalled` | The [evidence ledger](#the-evidence-ledger-c-3)'s state, as in `/readyz`: 1 for the current state, 0 for the other four; all five are always written. |
| `clearance_ledger_pending_records` | gauge | | Chain records not yet under a witnessed checkpoint (`chain - witnessed` in `/readyz`). |
| `clearance_ledger_last_witnessed_timestamp_seconds` | gauge | | When the last witnessed checkpoint was stored, Unix seconds. Read from the store at start, so it survives a restart; 0 when there is none. |
| `clearance_ledger_tier3_wait` | gauge | | 1 when `CLEARANCE_LEDGER_TIER3_WAIT` is on (a tier 3 change waits while evidence cannot be checkpointed). |
| `clearance_ledger_checkpoint_failures_total` | counter | `reason`: `witness-unavailable` (a witness request failed: down, past the witness timeout (20 s), 5xx; a request the core cancelled, at a stop or once the other witnesses met the policy, is not counted), `witness-rejected` (a witness refused a checkpoint), `store` (storing the witnessed checkpoint failed, such as a statement timeout), `mark` (a batch marking the records under it failed) | Failures on the way to a stored, marked checkpoint. All four series start at 0. |
| `clearance_gate_holding` | gauge | `reason`: `evidence-wait` (the change has `evidence_wait`: its approvals are in and it waits for the ledger), `approvals` (every other held change) | Changes in `holding` now. Counted every 30 s by a worker the core's background loop starts (its own goroutine, so a slow read never delays expiry or token work) and cached: a scrape never reads the store. 0 until the first count. |

The `clearance_ledger_*` series are written only while the ledger is on; with it off there are none. A scrape never
makes the core unready and never reads the database. The chart's opt-in alerts on these series are under
[Exception surge](#exception-surge), [Ledger alerts](#ledger-alerts) and in [The store](#the-store-internalstore).

Which provider fills the chain, and with what: `sum by (source, kind) (rate(clearance_records_written_total[1h]))`.
Which sender is held back by its rate: `sum by (source) (rate(clearance_records_rejected_total{reason="sender-rate"}[5m]))`.
Whether the core sheds writes for load: `sum by (source) (rate(clearance_records_rejected_total{reason="busy"}[5m]))`, beside
`clearance_records_inflight`.

### Exception surge

**`ClearanceExceptionSurge`** (warning, Beta), in the `clearance-ingest` group of the core's `PrometheusRule`. It renders only with
chart `core.alerts.exceptionSurge.enabled` (default `false`; it needs `core.alerts.enabled`). It fires when the
`deploy.exception` records of the last hour, from every sender together, have for 30 minutes been both above
`core.alerts.exceptionSurge.factor` (default 10) times the hourly average of the last 7 days and above
`core.alerts.exceptionSurge.minPerHour` (default 50). The value in the description is the last hour's count.

- **It needs 7 days of Prometheus retention to mean anything.** With less (a shorter retention, or metrics turned on less
  than 7 days ago) the average is too low, and any hour above `minPerHour` can fire it.
- **It clears by itself if the surge goes on**: the surge is part of the 7 days it is compared with, so a rate that stays
  high for most of a day becomes the new normal.
- **It counts `deploy.exception` records only.** The Kubernetes audit collector reports what it finds as `observation` and
  `assessment` records, so a noisy controller it sees does not move this alert: watch
  `clearance_observe_exceptions_total` ([observe-k8s.md](observe-k8s.md#metrics)), or turn on the collector chart's own
  `ClearanceObserveExceptionSurge` ([observe-k8s.md](observe-k8s.md#exception-surge)).
- **What to do.** Find the sender with
  `sum by (source) (increase(clearance_records_written_total{kind="deploy.exception"}[1h]))`, then read its newest exceptions
  (`GET /v1/exceptions?tool=deploy.exception`): many objects with one actor is usually a controller writing to objects
  a grant covers, and many applications at once is usually a sender's own configuration. Either way the records are evidence:
  fix the cause, do not delete them.

## Fresh sign-in and the surface (G3, G4)

Two additions to every **person write** (clear, deny, resolution and bulk resolution, break-glass open and close).

### Fresh sign-in (G3)

A person's write may be refused when the sign-in behind it is too old. The core evaluates it from the ID token it
verified, so it holds from every surface (the CLI, a portal, a Slack action) and cannot be skipped by a client.

- **The sign-in time** is the token's `auth_time` when the IdP sends it (the moment the person authenticated), else its
  `iat` (people-dex sends no `auth_time`; its `iat` is the sign-in, and a CLI token is never refreshed). Both are
  verified by the authenticator. A token with neither integer, or one dated in the future beyond the 30 s leeway, is not
  fresh.
- **The limits**, per action class, each a Go duration from `1m` to `24h`, **unset by default: no requirement** (a
  deployment that has not chosen sees no change):

| Variable | Applies to |
|---|---|
| `CLEARANCE_FRESH_AUTH_TIER2` | clearing a tier 2 change |
| `CLEARANCE_FRESH_AUTH_TIER3_BREAKGLASS` | clearing a tier 3 change, and opening or closing break-glass. **Recommended `15m`.** When unset, a tier 3 clear falls back to the tier 2 limit (a higher tier is never less strict than a lower one) and break-glass has none |

  Deny, resolutions, and clearing tier 0 and 1 (by policy) have no class. The check runs after the person is identified
  and the admin check (break-glass) has passed, before any state is read for the write, so a refused write records
  nothing.
- **The refusal** is `401`, `{"error": "your sign-in is 22m0s old; this action needs one at most 15m0s old", "rule":
  "DG-AUTH-NOT-FRESH", "max_age": "15m0s", "age": "22m0s", "hint": ...}`. The CLI turns it into "sign in again
  (`clearance login`)" and exit 4; the person signs in again and repeats the action.
- **Delegates.** A delegate (a portal's backend) names the person; it holds the person's session, not their ID token, so it
  cannot prove their `auth_time`. By default (`CLEARANCE_FRESH_AUTH_DELEGATES=exempt`) a delegate-named write is **not**
  checked: the limits apply to direct person tokens only, and nothing about the delegate path is weakened. With
  `require`, the delegate must forward the person's sign-in time in `X-Clearance-Auth-Time` (unix seconds) and it is
  checked against the same limits; a write without it is refused the same way (no `age` in the answer). That time is the
  delegate's word, trusted exactly as far as the delegate already is for naming the person. a portal's backend may not send
  it yet; turning `require` on before it does would refuse every delegated tier 2/3 clear.
- `core --memory --insecure-dev-auth` tokens have no age: a dev person token just signed in, so the limits never refuse it.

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
([evidence.md](evidence.md#the-surface-of-a-persons-write-revision-7-g4)): `deploy.clear`, `deploy.deny`, every
`resolution` of a call, `breakglass.open` and an early `breakglass.close`. Nothing verifies it; the verified identity is
the person. The CLI sends `cli`; a portal's backend names itself in `CLEARANCE_VIAS_EXTRA` and
sends that name for the person it names; a Slack service sends `slack` with the message permalink.

A clear may also carry `{"reason": "..."}` (at most 4000 characters), recorded as the claimed `reason` of `deploy.clear`.

## The clearance token

**Status: Built** (C-1). Not yet deployed: a deployment on v0.30.0 gets it with the first release that carries it, once the signing key
exists ([install.md](install.md#the-clearance-token-signing-key)). Nothing consumes a token yet: the Argo CD grant
sync (G-ARGO-3), the Config Management Plugin (G-ARGO-4), the PreSync wait (G-ARGO-5) and the Terraform gate
(G-TF-2) are the consumers.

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
| `iat`, `exp` | NumericDate seconds. `exp` is at most `iat` + `CLEARANCE_TOKEN_TTL`, never past the change's horizon (below), and never more than 24 hours after `iat`, whoever signed it |
| `nonce` | 128 random bits, base64url: this clearance's issuance (below) |
| `clearance` | `{id, cleared_by: "policy" \| "people", decided_at}` |
| `subjects` | `{kind: "manifest-tree", repo, pr, commit, base, tree_root, images}`: the binding is `tree_root` (a Terraform change's is `plan_digest`, from G-TF-1); `commit` and `images` (every image the objects name, sorted) are cross-references |
| `objects` | each object the change touches: `{apiVersion, kind, namespace, name, rendered, changed, op}`; `rendered` is its rendered hash as the verifier reported it |
| `target` | `{cluster, env, app}` |
| `tier` | 0 to 3 |
| `policy` | `{ref, version, engine, verdict, bundle}`: the deploy.* record's `policy` group, field for field, so the token attests what the record says ([gate.md](gate.md) "The policy in the record"). `ref` is the tier policy (`clearance.yaml@<commit>`, `clearance.yaml@sha256:<digest>` or `baseline`); `version` the gate baseline plus the `clearance.yaml` digest; `engine`, `verdict` and `bundle` the offline admission result the verifier sent (`kyverno/<version>`, `pass` \| `warn` \| `fail` \| `skipped` \| `error`, and the rule set `<repo>//<path>@<commit>`), or `none` and `not-evaluated` (no `bundle`). The gate's own decision is `clearance.cleared_by` and `tier` |
| `provenance` | `{level, check, proposer, proposer_kind, agent, task_id}`: `level` is the evidence schema's (`confirmed-agent` for an agent PR the agent gates confirmed, `probable-agent` for another agent PR, `confirmed-human` for a person's PR the gates found no agent in, else `unknown`); `proposer_kind` is the registration's (`person`, `agent`, `system` or `unknown`, [gate.md](gate.md#proposer-kinds)); `task_id` is the run's, when the registration names it (`taskId`) |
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
- **Horizon.** A change's tokens are valid until its horizon: as long after it was cleared as it could have held
  (the gate TTL, 7 days by default, or the repo's tighter `ttlDays`). Past it the token lapses and is revoked, and
  the change must be registered again on a new head to deploy.
- **A new head invalidates it.** Registering a new head on the same pull request (for a pushed commit, `pr` 0: the
  same app, environment and cluster) revokes the older head's token, recorded as `deploy.revoke` (`token`: the
  nonce, result `token revoked: superseded by <head>`). The grant feed stops listing it at once.
- **The signed grant feed** (C-10). In the same transaction as any write to a cluster's tokens, and at least every
  2 minutes, the core signs that cluster's feed: a DSSE envelope over every token live there, with a per-cluster
  `seq`, a 5-minute `exp` and each token's payload digest (`token.Feed`, `token.SignFeed`, `token.VerifyFeed`,
  `Feed.Match`; [gate.md](gate.md#the-signed-grant-feed-c-10-built)). Stored in `clearance_feeds`, served by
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

### The key

**ECDSA P-256 (ES256), from a file.** Chosen over Ed25519 because every consumer and signer in the path takes it:
ES256 is the JWS algorithm every JWT library and Kubernetes' own OIDC verification support (the core already accepts
it for people's ID tokens); Sigstore's DSSE tooling and cosign keys default to ECDSA P-256; and every KMS a customer
might hold the key in signs ECDSA P-256 with SHA-256 and returns DER (AWS KMS `ECC_NIST_P256`, Google Cloud KMS
`EC_SIGN_P256_SHA256`, Azure Key Vault `ES256`, Vault transit `ecdsa-p256`), while Ed25519 support across them is
uneven. The signature code is the standard library's (`crypto/ecdsa`); there is no custom crypto.

- **A PEM file**: a PEM file from a Secret the deployment names (`signing.existingSecret`), mounted read-only for the
  core only. The chart never creates it, the api never mounts it, and it is never logged.
- **Publication**: at start the core writes the public key to `clearance_signing_keys` and retires the one it used
  before. `GET /v1/keys` (the core and clearance-api) serves the key in use and keys retired in the last 24 hours,
  each `kid` its RFC 7638 thumbprint, so verifiers check tokens offline and a rotation does not strand tokens in
  flight.
- **Rotation**: replace the Secret's key and restart the core. Its first refresh re-signs every live token with the
  new key; verifiers that cache keys refetch on an unknown `kid`.
- **Revoking a retired key** (a key that leaked, not a routine rotation): `clearance keys revoke <kid> --reason R` (`POST /v1/keys/{kid}/revoke`, an
  admin). Rotate first: the key in use is refused. `GET /v1/keys` then omits the key, packet credentials it signed stop verifying, and the core refuses
  to start with it again ([assurance.md](assurance.md#one-of-the-cores-token-keys)).
- **KMS**: `signing.kms` (`CLEARANCE_SIGNING_KMS`) is the chart's reference for a KMS-held key. The KMS signer is
  not built: the core refuses to start with it set. The interface it implements is `token.Signer` (`KeyID()`,
  `Public()`, `Sign(ctx, sha256 digest) -> DER`), which is what the KMS signing APIs above take and return; the
  token code does not change for it. A hosted Clearance (C-13) needs it.

## Change attestations

**Status: Built** (C-2), **tested against fakes**. The static backend and the whole path (outcome, statement, DSSE,
Rekor, the record, the bundle, offline verify) run in tests against a fake Rekor and a fake Fulcio. The keyless backend
has **not** run against a real Fulcio or Rekor: it waits for a signing PKI (a Fulcio and a Rekor) and the core's OIDC identity
(C-2a, [below](#what-keyless-needs-from-c-2a)). Unverified live: the Fulcio v2 request shape and Rekor v1's `dsse` entry,
which are written from their published APIs.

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
  trust clearance-api is configured with, and `GET /v1/attestations` lists them ([clearance-api.md](clearance-api.md#change-history-and-attestations)).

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
| **Fulcio** | the URL for `CLEARANCE_ATTEST_FULCIO_URL` (chart `attestation.keyless.fulcioUrl`): a Fulcio whose CA is ECDSA P-256, signed by the root from the owner's key ceremony. The core calls `POST <url>/api/v2/signingCert`; the Fulcio must serve v2 and issue code-signing certificates |
| **OIDC issuer** | an issuer Fulcio trusts, configured in its `config.oidc-issuers`: the cluster's Kubernetes service account issuer (or the one that mints the core's token), with a type whose certificate identity is the token's **`sub`** (the core's proof of possession signs `sub`). The core's identity is `clearance-recorder@<cluster>` (C-2a); verifiers pin it with `--identity` and the issuer with `--issuer` |
| **OIDC audience** | the audience Fulcio's issuer config expects (`sigstore` by default). Chart `attestation.keyless.audience` sets the projected service account token's audience (mounted at `/var/run/clearance-attest/oidc-token`, 10 minutes, rotated by the kubelet); the core re-reads it per signing |
| **Rekor** | the URL for `CLEARANCE_ATTEST_REKOR_URL` (chart `attestation.rekorUrl`): a Rekor v1 API (`POST /api/v1/log/entries`, `dsse` entries) |
| **Trust root** | for verifiers: the Fulcio root and intermediate certificates (PEM, `--trust-root`) and **Rekor's public key** (PEM, `--rekor-key`), or one [TrustedRoot JSON](#trusted-root-c-2a) holding both with their windows (`--trust-root`). They are public and belong in the repo or the cluster's trust bundle, not in the core's config: the core does not verify its own bundles |
| **Network** | the core's NetworkPolicy egress to Fulcio and Rekor (chart `networkPolicy.extraEgress`) |
| **Env and chart values** | `CLEARANCE_ATTEST_FULCIO_URL`, `CLEARANCE_ATTEST_REKOR_URL`, `CLEARANCE_ATTEST_OIDC_TOKEN_FILE` (set by the chart to the projected path); chart `attestation.keyless.fulcioUrl`, `attestation.keyless.audience`, `attestation.keyless.tokenExpirationSeconds`, `attestation.rekorUrl`. No Secret: the keyless backend holds no key |
| **autopilot** | after a clearance release carries this, the autopilot version bump that pins it |

## The evidence ledger (C-3)

Status: **Built**, off unless configured. A transparency log of the evidence chain's record hashes and nothing else,
checkpointed on a cadence, countersigned by a witness Clearance does not operate, and the assurance state that follows
from it (`internal/ledger`). It answers one question the chain cannot answer about itself: has anyone with write access
to the database cut the chain short or rewritten it and re-hashed the rest? The chain's own hashing catches an edited
row; only a party outside the database catches a chain that was rebuilt consistently.

### What it is made of

- **The log** is a [Tessera](https://github.com/transparency-dev/tessera) v1 log (`github.com/transparency-dev/tessera`,
  the POSIX driver). One entry per chain record: its 32-byte hash. Entry `i` is chain record `seq i`. The log learns
  nothing the hashes do not already publish. Records are added by the core's own loop, a second or so after they are
  written, never on the request path.
- **Checkpoints** are [C2SP tlog-checkpoints](https://c2sp.org/tlog-checkpoint) signed by the log key (a signed-note
  Ed25519 key; its name is the log's *origin*). Tessera signs one when the log has grown and its interval
  (`CLEARANCE_LEDGER_CHECKPOINT_INTERVAL`, default a minute) has passed, and asks the witnesses again at the same cadence
  when it has not, which is how an idle outage is noticed. A checkpoint is published only after the witness policy is
  satisfied; the core additionally refuses to record one that is not.
- **The witness** (`clearance-witness`, below) cosigns ([tlog-cosignature](https://c2sp.org/tlog-cosignature)) a
  checkpoint only when it is consistent with the last one it cosigned. Clearance's witness client is Tessera's: it sends
  `old <size>`, the consistency proof and the checkpoint, collects the countersignatures the policy asks for, and
  **refuses to publish a checkpoint a witness rejected**: nothing is published and the ledger says why. A checkpoint of a
  log that was truncated (a witness already cosigned more), rewritten (the same size, another root) or forked (an
  inconsistent proof) is rejected however the log signed it. A witness with no state for the log accepts the first
  checkpoint it is sent, an empty log's (size 0) included, and remembers it; a size-0 checkpoint must carry the empty
  tree's root.
- **The assurance state** of a record, beside it and never hashed (`clearance_evidence.assurance`), moves from
  `recorded-not-checkpointed` to `checkpointed` when its hash is under a witnessed checkpoint. The checkpoint is stored
  in `clearance_ledger_checkpoints` first, in a short transaction of its own; the ledger then marks the rows under it in
  batches of 5,000, up to 20 batches a round, so a large backlog drains over a few rounds and cannot push the checkpoint
  past the store's statement timeout. Until its batch is marked, a record under a stored checkpoint still reads
  `recorded-not-checkpointed`: that under-claims, and only for the seconds or minutes the marking takes. The gate
  settles tier 3 changes from the stored checkpoint, not from the marking. clearance-api and the record views already
  read the column, so they show it.
- **The outage knob** (`CLEARANCE_LEDGER_TIER3_WAIT`, default on): while evidence cannot be checkpointed, a **tier 3**
  change whose approvals are all in does not clear. It stays `holding` with `evidence_wait` on the change
  (`assurance: waiting-for-checkpoint` and the ledger's reason), its `deploy.clear` record says so, and the core's
  expiry loop clears it (`deploy.clear` by policy, token issued) once the ledger can checkpoint again. A change that
  reaches its TTL while waiting expires as any holding change does. Tiers 0 to 2 are not held by the ledger. Turn the knob
  off and a tier 3 change clears whatever the ledger says; the ledger still reports.

"Cannot be checkpointed" is: every witness's last answer was a failure (down, timing out, 5xx), or a witness rejected the
log's checkpoint, or records have waited longer than `CLEARANCE_LEDGER_STALL_AFTER` for a witnessed checkpoint. With
several witnesses and a quorum below all of them, one witness down does not hold anything unless checkpoints stop
advancing (the stall clock). The stall clock survives a restart: a core that starts with records waiting counts their
wait from the last stored checkpoint, not from its own start. A `stalled` detail names the last failure to add records
or to record a checkpoint, when there is one.

### The state, in `GET /readyz`

`ledger` is absent when the ledger is off, and never makes the core unready (a witness outage holds tier 3 changes, it
does not take the core out of service):

```json
"ledger": {"enabled": true, "origin": "clearance-ledger", "state": "witness-unavailable",
  "detail": "no witness answered the log's last checkpoint request",
  "chain": 9120, "ledger": 9120, "witnessed": 9087, "tier3_wait": true, "holding": true,
  "witnesses": [{"url": "https://witness.example/add-checkpoint", "state": "unavailable", "detail": "HTTP 503"}]}
```

`state` is `current` (every record is under a witnessed checkpoint), `checkpointing`, `witness-unavailable`,
`witness-rejected` or `stalled`. `holding` is whether a tier 3 change would wait right now.

The same state, the pending count, the outage knob and the checkpoint failures are on the metrics listener
([Metrics](#metrics)).

### The state, in the evidence chain

While the ledger is on, the core also records its trouble in the chain, so an install with no Prometheus keeps the history.
When the ledger moves from a healthy state (`current`, `checkpointing`) to an unhealthy one (`stalled`,
`witness-unavailable`, `witness-rejected`), between two unhealthy ones, or back to a healthy one, the core appends one
`audit.event` record (the existing kind; `provider` the core; `ts`, `tool` and `provider` verified, the rest claimed). Moves
between `current` and `checkpointing` happen on every checkpoint and write nothing. Its `audit` object is: `action`
`ledger.state`, `actor` `{"type":"service","id":"clearance"}`, `target` `{"type":"evidence-ledger","id":<origin>}`,
`result` `ok`, `occurred_at`, and `detail`, whose values are all strings:

| `detail` | |
| --- | --- |
| `from`, `to` | The states, as in `/readyz`. `from` is the last state recorded, or the healthy one before it; at a start it is `unknown` |
| `detail` | What `/readyz` says of `to` (empty for a healthy state; cut at 512 bytes) |
| `pending`, `witnessed` | Chain records not under a witnessed checkpoint, and those that are |
| `tier3_wait` | `true` or `false`: `CLEARANCE_LEDGER_TIER3_WAIT` |

- **At most one a minute.** A state that flaps inside a minute is recorded by the state the ledger is in when the minute has
  passed, and not at all if that is the one recorded last.
- **At a start** the core records the state it finds if it is unhealthy. Records left waiting since a checkpoint older than
  `CLEARANCE_LEDGER_STALL_AFTER` count as `stalled` from the first second, so a restart can write a `stalled` record and,
  a checkpoint later, its recovery. A ledger that recovered while the core was down, or that a start finds healthy, gets no
  recovery record: the state now is `/readyz`'s, not the last record's.
- **When it cannot be written** (the database down, [chain-suspect](#the-store-internalstore)) the failure is logged and the
  state of the moment is tried again a minute later. [clearance-slack](slack.md) reads `/readyz` instead, so its message does
  not depend on the record.
- The record itself waits for the next checkpoint like any other.

### Ledger alerts

With chart `core.alerts.enabled` (Beta; it needs `core.metricsListen`), the core's `PrometheusRule` has a
`clearance-ledger` group beside the chain alerts. Like those, they match only this release's series (namespace and
`app_kubernetes_io_instance`). They read the ledger's series, which exist only while the ledger is on, so a core
without the ledger never fires them. Their severity follows the core's own `CLEARANCE_LEDGER_TIER3_WAIT` through
`clearance_ledger_tier3_wait`; there is no chart value for it.

**`ClearanceLedgerStalled`** (critical with `CLEARANCE_LEDGER_TIER3_WAIT` on, warning with it off). The ledger has been
`stalled`, `witness-unavailable` or `witness-rejected` (`clearance_ledger_state{state=~"stalled|witness-unavailable|witness-rejected"} == 1`)
for 15 minutes. The hold counts from the first of the three, so a ledger that moves from `witness-unavailable` to
`stalled` keeps its 15 minutes. The description names the state and the pending records. Critical means tier 3 changes
whose approvals are in are waiting (`holding`, with `evidence_wait`) and stay so until it recovers; warning means nothing
waits, but new evidence is not under a witnessed checkpoint.

- **Confirm.** Read the `ledger` block of the core's `/readyz` (port-forward to the pod): `state`, `detail` (a stalled
  detail names the last failure to add records or to record a checkpoint), `chain` and `witnessed`, and each witness's
  last answer under `witnesses`. The primary signals are `/readyz` and the metrics (`clearance_ledger_state`,
  `clearance_ledger_pending_records`), not the log: during a witness outage the core logs no `ledger:` line for it. What
  appears is the transparency-log library's own lines, such as `publishCheckpoint: newCP: witness policy was not satisfied`
  followed by `failed to post to witness at "<url>": ... context deadline exceeded`, repeated each round. The `ledger:`
  lines (`ledger: checkpoint witnessed`) return when it recovers.
- **Usual causes.**
  - *A witness down or unreachable* (`witness-unavailable`; the witness shows `unavailable` with `request failed` or
    `HTTP 5xx`): its pod, its network path (NetworkPolicy egress from the core), its TLS. Checkpoints resume when it
    answers.
  - *A witness rejecting* (`witness-rejected`; the detail says why): a witness that does not trust the log key (403, after
    a key change it was not told of), one that does not know the log (404), or a log that was truncated, rewritten or
    forked (409, 422). The last is a tamper signal: treat it as [chain-suspect](#the-store-internalstore) until explained.
  - *The store failing* (`stalled`, the detail says `recording a checkpoint: ...`; `ClearanceLedgerCheckpointFailing`
    usually fires too): statement timeouts or the database down.
  - *A backlog draining after recovery*: `clearance_ledger_pending_records` falls round by round; the alert clears once
    the state is `checkpointing` or `current`.
- Turning `CLEARANCE_LEDGER_TIER3_WAIT` off lets waiting tier 3 changes clear by policy without a checkpoint; it is
  the outage knob, not a fix, and the alert drops to warning.

**`ClearanceLedgerCheckpointFailing`** (warning). The core failed to store a witnessed checkpoint or to mark the records
under it (`rate(clearance_ledger_checkpoint_failures_total{reason=~"store|mark"}[5m]) > 0`) for 10 minutes. Witness
failures are left to `ClearanceLedgerStalled`, so one flapping witness of several, with the quorum still met, fires
nothing.

- **Confirm.** The `reason` label says which. The core log has `ledger: recording a checkpoint failed` (`store`) or
  `ledger: marking records checkpointed failed` (`mark`) with the database's error; `/readyz` may still say `current`
  while only the marking fails (the gate settles from the stored checkpoint).
- **Usual causes.** The database: statement timeouts, the database down, failing over or overloaded. A `mark` failure
  only delays records from reading `checkpointed`; a `store` failure stops checkpoints and, left long enough, stalls the
  ledger.

### The volume, and rebuilding it

Tessera has no PostgreSQL driver, so the log's tiles are files on a volume. **The chain in PostgreSQL stays the source
of truth and the volume is a rebuildable copy of its hashes.** On start (`ledger.Open`) the core:

1. refuses if the chain holds fewer records than the last checkpoint a witness signed (the chain was truncated or restored
   from an older copy: `ErrChainBehind`), or fewer than the volume holds;
2. compares the entries the volume holds with the chain's record hash of the same seq and **names the first altered row**
   (`*AlteredRow`: seq, the hash the chain holds, the hash the ledger committed to). When the store started from a signed
   verified checkpoint (FS-4) this audits only the entries from that checkpoint's count; otherwise it audits from record 0;
3. writes the chain's record hashes the volume lacks to it, in seq order, until it matches the chain (a stale volume is caught
   up reading only the missing records; an empty or lost volume is rebuilt entirely, and **that start reads the whole chain
   and is slow**, in proportion to the chain's length: it has to be, to serve). A rebuilt or from-scratch volume's root must
   equal the root computed from the chain independently;
4. when the store did not start from a checkpoint, computes the root of the chain's first *N* records, where *N* is the last
   witnessed checkpoint's size, and **refuses to serve if it disagrees with that checkpoint's root** (`ErrRootMismatch`): a
   rebuilt volume reaches the same root, so the checkpoint a witness already signed still matches; a chain that was
   rewritten does not.

A start from a verified checkpoint therefore takes time in proportion to the records added since it, not to the chain: it
reads the chain only from the checkpoint's count or from the volume's size, whichever is lower, so the records it has not
audited and any the volume lacks (a volume restored from an older copy is caught up from its own size; it reads no record
below the checkpoint's count only when the volume already holds that many). It does not recompute the witnessed root from
every leaf, nor compare the extended volume's root with the chain's. The refusal in step 1 (`ErrChainBehind`) stays a
constant-time check. What a short start leaves out is done by the background verification (FS-5): each pass also audits
every volume entry against the chain from record 0, compares the volume's tree root, read from its own hash tiles at the size
it audited, with the chain's root at that size (an inconsistent hash tile), and compares the chain's root at the last
witnessed checkpoint with that checkpoint's root. Records added during the pass are not compared, so growth is never a
finding. An altered entry (`AlteredRow`), a root mismatch (`ErrRootMismatch`) or a chain shorter than the volume or than the
last witnessed checkpoint (`ErrChainBehind`) puts the core in chain-suspect, the same state as a bad record (below), with the
seq of the altered entry, or of the last record of the tree the finding compared, in `/readyz`. Until that first pass has
passed (`clearance_chain_verified_count` above 0), a core started from a checkpoint serves without these checks.

A start from genesis does not start with a chain that disagrees with the last witnessed checkpoint (step 4). A start from a
verified checkpoint does not make that comparison. It serves only if the retained volume passes its startup audit (a rewrite
inside the audited range returns `AlteredRow` at start); for a rebuilt (empty or lost) volume, or a rewrite below the audited
range, it serves, and the first background pass finds the mismatch and enters chain-suspect. A witness that is merely down does not stop a start (the checkpoint
of the rebuilt tree is sent when it returns; the witness answers with its own size and the log sends the proof from there).
The checkpoints in `clearance_ledger_checkpoints` are what lets a lost volume be checked: they live with the chain.

The core is one replica on a ReadWriteOnce claim, so the chart's Deployment is `Recreate` (it always was: the chain's
single writer). With `ledger.enabled=false` the chart renders exactly what it did before: no claim, no variable, no mount.

### Keys

The log key is an Ed25519 signed-note key, and where it comes from is `CLEARANCE_LEDGER_KEY_SOURCE` (chart `ledger.key.source`).

**The shared rule with `clearance keys init` (N-2).** The source decides who creates the key. With `source: minted` (any
mode; the hosted-recorder preset will allow only this) the core mints the key on first start, and `clearance keys init`
must not create one. With `source: file`, the default, `clearance keys init` (or `clearance ledger keygen` today) creates
it. `clearance keys init` does not exist yet; when it lands it skips the ledger key whenever the chosen source is minted.

**`file` (default, exactly the earlier behaviour).** Never generated by the core and never printed. `clearance ledger
keygen --name <origin> --out <file>` writes the log key (mode 0600, never over an existing file) and prints the public
key; the chart mounts the Secret read-only. **Rotating a file key** keeps the name and changes the key: put the old vkey
in `CLEARANCE_LEDGER_RETIRED_KEYS_FILE`, add the new vkey to every witness's logs file *first*, then switch
`CLEARANCE_LEDGER_KEY_FILE`. Checkpoints the old key signed still verify (the retired vkey), the witnesses accept both,
and every old entry is provable against a checkpoint the new key signed (`Log.Prove`, `ledger.VerifyProof`): the entries
and the tree do not change, only who signs the head.

**`minted` (C-19).** At start, after the database migrated and the writer lock is held, the core looks in
`clearance_ledger_keys` for the log's keys.

1. None: it makes an Ed25519 key with `crypto/rand` (no custom crypto), wraps it as a signed-note secret key under the
   origin, **stores the private half first**, then in one transaction inserts the public row and appends a
   `ledger.key.mint` record to the chain (key id, origin, public key, `not_before`, the verifier key; never the private
   half). The key id is `k` plus the first 16 hex of the SHA-256 of the raw public key, so it is never reused. If the
   process dies after the store and before the row, the next start finds the stored private key for the next generation
   and **adopts** it (the id is derived from the key, so the check is exact): never a second key. The key store is
   create-only, and the table refuses a second open key, so even a lock bug cannot mint two.
2. One exists: it loads the private half from the key store and checks it is that key. A missing or foreign private half
   stops the start; the core never replaces a key quietly.
3. It signs checkpoints with the key in use (the key whose `not_before` has come and whose `not_after` has not; during a
   rotation the pending key's private half is loaded too, so the switch needs no restart) and verifies with every key in
   the table, so retired keys keep their checkpoints verifiable. `CLEARANCE_LEDGER_RETIRED_KEYS_FILE` is refused with `minted`.

The private key is never printed, logged, put in a metric or `/readyz`, or returned by a route; errors name the store and
the key id, not the bytes. The table's rules are enforced by the store, in its transaction, and each has a test with its
refusal (the same suite runs on the in-memory store and on PostgreSQL):

- exactly one key has a null `not_after`: the newest (the key in use, or, during a rotation, the pending key);
- at most one key (the pending one) has a `not_before` in the future, and while it does the key in use already carries
  `not_after` equal to that `not_before`, so the published periods never overlap and never leave a gap;
- rows are immutable except `not_after`, which changes once, from null, in the transaction that adds the key replacing it
  (`RotateLedgerKey`); the store has no other way to change or delete a row;
- a key id is never reused (it is derived from the key), a generation is never reused or lowered, and the log holds at
  most 1,000 keys.

### Rotating the log key

Rotation needs `ledger.key.source: minted`; with `file` the route answers `404` saying so and the key is rotated by hand
(above). It is one operation with three triggers, and one rule: the witnesses learn the new key **before** it signs.

**Routine.** An admin (`CLEARANCE_ADMINS`, or a delegate naming one) calls `POST /v1/ledger/keys/rotate` (body `{}`, or
`{"reason": "..."}`), or runs the ledger arm of the one rotation command:

```
clearance keys rotate --ledger [--reason TEXT] [--yes]
```

The core mints the next key (generation N+1, its private half stored first, as at first start), and in one transaction
inserts it with `not_before = now + rotationLead` (`CLEARANCE_LEDGER_KEY_ROTATION_LEAD`, chart `ledger.key.rotationLead`,
default 10m, 1s to 168h), sets the key in use's `not_after` to that same instant, and appends a `ledger.key.rotate` record
to the chain (the principal, the new and the replaced key id, the verifier key, `not_before`, `emergency`, the trigger;
never the private half). The answer is the new key id, the replaced one, `not_before` and the record's `seq`.

`GET /v1/ledger/keys` then lists, oldest first, the replaced key with a `not_after`, and the pending key with a
`not_before` in the future and `not_after: null`; both carry the same instant, which is what the cloud adapter's
`ApplyCellKey` closes the open key at. The core signs checkpoints with the old key until `not_before` and with the new key
from it, switched by the clock with no restart and no event (the expiry loop also loads any key another path recorded). A
checkpoint from before the switch verifies with the old key and one from after it with the new key; the log is one tree
throughout, so every record, from before and after the switch, proves against a checkpoint of the new key.

**One at a time.** A rotation while another is pending (its key has not started signing) answers `409` naming the pending
key and when it starts; so does a log that already holds 1,000 keys. A routine rotation cannot be speeded up, but an
emergency one can supersede it (below).

**Key generations.** The `secret` store's Role reads back generations 1 to `ledger.key.generations` (default 16), so the
chart passes that number to the core as `CLEARANCE_LEDGER_KEY_GENERATIONS` and a rotation past it is refused with `409`
before anything is stored: the core could create that Secret and never read it again. Raise the value first (the Role
follows it).

**On a schedule.** `CLEARANCE_LEDGER_KEY_MAX_AGE` (chart `ledger.key.maxAge`, 24h to 8760h, core default unset: never):
the expiry loop starts a routine rotation, recorded as `trigger: scheduled` with principal `core`, once the key in use is
older than that (measured from its `not_before`) and none is pending. A failure (the key store down) is logged and
retried at the next turn. The hosted cell sets 8760h.

**Emergency.** For a key that may have leaked: `clearance keys rotate --ledger --emergency --reason TEXT` (`POST ...
{"emergency": true, "reason": "..."}`; the reason is required). The new key's `not_before` is now, with no lead, and the
old key's `not_after` is the same instant (a key minted in the same second starts the new one a second later). The
ledger signs with the new key from the next checkpoint. **A witness that has not learned the new key rejects its
checkpoints until it does**, so the ledger reports `witness-rejected`, nothing is published and tier 3 changes wait per
`ledger.tier3Wait`: add the new key's vkey (from `GET /v1/ledger/vkeys`) to every witness's logs file first if you can, and
expect the wait if you cannot. List the replaced key's vkey and its checkpoints as suspect. A revoked-key flow for log keys
(like `POST /v1/keys/{kid}/revoke` for token keys) is not built.

**The cutover rule.** An emergency rotation is a cutover of the signing key, and it follows one rule: *a signature whose
key hash was taken before the cutover completes with that same key; every key hash taken after it gets the new key.* So a
checkpoint being signed at that instant is a valid signature of the old key (the old key's verifier stays published, and
the old key is already suspect), and a hash and signature from different keys never happen. The cutover blocks new
signatures, waits up to 2 seconds of real time for the ones in flight (the clock is injected elsewhere, but a signature in
flight is a goroutine between two calls that take microseconds), reads the clock, commits the rotation and installs the new
key before signing resumes. If a signature is still in flight when the bound passes, the rotation commits anyway, a warning
is logged, and that signature still completes with its own key. The rotation's chain record (`ledger.key.rotate`,
`emergency: true`, its `not_before`) marks the cutover.

**Emergency over a pending rotation.** An emergency rotation while a routine one is pending supersedes it (a routine one
still gets `409`). In one transaction: the pending key's `not_after` becomes its own `not_before` (a zero-length period: it
never signs, and the row stays for the record, so `GET /v1/ledger/keys` and `/vkeys` still list it); the key in use's
`not_after` is shortened from the pending key's `not_before` to now (the one place a `not_after` that is set ever changes,
and only to an earlier instant in this path); and the emergency key is added with `not_before` now. The chain record is
`ledger.key.rotate` with `emergency: true` and `supersedes: <the pending key id>`, and the answer carries `supersedes`. The
signing ring drops the superseded key at once and a restart loads the same state, so it can never sign. An emergency
while an emergency key is itself still pending (only possible for the one second when the key in use was minted that same
second) has nothing to shorten and answers `409`. **The cloud adapter refuses the zero-length period**: it requires
`not_after` after `not_before`, so until it accepts equality, a cell's key list that includes a superseded key cannot be
recorded by it.

**Witnesses.** The core makes no call to a witness: a witness that has not learned a key rejects its first checkpoint (403,
`witness-rejected`, as for any key it does not trust), the core publishes nothing it rejected, and a tier 3 change waits
per `ledger.tier3Wait`. The lead exists to avoid that. For a self-run witness the lead is the window to add the new vkey to
its logs file (`clearance-witness --logs-file`, one vkey per line; several lines under one log name are a rotation in
progress). For a hosted witness the rule is the cloud's: **a hosted witness learns a pending key from the cloud's own record
of cell keys, never from the core**, and accepts a pending key only while its `not_before` is still at least the minimum
witness notice away when it learns it. So `rotationLead` must be at least the cloud's key-pickup interval plus that minimum
notice plus a margin, or a valid rotation can reach its `not_before` before the witness has the key. Emergency rotations
stay an operator step on a hosted witness.

**The `secret` key store.** A Kubernetes Secret `<prefix>-<N>` (N is the key's generation, 1 for the first, stored with the row in `clearance_ledger_keys.generation` and unique in the table: the Secret is looked up by it, never by the row's place in an ordering) in the core's
own namespace (the service-account namespace file), written with the core's own token, create-only, labelled, never
updated or deleted, and read back by the same name (fields `skey` and `key_id`). The chart renders a namespaced **Role**
(not a ClusterRole) and RoleBinding only when `ledger.key.source` is `minted`: `create` and `get` on `secrets`, bound to
the core's ServiceAccount only. Kubernetes cannot narrow `create` by name, but `get` is limited with `resourceNames` to
`<prefix>-1` to `<prefix>-N` (`ledger.key.generations`, default 16, at most 1000), so the core can read no other Secret in
its namespace (the first name is known before the first mint, so a first start and crash recovery can both check it).
That grant is real: whoever runs code as the core's ServiceAccount can create Secrets in that namespace.
**Plainly: with `create` on secrets, the core can obtain tokens of other ServiceAccounts in its namespace, unless the
token-Secret admission policy below, or an equivalent cluster policy, is in place.** `create` cannot be narrowed by name or
type: with the core's token an attacker can create `<prefix>-2` as a `kubernetes.io/service-account-token` Secret annotated
for another ServiceAccount in the namespace, and read the token back with `get` (the `get` rule's `resourceNames` allow that
name). The Go-side check does not stop this: the core refuses to adopt any Secret that is not of type `Opaque`, but that
guards the adoption of a log key only, not this path (an attacker with the token uses the API directly). The control that
closes the path is admission: `ledger.key.denyTokenSecrets: true` renders a ValidatingAdmissionPolicy and binding that deny
CREATE of `kubernetes.io/service-account-token` Secrets by the core's ServiceAccount (matched on
`request.userInfo.username`; every CEL field is `has()`-guarded, so an odd request is allowed rather than refused
cluster-wide; the names carry a hash of the namespace and release, so they do not collide). It is cluster-scoped, so it is
off by default and bound to the release namespace. **A production minted install should enable it, or enforce an equivalent
policy**, and a hosted platform should enforce it cluster-wide for its tenant namespaces, with its own policy if it does not
use the chart's. The cluster must encrypt Secrets at rest. The key lets an attacker forge checkpoints, not
alter the chain (the witnesses hold the last checkpoint they cosigned); a non-exportable KMS-held key is the later target
for a multi-tenant host.

**Publishing the public keys.** `GET /v1/ledger/keys` (the core, and clearance-api from the same table) is public like
`GET /v1/keys`: it is public key material, and exposure is a deployment decision (a NetworkPolicy), not an application one.

```json
{"keys":[{"key_id":"k0123456789abcdef","public_key":"<base64 of the raw 32-byte Ed25519 key>",
          "not_before":"2026-11-28T10:00:00Z","not_after":null}]}
```

`keys` is oldest first and holds every key that ever signed, retired ones included, so old checkpoints stay verifiable.
Times are RFC 3339 UTC; `not_after` is `null` for the newest key: the key in use or, during a rotation, the pending key (its `not_before` is still ahead, and the key in use then has that instant as its `not_after`). The field set is exactly these four (a consumer decodes
it strictly; the origin is in the vkeys form), pinned by a golden file (`internal/server/testdata/ledger-keys.golden.json`)
and the contract. `GET /v1/ledger/vkeys` is the same keys as `text/plain`, one C2SP vkey per line, oldest first, under
the origin: the file `clearance verify --log-keys` and a witness's logs file take. Both answer `503
{"error":"ledger key not minted"}` until a key exists (a GET never mints; a consumer treats it as "not yet"), and `404`
on the core when the key is not minted by the core (`source: file`). They send `Cache-Control: no-cache` and an `ETag` of
the body, and honour `If-None-Match`. clearance-api has no ledger configuration of its own, so on a `file` install its
answer is a `503` that never ends.

### The witness (`clearance-witness`)

A C2SP tlog-witness in its own binary and image (`ghcr.io/jfillman/clearance-witness`, `cmd/clearance-witness`), because
it is worth something only run by someone the log's operator does not control. It holds, per log it knows, the latest
checkpoint it cosigned (a state file on a volume, written atomically; a witness that forgets can be rolled back) and
answers `POST /add-checkpoint`: 200 with the cosignature when the checkpoint extends the one it holds (a valid
consistency proof) or repeats it; 409 with its size (`text/x.tlog.size`) when the sender's idea of that size is wrong,
or plain 409 for another tree of a size it already cosigned; 400 for a checkpoint older than the sender claims to hold;
403 when no log signature under a trusted key verifies; 404 for an unknown log; 422 for a bad proof. Its signing key is
a signed-note secret key in a mounted file (`--key-file`); `--logs-file` lists the logs' vkeys, `--state-file` the
state. The chart is `charts/clearance-witness`; `fullnameOverride` and `persistence.existingClaim` let it adopt an existing
witness and its state file (see "Adopting an existing witness" in the chart README). For example: one witness in a separate cluster, with its own key; the policy on the deployment lists it as `witness <name> <its cosignature vkey> https://<host>`.

### The local anchored checkpoint

`evidence.Checkpoint` (count and head) is **not retired**: it is the chain verifier's own state, and
`clearance chain verify --anchor <count>:<head>` and `evidence.VerifyAgainst` are the only defence against truncation
while the ledger is off, which is the default. Removing them with the ledger off would remove a protection from a running
deployment. With the ledger on they are superseded (the witness anchors the chain from outside the database) and still
work. Retiring them is a decision for a release after the ledger has been on in a live deployment.

### What is not built

- **No "every N records" trigger.** Tessera's checkpoint cadence is a time interval; a checkpoint is signed when the log
  has grown and the interval has passed. The brief's "every N records or every minute" is the minute.
- **A `clearance ledger verify` command** (an offline audit of a volume against a database). The audit runs at start, and
  `Log.Audit` is the same check in process.
- **One witness protocol only**: the add-checkpoint form Tessera's client speaks. A witness network's other protocol
  versions are not implemented.
- **The log is not served.** The tiles are on the volume; nothing publishes them over HTTP yet, so a third party cannot
  fetch a proof from Clearance (`Log.Prove` is in process). The evidence packet ([packet.md](packet.md)) gets round this
  without serving the log: entry *i* is chain record *i*'s hash, so `ledger.Tree` builds the same inclusion proof from the
  chain's hashes alone (tested equal to `Log.Prove`), and `ledger.ParseCheckpointNote` verifies a checkpoint without a log.

## The sync sender (C-26)

A core can mirror its sealed chain to a receiver of the [sync protocol](sync.md#the-sender): a second Clearance core, or
anything in front of one that speaks the same routes. It is **off by default** (`CLEARANCE_SYNC_SEND`, chart
`sync.send.enabled`), and it only reads. The chain is the queue, so the sender takes no lock the decide path takes, writes
no row, and a receiver that is down, slow or refusing changes no decision and no record. Where it is, what it has sent and
why it stopped (if it did) are in `GET /readyz` under `sync`, which never makes the core unready:

```json
"sync": {"enabled": true, "stream": "site-a", "binding": "checkpoint", "state": "sending",
  "chain": 9120, "sent": 7500, "attested": 7500, "lag_records": 1620, "lag_seconds": 42,
  "batches": 15, "records": 7500, "throttled": 1, "halvings": 0, "retries": 2, "refusals": 0,
  "last_success": "2026-11-29T10:00:00Z"}
```

`state` is `current`, `sending`, `waiting-for-checkpoint`, `backoff` or `stopped` (with `stopped_code`). The counters and
the lag are the sender's metrics; the core has no `/metrics` listener, so they are read here. A binding of `checkpoint`
needs the [evidence ledger](#the-evidence-ledger-c-3): the core refuses to start with the sender on and the ledger off
unless the binding is `none`. The ledger's part is `Log.ConsistencyTo(n)`: the RFC 6962 consistency proof from size `n` to
the latest signed checkpoint, with that checkpoint.

## The sync receiver (C-24)

A core can take batches of claimed `audit.event` entries from a registered appender at
[`POST /v1/sync/entries`](sync.md#the-entries-receiver). It is **off by default** (`CLEARANCE_SYNC_RECEIVE`, chart
`sync.receive.enabled`), is never open (the core refuses to start with it on unless a provider has `routes: ["sync.entries"]`
or `CLEARANCE_ADMINS` names someone, and with `--insecure-dev-auth`), and every one of its settings with it off is refused.
Each entry becomes one record in the core's own chain, sealed with the appender's name; a key it already holds is a
duplicate and appends nothing, but only if the entry is the same: a held key is `duplicate: true` when its stored `audit` and `source.sent_at` equal the entry's, and `key-reused` (the batch stops at that entry, nothing after it is stored, and it is not an acknowledgement) when either differs. Its counters are in `GET /readyz` under `sync_receive` (requests by result, batch sizes, the
writer queue), which never makes the core unready; the core has no `/metrics` listener. Settings: `CLEARANCE_SYNC_MAX_ENTRIES`,
`CLEARANCE_SYNC_MAX_BODY`, `CLEARANCE_SYNC_MAX_RECORDS`, `CLEARANCE_SYNC_MAX_STREAM_BODY`, `CLEARANCE_SYNC_RATE`,
`CLEARANCE_SYNC_MAX_QUEUE`, `CLEARANCE_SYNC_REFUSAL_INTERVAL`, and `CLEARANCE_SYNC_WITNESS_KEYS_FILE` with `CLEARANCE_SYNC_WITNESS_MIN`
(verify witness cosignatures on mirrored checkpoints; unset, nothing is checked: [sync.md](sync.md#witness-cosignatures)).

With the receiver on, the core also keeps **mirrored streams** (C-25): verified, verbatim copies of other chains, registered by an
admin (`CLEARANCE_ADMINS`) at `PUT /v1/sync/streams/{id}`, written at `POST /v1/sync/records` and `POST /v1/sync/checkpoints` by the
stream's registered principals, and read at `GET /v1/sync/streams/{id}` (the core and clearance-api) and
`GET /v1/sync/streams/{id}/records` (clearance-api). A mirrored record is held beside the core's chain and never in it; each accepted
batch is committed to by one `sync.accepted` record in the core's chain, and `clearance verify --stream` checks a copy from the
database. [sync.md](sync.md#the-mirrored-stream-receiver) is the contract.

## The hosted-recorder mode (C-21)

`CLEARANCE_MODE` (chart `mode`) is `standard` (the default, and exactly the core described everywhere else in this document) or
`hosted-recorder`. The second is a validated preset, not another code path: a core whose job is to keep a verifiable record,
not to decide. It holds the evidence chain and its ledger, signs checkpoints with a key it minted, takes records at the
[entries receiver](sync.md#the-entries-receiver) and serves the read side. It refuses to start unless:

- the ledger is on (`CLEARANCE_LEDGER_DIR`);
- the log key is minted (`CLEARANCE_LEDGER_KEY_SOURCE=minted`): the operator never holds a recorder's key, so a key file is refused;
- the entries receiver is on (`CLEARANCE_SYNC_RECEIVE=true`);
- `--insecure-dev-auth` is not set;
- no clearance token signing key (`CLEARANCE_SIGNING_KEY_FILE`), GitHub App or HCP Terraform run task is configured: the mode issues no token and registers no change.

Every route that makes or records a decision, registers a change or issues a clearance token answers `501` (authentication runs first, so an anonymous request to a route that asks for a bearer token is a `401`; `GET /v1/keys`, `POST /v1/github/webhook` and `POST /v1/terraform/run-task` ask for none, so any caller gets the `501`, before any signature check, and learns only the mode, which `/readyz` already says) with a body naming
the mode and `"code": "not-in-this-mode"` (`Decides` in the route table, one gate for all, and a test that fails for a route
nobody classified): `POST /access/v1/evaluation`, `POST /v1/decisions/{id}/outcome`, `POST /v1/clearances` and its `clear`,
`deny` and `outcome`, `POST /v1/breakglass` and its `close`, the observation resolutions, `POST /v1/provenance`,
`POST /v1/records` of kind `deploy.exception`, `deploy.degraded` or `deploy.outcome` (the gate acts on them: an exemption is a decision, an outcome is set on a change; every other kind is recorded as sent; the route is not marked `Decides` because only these kinds are refused, so the handler checks the kind itself and a test enforces it), `POST /v1/statements` and `GET /v1/statement-keys` (verification statements are signed with the token signer, which this mode does not have),
`GET /v1/keys`, `POST /v1/keys/{kid}/revoke`, `POST /v1/github/webhook` and `POST /v1/terraform/run-task`. The core also
refuses to start with the GitHub App or the HCP Terraform run task configured, and does not run the maintenance steps that decide (the expiry of holding changes, token refresh, break-glass reconciliation, settling changes that waited for the ledger).
What stays is what keeps and serves evidence: `POST /v1/records`, the entries receiver, the ledger, packets and statements,
the published definitions, targets and protection, and the reads of stored state (`GET /v1/clearances/{id}` and `.../wait`). `GET /readyz` reports
`mode` (`standard` or `hosted-recorder`) in both modes. `database.auth` may be `password` or `iam`. The chart refuses the same
combinations at render time (it never sets `--insecure-dev-auth`, so that one is the core's alone).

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

## Policy bundles

Built (v0.29.0). A deployment's policy is a **policy bundle**: a JSON file (`apiVersion: clearance.policy/v1`) that
the core and clearance-api load from configuration (`CLEARANCE_BUNDLES`) and name, with its version, in every
decision. Nothing about any deployment is compiled into Clearance: the core's source carries no platform's names
(`internal/boundary` checks every string literal and identifier of the Go core and every line of its embedded
data). The format is published as a JSON Schema, [`schemas/policy.schema.json`](https://github.com/jfillman/clearance/blob/main/schemas/policy.schema.json) (`$id`
`https://clearancehq.dev/schemas/policy/v1.json`, under the product domain since 0.75.0), with a
minimal worked bundle in [`docs/examples/policy-bundle.json`](examples/policy-bundle.json). The schema follows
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
| `documents` | Field scope over a file a file-writing tool carries (`internal/docscope`): the file name, pointer rules (inline, or from a source at a JSON pointer; scopes `open`, `tighten`, `human` and `propose`, the last optionally only for some kinds of change, `proposeOn`), the rule id and hint of each finding class (`whole_file`, `human`, `loosened`, and `propose`, required when a rule is propose: a change to a propose field is one only a person's merge may land, which a file-writing tool cannot mark, so the check refuses it and its hint names the tool that can), and structural invariants (a keyed collection whose attribute may not change and whose protected items may not change at all; counted items per entry that may not decrease). `ctx.<name>` is its finding count. |
| `app` | CEL string over the call alone (no `ctx.*`): the application a call acts on, recorded as `app`. |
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
vocabulary (`vocabulary.*`): see [install.md](install.md).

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
`auth.workload.issuer`, and does not render the `system:auth-delegator` ClusterRoleBinding. `rbac.authDelegator` is unset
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
| Another cluster (`foreign-<cluster>`) | `CLEARANCE_FOREIGN_KEY_REFRESH` (`foreignCluster.keyRefresh`) | `CLEARANCE_FOREIGN_KEY_MAX_STALE` (`foreignCluster.keyMaxStale`) | `CLEARANCE_FOREIGN_ISSUER` |
| Each entry of `CLEARANCE_FOREIGN_CLUSTERS` (`foreign-<cluster>`) | the entry's `keyRefresh` | the entry's `keyMaxStale` | the entry |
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

## The store (`internal/store`)

- **Same tables.** The core keeps `clearance_evidence`, `clearance_changes` and `clearance_definitions`, with the
  columns, indexes and jsonb shapes the Python core created (`pg.py` SCHEMA, verbatim, `CREATE ... IF NOT EXISTS`
  only). So the Go core can take over the live database at cutover without a migration. C-1 adds two
  tables of its own, created the same way on the next start: `clearance_tokens` (one row per cleared change: the
  cluster, nonce, key id, validity, revocation, the DSSE envelope and the JWT; indexed for the grant feed by
  `(cluster, expires_at)` and for the refresh by `expires_at`, both where not revoked) and `clearance_signing_keys`
  (the public keys the core has signed with). C-10 adds `clearance_feeds` (one row per cluster: the signed grant
  feed and the tokens it lists) and the index `clearance_evidence_app` (`((record->>'principal'), seq)` where the
  principal is `app:%`: the GitHub App installations' records, for clearance-api). The chart's reader role reads them through its default privileges. The gateway's
  tables (sessions, artifacts, inbox, events, holds, results) are not the core's and are left alone.
- **Versioned migrations (N-6).** The DDL above is migration 1 (`baseline`); a database from before N-6 adopts it with no
  DDL change (it is recorded in `clearance_schema`, and nothing else is touched), and later changes are further
  migrations, each in one transaction under the writer lock, forward only. A core refuses to start, with the code
  `schema_requires_newer_core`, when the schema needs a newer core than it is. See [Upgrading](upgrade.md).
- **One writer.** Opening a writable store takes the advisory lock the Python core takes (`LockKey`, pg.py's
  `"clr0"`) on a dedicated connection and holds it for the store's life. Every write runs on that connection, and a
  second writer, Python or Go, fails to open, because two writers would fork the chain.
- **What the core promises about the chain** (FS-4, FS-5). The core never extends a chain that does not match the last signed
  checkpoint; it verifies every record since that checkpoint before it serves; and it keeps re-verifying the whole chain in the
  background, waiting `CLEARANCE_VERIFY_INTERVAL` (default 24 hours) after each pass ends before it starts the next, and a record
  edited in place is found by the next pass that reads it, after which the core stops writing. The interval is not a bound on
  detection: an edit of a record a running pass has already read is found by the following pass, up to the interval plus two
  passes' length later. Compared with a core that verified the whole chain on every start: an in-place edit of an old record is caught after
  the start, not before it; a consistent rewrite of the chain, which verify-on-open without the ledger could not see, is caught at
  start when it reaches back to the newest signed checkpoint or below it (the record the checkpoint ends at then has another
  hash). A consistent rewrite only above that checkpoint is caught by the evidence ledger, where its witnessed checkpoints cover
  it: at a start from genesis, or by the first background pass after a start from a checkpoint, which enters chain-suspect.
  Without that coverage it is not caught.
  - **At start.** The chain is verified from the newest signed checkpoint (from genesis when there is none, as on the first start
    after an upgrade, with no key, or when no checkpoint verifies), streamed in batches, so an edited, deleted or reordered row
    after it stops the core from starting instead of being extended. The core listens before it verifies, but serves only
    `/healthz` (200) and `/readyz` (503, `{"state":"verifying","verified":N,"of":M}`, then `{"state":"starting"}` for the rest
    of the start) until the chain is verified and the server is built; every other path answers 503. The same port then
    serves the full API without a gap. A stop (SIGTERM) during verification closes the listener and exits cleanly. The hash is the
    Python one byte for byte (`internal/canon`: `json.dumps(sort_keys=True, separators=(",", ":"), ensure_ascii=False)`).
  - **In the background (FS-5).** Once the core serves, a verifier loop (`internal/core/verify.go`) re-verifies the chain from
    genesis, once after the start (at once after a start from a checkpoint, about a minute after a start from genesis) and then `CLEARANCE_VERIFY_INTERVAL` after each pass ends. A pass verifies up to the count
    the core itself had committed when the pass began (not the table's last row, so rows removed from the tail, or every row, are
    a bad record at the first missing seq, and a tail that reaches that count with another head is a bad record at its last seq), on the read pool, without the writer lock: appends are not blocked while it runs and are not part of that pass
    (the next one covers them). A clean pass writes a signed checkpoint of that count (with a key) and sets
    `clearance_chain_verified_count` and `clearance_chain_verified_timestamp_seconds`. A pass that cannot read the chain (a
    database error) is logged and tried again in ten minutes; it is not a finding.
  - **Chain-suspect.** A pass that finds a bad record puts the store in the chain-suspect state: every write (`Atomic`) returns
    `store.ErrChainSuspect` and the HTTP layers answer 503; no checkpoint is written; the core logs at error level and
    `clearance_chain_suspect` is 1; and `/readyz` answers 503 with `{"state":"chain-suspect","seq":N,"reason":"..."}`, the first bad
    record and why. Reads still answer on the pod itself, but the failing `/readyz` takes the pod out of its Service, so during
    chain-suspect reach the pod directly (for example `kubectl port-forward`) to read the evidence for the investigation. The chart's
    second Service, `<core name>-status` (`publishNotReadyAddresses: true`), keeps the pod's endpoints, for readiness reads only
    (the PreSync wait's `--status-url`, [gate.md](gate.md#the-presync-wait)).
    **A restart does not clear chain-suspect.** Where the bad record lies decides what a restart sees. A bad
    record after the newest checkpoint that verifies (or anywhere, when the start is from genesis) is in the part `pg.Open`
    verifies before the core serves, so the restart **refuses to start** with that record's error and the background loop never
    runs: look at the failed start's log, not at `/readyz`. So does a changed hash in the record a checkpoint ends at
    (`ErrCheckpointHeadMismatch`, [Upgrading](upgrade.md#a-chain-that-disagrees-with-a-checkpoint)). Every other finding gets
    past the start's own check, and the marker below keeps the core in chain-suspect.
  - **The chain-suspect marker (CF-7).** When a pass enters chain-suspect, the store also writes a row to
    `clearance_chain_suspect` (`id`, `seq`, `reason`, `found_at`, and `cleared_at`, `cleared_by`, `cleared_reason`, `recorded`)
    on the writer connection. If that insert fails it is logged at error level and the core stays in chain-suspect anyway, but
    only until it stops: with no row, a restart finds no marker and can start writable. At every start, after the migrations and the start's verification, `pg.Open` reads the
    uncleared marker with the lowest `seq`; if there is one the core **starts in chain-suspect** with that `seq` and `reason`:
    every write is refused (503), `/readyz` answers the same 503 body as before the restart, `clearance_chain_suspect` is 1,
    reads still answer, the background loop does not run, and no new change attestation is signed or logged (one already in flight finishes, see below; the outcomes wait in an in-memory queue, with no retry counted; the start after the clear catches up, but its catch-up scans only the chain's last 2,000 records, so an outcome older than that is not queued again and gets no attestation). A background pass that enters chain-suspect while a signing is in flight waits for that one signing and its log entry to finish before it returns; no signing starts after it. The rest of the start runs as usual (with or without a key); the
    writes it would make (publishing the signing key, the directory file's record, the start checkpoint) are refused and logged
    at error level, and do not stop the start. One write does stop it: with the ledger key source `minted` (`CLEARANCE_LEDGER_KEY_SOURCE`) and no key
    row yet, the first key is minted through `Atomic`, a suspect store refuses that, and the start fails with `core: the ledger
    key` instead of serving reads or `/readyz`. A marker table that cannot be read refuses the start. The table is not part of the
    evidence chain, and `clearance chain verify` never reads it. This matters most for a tail rewritten consistently (every
    hash link valid) above the newest signed checkpoint: after a restart the start accepts the rewritten tail as the committed
    head and a pass would verify clean, so without the marker the core would accept writes and sign a checkpoint over the
    rewrite.
  - **Clearing it.** Only an operator clears a marker, after investigating:
    `clearance chain clear-suspect --dsn <DSN> --reason "<text>" [--by <name>]` (`--dsn` defaults to `$CLEARANCE_DSN`, `--by` to
    the OS user; the `CLEARANCE_DB_AUTH` settings apply as for `chain verify`). It sets `cleared_at`, `cleared_by` and
    `cleared_reason` on every uncleared marker in one transaction and prints each one it cleared. It refuses an empty reason
    (exit 2, nothing changed), a reason over 512 bytes and a name over 128 bytes or on more than one line, so the record below holds
    them whole. It does not need the core stopped: a running core keeps its in-memory state until it restarts.
  - **What a clear records.** At the next start, for each cleared marker whose `recorded` is false, the core appends one
    `audit.event` record (the existing kind; `provider` the core, `ts`, `tool` and `provider` verified, the rest claimed) and
    sets `recorded`, in one transaction. A clear is recorded only at an open that succeeds with no uncleared marker left: while
    another marker is uncleared, or when the start's verification fails, nothing is recorded and the clear waits for a later start. Its `audit` object is: `action` `chain.suspect.cleared`, `actor`
    `{"type":"operator","id":<cleared_by>}`, `target` `{"type":"evidence-record","id":<seq>}`, `result` `ok`, `occurred_at` the
    clear's time, and `detail` with `marker_id`, `seq`, `reason`, `found_at`, `cleared_by`, `cleared_at` and `cleared_reason`.
    A clear that cannot be recorded is logged at error level and tried again at the next start. A clear is not a verdict on the
    chain: the start and the first background pass run as above, with three outcomes. A bad record in the range the start
    verifies refuses the start, and no marker is written. A bad record only the background pass finds puts the core in
    chain-suspect again, with a new marker. A tail rewritten consistently above the newest signed checkpoint and outside the
    witnessed ledger's coverage passes both and is not found again: after the clear the core accepts writes and can sign a
    checkpoint over it.
  - **The limit.** Someone who can write to the database can also delete or clear the marker. The marker guards against a
    careless or automated restart; the [evidence ledger](#the-evidence-ledger-c-3), whose witnessed checkpoints a rewrite cannot
    match, guards against a database-level attacker (it detects a rewrite within the size its witnesses countersigned), together
    with an alert that fires on `/readyz` answering 503 with `"state":"chain-suspect"`, or on `clearance_chain_suspect == 1`
    once the metrics listener is on ([Detecting tampering](install.md#detecting-tampering)). A rollback to the release before
    ignores the marker (it does not know the table), so it can start writable; its own start verification may still find the
    bad record and refuse the start (it verifies the whole chain from genesis); a record changed after that start goes
    undetected until the next restart, because it has no background pass or chain-suspect state.
  - With no key (no checkpoint can be written) the loop still
    runs and still enters chain-suspect. The `/readyz` 503 takes the core out of its Service: the Kubernetes readiness probe is
    the signal, and the gauge and the log are for alerting.
  - **Gauges** (`StartProgress.WriteMetrics`, on the metrics listener when it is on): `clearance_chain_verified_count` (records
    the last clean pass covered, 0 before the first), `clearance_chain_verified_timestamp_seconds` (when it ended, 0 before the
    first) and `clearance_chain_suspect` (0 or 1).
  - **Alerts (FS-8, Beta).** Chart `core.alerts.enabled: true` renders a `PodMonitor` for the core pods and a `PrometheusRule`
    (Prometheus Operator CRDs needed; `core.alerts.labels` carries the labels your operator selects on). It needs
    `core.metricsListen`: the chart refuses to render without it. Two alerts on the chain (the same rule's `clearance-ledger` group is under [Ledger alerts](#ledger-alerts)):
    - `ClearanceChainSuspect` (critical): `clearance_chain_suspect == 1`, `for: 0m`. Writes are refused. The first bad seq is in the
      `/readyz` body (reach the pod directly); a restart does not clear the condition.
    - `ClearanceChainVerificationStale` (warning): `clearance_chain_verified_timestamp_seconds == 0 or time() - clearance_chain_verified_timestamp_seconds > verifiedStaleAfter`
      (default `50h`: two intervals of margin over the default 24h), `for: 2h`. The timestamp is 0 until the first clean pass, so a
      fresh core matches the expression from its start; the 2 h `for` is the room for that first pass. On a 1M-record chain the
      first pass starts at once after a start from a checkpoint (about a minute after a start from genesis) and verifies at about
      30,000 to 60,000 records/s depending on CPU, so it ends in well under a minute; 2 h covers chains of 100M records and
      more at the low rate. There is no `> 0` guard on purpose: a core that never completes a first pass should fire, and a guard
      would silence exactly that. A core whose pass keeps failing fires too. The `for: 2h` hold is by series continuity, not process lifetime: an evaluation that finds no matching series (the target down or gone, or a new pod with new labels) resets the pending timer, while a restart of the container in the same pod does not reset it as long as every evaluation still finds the series with the same labels, so the hold can complete across such restarts.
      `verifiedStaleAfter` must be longer than `core.verifyInterval`; with the alerts on, set the interval there, not as `CLEARANCE_VERIFY_INTERVAL` in `core.extraEnv` (the chart refuses that). A finding does not move the timestamp, which stays at the
      last clean pass, so after a finding the stale alert fires once that pass is older than `verifiedStaleAfter` for 2 h; the
      critical alert fires at once (`for: 0m`). After a restart the timestamp is 0 again (the core keeps it in memory) and a core
      that re-enters chain-suspect never sets it, so the stale alert then fires once the condition has held 2 h (sooner if it was already pending and the series carried across the restart). Route the critical one first.
      Both alerts match only this release's series: the PodMonitor attaches the pod's `app.kubernetes.io/instance` label
      (`app_kubernetes_io_instance`) and the namespace, and the rules select on both.
- **Signed verified checkpoints (FS-4).** After the chain is verified from genesis, the core writes a checkpoint of the verified
  count to `clearance_verified_checkpoints` (`count`, `head`, `origin`, `key_id`, `sig`, `at`), signed by the ledger log key
  when the ledger is on and else by the signing key (`CLEARANCE_SIGNING_KEY_FILE`). With neither key it writes none and says so
  in the log. The table is not part of the evidence chain, and `clearance chain verify` never reads it.
  - **The signed bytes** are four lines, each ending in a line feed: `clearance verified checkpoint v1`, the origin (the
    ledger origin, or the signing key's id; no control character), the count in decimal, and the head (the hash of record
    `count-1`, 64 lowercase hex). The signature is Ed25519 over those bytes (the ledger log key) or ECDSA P-256, ASN.1 DER,
    over their SHA-256 (the signing key). `key_id` names the key: the signing key's id, or the log key's 8-hex signed-note key
    hash. `internal/store/pg/testdata/checkpoint-v1.json` pins the bytes and an Ed25519 signature of one example.
  - **Starting from one.** At open the store takes the newest checkpoint whose signature verifies with a key the core holds
    (the signing key; the log key files, or for a minted log key the key store's generations, never the database's own key
    table), and verifies only the records after it. It first requires the chain to hold record `count-1` and its `hash` column to
    equal the checkpoint's `head`: a chain shorter than a signed checkpoint (truncated, or restored from an older copy) is refused
    with `pg: the chain is shorter than a signed verified checkpoint...` (`ErrCheckpointChainShort`), and a chain whose record
    differs, which is what a rewrite from an earlier record with every hash recomputed leaves, with `pg: the chain disagrees with
    a signed verified checkpoint...` (`ErrCheckpointHeadMismatch`). A checkpoint that does not verify (a key the core does not hold,
    a bad signature, another origin) is skipped and named in the log, and the next older one is tried; with none left the chain is
    verified from genesis, and the log says why. The start is logged: `verified from checkpoint count=... at=...` or `verified from
    genesis why=...`.
  - **When one is written.** After a verification from genesis (the first start of a release that has this, or a start with no
    usable checkpoint), and after every clean background pass (FS-5). A start from a checkpoint writes none. A checkpoint is only as strong as the keys: an attacker who holds the
    signing key or the log key can sign one for a rewritten chain, and one who can delete the checkpoint rows makes the next start
    verify from genesis, as before.
- **Read-only mode** (`pg.OpenReader`) is for clearance-api and `clearance chain verify --dsn`: no lock, no
  migration, every session read-only. Every statement runs under a statement timeout and a context deadline.
- **The ledger's checkpoints** (C-3) are `clearance_ledger_checkpoints` (size, origin, root, the signed note, time), created
  the same way; `store.Ledger` is the interface, implemented by `store/pg` and `store/memory`
  (`PutLedgerCheckpoint` refuses a checkpoint that would shrink or fork the one held; `MarkCheckpointed` then sets
  `assurance = 'checkpointed'` on the rows under it, one primary-key range of at most 5,000 rows per statement and
  transaction, in seq order, resuming where it stopped).
- **The ledger's public keys** (C-19) are `clearance_ledger_keys` (key id, origin, 32-byte public key, `not_before`,
  `not_after`), migration 2 (an expand migration: the previous core runs on it). `store.LedgerKeyReader` and
  `store.LedgerKeyWriter` (on a transaction) are the interfaces; the rules (`store.CheckAddLedgerKey`: one open key per
  origin, a key id and a generation never reused, then a partial unique index as the backstop; `CloseLedgerKey` sets `not_after` once
  and nothing else) are shared by `store/pg` and `store/memory` and run by the conformance suite.
- `store/memory` is the same interface in memory, for `clearance core --memory` and tests.

### Coverage reads and the background indexes

`GET /v1/coverage?scope=` pages the scope's records 1,000 at a time, one kind at a time, and reads the health look-back
(`Store.HealthBefore`) and the audit gaps. Those reads are fast only through the partial indexes the core builds in the
background after it starts, with `CREATE INDEX CONCURRENTLY` (`MapIndexes` in `internal/store/pg/indexes.go`):
`clearance_evidence_obs_page` (observations, assessments, resolutions, verifications and audit gaps),
`clearance_evidence_health_page` (health pages), and `clearance_evidence_health_src` and `clearance_evidence_health_ok`
(the look-back). Until an index is valid the read is slower (without
`clearance_evidence_obs_page` a page reads every record written in the window): **coverage reads are slow until the
indexes are valid**, which on a chain of millions of records can be many minutes after an upgrade. The core logs each
build's start, finish and duration. To check them:

```sql
SELECT c.relname, i.indisvalid
FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid
WHERE c.relname IN ('clearance_evidence_obs_page', 'clearance_evidence_health_page',
                    'clearance_evidence_health_src', 'clearance_evidence_health_ok');
```

Four rows, each `indisvalid = t`, means the plans below apply. A missing row is an index not yet started; `f` is a build
in progress or interrupted (the next start drops and rebuilds an interrupted one). `TestCoverageStatementPlansOnABusyScope`
(`internal/api`) holds the plans on a scope with 20,000 observations and 20,000 assessments in 24 hours and 57,000 older
records: each page is a range scan of the index of its kind with no Sort, and the look-back and the audit-gap read read a
small part of the scope's history. It logs the time of one full statement and asserts no duration.

**Evidence by session or task.** Three more indexes from the same background build serve `GET /v1/evidence` and its counts:
`clearance_evidence_session` and `clearance_evidence_task` (the records of one session or one task, by `seq`), and
`clearance_evidence_session_open` (who opened each task, which every read by a person who is not an auditor looks up).
Until they are valid, those reads can scan the whole chain, and on a chain of millions of records they can pass
`statement_timeout` and answer 503. The query above checks them too, with their names in its list.

## Building and testing

```shell
go build ./cmd/clearance
go test -race ./...          # the Postgres tests need CLEARANCE_TEST_DSN and skip without it
tools/fuzz-all.sh 10s        # every Fuzz* target, as CI runs them
tools/fuzz-all.sh 30s ./providers/argocd/cmp ./internal/argosrc   # only the Argo CD plugin's, as the cmp-fuzz job does
```

CI (`.github/workflows/go.yaml`) runs vet, gofmt, the race tests, the fuzz targets (the Argo CD plugin's run in
`.github/workflows/cmp.yaml`, with its smoke, upgrade, soak and HA jobs: [gate.md](gate.md#the-plugins-release-gates-w-34-f7)) and govulncheck, and builds and dry-runs the `register` action. The contract is
regenerated with `go generate ./internal/server`. The release version is the `VERSION` file (`internal/release`):
`tools/pyclient` writes it into the Python client, and the release workflow checks the tag against it
(`go run ./tools/releasenotes -check-tag vX.Y.Z`). The agent-definition schema (`schemas/agent-definition.schema.json`, read by
`internal/profile`) is Clearance's and is published with each release. Its profile names the sections the core reads
(`tierCeiling`, `tools`, `repos`, `models`, `network`, `compute`, `limits`, `apis`); any other profile key is a section a
platform adds for its own policy, which must be an object and which the core passes through unread (`RawProfile`, where
a policy bundle may read it). Unread is not unreviewed: adding, changing or removing such a section is tier 2 in a
definition review and waits for a person at the gate. Its triggers work much the same way: `manual`, `interval`, `alert`
and `event` are closed (a field one does not name is refused), and any other lower-case word is a trigger type a
platform adds, whose other fields are free and which the core passes through unread. A definition review compares such a
trigger whole, so any change to it
is a change in authority ([clearance-api.md](clearance-api.md#reviewing-a-definition-and-its-release-v0200)). A platform
that wants its sections or triggers checked validates its definitions against a stricter schema of its own.

### The boundary (`internal/boundary`)

What the core is not, as tests over its non-test source (`internal/`, `cmd/`, `client/`) and the Python client:

- **No session store, MCP server or tool dispatch.** `go list -deps` of the core names no MCP SDK and no model
  provider's SDK; no package is named for a gateway part (sessions, dispatch, MCP, the model proxy, the inbox,
  runtimes, triggers); no identifier is a session store, dispatcher, MCP handler, tool registry, model proxy or
  inbox; no string literal is the `/mcp` endpoint, an MCP method or a model API route. `SessionState` (a session as
  the gateway reports it in a decision request) and the actions `session.open` and `session.spawn` are decision
  vocabulary and stay. Those are Autopilot's (R-3).
- **No Hangar vocabulary** (R-5): no string literal or identifier, and no line of an embedded data file, names Hangar
  or one of its products, with one recorded exception (`internal/product`, the legacy product names).

Comments are not checked: they may say where a port came from. Each check has a test that it finds what it should. The image (`Dockerfile`) and the Helm chart (`charts/clearance`) are
in [install.md](install.md); every variable above is a chart value, and `internal/tools/charttest` fails when one is not.
