---
summary: "The Go core: the clearance binary's subcommands and the core's HTTP API, with registered providers, decisions, outcomes and records, and clients."
brief: >-
  The core is one static Go binary that decides and records, enforces nothing and holds no session. The page lists
  every clearance subcommand with its status, then the API: the contract file, the routes, registered providers
  set by CLEARANCE_PROVIDERS, and the decision, outcome and record routes that include POST /access/v1/evaluation,
  POST /v1/records and the gate's /v1/clearances routes. It closes with the Go and Python clients generated from
  the contract.
audience: [operate, author, audit]
depth: 3
component: core
---

# The Go core: the binary and its API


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
| `clearance attest verify` | Verifies a change attestation bundle offline ([Change attestations](tokens.md#change-attestations)): `--file` (the bundle, or `-` for stdin), `--subject <alg>:<hex>` (repeatable: digests the statement must name), and either `--key` (a static key's public half, PEM, or the core's JWKS) or `--trust-root`, `--identity`, `--issuer` and `--rekor-key` (keyless; `--trust-root` may be a Sigstore TrustedRoot JSON, which carries Rekor's keys, so no `--rekor-key`). Exit 0 verified, 1 not. | Built |
| `clearance trust-root build` | Builds the Sigstore TrustedRoot JSON from public PEM chains and Rekor public keys, each with its validity window: `--fulcio <chain.pem>[,start=..,end=..,uri=..]` and `--rekor <key.pem>[,start=..,end=..,url=..]`, repeatable, `--out`. Checks each chain (one chain, ends self-signed) and orders it, so the same inputs give the same bytes. See [Trusted root](tokens.md#trusted-root-c-2a). | Built |
| `clearance chain verify` | Verifies an evidence chain from genesis, from a JSONL dump (`--file`, `-` for stdin) or a read-only Postgres connection (`--dsn`, default `$CLEARANCE_DSN`). `--anchor <count>:<head>` checks that a checkpoint taken elsewhere is still held, which catches truncation. | Built |
| `clearance chain clear-suspect` | Clears the chain-suspect markers after an investigation (`--dsn`, default `$CLEARANCE_DSN`; `--reason`, required; `--by`, default the OS user). The core's next start records each clear in the chain as an `audit.event` (only at a start that succeeds with no uncleared marker left) and re-runs the check ([The store](store.md#the-store-internalstore)). | Built |
| `clearance packet` | The evidence packet job (C-5): a date range and scope to canonical JSON, CSV projections and a PDF, with the originals an offline verifier needs (the records as hashed, an inclusion proof for each under the witnessed checkpoint, the checkpoint with its countersignatures, the attestation bundles). `--dsn` (read-only) or `--file`, `--out`, `--from`/`--to`/`--days`, `--scope`, `--view packet\|freeze\|incident`. `clearance packet oscal` writes the control mappings as a (signed) OSCAL component definition. See [packet.md](../packet.md). | Built (C-5) |
| `clearance ledger keygen` | Makes a signing key for the evidence ledger's log (`--name <origin>`) or a witness (`--witness`): the secret key goes to `--out` (a new file, mode 0600; an existing file is never replaced) and only the public key is printed. See [The evidence ledger](ledger.md#the-evidence-ledger-c-3). | Built (C-3) |
| `clearance register` | A customer's CI registers what it deploys with the deployment gate (the diff of two rendered manifest directories), authenticated by the workflow's GitHub Actions OIDC token, a trusted CI issuer's token (GitLab CI: `id_tokens`, [Register from GitLab CI](../gate/subjects.md#register-from-gitlab-ci-os-9-built-live-check-not-run)) or `--token-file`. The flags of the Python command it replaced (v0.29.0 and before), except that `--paths-from-git` with a base is refused, because the binary does not shell out. The `register/action.yml` GitHub Action builds this binary at its own ref. Without it, the paths are the files that differ between `--before` and `--after`. | Built |
| `clearance conformance` | `--provider <url> --role runtime\|deployment`: starts an in-memory core and a fake target, drives the provider through a fake call or a fake change, and proves hold, clear, release and an outcome whose digest matches the cleared subject, one PASS or FAIL line per rule ([provider-protocol.md](../provider-protocol.md)). | Built (R-1f) |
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
| `POST /v1/records` | a registered provider | One of the provider's own records: `session.open`, `run.launch`, `run.delete`, `run.finish`, `human.answer`, `session.freeze`, `session.end`, `trigger.hold`, `trigger.release`, `tool.call` (an outage read, `coverage-unavailable`), `deploy.outcome` (with `release: {id}`, and the gate sets the named change's `outcome`: [gate.md](../gate/release-records.md#the-release-record-join-g-argo-6-built)), `deploy.exception`, `deploy.degraded` (the last two checked and acted on by the gate, C-6: [gate.md](../gate/exceptions.md#protected-environments-the-outage-policy-states-exceptions-and-break-glass-c-6-built)), `federated.decision` (another gateway's PDP decision, observed by a federated source such as the [Traefik Hub adapter](../federate-traefik-hub.md); Unverified), and, for a provider registered for them, the observation kinds `observation`, `assessment`, `resolution`, `observation.health` ([evidence.md](../evidence.md#observations-clearanceevidencev11-o-1)) and `grc.push`, `grc.report` (what the [GRC push](../grc-push.md) sent to a hub; claimed). A record that names its own event (`source.event_id`) is de-duplicated: a repeat answers `200` with the first record's reference and `duplicate: true`. |
| `PUT /v1/definitions` | the provider registered with `definitions: true` | The provider's whole set of cluster-pinned agent definitions replaces the core's; its optional `bundled` list is the definitions that ship with the provider itself. The core decides each pin and records each change once (`definition.load`, `definition.unload`, `definition.reject`). |
| `POST /v1/clearances`, `/v1/clearances/{change_id}/clear`, `/v1/clearances/{change_id}/deny` | a verifier; a person or a delegate | The deployment gate ([gate.md](../gate.md)), at the Python core's paths. A registration may carry `source` (`{authors, mergers, promoter}`): the people behind the change, none of whom (nor the proposer) can clear it; a verifier only, grow-only across re-registrations and same-tree changes ([gate.md](../gate/people.md#the-people-behind-a-change-built)). |
| `GET /v1/clearances/{change_id}` | a registered provider, or the verifier that registered the change | The change's state and its live [clearance token](tokens.md#the-clearance-token) (`null` when it has none). A token with under half its life left is re-issued first. People read changes through clearance-api. |
| `POST /v1/clearances/{change_id}/outcome` | the principal that registered the change | G-TF-2: a cleared terraform-plan change's apply result, once: `deploy.outcome` with `matched` (verified), and `deploy.exception` (digest-mismatch) when the applied plan is not the cleared one. A second is `DG-STATE` ([gate.md](../gate/subjects.md#hold-release-and-outcome-for-a-plan-g-tf-2-built)). Go client `ChangeOutcome`, Python `record_change_outcome`. |
| `GET /v1/clearances/{change_id}/wait` | the same callers | Long-poll (C-10): the same answer plus `changed`, as soon as the change's state is not `state` (default: its state when the call arrived), or after `timeout` seconds (1 to 60, default 30) with `changed: false`. Subject-kind neutral: the Terraform run task (G-TF-2) and the PreSync hook (G-ARGO-5) wait on it. The gate is the one writer, so an in-process notifier wakes the call on the commit itself; nothing polls the database. At most 512 waits open at once (503 past it); this route alone gets a deadline past the server's write timeout. Go client `Wait`. |
| `POST /v1/breakglass`, `POST /v1/breakglass/{id}/close` | an admin (`CLEARANCE_ADMINS`), or a delegate naming one | Open (or close early) a break-glass window on one protected environment, recorded before the answer; reconciled at its TTL ([gate.md](../gate/exceptions.md#break-glass)). |
| `GET /v1/breakglass` | a registered provider, or an admin | The break-glass windows open now (`?cluster=`). |
| `GET /v1/keys` | anyone (no token) | The token verification keys, a JWKS: the key in use and keys retired in the last 24 hours, never a revoked one. |
| `POST /v1/keys/{kid}/revoke` | an admin (or a delegate naming one) | Revoke a **retired** token signing key: `token.key.revoke`, written with the key's revoked flag before the answer. The key in use is 409 (rotate first). [assurance.md](../assurance.md#one-of-the-cores-token-keys). |
| `POST /v1/packets`, `POST /v1/packets/{id}/deliveries` | an admin (or a delegate naming one) | P-1: publish an evidence packet (a bundle of the `clearance packet` directory, id = content address of its manifest) and open it to a registered assurance provider for a window; the answer carries the time-boxed credential, once. `packet.publish` and `packet.deliver` records. [assurance.md](../assurance.md). |
| `POST /v1/packets/{id}/deliveries/{delivery}/revoke` | an admin (or a delegate naming one) | Revoke a delivery: `packet.revoke`, written before the answer; every later read, sample and new receipt under it is refused `PK-REVOKED`. Idempotent; never undone. [assurance.md](../assurance.md#revocation). |
| `POST /v1/assurance/recipients/{recipient}/keys/{kid}/revoke` | an admin (or a delegate naming one) | Revoke a key a recipient registered, as of a time: `assurance.key.revoke`; a receipt signed with it is refused at submit, and `clearance verify` fails one signed at or after the as-of time. |
| `GET /v1/packets/{id}` | the packet credential the delivery minted (not an authenticator token; always credentialed, never public) | P-1: the recipient reads the packet (or one part). Every answer is a `packet.fetch` record, written before the answer; an expired, not-yet-good or wrong-scope credential is refused with its rule and the refusal is a record. |
| `GET /v1/packets/{id}/sample` | the same packet credential, with both parts in its scope | P-2: a sample of the packet's cleared changes (`n`, required `seed`, `stratify`), each with its clearing record and an inclusion proof against the packet's checkpoint, and the population it was drawn from. Reproducible from the seed. Recorded as `packet.sample` before the answer; the same request again writes nothing; 20 distinct samples per delivery. [sampling.md](../sampling.md). |
| `POST /v1/packets/{id}/receipts` | a recipient's signature (a key registered for it) | P-1: the recipient's signed acceptance receipt (DSSE), checked against the registered key and the packet's digest, mappings and checkpoint, recorded as `packet.receipt`. Carried by the next packet's Acceptances section. |
| `PUT /v1/protection/{cluster}` | a provider whose `protection` list pairs the caller's principal with the cluster | The app and environment pairs one cluster's agent reports as protected (G-ARGO-10c): the whole set replaces what the core holds for that cluster and adds to `CLEARANCE_PROTECTED_ENVIRONMENTS`. A changed set is one `protection.report` record naming the pairs added and removed; an unchanged one records nothing and renews the report's time. [gate.md](../gate/annotation-safety.md#protected-pairs-from-the-agent). |
| `GET /v1/protection` | the agent that reports a cluster (its own cluster, and the static list), or an admin; any other provider 403 | The pairs each cluster reported, how old each report is and whether it is stale (older than 15 minutes). Staleness is shown only: the core keeps acting on the last report. |
| `PUT /v1/targets/{source}` | a provider registered with `targets` naming the source | The targets one source (a cluster's rendered manifests, an account's bootstrap) declares for the Map: the whole set replaces what the core holds for that source. Validated strictly; a changed set is one `targets.load` record with its digest. [Publishing declared targets in the provider protocol](../provider-protocol.md#publishing-declared-targets). |
| `POST /v1/definitions/review` | a verifier, a person, or a delegate naming one | Would Clearance load this agent definition, and how much more may its agent do (the definition-change tier). Stateless, unrecorded. |
| `POST /v1/clearance-policy/explain` | a person, or a delegate naming one (the readers of `GET /v1/clearance-policy`) | Beta. What the baseline tier rules make of a change description (`manifest-tree`, `terraform-plan`, or a kind loaded from a signed pack): the tier and every rule that set one (for a pack kind, with each rule's classes and the pack it came from), with what each fired on. Stateless: nothing is registered, recorded or cleared, and a hosted recorder answers 501; not `GET /v1/policy/explain`, which dry-runs an agent's tool call. A repository's `clearance.yaml`, the changed paths, the proposer and the checks are not part of it. A kind no pack loaded is `DG-UNBOUND`; a description its `consistency` rules refuse is `DG-CONSISTENCY`. [change-description.md](../change-description.md#explain-lint-and-test-beta). |
| `POST /v1/provenance` | a verifier | The agent-identity and agent-scope verdicts for a pull request, recorded as `provenance.verify`. |
| `POST /v1/github/webhook` | GitHub (HMAC signature, no bearer token) | The Clearance GitHub App ([provenance-app.md](../provenance-app.md)). |
| `GET /healthz`, `GET /readyz` | anyone | Up; the store answers and the policy is loaded. `/readyz` also reports `indexes` `{warm, revocations, receipts, failed_attempts}`: the packet routes answer 503 until the indexes they rely on are read, but the core stays ready ([assurance.md](../assurance.md#revocation)). |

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
- `routes` is `["sync.entries"]` for a registered appender of [`POST /v1/sync/entries`](../sync.md#the-entries-receiver) (C-24); `kinds` must then list `audit.event`, and `audit.event` is accepted nowhere else (it is not a `POST /v1/records` kind). A provider with only those two is an appender and nothing else.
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

Beta; [ADR 0009](../adr/0009-foreign-enforcement-points.md) is the design. A gateway that keeps no session state, and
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
- **What is not evaluated.** The rules that read a gateway's session are skipped, in that they cannot fire: they run
  against a synthetic session the core builds for the call, with unreachable budgets. They are `R001` (whose session it is: the
  decision's session is made for the call, so the check would always pass), `R004` (session expiry), `R005`
  (breaker), `R009` (tool-call budget), `R010` (GitHub budget) and `R011` (pull-request budget). The record lists each
  in `skipped_rules` with the reason `foreign-profile`. Tiers, tripwires, tool grants, path, repository, service and
  field scope, policy bundles and their documents apply as for any call. A bundle's own rule that reads session state
  reads that synthetic session (the definition's tier ceiling, tools, models, network and compute; budgets unreachable).
- **A call that needs a person is refused**, as `approval-required`: a gateway that cannot wait cannot hold the call.
  `approval-required` is returned only for tools that wait on a person; today that is `human.request`, and the core
  escalates no other tool call to a person, so a gateway should not expect it anywhere else.
- **A truncated body.** When `args_truncated` is true and the tool depends on its arguments (it has required arguments,
  reads a repository, writes files or targets an environment), or when any loaded policy bundle has `arg_checks`, `vars` or an `app` expression (they read `args`, and
  which tools they apply to cannot be told from the tool alone, so it fails closed), the decision is a deny, `args-truncated`. The record's
  `args_complete` says `false` either way.
- **The answer always decides.** Once the caller is authenticated, every refusal is HTTP 200 with
  `{"decision": false, "context": {"reason": "...", "rule": "...", "message": "...", "hint": "..."}}`, including a request
  the core cannot parse (`unparsable-request`). The `reason` is one of `unparsable-request`, `unsupported-action`,
  `subject-not-permitted`, `unknown-agent`, `ambiguous-agent`, `args-truncated`, `approval-required`, `not-recorded` (the
  decision could not be recorded, so it is a deny), or the name of the rule that refused (`tool-not-permitted`,
  `above-ceiling`, ...), which also gives `rule` (`R006`). An authentication failure stays 401 or 403: it is not a
  decision, and the gateway's own fail-closed setting applies. So does a declared `Content-Length` over the 8 MiB cap:
  it is a 413 before authentication and records nothing. A body over the cap with no declared length is a recorded
  `unparsable-request` deny. The answer carries `decision_id` and `record` as the
  native one does; `context.spend` is empty.
- **The record** is the native decision record plus `profile: foreign`, `skipped_rules`, `reason` (a refusal's code),
  `args_complete` (claimed: the gateway's statement), `gateway_claimed` (claimed: `context.gateway`, the calling gateway's identity as it says it, when the request has one; no rule reads it), `outcome_state: not-observed` (the gateway sees only the request)
  and no session or task. Every refusal is recorded, an unknown agent and an unparsable request included
  (`tool: foreign.unparsable`). The new fields are evidence-schema revision 12
  ([evidence.md](../evidence.md#the-foreign-profile-fields-revision-12-gw-2-oc-1)).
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
  tool's outcome ([evidence.md](../evidence.md#the-flight-recorder-fields-revision-3-ap-c1-ap-c2)).
- **Provider records.** Sealed with the provider's name and version. Only `provider` and `ts` are verified;
  everything else is claimed. Each kind has its required fields and its boundary (`internal/server/records.go`;
  [provider-protocol.md](../provider-protocol.md#record-kinds) lists them). A `tool.call` record is the outage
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
  ([provider-protocol.md](../provider-protocol.md#the-records-rate)). Every refusal counts in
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
  ([provider-protocol.md](../provider-protocol.md#the-records-rate)). A 503 **without** `Retry-After` is still the store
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
  and `observers`: [clearance-api.md](../clearance-api.md#the-coverage-map-and-the-target-registry)). The provider must be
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

Record fields and the verified and claimed tags are the clearance.evidence/v1 shape ([evidence.md](../evidence.md)).
Arguments are stored only as a hash (`args_sha256`, `canon.ArgsDigest`).
