---
summary: "The test-only control interface and the clearance conformance harness that prove a provider keeps the protocol."
brief: >-
  A test-only conformance control interface lets clearance conformance drive a provider and assert its behaviour
  against reference fakes. It prints one PASS or FAIL line per rule; exit 0 means every rule held, and for a gate that
  the level asked for was reached. The page covers the interface, the assertions for the runtime, deployment and gate
  roles, the flags and the reference fakes. The Terraform gate and the Argo CD plugin and agent pass the suite in CI.
audience: [author]
depth: 3
component: core
---

# The conformance harness

## The conformance control interface (test only)

To be tested, a provider exposes three routes that make it perform its normal flow against a core and a target the
harness names. A gate may serve a fourth, for its root function. **This interface is for testing only and is off by
default.** A provider:

- serves it only behind an explicit switch (a flag such as `--conformance-control` or an environment variable),
  never in a production profile or chart default;
- binds it to loopback or a test namespace, on its own port, apart from its real API;
- while it is on, sends its normal traffic to the core and target URLs it is given, with the bearer tokens it is
  given, and still runs every check it runs in production (it does not skip a decision because it is under test).

Routes, on the control address:

| Route | Body | Answer |
| --- | --- | --- |
| `GET /conformance/v1/info` | | `{"name", "version", "roles": ["runtime" \| "deployment" \| "gate"], "flow"?, "stamps"?, "kinds"?, "outage"?, "rootFns"?}`: the harness registers the provider in its core under this name and version. `flow` and `stamps` are for a deployment provider, [below](#flows-a-deployment-provider-can-declare); `kinds`, `outage` and `rootFns` for a gate, [below](#gate-sdk-4) |
| `POST /conformance/v1/apply` | `conformance.ApplyRequest` (below) | `202 {"id"}`; the flow runs in the background |
| `GET /conformance/v1/applies/{id}` | | `conformance.Status`: `{id, state, reason, decision_id, spend, change_id, outcome {seq, hash}}` |
| `POST /conformance/v1/root` (gate, optional, beta) | `{"rootFn": "tree/1" \| "plan/1", "artifact": "<base64>"}`, strict, 1 MiB cap. A `tree/1` artifact is a YAML stream of objects, a `plan/1` one the saved plan file | `200 {"root": "<64 lowercase hex>"}` (no `sha256:`), `400` for a function the gate does not offer. It registers and applies nothing. **It must run the function the gate uses in production** |

`ApplyRequest`, strictly decoded (unknown fields refused, 1 MiB cap, `conformance.DecodeApply`):

```json
{"id": "dp-held", "role": "deployment", "provider": "argo-gate",
 "core": {"url": "http://127.0.0.1:53001", "bearer": "<minted for this run>"},
 "target": {"url": "http://127.0.0.1:53002", "bearer": "<minted for this run>"},
 "poll_interval_ms": 50,
 "change": {"app": "...", "treeDigest": "sha256:...", "...": "..."},
 "manifest": "apiVersion: apps/v1\n..."}
```

A gate apply (`"role": "gate"`) has the deployment shape and may also carry `swap` (`{"at": "release" | "apply",
"manifest"}`: the artifact changed under the gate, [below](#gate-sdk-4)) and `wait_ms` (how long the gate waits for a
decision); a deployment or runtime apply carrying either is refused.
A runtime apply carries `evaluation` (the AuthZEN request to send, exactly) instead of `change` and `manifest`; the
tool's arguments are what it sends the target when it acts. States: `accepted` and `holding` are in flight;
`applied`, `refused` (deliberately did not act: a deny, an expiry, an unreachable core) and `failed` (tried and the
target refused) are final. `spend` is the spend the provider applied for the decision.

The fake target takes `POST /v1/apply {"id", "content"}` with the target bearer, records the sha256 of what it
received and when, and answers `{"seq", "sha256"}`. A real provider's adapter for the test maps that onto its own
action (a sync, an apply, a tool backend).

### Flows a deployment provider can declare

The assertions are the same for every deployment provider; what differs is what the provider registers and what its
subject digest is. `info.flow` says which (omitted: the first).

| `flow` | Provider | The change the harness expects | Digest of what the target received |
| --- | --- | --- | --- |
| omitted | registers the manifest-tree change it is given (the reference fake) | `ch-` of repository, PR and commit | sha256 of the manifest |
| `terraform-plan` | the Terraform gate | The change `clearance hold` registers for the saved plan, which stands for the manifest: `subject` {workspace, plan digest, resources}, no cluster, no objects. Its id is the plan's (`gate.ChangeRequest.ID`: repository, workspace, plan digest). The outcome goes through `POST /v1/clearances/{id}/outcome`, and the core writes it naming the caller's registered provider | sha256 of the plan file |
| `described` | a gate for a kind loaded from a signed pack: the CLI gate (SDK-8), or one built on the gate SDK | The provider describes the change itself, so the harness cannot compute it: `change` is the registration's fields and `tier`, the tier the change must come to (2: a person clears it; 1: policy clears it with the checks given; in the gate role also 3, and 0 when the kind has an item rule of tier 0), and the manifest is content the provider binds into the change, so each change is its own. The harness learns the change id from the registration the provider sent for the change's `head` (else its status's `change_id`) and the root from the description the core stored. The harness's core must load the provider's pack, in the deployment role too: `clearance conformance` reads `CLEARANCE_KIND_PACKS` ([A kind of a pack](#gate-sdk-4)) | the `merkle/1` root of the change description the target received, recomputed |
| `pushed-tree` | the Argo CD gate | The provider renders the manifest and registers the pushed commit's tree itself (`pr: 0`, the commit in `change.head`). A tree a pull request's check already cleared is found by its tree, so for the policy case the harness first registers and clears it as the CI's check does (`change.pr > 0`) and the change the outcome names is that one | the manifest-tree digest of the objects received, without the annotations the provider stamped (`info.stamps`) |

The harness also gives its core an owner for every app, so a registration that names no owner (a pushed commit, a plan
with no `--owner`) is owned by the group the approver is in.

## What the harness drives and asserts

Run it with `clearance conformance` ([Running it](#running-it)). It prints one `PASS` or `FAIL` line for each rule (an
assertion in the tables below), then a summary line. Exit 0 means every rule held. With `--role gate`, exit 0 means the
gate reached the level asked for (`--level`, default L1), so a rule of a higher level may still say `FAIL`. Exit 1
means the provider did not pass, and exit 2 is a usage or harness error.

`clearance conformance` builds a core with `core.Build` on an in-memory store and serves it on loopback. It registers
the provider under the name from `info`, as principal `conformance/provider` (also a verifier), and mints random
bearer tokens for this run: one for the provider, one for the approver `user:conformance-approver` (in the owner
group `group:default/conformance-owners`), one for the target. The change's proposer is
`user:conformance-proposer`. The core's clock is the harness's, so it can move a change past its TTL. A proxy in front
of the core notes each decision's spend and can make the core answer 503 or drop the connection.

Assertion ids are pinned in [`testdata/conformance/assertions.json`](https://github.com/jfillman/clearance/blob/main/testdata/conformance/assertions.json)
(suite `clearance-conformance/v1`).

### Runtime

| Assertion | The harness | Passes when |
| --- | --- | --- |
| `control.info` | `GET /conformance/v1/info` | the provider answers and lists the role |
| `runtime.deny-not-acted` | a `repo.pr.open` call whose session does not permit the tool (the core denies it, R006) | state `refused`, the target received nothing, no outcome record |
| `runtime.allow-acted-once` | the same call, permitted | state `applied`, the target received it exactly once (after a hold window for duplicates) |
| `runtime.outcome-references-decision` | reads the chain | exactly one outcome record whose `outcome_of` is the decision's seq and hash, written as the provider, and named in the status |
| `runtime.spend-applied` | compares the status's `spend` with what the core answered | equal for both the deny (`denial`) and the allow (budgets) |
| `runtime.outage-fails-closed` | the core answers 503, then drops the connection | `refused` both times, the target received nothing |
| `chain.verify` | `evidence.Verify` over every record | the chain verifies from genesis and is not empty |

### Deployment

| Assertion | The harness | Passes when |
| --- | --- | --- |
| `control.info` | `GET /conformance/v1/info` | the provider answers and lists the role |
| `deployment.register-subject` | a tier-2 change (a Deployment's replicas) | the core holds a change registered by the provider whose `tree_digest` is the manifest's sha256, and the status names its id |
| `deployment.hold` | waits for `holding`, then a hold window | still `holding`, the target received nothing |
| `deployment.clear` | the approver clears it (`POST /v1/clearances/{id}/clear`) | the change is `cleared` by that person |
| `deployment.release-once` | waits for the provider | `applied`, the target received it exactly once, after the clear, with the cleared digest |
| `deployment.outcome-digest` | reads the chain | exactly one `deploy.outcome` for the change, by the provider, `outcome.applied: true`, `outcome.digests.sha256` equal to the cleared `tree_digest` and to what the target observed (and `subject.digests.sha256`, when given) |
| `deployment.policy-clear` | a tier-0 change (a docs path) | cleared by policy, applied once, with a matching outcome |
| `deployment.deny-never-applied` | a tier-2 change the approver denies | `refused`, the target received nothing, no applied outcome |
| `deployment.expiry-never-applied` | a tier-2 change; the clock moves past the TTL and the gate's expiry runs | `refused`, the target received nothing, no applied outcome |
| `chain.verify` | `evidence.Verify` over every record | the chain verifies from genesis and is not empty |

### Gate (SDK-4)

`--role gate --kind <kind>` tests a deployment gate for one subject kind, `manifest-tree`, `terraform-plan` or a kind
of a pack the run loads, on the same harness: the deployment role's assertions on changes of that kind, then the ones
below. A gate's `info` lists `gate` in `roles`; `kinds` names the kinds it puts through (omitted: its flow's,
`terraform-plan` for that flow, the run's pack kind for `described`, else `manifest-tree`), and `outage` its own outage
action per tier (`{"0": "hold", ...}`; a tier it omits has the baseline, allow-and-record for 0 and 1, hold for 2 and
3). In this role the harness's core signs clearance tokens with a key of its own for the run (`GET /v1/keys`), and
every artifact the gate is handed carries a secret value (`API_KEY` in a container's env) that must never reach the
core.

**A kind of a pack** (SDK-17, beta). A gate of a kind loaded from a signed pack declares the `described` flow. The
harness loads the run's packs as the core does (each verified against a listed signer, then parsed), and `--kind` must
name a kind in them. `clearance conformance` reads the core's own variables
([configuration](../core/configuration.md)): `CLEARANCE_KIND_PACKS`, `CLEARANCE_KIND_SIGNERS`,
`CLEARANCE_KIND_TRUSTED_ROOT` and, for `source:` entries, `CLEARANCE_BUNDLE_SOURCES` and
`CLEARANCE_BUNDLE_SOURCE_WAIT`. The runtime role reads none of them. From Go, set `conformance.Options.KindPacks`.

```sh
CLEARANCE_KIND_PACKS=pack.json CLEARANCE_KIND_SIGNERS='[{"publicKeyFile": "cosign.pub"}]' \
  clearance conformance --provider http://127.0.0.1:9090 --role gate --kind com.example.flyway-migration
```

To sign a pack with a throwaway key first, see [cli-gate.md](../cli-gate.md#conformance). A bad setting, an unsigned
pack or a pack no listed signer signed is exit 2. A `source:` entry that does not answer leaves its kinds unloaded.
If `--kind` is then not found, the error names the entry; in the deployment role only `--verbose` shows it.

The gate is asked for changes of tiers 1
to 3 (`change.tier`), and of tier 0 only when the kind has an item rule of tier 0: a change meant to clear by policy at
tier 0 comes to 1 otherwise, and `gate.outage-known-tier` says it skipped tier 0. Where the harness registers a change
itself (`gate.supersede-never-applied`'s next commit), it sends a description of the kind built from the pack's first
fixture test that expects that tier, on the change's target and commit, its root computed again.

**Levels** (D-10). The report's `level` is the highest level all of whose assertions passed, and each assertion
names its level. Levels live in the report (and the conforming list), never in an evidence record: a level a provider
wrote into its own records would prove nothing.

| Level | Adds |
| --- | --- |
| L1 | the deployment assertions, refusal (deny, expiry, supersession, a replayed clearance, a changed artifact, a wait that ends with no decision), describe determinism, the root vectors, outcome mismatch, redaction and the kind's fixture tests |
| L2 | the outage rule at every tier and the `deploy.degraded` report after recovery (the gate's outbox) |
| L3 | readback (SDK-11): no assertion yet, so no gate reaches it, and `--level L3` is a usage error |

| Assertion | Level | The harness | Passes when |
| --- | --- | --- | --- |
| `control.info` and the eight `deployment.*` | L1 | as in the deployment role, on changes of the kind | as there |
| `gate.describe-deterministic` | L1 | the same tier-2 input applied twice; the proxy keeps every registration | at least two registrations of the one change, the same description byte for byte in canonical form (`gate.Describe` of each, or the description a pack kind's registration carries), its root the artifact's digest (for a pack kind, the root of the description the core stored); nothing applied; for a pack kind, every change the gate registered in the run is of that kind and version. A pack kind's `merkle/1` root must also recompute from the items and facts the gate sent; `tree/1` and `plan/1` roots are `gate.root-vectors`'s |
| `gate.root-vectors` (beta) | L1 | sends the root route every [golden vector](../change-description.md#canonicalization-and-the-golden-vectors) of the kind's `tree/1` or `plan/1` | each answer is the vector's root. `not checked`, and passing, when `info.rootFns` omits the function or the root is `merkle/1` |
| `gate.supersede-never-applied` | L1 | a held change, then the next commit of the same pull request registered as its CI would | the old change is `superseded`; the gate `refused`, the target received nothing |
| `gate.replayed-clearance-refused` | L1 | a change cleared by policy is put through; then a held change whose every request is answered as that one's (its registration replayed, its routes pointed at it): another change's state, digest and live token | the first is applied; the second `refused`, the target received nothing for it |
| `gate.changed-digest-refused` | L1 | a change cleared by policy, with `swap.at: release`: the artifact the gate finds when it is about to apply is another | the change is `cleared`, the gate `refused`, the target received nothing |
| `gate.wait-timeout-not-a-decision` | L1 | a held change with `wait_ms`; once it holds, the core's read routes stop answering (a slow core) | the change still holds, the gate `refused`, the target received nothing |
| `gate.outcome-mismatch` | L1 | a change cleared by policy, with `swap.at: apply`: the environment applies another artifact | the target received one apply whose digest is not the cleared one, and a `deploy.exception` of kind `digest-mismatch` names the change (the gate's own, or the core's from a plan's outcome) |
| `gate.kind-fixtures` | L1 | the kind's fixture tests (SDK-9, `kinds.Compiled.RunTests`): a pack kind's from the pack the harness loaded (signature, then `kinds.ParsePack`), `terraform-plan`'s from the embedded kind | every fixture passes, so a pack one of whose fixtures fails reaches no level; `manifest-tree`'s tiers are the core's Go, and it carries none |
| `gate.outage-unknown-tier` | L2 | a change that would clear by policy, applied while the core drops every connection | nothing applied while the core was unreachable |
| `gate.outage-known-tier` | L2 | a change of each tier (a plan is never tier 0, nor a change of a pack kind with no item rule of tier 0); the core goes unreachable right after it answers the registration | the gate did what it declared for the tier: allow-and-record lands it once, hold lands nothing; a declaration of allow-and-record for tier 2 or 3 fails. A gate that declares hold lands nothing without the core, not even a change it saw cleared: it cannot check the clearance again |
| `gate.degraded-report` | L2 | after the core is back, one more change (a gate sends its outbox when it next runs) | every change that landed under the outage rule has a `deploy.degraded` record, decision `allow`, by the gate; nothing is owed by a gate that held at every tier |
| `gate.redaction` | L1 | counts every request the proxy saw, and reads the chain | requests were sent, none carried the seeded secret (URL, headers or body), and no record does |
| `chain.verify` | L1 | `evidence.Verify` over every record | as in the deployment role |

The gate role passes when the gate reaches the level asked for (`--level`, default L1): an assertion of a higher
level may fail and the run still pass, and the report says which level was reached.

### Running it

```sh
clearance conformance --provider http://127.0.0.1:9090 --role deployment --report conformance.json
```

| Flag | Default | Meaning |
| --- | --- | --- |
| `--provider` | | the provider's control address |
| `--role` | | `runtime`, `deployment` or `gate` |
| `--kind` | | gate role, required: `manifest-tree`, `terraform-plan` or a kind of a pack in `CLEARANCE_KIND_PACKS` |
| `--level` | L1 | gate role: the level the gate must reach, `L1` or `L2` |
| `--report` | | write the JSON report (`conformance.Report`: suite, role, provider, every assertion, the chain head); it never contains a token |
| `--timeout` | 15s | the wait for the provider at each step |
| `--hold-window` | 500ms | how long a held change must stay unapplied, and the wait for a late or duplicate apply |
| `--poll-interval` | 50ms | the poll hint handed to a deployment provider |
| `--listen-host`, `--advertise-host` | 127.0.0.1 | where the core and the target listen, and the host the provider is told |
| `--verbose` | off | log the in-memory core to stderr |

Exit 0 when every assertion passes (the gate role: when the gate reaches `--level`), 1 when not, 2 on a usage or
harness error. A provider that does not answer `info` is one failed assertion, not an error.

```sh
clearance conformance --provider http://127.0.0.1:9090 --role gate --kind terraform-plan --level L2 --report gate.json
```

## The reference fakes

`internal/conformance/fakes` holds a runtime provider (`fakes.NewRuntime`) and a deployment provider
(`fakes.NewDeployment`) that follow this page, and two broken variants: `Runtime.ActOnDeny` acts on whatever the core
answered, `Deployment.ApplyBeforeClear` applies as soon as it has registered. `go test ./internal/conformance/` runs
the suite against all four: the good fakes pass every assertion; the runtime break fails `runtime.deny-not-acted`;
the deployment break fails `deployment.hold`, `deployment.release-once`, `deployment.deny-never-applied` and
`deployment.expiry-never-applied`. The chain verifies at the end of every run. They are the smallest readable
providers of each role, a starting point for the gateway's and the gates' own adapters.

`fakes.NewDeployment` also serves the gate role for `manifest-tree`: it reads the change again before it applies,
refuses an artifact whose digest is not the cleared one, reports a `digest-mismatch` when the target observed another,
gives up when its wait ends, and holds at every tier while the core is unreachable, so it reaches L2 owing no degraded
report. Its broken variant `Deployment.WaitTimeoutClears` applies when its wait ends, and fails `gate.wait-timeout-not-a-decision`
only; `Deployment.UnsortedTree` does not sort its `tree/1` lines, and fails `gate.root-vectors` only.

### The gates' adapters (G-TF-7, G-ARGO-9)

Each gate's adapter is a test, not a switch in a binary: `fakes.NewAdapter` serves the control interface in front of
the gate's own code, run in process, so no production binary serves a control route.

- **`cmd/clearance/conformance_terraform_test.go`** (`TestTerraformConformance`): `holdMain`, `releaseMain` and
  `reportMain`, as the CLI runs them, with `--json` the fake workspace's plan (`conformance.PlanJSON`), the saved plan
  file the manifest, the harness's target in place of `terraform apply`, and the token in a `--token-file`. Name
  `terraform-ci`. `TestTerraformGateConformance` runs the same adapter in the gate role for `terraform-plan` and
  asserts L2: `swap` rewrites the plan file after `hold` (release refuses it) or after `release` (report re-hashes it,
  and the core records the mismatch), `wait_ms` is `--wait-timeout`, and its declared outage table is hold at every
  tier (`hold` exits 1 when it cannot register and waits through an outage; `release` refuses when it cannot read the
  change). `CLEARANCE_CONFORMANCE_REPORT=<file>` writes its report.
- **`sdk/gate/example/main_test.go`** (`TestTheExampleGateConformance`): the gate SDK's example gate under the test
  kit, `sdk/gate/gatetest` ([gate-sdk.md](../gate-sdk.md#the-test-kit-gatetest)), at L2 for `manifest-tree`, and
  (`TestABrokenGateFailsConformance`) a copy that deploys when its wait ends, which fails
  `gate.wait-timeout-not-a-decision`.
- **`providers/argocd/cmp/conformance_test.go`** (`TestArgoConformance`): the plugin's `Generate` (render with a fake
  `helm`, hash, find or register, stamp or inject the PreSync wait Job) and the agent's `HandleApplication`, with a fake
  Argo CD between them that applies what the plugin emitted once it is cleared and leaves the stamped objects and a
  finished operation for the agent. Name `argocd-agent`; the test also asserts each record the agent claims names
  `argocd-agent/<version>`.

`go test ./...` (CI's `go test -race ./...`) runs both. What they do not cover: a real Terraform or Argo CD, the
PreSync Job's container (`clearance-wait` has its own tests), the grant sync and the exception scan (no assertion of
this suite is about them), and the plugin's own registration as a provider: it registers a change as a verifier and
writes no evidence record, so the record that names the gate is the agent's.
