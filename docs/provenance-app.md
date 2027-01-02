---
summary: "The Clearance GitHub App: check runs on pull requests, GitHub's deployment protection rule, and clearance register. Design pass, phases 1 to 2b built."
brief: >-
  Clearance decides whether a pull request is the one its agent opened and whether it stays inside that agent's
  scope. The provenance App is Clearance's own GitHub App: a customer installs it, Clearance receives the
  webhooks itself, posts its own check runs and answers GitHub's deployment protection rules from the deployment
  gate. It is kept apart from the agents' App that opens pull requests, so the App that attests has no write
  permission on contents, and it can replace a team's CI check. The page keeps the design as reviewed, then
  records what is built: phase 1 check runs, phase 2a the protection rule, and phase 2b clearance register, the
  CI step that registers what a workflow deploys. It runs self-hosted today.
audience: [operate, author]
depth: 3
component: gate
---

# The Clearance provenance App: design pass, 2026-11-01

Status: **built**, phases 1 (v0.21.0), 2a (v0.22.0) and 2b (v0.23.0), and running as a
self-hosted App beside a CI check that asks the same endpoint. The design below is as reviewed; the Built sections say what exists.

Clearance decides whether a pull request is the one its agent opened and whether it stays inside that agent's scope
(`provenance.py`). Without the App, those verdicts reach GitHub through a CI check the team runs itself: the check reads the PR with its
own GitHub App and asks `POST /v1/provenance`. That is an integration, not a product surface. A team that does not run
such a check has no way to get the verdicts onto its PRs, and no way to let the deployment gate hold a GitHub deployment.

The **Clearance provenance App** is Clearance's own GitHub App: the customer installs it on their repos, Clearance
receives the webhooks itself, and it posts its own check runs and answers GitHub's deployment protection rules. This
document proposes how; it builds nothing, and the decisions are recorded below.

## What exists, and what the App adds

| Today | What the App adds |
|---|---|
| `provenance.verify` decides identity (`confirmed`, `not-agent`, AI001-AI004) and scope (`in-scope`, `not-agent`, AS001-AS004) from Clearance's own receipts; each verdict is a `provenance.verify` evidence record | nothing changes in the decision; the App is a new way to ask and to report |
| `POST /v1/provenance` answers a verifier (a principal in `CLEARANCE_VERIFIERS`); the caller gathers the PR's head, paths, author and trailers | Clearance gathers them itself, from the webhook and the GitHub API, with an installation token for that repo only |
| A CI check the team runs reports the verdict as a check run and a PR comment | `Clearance / agent-identity` and `Clearance / agent-scope` check runs, posted by Clearance, on any GitHub repo the App is installed on |
| The deployment gate (`gate.md`) is enforced at merge by a CI check the team runs (only when a deployment makes that check required; it is advisory until then) and, in phase 2, at admission by a pulled grant | a **GitHub custom deployment protection rule**: a GitHub Actions deployment to a protected environment waits until Clearance clears the change |
| Decision D4: the agents' App authors agent PRs | unchanged, and kept separate: the App that writes a change must never be the App that attests to it, and each needs its own rate-limit bucket |

## Two Apps, never one

| | The agents' App | The Clearance provenance App |
|---|---|---|
| Job | open PRs as agents (`repo.pr.open`) | attest to PRs and gate deployments |
| Permissions | contents and pull requests **write** on one repo per token | pull requests, contents, metadata **read**; checks **write**; deployments **read** and deployment protection rules; never contents write, administration or workflows |
| Who holds its key | the team's own broker, or Clearance's runtime | Clearance only |
| Events | none | `pull_request` (opened, synchronize, reopened, edited), `check_run` (rerequested), `check_suite` (rerequested), `deployment_protection_rule`, `installation`, `installation_repositories` |

An App that can write code can also make a commit look like its own work. Keeping attestation in an App with no
write permission on contents is what makes "Clearance confirmed this" mean something.

## How a PR is checked

1. GitHub sends `pull_request` to Clearance's webhook endpoint. Clearance verifies the `X-Hub-Signature-256` HMAC
   against the App's webhook secret before it uses anything in the message, and answers within GitHub's 10-second limit by
   queueing the work. A request without a well-formed signature header is a `401`, and its body is not read. The bodies being read at
   once have a limit, and over it the answer is `503` at once. GitHub does not send a failed delivery again by itself: use **Redeliver**
   in the App's settings. The limit is on memory and not on the number of open requests: a request that sends its body slowly can stay open
   for 30 seconds, and while very many are open, GitHub's messages can get the `503` too. Limit the connections and the rate for this path
   at the ingress or gateway in front of the core, and let only [GitHub's addresses](https://api.github.com/meta) (`hooks`) reach it where
   you can. An empty secret file is an error like an unreadable one: each delivery is a `500`, and the core logs
   `no webhook secret` at its start.
2. A worker mints an **installation token scoped to that one repository**, read-only on contents and pull requests,
   write on checks. It reads the head commit, the changed paths including each rename's previous name (the files
   API, 100 per page, at most 3,000 as GitHub allows), the author, and the head commit's `<prefix>*` trailers (the configured trailer prefix). This is
   exactly what a CI check would send to `POST /v1/provenance`, now gathered by Clearance.
3. It calls the same `provenance.verify` with the receipts from its own evidence chain, and records the verdict
   (`provenance.verify`, principal `app:<installation id>`, target `repo#pr`).
4. It creates or updates two check runs on the head commit:
   - `Clearance / agent-identity`: success for `confirmed` or `not-agent`, **neutral** for `unattested` (agent work
     outside Clearance, [below](#ai-co-author-trailers-agent-unattested-built)), failure with the AI rule, its
     message and its fix hint in the check's output;
   - `Clearance / agent-scope`: the same for AS rules, each violation as a check annotation on the path.
   A person's PR passes both in seconds as not-agent, so both can be made required in branch protection without
   blocking anyone.
5. `check_run` rerequested (the "Re-run" button) runs it again; a new push is a new head and runs it again.

No PR comment by default: check runs already carry the summary and annotations, and a comment per PR is noise. A
customer may turn comments on for agent PRs only, the way a CI check can.

## How a deployment is gated

GitHub's custom deployment protection rules let an App approve or reject a GitHub Actions deployment to an
environment. This is the deployment gate's enforcement for customers who deploy with Actions instead of Argo CD.

**Public repositories, or GitHub Enterprise.** On GitHub Free, Pro and Team, only public repositories can use these rules
([GitHub's page](https://docs.github.com/en/actions/reference/workflows-and-actions/deployments-and-environments)). In a
private repository on those plans nothing makes GitHub wait for Clearance, and `clearance register` does not stop a deployment
by itself: it exits 3 for a held change, and the `register` action does not count that as a failure. Use a gate whose `release` step
refuses inside the workflow instead: [the Terraform gate](terraform-gate.md#without-the-protection-rule) for plans, or
[the command gate](cli-gate.md) for other targets.

1. The customer adds the App as a protection rule on the environments they mark protected.
2. A workflow job targeting such an environment makes GitHub send `deployment_protection_rule` with the environment,
   the commit SHA and a callback URL.
3. Clearance looks for a **grant** for that repository, commit and environment (`gate.md`'s change, registered and
   classified). It answers the callback: **approved** when the change is cleared, **rejected** when it is denied,
   and it waits while the change holds for people, approving later when they clear it (GitHub keeps the deployment
   waiting, up to 30 days).
4. Where does the change come from? Two options (open question 3): the customer's own CI registers it with a
   `clearance register` step that renders and diffs what it will deploy (`POST /v1/clearances`); or the App classifies the PR's diff by paths and objects it can read from the repo, which is weaker because
   it sees source, not the rendered result.

Every answer is a `deploy.clear`, `deploy.deny` or `deploy.expire` record naming the App installation, so the chain
holds the same evidence as any other gated deployment.

## Hosted and self-hosted

| | Hosted (Clearance as a service) | Self-hosted |
|---|---|---|
| The App | one public App, `clearance-provenance` (free on GitHub as of 2026-10-31; `Clearance` is taken), registered by us | registered by the customer from a manifest we ship (GitHub's App manifest flow: one click, their own key and secret) |
| Tenancy | each installation is a tenant: its repos, its agents' receipts, its evidence chain, keyed by installation id and its account | one tenant, the customer's |
| Secrets | the App's private key in a KMS, never on disk; webhook secret per App | the customer's, in their secret store |
| Webhooks | a public endpoint we run, signature-checked, rate-limited per installation | their Clearance's endpoint, which must be reachable from GitHub (or a relay they run) |
| Receipts | an agent that opens PRs through Clearance leaves receipts in that tenant's chain; PRs opened elsewhere are `not-agent` or fail AI002 when authored by the tenant's agents' login | the same |
| Data | evidence per tenant, exportable; the verify command checks a tenant's chain without us | theirs |

A customer who uses Clearance's runtime gateway gets agent receipts for free. A customer who only wants
attestation for agents that open PRs some other way gets `not-agent` for everything until their agents go through
Clearance: the App proves what Clearance did, not what it did not see.

## Replacing a CI check with the App

A team that already runs a CI check that asks `POST /v1/provenance` can keep it, or replace it with the App. Replacing
it removes the check's need for a Clearance token and a network exception, and gives the team the deployment protection
rule for any app that deploys through Actions. The recommendation is to replace it once the App runs, behind a period
where both report, so the verdicts can be compared.

## The record

| Tool | When | Carries |
|---|---|---|
| `provenance.verify` | every check, as today | principal `app:<installation>`, target `repo#pr`, both verdicts |
| `app.installation` | the App is installed, suspended or removed, or repositories are added or removed | the account, the repositories |
| `deploy.request`, `deploy.clear`, `deploy.deny`, `deploy.expire` | a deployment protection rule asks, and Clearance answers | the environment, the commit, the run, the grant |

## API

No new public API for PRs: the App is driven by webhooks. Internally, `POST /v1/github/webhook` (signature-checked,
no bearer token). Built in C-10: clearance-api's `installation=<id>` filter on the evidence, counts, verdicts and
receipts reads, and `GET /v1/github/installations` for an operator page ([clearance-api.md](clearance-api/reference.md#the-gates-reads-c-10-built)).

## Phases

1. **Check runs.** The App, webhooks, installation tokens, the two check runs, the records. Self-hosted first, beside
   the existing check, so both verdicts can be compared on real PRs.
2. **Deployment protection rules.** Grants looked up and answered; `clearance register` for customers' CI.
3. **Hosted.** Multi-tenant tenancy, KMS for the key, per-installation rate limits, the public App listing.
4. **Switch** from the CI check to the App.

## Decided 2026-11-01

| # | Question | Decision |
|---|---|---|
| 1 | Replace an existing CI check | **Yes, after running both for a while.** The App's check runs report beside the CI check until their verdicts agree on real PRs, then the CI check retires. |
| 2 | Self-hosted or hosted first | **Self-hosted first**: an App the operator registers, Clearance's webhook endpoint on their own cluster, one tenant. Hosted (tenancy, KMS, the public listing) is phase 3. |

| 3 | Where a gated deployment's change comes from | **Both.** A `clearance register` step in the customer's deploy workflow (it renders and diffs what it applies, the same strength as a CI check that renders) is preferred; without one, the App classifies the PR's source diff and the change is marked **source-only** so people know its tier is coarse. |
| 4 | PR comments | **Off by default**, a per-installation setting with **"failures on agent PRs"** as the option (useful while both checks run, so the comparison is visible). Turning it on adds `issues: write` to the App's token. |
| 5 | Names | **As proposed**: the App is **Clearance** (slug `clearance`); the checks are `Clearance / agent-identity` and `Clearance / agent-scope`; the deployment rule is **Clearance deployment gate**; records name `app:<installation id>`. |

## Built, phase 1 (v0.21.0): the check runs

- **`github_app.py`**: `verify_signature` (HMAC-SHA256 of the raw body, constant-time), `GitHubApp.accept` (401 bad
  signature, 202 queued, 200 ignored; never works inline), a worker thread, `handle` for `pull_request` (opened,
  synchronize, reopened, edited, ready_for_review), `check_run` / `check_suite` rerequested (only the App's own
  checks) and `installation` / `installation_repositories`. The App's JWT (RS256, 9 minutes), an installation token
  for the one repository (`checks: write`, `contents`/`pull_requests`/`metadata: read`; `issues: write` only with
  comments on), `gather` (head, author, every changed path and a rename's old name, the head commit's `<prefix>*`
  trailers: what a CI check sends), two check runs with the rule, the hint, the evidence record and one annotation
  per out-of-scope path, and the optional comment (upserted by a marker).
- **Gateway**: `provenance_from_app(installation, request)` (the same `provenance.verify`, recorded with principal
  `app:<id>`), `record_app_installation` (`app.installation` records). The `/v1/provenance` path is unchanged.
- **Route**: `POST /v1/github/webhook` on the gateway (`create_http_app(github_app=)`), signature-authenticated, 404
  when no App is configured.
- **Registration**: `contract/github-app-manifest.json`, the App manifest for GitHub's manifest flow (replace
  `CLEARANCE_HOST` and `CLEARANCE_ORG`): private, the permissions and events above. A GitHub App's name is unique
  across all of GitHub and `Clearance` is taken (reserved for the account `clearance`), so the manifest's neutral
  default is `CLEARANCE_ORG Clearance`: the subscriber registering their own App names it after themselves
  (`<Org> Clearance`). Renaming a registered App is a setting on GitHub and changes nothing here. The check runs keep their names
  (`Clearance / agent-identity`, `Clearance / agent-scope`) whatever the App is called: Clearance sets them, not GitHub.
- Not yet: `clearance register` (phase 2b).

## Built, phase 2a (v0.22.0): the deployment protection rule

- **The event**: `deployment_protection_rule` (requested). The App answers on GitHub's callback
  (`POST /repos/{repo}/actions/runs/{run}/deployment_protection_rule`) with a token for that one repository asking only
  for deployments write, actions read and metadata read. The callback URL is used only when it is GitHub's own API
  for the same repository.
- **The match**: every change of the deploying repository, the deployed commit and the environment (the GitHub environment's
  name, lowercased, equals the change's `env`). GitHub's event names no application, so all of them count. A change may
  have `pr: 0` (a pushed commit, no pull request).
- **A commit whose tree was already cleared**: a pushed commit that is registered with a tree that an earlier change cleared is
  answered with that change and gets none of its own. So is a commit registered with a Terraform plan that was registered before.
  Clearance remembers which change it was, and the rule counts it for the commit. Its state is read when GitHub asks. It must be cleared, not past its [horizon](core/tokens.md#nonce-replay-and-a-new-head) (for a Terraform plan: its `expires_at`) unless Clearance knows that its version runs there, and of the
  application, environment and cluster that the commit was registered for; else the deployment is **rejected** and the comment
  says why. That goes for a plan that still holds under the other commit too: run the workflow again once it is cleared. "Re-run failed jobs" keeps
  the saved plan; a run that plans again has a new plan, which must be cleared itself. The records and the
  comment say that commit B has the tree cleared as change X at commit A. A change of the commit itself counts instead, for the same application,
  cluster and kind (for a plan also its workspace).
  A Terraform plan is one change, for the application, environment and cluster it was first registered for. To deploy the same commit to a
  second environment, make a new plan for that environment and register it with `clearance hold --env <env>`.
  "Re-run failed jobs" does not help there: it takes the old plan.
  While the remembered change is cleared, the last registration of the commit counts: its change is remembered instead, whatever its state
  is. An expired one is replaced only by a cleared change, and a superseded one only by a change that was cleared after that. One that
  was denied, landed while Clearance was unreachable, has an exception or still holds is not replaced.
- **The answer**: every change must be cleared.

    | Found | Answer |
    |---|---|
    | One that is denied, expired, superseded, degraded or an exception, or whose clearance has ended while another version runs | **rejected**, at once |
    | Otherwise, one that holds | the deployment **waits**, with a status report on the run naming who must clear what |
    | Otherwise: all are cleared | **approved** |
    | None, or only superseded ones | **rejected** (`DG-UNREGISTERED`): an unregistered commit is rejected. A registration counts whichever app it is for, so list as `verifiers` only pipelines that you trust for every repository. For a commit that a newer one replaced, the comment says so: push a new commit, because registering the old one again does not change it, also when its tree was cleared under another commit since |

  An ended change no longer counts once its application, cluster and kind (for a Terraform plan also its workspace) have a newer
  change that holds or is cleared. An older one that holds does count. A waiting deployment is answered the moment its last change is
  cleared, or the first one is denied, expires or is superseded, also when that one is the remembered change of another commit. A change
  registered while it waits joins the wait; one registered after the answer does not alter it, once GitHub has taken the answer.
- **A clearance that has ended** (its [horizon](core/tokens.md#nonce-replay-and-a-new-head): 7 days after the change was cleared, by default) does not
  approve a deployment when Clearance knows that another version runs on the change's application, environment and cluster. The run is **rejected**:
  push a new commit and have it cleared. The version that runs stays deployable, so its workflow can be run again at any time. What runs is known from the
  last `deploy.outcome` that says applied. A workflow that reports no outcome is not covered: without a known version a cleared change is
  approved. Nor are a Terraform plan and a change of a pack's kind, which have no running version. The rule is the same on an install
  that issues no tokens. The remembered change of a commit whose tree was already cleared is judged more strictly: past its horizon it counts only when
  Clearance knows that its version runs, so without a reported outcome the run is rejected.
- **Record-only** registrations open no change, so the rule does not see them. A commit that has nothing else is rejected as
  unregistered; beside another application's change, that change alone decides.
- **Several applications in one repository**: one application's change can stop the other's deployment at the same commit. Give
  each application its own GitHub environment, with the same name in the change's `env`, and check that your policy protects those names.
- **An expired change** stays expired when the same commit is registered again. Push a new commit.
- **Delivery**: a waiting deployment is kept on one of its changes (`deployments`), one for each request; an answer stays
  undelivered until GitHub takes it, retried on every poke and every 60 seconds, so a GitHub outage or a restart loses nothing. An approval is judged again each time
  before it is sent, and when it stands on other changes by then, its comment and its records name those. When the rule no longer gives it, it is withdrawn, with a `deploy.request` record: the run is rejected, or it waits for the
  change that holds.
- **A run that is run again** has the same run id, and GitHub asks again with a new deployment id. It is a request of its own, judged on
  the changes as they are then. Earlier requests of that run and environment that were not yet answered on GitHub are closed, with a
  `deploy.request` record, because GitHub's answer names only the run and the environment. The same goes for two jobs of one run with
  one environment: the answer to the last request is the answer for both. When GitHub already took an approval for
  the run and environment, a later request that waits shows no status report. The same event delivered twice is one request. An
  event without a deployment id counts for the run: then a run and environment get one answer, also when it is run again.
  An answer that GitHub could not take before the run was run again may still be sent until Clearance has the new request, and GitHub then
  takes it for that one.
- **Records**: `deploy.request` on each change found (principal `app:<installation>`; one record with `DG-UNREGISTERED` when there
  was none), and `deploy.answer` once GitHub took the answer: for an approval one on each change, with who cleared it, for a
  rejection one on a change that blocks. With several changes the result says `change 2 of 3`: they are records of one run, not of
  three. They stand beside the change's own `deploy.clear`, `deploy.deny` and `deploy.expire`.
- **Turning it on**: the App needs the two new permissions and the event (the manifest has them; an existing App is
  updated in its settings, and each installation accepts the new permissions), then an environment adds the App under
  *Deployment protection rules*.
- **Registering the change** without a separate CI check: phase 2b, below.

## Built, phase 2b (v0.23.0): `clearance register`

The customer's own CI registers what it is about to deploy, so the protection rule has a change to answer.

- **The identity**: the workflow's GitHub Actions OIDC ID token (`permissions: id-token: write`), verified against
  GitHub's JWKS (RS256, the configured audience, default `clearance`, not expired; `internal/authn`, was
  `auth.GitHubActionsAuthenticator`).
  The principal is `github:<sub>`, for example `github:repo:my-org/my-app:environment:prod`; it registers only when
  `CLEARANCE_VERIFIERS` lists it (a glob such as `github:repo:my-org/*`). Newer repositories' tokens carry GitHub's
  immutable-ID subject (`repo:my-org@123/my-app@456:...`); since v0.24.2 the ids are dropped for matching and naming, so
  globs stay by name, and the raw subject and ids are kept as the principal's attributes.
- **Its own repository only**: the token's `repository` claim travels with the principal, and `POST /v1/clearances`
  refuses a change for any other repository (`DG-REPO`, 403). A workflow cannot clear the way for another repo.
- **The change**: `clearance register` (the Go binary's subcommand, `cmd/clearance/register.go`) diffs two
  directories of rendered manifests, `--before` and `--after`: each object added, removed or changed, a changed
  object's differing leaves as JSON pointers, the images it runs, a digest; the manifest-tree digest of `--after`
  ([gate.md](gate/subjects.md#the-manifest-tree-digest-built); an `--after` with no manifests is a usage error); the repo,
  commit and PR (0 for a push) from the Actions environment and event. The gate's own validation runs before
  anything is sent; `--dry-run` prints the body.
- **The exit code**: 0 cleared, 3 holding for people (the deploy job then waits on the protection rule), 1 denied or
  refused, 2 a usage error. It never waits itself: the protection rule does.
- **The GitHub Action**: `<owner>/clearance/register@<ref>` (the repository this project is published from) (`register/action.yml`) builds the Go `clearance`
  binary from its own checkout at that ref (`actions/setup-go` with the repo's `go.mod`; no Python since v0.30.0) and
  runs the command, with the same inputs as before; holding is not a failure there. See `register/README.md`.
- **Deployment**: the gateway needs `CLEARANCE_GITHUB_OIDC_AUDIENCE` set (when it differs from the default `clearance`) and `POST /v1/clearances` reachable
  from GitHub's runners (through whatever ingress or tunnel exposes the webhook endpoint).
- **Elsewhere**: `--token-file` takes any bearer Clearance accepts as a verifier.
- **The token's trust** (Beta, off by default): `--trusted-key-file`, `--trusted-key-thumbprint` and `--require-token`
  (the action's `trusted-key-file`, `trusted-key-thumbprint` and `require-token`) verify the clearance token only of a
  change cleared at registration, against the pinned core key, before exit 0; with either option a missing token refuses. A held change (exit 3) is not checked by
  `register`: the protection rule decides it later, in the core. See [What a gate trusts](gate/trust-model.md).


## Open questions (all decided 2026-11-01; kept for the record)

1. ~~Replace an existing CI check~~ Decided: yes, after running both.
2. ~~Hosted first or self-hosted first?~~ Decided: self-hosted first.
3. ~~Where a gated deployment's change comes from~~ Decided: both. Was: a `clearance register` CI step that renders what it deploys
   (recommended: the same strength as a CI check that renders), or the App classifying the PR's source diff (weaker, zero setup).
4. ~~PR comments~~ Decided: off by default, "failures on agent PRs" as an option. Was: off by default, check runs only (recommended), or on for agent PRs like a CI check?
5. ~~Name~~ Decided: as proposed. Was: `clearance-provenance` for the App and `Clearance / agent-identity`, `Clearance / agent-scope` for the
   checks, or another name the product site uses.

## AI co-author trailers: agent-unattested (Built)

**Why.** `Clearance / agent-identity` and `agent-scope` said `not-agent` on PRs AI coding agents wrote: Claude Code
sessions that push with the person's own GitHub credentials, each commit carrying `Co-Authored-By: Claude ...
<noreply@anthropic.com>`. Before this, a PR was an agent's only when Clearance held a record of it, its head commit had
the `<prefix>*` trailers (`CLEARANCE_TRAILER_PREFIX`, for example `Agent-`), or an agents' login (`AGENT_LOGINS`)
authored it. The decision of 2026-11-04 ("option 1, warn-only"): recognise AI co-author trailers as agent work
Clearance has no record of, report it, and never fail a check on it.

**The verdict.** When none of those signals is present but any commit of the PR carries a `Co-Authored-By`, `Assisted-by`
or `Generated-by` trailer that an AI co-author matcher matches, both verdicts are `unattested`:

- `ok: true`, no rule, `agent_pr: true`, and `coauthor: {commit, trailer}` naming the first trailer that matched. The
  message says the PR was co-authored by an AI agent outside Clearance and so carries no Clearance attestation.
- The App's two checks conclude **neutral**, never failure, titled `Warning: unattested`; the summary names the
  trailer and the commit. No PR comment (comments are for failures).
- `provenance.verify` records it as every verdict (`result: identity:unattested scope:unattested`, `decision: allow`,
  `rule: null`), so an auditor counts these PRs from the chain or clearance-api's verdict reads.
- **Not a deny rule.** No tier rule reads it, and the deployment gate takes `provenance: unattested` as it takes
  `not-agent`: a tier-1 change or plan still clears by policy (`internal/gate` tests). A person's change whose
  verifier reports `unattested` gets the token provenance level `unknown`, not `confirmed-human`.

**Forged trailers win.** A `<prefix>Task`/`Session` trailer without a record is still AI001, an agents' login without
one AI002, and a PR Clearance does hold a record of is decided by the record (confirmed, AI003, AI004). The AI
co-author trailer is only read when nothing else says "agent".

**Which commits.** Every commit of the PR. The App's Gather reads the PR's commit list (GitHub returns at most 250
commits, three pages of 100) and sends every co-author trailer it finds, so an agent's commit under a person's later
commit, or a merge from main, no longer turns the PR back into `not-agent`. The head commit's trailers are listed first,
so the verdict names the head when it matches. The `<prefix>*` trailers are still read from the head commit only.
`POST /v1/provenance` takes `coauthors: [{commit, trailer}]` (at most 200, each one line of at most 1,024 characters
whose key is one of the three) so a caller that scans every commit may send them all; a caller that sends only the head commit's
co-author trailer gets a verdict on that one alone.

**The matchers** are vocabulary, `CLEARANCE_AI_COAUTHORS` (chart `vocabulary.aiCoauthors`): comma-separated `<email>`
(any name) or `Name <email>`, compared case-insensitively with whitespace collapsed. Unset: the default below. `none`
(chart: an empty list `[]`) turns the check off. The default matches by email alone, because the name usually carries
the model:

| Email | Agent | Trailer it writes | Source (checked 2026-11-03) |
|---|---|---|---|
| `noreply@anthropic.com` | Claude Code | `Co-Authored-By: <model> <noreply@anthropic.com>` | [Claude Code settings, `attribution.commit`](https://code.claude.com/docs/en/settings-reference) |
| `noreply@openai.com` | OpenAI Codex | `Co-authored-by: Codex <noreply@openai.com>` | [openai/codex#11617](https://github.com/openai/codex/pull/11617) (merged 2026-02-17) |
| `223556219+copilot@users.noreply.github.com` | GitHub Copilot CLI | `Co-authored-by: Copilot <223556219+Copilot@users.noreply.github.com>` | [community discussion 203517](https://github.com/orgs/community/discussions/203517) (a user report, not GitHub's docs) |
| `cursoragent@cursor.com` | Cursor's agent | `Co-authored-by: Cursor <cursoragent@cursor.com>` | [Cursor forum 150096](https://forum.cursor.com/t/co-author-added-without-consent-and-cant-be-turned-off/150096), [block/aittributor#15](https://github.com/block/aittributor/pull/15) |
| `aider@aider.chat` | aider | `Co-authored-by: aider (<model>) <aider@aider.chat>` | [aider `aider/repo.py`](https://github.com/Aider-AI/aider/blob/main/aider/repo.py) |

Not covered: the **Copilot coding agent** (the cloud agent) authors its commits as Copilot and names the person as the
co-author, so its PRs are known by their author, not a trailer; Cursor's own docs describe a `Made with Cursor`
trailer, which is not a co-author trailer and is not matched. A deployment adds either by its own matchers.

## A PR that needs a person: `needs-person` (Built) {#a-pr-that-needs-a-person-needs-person-a-11-built}

**Why.** A scope class that lets an agent propose a deployment environment, its release step and its values, in a pull request
that a person must merge (the agent configures every environment named, a person approves anything that touches prod). Where a repository has no branch-protection rule or ruleset requiring a review (for example on GitHub's free plan for private repositories), nothing can make GitHub require "a person". This verdict makes the check say it, and fail when it is not so.

**The mark.** The tool that opens such a PR (the proposing tool, never the agent) puts
`merge: person` and `needsPerson: [paths]` in the call's result, which Clearance records in the receipt (`effect`) like `pr`,
`commit` and `paths`. Nothing the PR says about itself is read: a PR without that receipt is not a proposal, and a receipt
without it is an ordinary agent PR. The tool bundle's `receipt` list names the two keys.

**The verdict** (scope only; identity is unchanged), after the AS001 to AS004 checks pass and only when the receipt's
`needsPerson` names a path the PR changed:

| PR state | `scope.status` | `ok` | The check run |
|---|---|---|---|
| open | `needs-person` | true | **neutral**, titled `needs a person: <paths>` (never success) |
| merged by a login that is not a bot (GitHub's account type `User`, no `[bot]` login) and not one of `AGENT_LOGINS` | `person-merged` | true | success |
| merged by a bot, an agents' login, or no one GitHub names | `violations`, rule **AS005** | false | failure, the path annotated |

The App now also handles `pull_request` `closed` when the PR was merged, so the merge replaces the neutral check run with
success or failure on the same head commit. It reads `merged` and `merged_by` from `GET /pulls/{n}` (the token already reads pull
requests). `POST /v1/provenance` takes `merged`, `mergedBy` and `mergedByBot` for a caller that gathers the PR itself; an open PR sends
none of them. The verdict's check carries `needs_person` (the paths) and, once merged, `merged_by`.

**What reads it.** The neutral is a pending decision. A release pipeline that reads the check should treat a neutral Clearance check as success for `unattested` and match the
title prefix `needs a person` to treat this one as not success; a bypass-merge detector should read it as success only
when the merger is a person and report a bypass otherwise. `needs-person` is neither a deny rule nor a tier rule: the core's
decisions do not read it.

**What it cannot do.** It does not stop anyone with write access from pressing merge, and a merge by a person who is not the
right person is not detected here (who may merge is the repo's collaborator list). It makes a merge by an agent, a bot or an
unknown account visible and red, and it keeps a proposal from reading as approved.

## The Go core (Built) {#the-go-core-r-1c-built}

`internal/provenance` (`POST /v1/provenance`, the `provenance.verify` and `app.installation` records) and
`internal/githubapp` (`POST /v1/github/webhook`: the constant-time X-Hub-Signature-256 check, the queue, the
installation tokens from an RS256 App JWT signed with the key file, check runs, comments and the deployment protection
rule) port `provenance.py` and `github_app.py`. Every GitHub call has a deadline and redirects are followed only on the
API's own host, so a token never leaves it. `clearance register` is a Go subcommand, with the Python command's flags,
output and exit codes; `register/action.yml` builds and runs it (v0.30.0; at v0.29.0 and before it installed the
Python package). The Go binary does not
take `--paths-from-git` (it never shells out): paths are the files that differ between `--before` and `--after`.
