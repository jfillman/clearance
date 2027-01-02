# Contributing to Clearance

Thank you for your interest in contributing.

## License

Clearance is licensed under the [Apache License, Version 2.0](LICENSE). By submitting a
contribution (code, documentation, or other material) you agree that it is licensed under
that same license, as described in Section 5 of the Apache License. The copyright in your
contribution stays with you; you grant the project the rights the Apache License describes.
No separate contributor license agreement is required.

## Developer Certificate of Origin

Every commit must be signed off to certify that you have the right to submit the work under
the project's license, per the [Developer Certificate of Origin 1.1](https://developercertificate.org/):

```
git commit -s
```

This adds a `Signed-off-by: Your Name <you@example.com>` trailer to the commit message.
Use a real name and an address you control. The trailer must match the commit's author name and email.

The rule is enforced by the `dco` check on every pull request from 2026-11-30. It checks every commit in the
pull request except merge commits. Its one exemption is Dependabot's own commits in a pull request Dependabot
opened; every other bot and person signs off. Commits already on `main` before that date are
not rewritten, and the check never looks at them. It has no date exemption: an unsigned commit in an open pull
request fails whenever it was made, so sign off every commit a pull request adds. To fix a pull request that fails:

```
git commit --amend -s --no-edit        # the last commit only
git rebase --signoff origin/main       # every commit in the branch
git push --force-with-lease
```

You can run the same check locally with `tools/dco/check.sh origin/main HEAD`.

## Third-party code

Do not copy code into this repository unless its license is compatible with Apache 2.0
(for example MIT, BSD, Apache 2.0). Keep the original copyright notice, and record the
source and license in the NOTICE file when the upstream license requires attribution.

## Work done for an employer

If you contribute as part of your job, make sure your employer permits it. Many employment
agreements assign work-related inventions to the employer; a contribution made on company
time or equipment may need your employer's written approval.

## Proposing changes

1. Open an issue describing the change you have in mind, unless it is trivial. To work on an issue that is already open,
   comment on it first and wait for an answer: a maintainer assigns it to you, so that two people do not do the same work.
   If an issue has an assignee, or an open pull request that names it, ask there before you start.
2. Fork the repository and create a branch from `main`.
3. Keep commits focused and signed off.
4. If a user can see the change, add one file under `changes/<section>/`. [changes/README.md](changes/README.md) says how.
   Do not edit `CHANGELOG.md`.
   In the docs, write the number of the release that brings the item (the next minor or major after `VERSION`), never
   "new in this release".
5. Open a pull request, describe what changed and why, and name the issue (`Fixes #123`).
6. A change to an item listed as stable in [docs/consumers.md](docs/consumers.md) follows the version policy on that page.

On your first pull request the checks wait until a maintainer has looked at it and started them. You do not need to do
anything for that.

`main` requires branches to be up to date, so the `pr-auto-update` workflow merges `main` into one pull request at a
time that has auto-merge on (the one armed first, and only when no up-to-date pull request is still waiting on a
required check); a branch that conflicts gets one comment and the `needs-rebase` label, which is removed once the
conflict is gone. To keep a pull request out of
it, turn auto-merge off.

## Using AI tools

Help from AI tools is welcome here; the maintainers use them too. The same rules hold for every contributor:

- **Say so.** Name the tool in the pull request description or in a commit trailer such as `Co-Authored-By`.
- **Understand it.** The person who opens the pull request understands the change, can explain it, and is responsible
  for it, the answers to the review included.
- **Sign off yourself.** The `Signed-off-by` line is a person's statement, so it carries your name, not a tool's.
- **Run the checks** your change touches, and say in the pull request which ones ran, which you skipped and which fail.
- **Keep it targeted.** One pull request solves one real problem. Bulk or untargeted pull requests are closed.
- **Report a suspected vulnerability privately,** as [SECURITY.md](SECURITY.md) says, never in a public issue. Confirm
  a tool's finding yourself first.

## A new setting in the Clearance chart

The docs list every setting of `charts/clearance`, and the docs check fails until a new one is described:

1. In `charts/clearance/values.yaml`, put `# @docs level=N feature=F` directly above the key: level 1 is the base install,
   2 before production, 3 an optional feature, 4 rarely changed. A nested key without the line takes its parent's.
2. In `charts/clearance/values.schema.json`, add the setting with its type. The schema refuses a name it does not have, so a
   chart without the entry does not render its own defaults. Every chart under `charts/` has such a schema.
3. In `tools/docs/settings.yaml`, add one line of text for the setting, and what its default means if it is empty. A new optional
   feature also gets an entry under `features` and its name in the picture, `docs/visuals/settings-features.html`.

Then run these and commit what they write (they need `pip install -r tools/docs/requirements.txt`):

```
python3 tools/docs/settings_ref.py write
python3 tools/docs/skill_refs.py write
python3 tools/docs/diagrams.py render      # only when you changed the picture
make docs-check
```

On a pull request the chart check writes the settings you add, remove or give another default or level to the job's
summary, with the new total. It fails for a setting without a level, and for a new top-level name that the pull
request's title or description does not mention: name it there and say why it does not belong under another name. After
an edit of the text, re-run the failed jobs. `python3 tools/docs/settings_diff.py --base origin/main` shows the same
before you push (without `--text-file` it takes the text to be empty).

Do not use the new setting in `docs/examples` until a release has it: readers install the latest release with those files,
and its chart refuses a setting it does not know. The lists of settings need no such care, because the site marks what the
latest release does not have yet.

## GitHub Actions are pinned by commit SHA

A workflow or composite action uses a third-party action as `owner/repo@<full commit SHA> # <version>`, never by
tag, because a tag can be moved to other code. The `actions-pinned` check enforces it
(`tools/pinned-actions/check.sh`). Resolve a tag with `gh api repos/<owner>/<repo>/commits/<tag> -q .sha`.
Dependabot keeps the SHAs and their version comments current.

## Events that may start a workflow

The repository's Actions policy (Settings, Actions) allows workflows to start on `pull_request`, `pull_request_target`,
`push`, `schedule`, `workflow_call` and `workflow_dispatch` only. A run for any other event, such as `workflow_run`, ends
with `startup_failure`. `go test ./internal/release/` fails for a workflow that uses another event. Its list is a copy:
when a maintainer changes the policy, change the list in `internal/release/workflow_events_test.go` too.
