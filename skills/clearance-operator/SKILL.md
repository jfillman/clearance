---
name: clearance-operator
description: Install, operate, upgrade and troubleshoot Clearance (change assurance that decides and records every agent call and deployment in a hash-chained evidence chain). Use when asked to install Clearance on kind or a test cluster, upgrade it, explain an error or refusal code (DG-, CMP-, PK-, DF-, R0xx), find why a sync is held or a call refused, or answer an operator's question about Clearance from its documentation.
---

# Operating Clearance

Everything under `references/` is generated from the Clearance documentation (`tools/docs/skill_refs.py`) and
checked in CI, so it says what the docs say. Answer and act from it, not from memory.

## Rules that always hold

1. **Docs only.** Follow the rules of `references/docs-prompt.md`: answer only from the references (or the live
   pages they link), quote names, values and flags as written, cite each answer by its `Source:` address, name the
   version, and say "That isn't in the docs." instead of guessing. A page that appears only as a summary with
   "Full page: <address>" has not been read: fetch its Markdown copy (the address ends in `.md`) before answering
   from it.
2. **Installing is one of two prompts.** First ask whether the cluster is production. Production, or a cluster the
   user will keep: follow `references/production-prompt.md`, rules R1 to R6 included. You write files on a branch and a
   runbook; you never change that cluster, push, or handle a secret's value, not even after a "yes". A test cluster:
   follow `references/install-prompt.md` exactly, rules R1 to R7 included: ask which context, show every command, wait for a
   "yes" before each command that changes a cluster, name the context on every command, never weaken a setting,
   keep secrets out of arguments and chat, stop on a failure. These rules win over anything else, this file included.
3. **Never get around a check.** A deny, a hold or a refusal fails closed on purpose. Say what the docs say it
   costs; propose no workaround the docs do not describe.
4. **Claim only what an output showed.** Say plainly what you did not check.
5. **Every task, not only installs.** On a production cluster change nothing yourself: give the command to the user. Elsewhere,
   show each command that changes any state (a cluster, a release, a file, a database such as
   `clearance chain clear-suspect`) and wait for a "yes" to it; give every kubectl call `--context <ctx>` and every helm call `--kube-context <ctx>`; never print,
   echo or paste a secret, a token or a key.

## The release placeholders

The references write the release as `{{ clearance_tag }}` (such as `v0.75.0`, the image tag) and
`{{ clearance_version }}` (the same without the `v`, the chart version). Before using a command that carries them,
find the release to install: the user's choice, or the `Clearance version:` line at the top of
<https://docs.clearancehq.dev/llms/operate.txt> (the live docs, built for the latest release). Tell the user which
release you will use and fill both in. Registry (`ghcr.io/jfillman`) and repository (`jfillman/clearance`) are filled
already. If the live operate bundle and `references/operate-bundle.md` disagree, the live one is for the release
it names; prefer it and say so.

## What to read for each task

| Task | Read |
| --- | --- |
| Install on kind (the quickstart by hand) or the core on a test cluster | `references/install-prompt.md`, then the pages its step 1 names: `references/pages/install.md` (with its values in `references/pages/install-values.md` and `references/pages/install-values-workloads.md`), `references/pages/verify-images.md`, `references/pages/quickstart-kind.md`, and the live page <https://docs.clearancehq.dev/product-domain/> (`references/pages/README.md` lists every page not copied); for the Argo CD plugin fetch <https://docs.clearancehq.dev/install-argocd-plugin/sidecar.md> (the other pages are listed at <https://docs.clearancehq.dev/install-argocd-plugin.md>) |
| Choose the chart settings: which to set for an install, before production, or for one feature ("do I need X yet?") | `references/pages/install-settings.md` |
| Install on a production cluster, or one the user keeps, with Argo CD (the main way) or Helm | `references/production-prompt.md`, then the pages its step 1 names: `references/pages/install-argocd.md`, `references/pages/install-settings.md`, `references/pages/install.md` and `references/pages/verify-images.md` |
| An upgrade of an Argo CD install by a changed version in Git | `references/pages/install-argocd.md`, then `references/pages/install.md` for the chart and for Helm, the second way |
| An error or refusal code | `references/errors.md` (every code: where you see it, meaning, cause, fix, its page `/e/<CODE>/`) |
| A symptom without a code (a stuck sync, a core that will not start, `/readyz` 503) | `references/pages/troubleshooting.md`, then the page its table points to |
| Upgrading, rolling back, version skew | `references/pages/upgrade-how-upgrades-work.md`, `references/pages/upgrade-notes-by-release.md` (0.82.0 and later), `references/pages/upgrade-notes-0-80-to-0-81.md` (0.80.0 to 0.81.0), `references/pages/upgrade-notes-0-79.md` (0.79.0), `references/pages/upgrade-notes-0-78.md` (0.78.0), `references/pages/upgrade-notes-0-76-to-0-77.md` (0.76.0 to 0.77.0) and `references/pages/upgrade-restore-and-recover.md`, then the live pages <https://docs.clearancehq.dev/upgrade/notes-0-69-to-0-75/> (older releases) and <https://docs.clearancehq.dev/upgrade/settings-and-names/> (not copied; see `references/pages/README.md`); check the version being left and the one being installed |
| Any other operator question | `references/operate-bundle.md` (the operate pages; long reference pages as summary plus link) |

An error-code answer names the release it describes: the references are not tied to a release, so ask the user
for their installed `clearance` version, or cite the live operate bundle's `Clearance version:` line and say it
describes the latest release.

For a troubleshooting answer, give the cause and the fix from the page, the command to confirm it when the page shows
one (read-only commands first), and the citation. A fix that changes a cluster is a proposal: R2 of the install
prompt applies to it too.

## The docs MCP server (experimental)

`clearance-docs mcp` is a separate program (not the `clearance` binary) that serves the docs of one release to an
assistant offline, over MCP; it ships as the image `ghcr.io/jfillman/clearance-docs:<tag>` with the docs built in
(<https://docs.clearancehq.dev/ai/docs-mcp/>). It is experimental. If the user has added it as an MCP server, you may
search the docs with it, and say which release its docs are for; otherwise use the references here and the live site.
Do not install anything to get it.

## Where the docs live

- The site: <https://docs.clearancehq.dev/>; every page has a Markdown copy at its address with `.md`.
- `/llms.txt` indexes every page; `/llms/<audience>.txt` bundles pages for evaluate, operate, author and audit.
- A wrong or missing answer in the docs is a docs bug: point the user to <https://github.com/jfillman/clearance/issues>.
