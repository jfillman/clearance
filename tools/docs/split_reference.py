#!/usr/bin/env python3
"""Split long docs pages into folders of pages, map their old anchors, and prove nothing was lost (work packages DOC-6
and DOC-14, decision D-2).

  split_reference.py split [NAME ...]  cut old pages (each read from its commit in OLD_REFS) into docs/NAME/*.md.
                              A page that already exists keeps its front matter; only its body is rewritten. With no
                              NAME, every page that is not FROZEN.
  split_reference.py anchors  write docs/javascripts/reference-anchors.js: every anchor of the old pages mapped to
                              the new page and anchor, read from the old pages and the new ones. With --check it
                              writes nothing and fails when the committed map differs (docs CI runs this).
  split_reference.py links    rewrite links into the old anchors in the other docs pages to the new pages.
  split_reference.py words [NAME ...]  compare the old pages with the new: words per page, and every line that differs.

If an old page changes on main before its split merges: keep docs/NAME.md as the stub, set OLD_REFS[NAME] to the commit
on main that has the change, then run `split NAME`, `anchors`, `links` and `skill_refs.py write`.

Text is moved, not rewritten. The only changes the split makes: a title (H1) on each new page, headings promoted so a
page's top heading is an H2, and link targets (one folder deeper, or a section that moved to another page).
The plan below names each page by where each of its parts starts in the old file; a part runs to the next part's
start, so a section added to the old file goes with the part before it. A start is a heading line written in full (it
must be in the old file exactly once), or, for gate and core, a line number (the split asserts the heading there). The
parts tile the old file, so a plan that no longer matches it stops with a message.

Python standard library only.
Usage: tools/docs/split_reference.py {split,anchors,links,words} [NAME ...]
"""
import argparse
import json
import re
import subprocess
import sys
import unicodedata
from collections import Counter
from pathlib import Path

DOCS = Path("docs")
# page: the commit its old text is read from, the last one on main before its split
OLD_REFS = {
    "gate": "c1d9e75f",
    "core": "c1d9e75f",
    "install-argocd-plugin": "1ce96c36",
    "install": "aa5dd9fe",
    "upgrade": "48addee1",
    "observe-k8s": "1ce96c36",
    "cli": "9b699e4e",
    "clearance-api": "9b699e4e",
    "evidence": "9b699e4e",
    "provider-protocol": "9b699e4e",
    "sync": "9b699e4e",
}
# Pages that stay pages and had whole sections moved to new ones (DOC-15): page: (the commit before the move, the new
# pages). `anchors` maps the old anchors that left the page, and `words` compares the old page with the pages it became.
MOVED = {
    "core/binary-api": ("9b699e4e", ["core/foreign-profile"]),
    "gate/argo-agent": ("9b699e4e", ["gate/grant-expiry-webhook"]),
    "install-openshift": ("9b699e4e", ["install-openshift/operating"]),
    "install-argocd-plugin/sidecar": ("701c0d89", ["install-argocd-plugin/doctor"]),
}
# Pages whose split has merged and whose new pages have been edited since: splitting them again would undo the edits.
FROZEN = ("gate", "core")
MAX_WORDS = 6000

# page: (file, title, [(line of the old file where a part starts, what the heading there starts with) or heading line])
GATE = [
    ("design", "The deployment gate: design and tiers", [
        (17, "# The deployment gate"), (36, "## What exists"), (49, "## Vocabulary"), (63, "## Tiers at the"),
        (104, "## Who clears"), (130, "## Enforcement"), (154, "## The record"), (174, "## API"), (185, "## Screens"),
        (197, "## Phases"), (207, "## Decided 2026"), (734, "## Built, phase 1a"), (768, "## Open questions")]),
    ("argo-design", "The deployment gate: the Argo CD design pass and the grant", [
        (277, "## Phase 2 design pass"), (288, "### The chosen shapes"), (298, "### (a)"), (342, "### (b)"),
        (366, "### (c)"), (422, "### (d)"), (444, "### (e)"), (479, "### G-ARGO-2")]),
    ("release-records", "The deployment gate: release records, the grant feed and the policy in the record", [
        (599, "### Release records"), (658, "### The release-record join"), (714, "### Card changes"),
        (725, "### Reproducing the spikes"), (1313, "## The signed grant feed"), (1723, "## The Go core (R-1c"),
        (1751, "## The policy in the record"), (1807, "## The operational class")]),
    ("people", "The deployment gate: the token, proposers and the people behind a change", [
        (780, "## The clearance token"), (808, "## Proposer kinds"), (824, "## The people behind"),
        (948, "## Tier 3 approvers"), (989, "## Unvouched commits")]),
    ("exceptions", "The deployment gate: protected environments, outage, exceptions and break-glass", [
        (1060, "## Protected environments"), (3828, "## A person's resolution")]),
    ("argo-agent", "The deployment gate: the Argo CD agent", [
        (1379, "## The Argo CD agent")]),
    ("grant-expiry-webhook", "The deployment gate: the grant-expiry webhook", [(1604, "## The grant-expiry webhook")]),
    ("subjects", "The deployment gate: platform kinds, the change id and the Terraform plan", [
        (1850, "## OpenShift and KServe"), (1912, "## Register from GitLab"), (1948, "## The change id"),
        (1972, "## The manifest-tree digest"), (2020, "## The terraform-plan subject"), (2126, "## Hold, release")]),
    ("plugin", "The Argo CD plugin and the PreSync wait", [
        (2200, "## The Argo CD plugin"), (2214, "### What `generate`"), (2239, "### The three outcomes"),
        (2267, "### Record-only"), (2306, "### The lookup by tree"), (2316, "### The PreSync wait"),
        (2572, "### Rolling out"), (2628, "### The smoke test"), (2655, "### The plugin's release gates")]),
    ("plugin-settings", "The Argo CD plugin: settings, benchmarks and parity", [
        (2355, "### Parameters and settings"), (2712, "### Benchmarks"), (2799, "### Parity with the Tekton")]),
    ("render-any-source", "The Argo CD plugin: rendering any source", [
        (2823, "### Rendering any source"), (3769, "### Wiring for the manager"),
        (3792, "### Checking it on the workload cluster")]),
    ("annotation-opt-in", "The Argo CD plugin: the annotation opt-in and its gate rule", [
        (3051, "### Annotation opt-in"), (3072, "#### Turning it on"), (3120, "#### Who can set"),
        (3142, "#### The gate rule"), (3257, "#### What the agent writes")]),
    ("annotation-parent", "The Argo CD plugin: the parent, the merged grant and what a crash leaves", [
        (3337, "#### What the parent must say"), (3433, "#### A switched Application"), (3547, "#### The merged grant")]),
    ("annotation-safety", "The Argo CD plugin: order of operations, crashes, RBAC and the rules chosen", [
        (3629, "#### Order of operations"), (3639, "#### Protected pairs"), (3675, "#### What each crash"),
        (3707, "#### Not fighting"), (3716, "#### RBAC the opt-in"), (3736, "#### Left for 10d"),
        (3747, "#### Rules chosen")]),
]

CORE = [
    ("binary-api", "The Go core: the binary and its API", [(17, "# The Go core"), (30, "## The binary"), (47, "## The API")]),
    ("configuration", "The Go core: configuration and metrics", [(222, "## Configuration"), (339, "## Metrics")]),
    ("tokens", "The Go core: sign-in, the clearance token and attestations", [
        (399, "## Fresh sign-in"), (458, "## The clearance token"), (606, "## Change attestations")]),
    ("ledger", "The Go core: the evidence ledger", [(725, "## The evidence ledger")]),
    ("ledger-keys", "The Go core: rotating the log key, the witness and sync", [
        (956, "### Rotating the log key"), (1078, "### The witness"), (1091, "### The local anchored"),
        (1099, "### What is not built"), (1112, "## The sync sender"), (1133, "## The sync receiver"),
        (1153, "## The hosted-recorder")]),
    ("decisions-and-auth", "The Go core: the decision engine, policy bundles and authentication", [
        (1178, "## The decision engine"), (1215, "## Policy bundles"), (1299, "## Database authentication"),
        (1363, "## Workload authentication"), (1484, "## Signing key sets")]),
    ("store", "The Go core: the store, building and testing", [(1528, "## The store"), (1718, "## Building and testing")]),
]
ARGOCD_PLUGIN = [
    ("sidecar", "Installing the Argo CD plugin: prerequisites and the sidecar", [
        "# Installing the Argo CD plugin (`clearance-cmp`)"]),
    ("doctor", "The Argo CD plugin: checking it with doctor", ["## Run `doctor` first"]),
    ("settings", "The Argo CD plugin: settings, last-known-good and render limits", ["## Every setting"]),
    ("operating", "The Argo CD plugin: metrics, gating, turning off and upgrades", [
        "## Metrics and alerts (optional, off by default)", "## Upgrade and rollback"]),
    ("troubleshooting", "The Argo CD plugin: troubleshooting", ["## Troubleshooting"]),
]

INSTALL = [
    ("chart", "Installing Clearance: the chart, sizing and operation", [
        "# Installing Clearance", "## The clearance token signing key"]),
    ("values", "Chart values: image, callers, identities and database", ["## Every value"]),
    ("values-workloads", "Chart values: workloads, the ledger, network and routes", ["### Workloads"]),
]

UPGRADE = [
    ("how-upgrades-work", "Upgrading Clearance: how upgrades work", [
        "# Upgrading, rolling back and version skew", "## Adding a migration"]),
    ("settings-and-names", "Upgrading: chart value renames and vocabulary settings", [
        "## Chart value renames", "## Argo CD provider: the three vocabulary settings"]),
    ("restore-and-recover", "Upgrading: restoring a backup and recovering from chain-suspect", [
        "## Restoring from a backup"]),
    ("notes-0-69-to-0-75", "Upgrading: notes for 0.69.1 to 0.75.0", [
        "## 0.69.1: the change id covers the app, environment and cluster"]),
    ("notes-0-76-to-0-77", "Upgrading: notes for 0.76.0 to 0.77.0", [
        "## 0.76.0: the gate's remaining keys follow the migration step",
        "## 0.77.0: `core.correlation.businessKey` needs an HMAC key"]),
]

OBSERVE_K8S = [
    ("collector", "The Kubernetes audit collector: what it does and how to run it", [
        "# The Kubernetes audit collector", "## The health check, and what a pod cannot read", "## The audit policy"]),
    ("design", "The Kubernetes audit collector: design choices", ["## Design choices"]),
    ("openshift", "The Kubernetes audit collector on OpenShift", [
        "## OpenShift: audit through the cluster log forwarder (OS-8)"]),
]
CLI = [
    ("commands", "The person CLI: sign-in, commands and writes", [
        "# The person CLI (`clearance`, alias `clr`)", "## `clearance packet`",
        "## `clearance kinds lint` and `clearance gate test` (beta)", "## `clearance trust-root build`"]),
    ("chain-and-support", "The person CLI: chain checks, restore verify and the support bundle", [
        "## `clearance chain verify`", "## `clearance chain clear-suspect`", "## `clearance support-bundle` (beta)"]),
]

CLEARANCE_API = [
    ("reference", "clearance-api: routes, roles and environment", [
        "# clearance-api: Clearance's read API", "### The grant feed and the token (C-1)"]),
    ("observations-and-coverage", "clearance-api: observations, coverage and the Map", [
        "### Observations and the coverage statement (O-1)"]),
    ("design", "clearance-api: the design as built in Python", ["## Why"]),
]

EVIDENCE = [
    ("record", "The evidence record: the schema, the chain rule and versioning", [
        "# The evidence record: clearance.evidence/v1 and v1.1", "## Versioning rule"]),
    ("fields-by-revision", "The evidence record: fields by revision and observations", [
        "## The flight recorder fields (revision 3: AP-C1, AP-C2)"]),
]

PROVIDER_PROTOCOL = [
    ("protocol", "The provider protocol", ["# The provider protocol and the conformance harness"]),
    ("conformance", "The conformance harness", ["## The conformance control interface (test only)"]),
]
SYNC = [
    # routes.md holds every `<!-- schema:NAME -->` example and the table of codes: contract/sync_test.go reads it
    ("routes", "The sync protocol: the routes, limits and errors", [
        "# The sync protocol", "## `POST /v1/sync/records`", "### Registering a stream", "## Limits"]),
    ("receivers", "The sync protocol: the receivers", [
        "## The entries receiver", "## The mirrored-stream receiver", "### What the receiver stores"]),
    ("sender-and-verifier", "The sync protocol: the sender and the verifier", ["## The sender"]),
]
PLANS = {"gate": GATE, "core": CORE, "install-argocd-plugin": ARGOCD_PLUGIN, "install": INSTALL, "upgrade": UPGRADE,
         "observe-k8s": OBSERVE_K8S, "cli": CLI, "clearance-api": CLEARANCE_API, "evidence": EVIDENCE,
         "provider-protocol": PROVIDER_PROTOCOL, "sync": SYNC}
# The few edits to the moved text that the split makes (the rest is moved as it was): (page, old text, new text).
# Both are checked against the code at VERSION: the status line (admission, the grant-expiry webhook, exceptions and
# outcome records are built) and the tier 1 line limit (internal/gate/classify.go: tier 1 holds while the lines are
# not more than MaxLinesTier1, 400).
EDITS = [
    ("gate", "design", "Status (v0.30.0): **phase 1a built** (the gate's core, v0.19.0; in Go since R-1c), fed by the CI system's\n`clearance-gate-` check (advisory until a deployment makes it required) and `clearance register` (v0.23.0), and answered to GitHub Actions\ndeployments by the App's protection rule (v0.22.0; [provenance-app.md](../provenance-app.md)). **Not built**: phase 2\nadmission (the pulled grant and the admission policy), `deploy.exception` and outcome records. **Phase 2's shapes are\nchosen** ([Phase 2 design pass](argo-design.md#phase-2-design-pass-g-argo-1-2026-11-03), Draft, spiked on a test cluster 2026-11-03):\nthe admission policy is a native ValidatingAdmissionPolicy, not the Kyverno policy the first draft below names. The\ndesign below is as reviewed; the Built sections at the end say what exists.\n", "Status (checked against the code at v0.75.0): **built**, from the deployment gate's core to hard enforcement at\nadmission. The core (`internal/gate`) tiers a change, holds or clears it and writes the `deploy.*` records. It is fed\nby the CI system's `clearance-gate-` check (advisory until a deployment makes it required) and by `clearance register`,\nand answered to GitHub Actions deployments by the App's protection rule\n([provenance-app.md](../provenance-app.md)). Admission is built: the Argo CD agent chart ships a native\nValidatingAdmissionPolicy (`clearance-protected-writes`, with `clearance-argocd-limits`) that admits a write to a\nprotected namespace only under an active grant, not the Kyverno policy the first draft below names; the grant-expiry\nwebhook (`internal/providers/argocd/grantexpiry`) is built and off by default. Exceptions are built: `deploy.exception`\nrecords from the Argo CD agent, and from the AWS collector for Terraform workspaces. Outcome records are built:\n`deploy.outcome` from the Argo CD agent, and `POST /v1/clearances/{id}/outcome` for a Terraform plan, after which the\ncore signs a `deploy.attestation`. Several live checks are still owed, and the Built sections say which. The\n[Phase 2 design pass](argo-design.md#phase-2-design-pass-g-argo-1-2026-11-03) is the design record; the sections\nheaded Built say what exists. The design below is as reviewed on 2026-10-31.\n"),
    # a link to a folder of the repository, which the docs site does not serve (it was a dead link before the split too)
    ("gate", "argo-design", "](../../providers/argocd/crd/)", "](https://github.com/jfillman/clearance/tree/main/providers/argocd/crd/)"),
    ("gate", "design", "provenance confirmed, under 400 changed lines", "provenance confirmed, at most 400 changed lines"),
    ("clearance-api", "reference", "This page's first section is the Go API; the sections after it\nare the design as built in Python",
     "This page and [observations and coverage](observations-and-coverage.md) are the Go API; [the design page](design.md)\nis the design as built in Python"),
    ("sync", "routes", "This page is the wire contract of that, and the library that\nchecks it.",
     "This page is the wire contract of that; [the receivers](receivers.md), and [the sender and the library that checks\nit](sender-and-verifier.md), have pages of their own."),
    # it was under the stream's GET route, and its parent heading is now on another page
    ("sync", "routes", "\n### Registering a stream\n", "\n## Registering a stream\n"),
    ("sync", "sender-and-verifier", "applies stays the one above:",
     "applies stays the one of [the records route](routes.md#post-v1syncrecords):"),
    # DOC-15 asks the harness part to say how to run it; checked against cmd/clearance/conformance.go and
    # internal/conformance (Report.Print, the Pass rule in harness.go)
    ("provider-protocol", "conformance", "## What the harness drives and asserts\n\n",
     "## What the harness drives and asserts\n\nRun it with `clearance conformance` ([Running it](#running-it)). It prints one `PASS` or `FAIL` line for each rule (an\n"
     "assertion in the tables below), then a summary line. Exit 0 means every rule held. With `--role gate`, exit 0 means the\n"
     "gate reached the level asked for (`--level`, default L1), so a rule of a higher level may still say `FAIL`. Exit 1\n"
     "means the provider did not pass, and exit 2 is a usage or harness error.\n\n"),
]


def old_lines_of(name):
    ref = OLD_REFS[name] if name in OLD_REFS else MOVED[name][0]
    out = subprocess.run(["git", "show", "%s:docs/%s.md" % (ref, name)], check=True, capture_output=True,
                         text=True)
    return out.stdout.split("\n")


def is_fence(line):
    return line.lstrip().startswith(("```", "~~~"))


def heading_lines(lines):
    """(0-based index, level, text) of every heading outside a fenced block."""
    out, fence = [], False
    for i, line in enumerate(lines):
        if is_fence(line):
            fence = not fence
        elif not fence:
            m = re.match(r"^(#{1,6}) +(.*?)\s*$", line)
            if m:
                out.append((i, len(m.group(1)), m.group(2)))
    return out


def slugify(text):
    """Python-Markdown's toc slug of a heading's text, with its inline markup taken off."""
    text = re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", text)
    text = re.sub(r"[`*]|<[^>]+>", "", text)
    text = re.sub(r"\((c|r|tm)\)", "", text, flags=re.I)  # the site's typography turns these into symbols, which the slug drops
    text = unicodedata.normalize("NFKD", text).encode("ascii", "ignore").decode("ascii")
    text = re.sub(r"[^\w\s-]", "", text).strip().lower()
    return re.sub(r"[-\s]+", "-", text) or "section"


def anchors_of(lines):
    """[(0-based line, level, text, anchor)], a repeated heading getting _1, _2 as Python-Markdown does. A heading that names
    its anchor (`## Title {#anchor}`) has that one, and its text is without it."""
    seen, out = set(), []
    for i, lv, text in heading_lines(lines):
        named = re.search(r"\s*\{#([\w.-]+)\}$", text)
        if named:
            seen.add(named[1])
            out.append((i, lv, text[:named.start()], named[1]))
            continue
        base = slugify(text)
        slug, n = base, 0
        while slug in seen:
            n += 1
            slug = "%s_%d" % (base, n)
        seen.add(slug)
        out.append((i, lv, text, slug))
    return out


def explicit_anchors(lines):
    """[(0-based line, id)] of every `<a id="...">` outside a fenced block."""
    out, fence = [], False
    for i, line in enumerate(lines):
        if is_fence(line):
            fence = not fence
        elif not fence:
            out += [(i, m) for m in re.findall(r'<a id="([^"]+)"', line)]
    return out


def front_matter_split(text):
    lines = text.split("\n")
    if lines[0].rstrip() == "---":
        for i in range(1, len(lines)):
            if lines[i].rstrip() == "---":
                return lines[: i + 1], lines[i + 1:]
    return [], lines


def plan_of(name, old):
    """PLANS[name] with every part as (line number, what the heading there starts with)."""
    heads = [i + 1 for i, _, _ in heading_lines(old)]
    out = []
    for fn, title, parts in PLANS[name]:
        found = []
        for part in parts:
            if isinstance(part, str):
                at = [ln for ln in heads if old[ln - 1].rstrip() == part]
                if len(at) != 1:
                    sys.exit("%s.md: the heading %r is in the old page %d times, not once" % (name, part, len(at)))
                part = (at[0], part)
            found.append(part)
        out.append((fn, title, found))
    return out


def check_plan(name, old):
    """{start line: end line (exclusive)} of every part, after checking the plan against the old file."""
    plan = plan_of(name, old)
    heads = {i + 1 for i, _, _ in heading_lines(old)}
    starts = sorted(s for _, _, parts in plan for s, _ in parts)
    if len(set(starts)) != len(starts):
        sys.exit("%s.md: a part starts twice" % name)
    for _, _, parts in plan:
        for s, prefix in parts:
            if s not in heads or not old[s - 1].startswith(prefix):
                sys.exit("%s.md: line %d is %r, but the plan expects a heading starting %r" % (name, s, old[s - 1][:60], prefix))
    # the parts tile the file from the front matter's end: nothing before the first part but front matter
    fm, _ = front_matter_split("\n".join(old))
    if starts[0] != len(fm) + 2:
        sys.exit("%s.md: the first part starts at line %d, the body at %d" % (name, starts[0], len(fm) + 2))
    return {s: (starts[k + 1] if k + 1 < len(starts) else len(old) + 1) for k, s in enumerate(starts)}


def owner_of_lines(name, old):
    bounds = check_plan(name, old)
    owner = {}
    for fn, _, parts in plan_of(name, old):
        for s, _ in parts:
            for ln in range(s, bounds[s]):
                owner[ln] = fn
    return owner, bounds


def old_anchor_pages(name, old):
    """old anchor -> page file."""
    owner, _ = owner_of_lines(name, old)
    return {slug: owner[i + 1] for i, slug in [(i, s) for i, _, _, s in anchors_of(old)] + explicit_anchors(old)}


def retarget(line, name, fn, maps):
    """Rewrite the relative link targets of one line of moved text (it moves one folder deeper)."""
    def fix(target):
        if re.match(r"^([a-z][a-z0-9+.-]*:|//|/)", target):
            return target
        path, _, frag = target.partition("#")
        if path == "":
            dest = maps[name].get(frag)
            return target if dest in (None, fn) else "%s.md#%s" % (dest, frag)
        if path.endswith(".md") and path[:-3] in PLANS:
            other = path[:-3]
            dest = maps[other].get(frag) if frag else None
            if dest is None:
                return "../" + target
            return ("%s.md#%s" % (dest, frag)) if other == name and dest == fn else \
                ("%s.md#%s" % (dest, frag) if other == name else "../%s/%s.md#%s" % (other, dest, frag))
        return "../" + target
    return re.sub(r"(\]\()([^)\s]+)", lambda m: m.group(1) + fix(m.group(2)), line)


def part_shifts(parts, old):
    """How many levels each part's headings go up so a page's top heading is an H2 (a part keeps its depth below
    the part it sits under on the same page)."""
    levels = {i + 1: lv for i, lv, _ in heading_lines(old)}
    stack, out = [], {}
    for s, _ in sorted(parts):
        lv = levels[s]
        while stack and stack[-1][0] >= lv:
            stack.pop()
        shift = stack[-1][1] if stack else max(lv - 2, 0)
        stack.append((lv, shift))
        out[s] = shift
    return out


def cmd_split(args):
    names = args.names or [n for n in PLANS if n not in FROZEN]
    for name in names:
        if name in FROZEN:
            sys.exit("%s: its pages have been edited since the split (FROZEN); splitting again would undo that" % name)
    old = {n: old_lines_of(n) for n in PLANS}
    maps = {n: old_anchor_pages(n, old[n]) for n in PLANS}
    for name in names:
        (DOCS / name).mkdir(exist_ok=True)
        owner, bounds = owner_of_lines(name, old[name])
        for fn, title, parts in plan_of(name, old[name]):
            shifts = part_shifts(parts, old[name])
            moved = []
            for s, _ in sorted(parts):
                body = old[name][s - 1: bounds[s] - 1]
                heads = {i: lv for i, lv, _ in heading_lines(body)}
                if heads.get(0) == 1:
                    body = body[1:]  # the old page title: the new page's own title replaces it
                    heads = {i - 1: lv for i, lv in heads.items() if i}
                fence = False
                for i, line in enumerate(body):
                    if is_fence(line):
                        fence = not fence
                    elif not fence:
                        line = retarget(line, name, fn, maps)
                        if i in heads:
                            line = "#" * max(heads[i] - shifts[s], 2) + line[heads[i]:]
                    moved.append(line)
            while moved and not moved[-1].strip():
                moved.pop()
            joined = "\n".join(moved)
            for en, ef, was, now in EDITS:
                if (en, ef) == (name, fn):
                    if was not in joined:
                        sys.exit("%s/%s.md: the text to edit is not there: %r" % (name, fn, was[:60]))
                    joined = joined.replace(was, now)
            moved = joined.split("\n")
            path = DOCS / name / (fn + ".md")
            fm = front_matter_split(path.read_text())[0] if path.exists() else []
            text = "\n".join(fm + [""] * bool(fm) + ["# " + title, ""] + moved) + "\n"
            path.write_text(text)
            print("%s/%s.md  %d words" % (name, fn, len(text.split())))


def new_anchor_table(name, old):
    """old anchor -> (page, new anchor), read from the new pages."""
    pages = maps = old_anchor_pages(name, old)
    new = {}
    for fn, title, _ in PLANS[name]:
        _, body = front_matter_split((DOCS / name / (fn + ".md")).read_text())
        new[fn] = [(text, slug) for _, _, text, slug in anchors_of(body)]
    table, used = {}, Counter()
    for _, _, text, slug in anchors_of(old):
        fn = pages[slug]
        # the same heading, or one that was reworded and keeps its old anchor by name
        found = [s for t, s in new[fn] if t == text] or [s for _, s in new[fn] if s == slugify(text)]
        if not found:  # the old page title: it becomes the first page's title
            found = [slugify(PLANS[name][0][1])]
        k = used[(fn, text)]
        used[(fn, text)] += 1
        table[slug] = (fn, found[min(k, len(found) - 1)])
    for i, explicit in explicit_anchors(old):  # an `<a id>` in the text goes with the line it is on
        fn = owner_of_lines(name, old)[0][i + 1]
        table[explicit] = (fn, explicit)
    return table


def moved_anchor_table(name):
    """old anchor -> new place, for every anchor of a MOVED page that left it."""
    _, new_pages = MOVED[name]
    here = {slug: text for _, _, text, slug in anchors_of(front_matter_split((DOCS / (name + ".md")).read_text())[1])}
    there = {}
    for new in new_pages:
        for _, _, text, slug in anchors_of(front_matter_split((DOCS / (new + ".md")).read_text())[1]):
            there.setdefault(text, "%s/#%s" % (new, slug))
            there.setdefault("#" + slug, "%s/#%s" % (new, slug))
    table = {}
    for n, (_, _, text, slug) in enumerate(anchors_of(front_matter_split("\n".join(old_lines_of(name)))[1])):
        if n == 0:
            continue  # the page's own title: when it changes, an old link to it still opens the top of the page
        if slug not in here:
            place = there.get(text) or there.get("#" + slug)  # reworded since, with its old anchor by name
            if not place:
                sys.exit("%s.md: the heading %r is on neither the page nor its new pages" % (name, text))
            table[slug] = place
    return table


JS_HEAD = """/* Generated by tools/docs/split_reference.py anchors; do not edit.
   Long pages were split into folders of pages (DOC-6 and DOC-14, decision D-2). A link into one of the old anchors,
   /gate/#the-signed-grant-feed-c-10-built for one, opens the stub page; this maps the anchor to its new page and
   anchor and moves the reader there. With JavaScript off the stub lists the new pages. A page that had only some
   sections moved (DOC-15) maps those anchors the same way. */
(function () {
  "use strict";
  var MAP = """
JS_TAIL = """;
  var m = /\\/(PAGES)(\\/(index\\.html)?)?$/.exec(location.pathname);
  if (!m || !location.hash) return;
  var dest = (MAP[m[1]] || {})[decodeURIComponent(location.hash.slice(1))];
  if (!dest) return;
  location.replace(location.pathname.slice(0, m.index + 1) + dest);
})();
"""


def cmd_anchors(args):
    out = {}
    for name in PLANS:
        table = new_anchor_table(name, old_lines_of(name))
        out[name] = {a: "%s/%s/#%s" % (name, fn, slug) for a, (fn, slug) in table.items()}
    for name in MOVED:
        out[name] = moved_anchor_table(name)
    js = Path("docs/javascripts/reference-anchors.js")
    new = JS_HEAD + json.dumps(out, indent=1, sort_keys=True) + JS_TAIL.replace("PAGES", "|".join(n.replace("/", "\\/") for n in out))
    if args.check:
        if js.read_text() != new:
            sys.exit("%s is not what the pages give: run `python3 tools/docs/split_reference.py anchors` and commit the result" % js)
        print("%s is up to date with the pages" % js)
        return
    js.write_text(new)
    print("wrote docs/javascripts/reference-anchors.js: " + ", ".join("%s %d anchors" % (k, len(v)) for k, v in out.items()))


def cmd_links(args):
    old = {n: old_lines_of(n) for n in PLANS}
    maps = {n: old_anchor_pages(n, old[n]) for n in PLANS}
    pat = re.compile(r"(\]\((?:\.\./|docs/)*)(%s)\.md#([^)\s]+)" % "|".join(PLANS))
    changed = 0
    for path in sorted(DOCS.rglob("*.md")) + [Path("README.md"), Path("register/README.md")]:
        rel = path.relative_to(DOCS) if path.is_relative_to(DOCS) else path
        if str(rel) in ["%s.md" % n for n in PLANS]:  # the stubs
            continue
        fence, out = False, []
        text = path.read_text()
        for line in text.split("\n"):
            if is_fence(line):
                fence = not fence
            elif not fence:
                line = pat.sub(lambda m: "%s%s/%s.md#%s" % (m.group(1), m.group(2), maps[m.group(2)][m.group(3)], m.group(3))
                               if m.group(3) in maps[m.group(2)] else m.group(0), line)
            out.append(line)
        if "\n".join(out) != text:
            path.write_text("\n".join(out))
            changed += 1
            print("updated", rel)
    print("%d pages updated" % changed)


def link_free(line):
    return re.sub(r"\]\([^)]*\)", "]()", line)


def content_lines(lines):
    """The lines that are not headings, link targets left out, blank lines dropped."""
    out, fence = [], False
    for line in lines:
        if is_fence(line):
            fence = not fence
        elif not fence and re.match(r"^#{1,6} ", line):
            continue
        if line.strip():
            out.append(link_free(line).strip())
    return out


def cmd_words(args):
    ok = True
    if args.sizes:  # CI: only that no page is over the limit (the old pages need the old commit's history)
        for name in PLANS:
            for fn, _, _ in PLANS[name]:
                n = len((DOCS / name / (fn + ".md")).read_text().split())
                if n > MAX_WORDS:
                    ok = False
                    print("%s/%s.md: %d words, over %d" % (name, fn, n, MAX_WORDS))
        return 0 if ok else 1
    for name in [n for n in (args.names or PLANS) if n in PLANS]:
        _, old_body = front_matter_split("\n".join(old_lines_of(name)))
        new_body, sizes = [], []
        for fn, _, _ in PLANS[name]:
            text = (DOCS / name / (fn + ".md")).read_text()
            sizes.append((fn, len(text.split())))
            new_body.extend(front_matter_split(text)[1])
        a, b = content_lines(old_body), content_lines(new_body)
        wa, wb = sum(len(x.split()) for x in a), sum(len(x.split()) for x in b)
        print("%s.md: %d words old, %d words new, outside headings, link targets and front matter; %d pages" % (name, wa, wb, len(sizes)))
        for fn, n in sizes:
            ok = ok and n <= MAX_WORDS
            print("    %-28s %5d words (with front matter)%s" % (fn + ".md", n, "  OVER %d" % MAX_WORDS if n > MAX_WORDS else ""))
        only_old, only_new = Counter(a) - Counter(b), Counter(b) - Counter(a)
        print("  lines only in the old page: %d, only in the new pages: %d" % (sum(only_old.values()), sum(only_new.values())))
        for l in only_old:
            print("    - " + l[:300])
        for l in only_new:
            print("    + " + l[:300])
    for name in [n for n in (args.names or MOVED) if n in MOVED]:
        _, old_body = front_matter_split("\n".join(old_lines_of(name)))
        pages = [name] + MOVED[name][1]
        texts = [(DOCS / (p + ".md")).read_text() for p in pages]
        a = content_lines(old_body)
        b = content_lines([x for t in texts for x in front_matter_split(t)[1]])
        print("%s.md: %d words old, %d words new, outside headings, link targets and front matter; %d pages" % (
            name, sum(len(x.split()) for x in a), sum(len(x.split()) for x in b), len(pages)))
        for p, t in zip(pages, texts):
            n = len(t.split())
            ok = ok and n <= MAX_WORDS
            print("    %-36s %5d words (with front matter)" % (p + ".md", n))
        only_old, only_new = Counter(a) - Counter(b), Counter(b) - Counter(a)
        print("  lines only in the old page: %d, only in the new pages: %d" % (sum(only_old.values()), sum(only_new.values())))
        for l in only_old:
            print("    - " + l[:300])
        for l in only_new:
            print("    + " + l[:300])
    return 0 if ok else 1


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("command", choices=("split", "anchors", "links", "words"))
    ap.add_argument("names", nargs="*", metavar="NAME", help="split, words: these old pages only")
    ap.add_argument("--sizes", action="store_true", help="words: only check the size of each page")
    ap.add_argument("--check", action="store_true", help="anchors: write nothing, fail when the committed map differs")
    args = ap.parse_args()
    for name in args.names:
        if name not in PLANS and not (args.command == "words" and name in MOVED):
            ap.error("unknown page %r (one of %s)" % (name, ", ".join(PLANS)))
    return {"split": cmd_split, "anchors": cmd_anchors, "links": cmd_links, "words": cmd_words}[args.command](args) or 0


if __name__ == "__main__":
    sys.exit(main())
