#!/usr/bin/env python3
"""Split docs/gate.md and docs/core.md into folders of pages, map their old anchors, and prove nothing was lost
(work package DOC-6, decision D-2).

  split_reference.py split    cut the two old pages (read from --old-ref) into docs/gate/*.md and docs/core/*.md.
                              A page that already exists keeps its front matter; only its body is rewritten.
  split_reference.py anchors  write docs/javascripts/reference-anchors.js: every anchor of the old pages mapped to
                              the new page and anchor, read from the old pages (--old-ref) and the new ones.
  split_reference.py links    rewrite links into the old anchors in the other docs pages to the new pages.
  split_reference.py words    compare the old pages with the new: words per page, and every line that differs.

Text is moved, not rewritten. The only changes the split makes: a title (H1) on each new page, headings promoted so a
page's top heading is an H2, and link targets (one folder deeper, or a section that moved to another page).
The plan below names each page by the line of the old file where each of its parts starts; a part runs to the next
part's line. The split asserts the heading at every start line and that the parts tile the old file, so a plan that
no longer matches the old file stops with a message.

Python standard library only.
Usage: tools/docs/split_reference.py {split,anchors,links,words} [--old-ref REF]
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
OLD_REF = "c1d9e75f"  # the commit the old pages are read from: the last one before the split
MAX_WORDS = 6000

# page: (file, title, [(line of the old file where a part starts, what the heading there starts with)])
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
    ("argo-agent", "The deployment gate: the Argo CD agent and the grant-expiry webhook", [
        (1379, "## The Argo CD agent"), (1604, "## The grant-expiry webhook")]),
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
PLANS = {"gate": GATE, "core": CORE}
# The few edits to the moved text that the split makes (the rest is moved as it was): (page, old text, new text).
# Both are checked against the code at VERSION: the status line (admission, the grant-expiry webhook, exceptions and
# outcome records are built) and the tier 1 line limit (internal/gate/classify.go: tier 1 holds while the lines are
# not more than MaxLinesTier1, 400).
EDITS = [
    ("gate", "design", "Status (v0.30.0): **phase 1a built** (the gate's core, v0.19.0; in Go since R-1c), fed by the CI system's\n`clearance-gate-` check (advisory until a deployment makes it required) and `clearance register` (v0.23.0), and answered to GitHub Actions\ndeployments by the App's protection rule (v0.22.0; [provenance-app.md](../provenance-app.md)). **Not built**: phase 2\nadmission (the pulled grant and the admission policy), `deploy.exception` and outcome records. **Phase 2's shapes are\nchosen** ([Phase 2 design pass](argo-design.md#phase-2-design-pass-g-argo-1-2026-11-03), Draft, spiked on a test cluster 2026-11-03):\nthe admission policy is a native ValidatingAdmissionPolicy, not the Kyverno policy the first draft below names. The\ndesign below is as reviewed; the Built sections at the end say what exists.\n", "Status (checked against the code at v0.75.0): **built**, from the deployment gate's core to hard enforcement at\nadmission. The core (`internal/gate`) tiers a change, holds or clears it and writes the `deploy.*` records. It is fed\nby the CI system's `clearance-gate-` check (advisory until a deployment makes it required) and by `clearance register`,\nand answered to GitHub Actions deployments by the App's protection rule\n([provenance-app.md](../provenance-app.md)). Admission is built: the Argo CD agent chart ships a native\nValidatingAdmissionPolicy (`clearance-protected-writes`, with `clearance-argocd-limits`) that admits a write to a\nprotected namespace only under an active grant, not the Kyverno policy the first draft below names; the grant-expiry\nwebhook (`internal/providers/argocd/grantexpiry`) is built and off by default. Exceptions are built: `deploy.exception`\nrecords from the Argo CD agent, and from the AWS collector for Terraform workspaces. Outcome records are built:\n`deploy.outcome` from the Argo CD agent, and `POST /v1/clearances/{id}/outcome` for a Terraform plan, after which the\ncore signs a `deploy.attestation`. Several live checks are still owed, and the Built sections say which. The\n[Phase 2 design pass](argo-design.md#phase-2-design-pass-g-argo-1-2026-11-03) is the design record; the sections\nheaded Built say what exists. The design below is as reviewed on 2026-10-31.\n"),
    # a link to a folder of the repository, which the docs site does not serve (it was a dead link before the split too)
    ("gate", "argo-design", "](../../providers/argocd/crd/)", "](https://github.com/jfillman/clearance/tree/main/providers/argocd/crd/)"),
    ("gate", "design", "provenance confirmed, under 400 changed lines", "provenance confirmed, at most 400 changed lines"),
]


def old_lines_of(name, ref):
    out = subprocess.run(["git", "show", "%s:docs/%s.md" % (ref, name)], check=True, capture_output=True, text=True)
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
    """[(0-based line, level, text, anchor)], a repeated heading getting _1, _2 as Python-Markdown does."""
    seen, out = set(), []
    for i, lv, text in heading_lines(lines):
        base = slugify(text)
        slug, n = base, 0
        while slug in seen:
            n += 1
            slug = "%s_%d" % (base, n)
        seen.add(slug)
        out.append((i, lv, text, slug))
    return out


def front_matter_split(text):
    lines = text.split("\n")
    if lines[0].rstrip() == "---":
        for i in range(1, len(lines)):
            if lines[i].rstrip() == "---":
                return lines[: i + 1], lines[i + 1:]
    return [], lines


def check_plan(name, old):
    """{start line: end line (exclusive)} of every part, after checking the plan against the old file."""
    heads = {i + 1 for i, _, _ in heading_lines(old)}
    starts = sorted(s for _, _, parts in PLANS[name] for s, _ in parts)
    if len(set(starts)) != len(starts):
        sys.exit("%s.md: a part starts twice" % name)
    for _, _, parts in PLANS[name]:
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
    for fn, _, parts in PLANS[name]:
        for s, _ in parts:
            for ln in range(s, bounds[s]):
                owner[ln] = fn
    return owner, bounds


def old_anchor_pages(name, old):
    """old anchor -> page file."""
    owner, _ = owner_of_lines(name, old)
    return {slug: owner[i + 1] for i, _, _, slug in anchors_of(old)}


def retarget(line, name, fn, maps):
    """Rewrite the relative link targets of one line of moved text (it moves one folder deeper)."""
    def fix(target):
        if re.match(r"^([a-z][a-z0-9+.-]*:|//|/)", target):
            return target
        path, _, frag = target.partition("#")
        if path == "":
            dest = maps[name].get(frag)
            return target if dest in (None, fn) else "%s.md#%s" % (dest, frag)
        if path in ("gate.md", "core.md"):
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
    old = {n: old_lines_of(n, args.old_ref) for n in PLANS}
    maps = {n: old_anchor_pages(n, old[n]) for n in PLANS}
    for name in PLANS:
        (DOCS / name).mkdir(exist_ok=True)
        owner, bounds = owner_of_lines(name, old[name])
        for fn, title, parts in PLANS[name]:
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
        found = [s for t, s in new[fn] if t == text]
        if not found:  # the old page title: it becomes the first page's title
            found = [slugify(PLANS[name][0][1])]
        k = used[(fn, text)]
        used[(fn, text)] += 1
        table[slug] = (fn, found[min(k, len(found) - 1)])
    return table


JS_HEAD = """/* Generated by tools/docs/split_reference.py anchors; do not edit.
   gate.md and core.md were split into folders of pages (DOC-6, decision D-2). A link into one of the old anchors,
   /gate/#the-signed-grant-feed-c-10-built for one, opens the stub page; this maps the anchor to its new page and
   anchor and moves the reader there. With JavaScript off the stub lists the new pages. */
(function () {
  "use strict";
  var MAP = """
JS_TAIL = """;
  var m = /\\/(gate|core)(\\/(index\\.html)?)?$/.exec(location.pathname);
  if (!m || !location.hash) return;
  var dest = (MAP[m[1]] || {})[decodeURIComponent(location.hash.slice(1))];
  if (!dest) return;
  location.replace(location.pathname.slice(0, m.index + 1) + dest);
})();
"""


def cmd_anchors(args):
    out = {}
    for name in PLANS:
        table = new_anchor_table(name, old_lines_of(name, args.old_ref))
        out[name] = {a: "%s/%s/#%s" % (name, fn, slug) for a, (fn, slug) in table.items()}
    Path("docs/javascripts").mkdir(exist_ok=True)
    Path("docs/javascripts/reference-anchors.js").write_text(JS_HEAD + json.dumps(out, indent=1, sort_keys=True) + JS_TAIL)
    print("wrote docs/javascripts/reference-anchors.js: " + ", ".join("%s %d anchors" % (k, len(v)) for k, v in out.items()))


def cmd_links(args):
    old = {n: old_lines_of(n, args.old_ref) for n in PLANS}
    maps = {n: old_anchor_pages(n, old[n]) for n in PLANS}
    pat = re.compile(r"(\]\((?:\.\./|docs/)*)(gate|core)\.md#([^)\s]+)")
    changed = 0
    for path in sorted(DOCS.rglob("*.md")) + [Path("README.md"), Path("register/README.md")]:
        rel = path.relative_to(DOCS) if path.is_relative_to(DOCS) else path
        if rel.parts[0] in ("gate", "core") or str(rel) in ("gate.md", "core.md"):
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
    for name in PLANS:
        _, old_body = front_matter_split("\n".join(old_lines_of(name, args.old_ref)))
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
    return 0 if ok else 1


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("command", choices=("split", "anchors", "links", "words"))
    ap.add_argument("--old-ref", default=OLD_REF)
    ap.add_argument("--sizes", action="store_true", help="words: only check the size of each page")
    args = ap.parse_args()
    return {"split": cmd_split, "anchors": cmd_anchors, "links": cmd_links, "words": cmd_words}[args.command](args) or 0


if __name__ == "__main__":
    sys.exit(main())
