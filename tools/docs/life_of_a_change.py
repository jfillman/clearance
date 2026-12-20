#!/usr/bin/env python3
"""The interactive life of a change (work package DOC-6): the step list under diagram (2) on the home page and the
deployment gate's landing page.

Each step has a name (the box's name in docs/visuals/life-of-a-change.svg), a summary, a brief and a link to the
depth-3 page that holds the reference. The block is written between two markers in each page, so the two pages cannot
drift; with JavaScript off it reads as a numbered list, and docs/javascripts/life-of-a-change.js turns it into
buttons and a panel.

  life_of_a_change.py write    put the block between the markers in docs/index.md and docs/gate.md
  life_of_a_change.py check    fail when a page's block is not the generated one, or a link's page or anchor is missing

Python standard library only. Run it from the repository root.
"""
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from split_reference import anchors_of, front_matter_split  # noqa: E402

DOCS = Path("docs")
PAGES = ("index.md", "gate.md")
BEGIN, END = "<!-- life-of-a-change:begin (tools/docs/life_of_a_change.py) -->", "<!-- life-of-a-change:end -->"

# (name, summary, brief, link text, link target relative to docs/). Checked against internal/gate/service.go,
# internal/gate/classify.go and docs/gate/*.md; see the DOC-6 pull request.
STEPS = [
    ("Describe", "CI or the Argo CD plugin registers the change.",
     "A CI check or the Argo CD plugin sends the change to the core: the rendered manifest tree and its objects, with "
     "the repo, pull request, head commit, app and environment. The core gives it a change id and writes "
     "deploy.request.", "The change id and what a change is", "gate/subjects.md#the-change-id"),
    ("Tier 0 to 3", "The core gives the change a tier from what the rendered diff touches.",
     "The tier is the highest of anything the change touches. Docs, tests and comments are tier 0; an image bump from "
     "a trusted registry with CI green, provenance confirmed and at most 400 changed lines is tier 1; runtime shape "
     "is tier 2; secrets, RBAC and the clearance.yaml itself are tier 3. Policy can also deny a change outright.",
     "Tiers at the deployment boundary", "gate/design.md#tiers-at-the-deployment-boundary"),
    ("Cleared by policy", "Tier 0 or 1 is cleared at once when every check holds.",
     "No person is asked. Tier 0 needs the render check to be ok; tier 1 needs CI green, provenance confirmed and "
     "the line limit. If a check fails the change becomes tier 2. The core writes deploy.clear.",
     "Who clears, and how", "gate/design.md#who-clears-and-how"),
    ("Hold", "Tier 2 or 3, or a failed check, waits for people.",
     "A holding change waits for the people its tier names. It expires after seven days by default, and a new head "
     "supersedes it. When a provider cannot reach the core, the outage policy says what it does with the change.",
     "The state machine", "gate/exceptions.md#the-state-machine"),
    ("Cleared by people", "One owner for tier 2; for tier 3 two people, one from outside the owner group.",
     "The people are never the proposer or anyone else behind the change, such as the authors and mergers of the "
     "source pull requests. Approvers are distinct people, never automation. Each clearance is a deploy.clear record.",
     "Tier 3 approvers are people", "gate/people.md#tier-3-approvers-are-people-c-14-built"),
    ("Refused", "A person denies it, its time passes, or a new head supersedes it.",
     "Policy also denies some changes outright. Each refusal is a record, deploy.deny or deploy.expire, and a refused "
     "change is not applied.", "The state machine", "gate/exceptions.md#the-state-machine"),
    ("Apply", "Argo CD syncs the objects the plugin stamped with the grant.",
     "The plugin stamps each rendered object with the tree and the grant; the agent makes the grant active; the "
     "admission policy admits a write to a protected namespace only under an active grant; and the PreSync wait "
     "holds a tree nobody cleared.", "The Argo CD plugin and the PreSync wait",
     "gate/plugin.md#the-argo-cd-plugin-and-the-presync-wait-g-argo-4-and-g-argo-5-built"),
    ("Report", "The outcome of the sync is reported to the core.",
     "The Argo CD agent posts deploy.outcome for the sync, and the core signs a deploy.attestation bound to what was "
     "cleared. A Terraform plan reports its outcome through POST /v1/clearances/{id}/outcome.",
     "The Argo CD agent", "gate/argo-agent.md#the-argo-cd-agent-g-argo-3-built"),
    ("The evidence chain", "Every step is one record in the hash-chained evidence chain.",
     "Describe, clear, deny, expire, outcome and attestation each append a record to the chain, and a verifier can "
     "check the chain offline from an evidence packet.", "The evidence record", "evidence.md"),
]


def esc(text):
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("{", "&#123;").replace("}", "&#125;")


def block():
    out = [BEGIN, '<div class="clr-life" markdown="1">', ""]
    for n, (name, summary, brief, text, target) in enumerate(STEPS, 1):
        out.append('%d. <strong class="clr-step-name">%s</strong>: <span class="clr-step-summary">%s</span> '
                   '<span class="clr-step-brief">%s</span> <span class="clr-step-link">[%s](%s)</span>' % (
                       n, esc(name), esc(summary), esc(brief), text, target))
    out += ["", "</div>", END]
    return "\n".join(out)


def replace_block(text):
    a, b = text.find(BEGIN), text.find(END)
    if a < 0 or b < 0:
        return None
    return text[:a] + block() + text[b + len(END):]


def cmd_write():
    for name in PAGES:
        path = DOCS / name
        new = replace_block(path.read_text())
        if new is None:
            sys.exit("%s has no life-of-a-change markers" % path)
        path.write_text(new)
        print("wrote the steps into", path)


def cmd_check():
    bad = []
    for name in PAGES:
        text = (DOCS / name).read_text()
        if replace_block(text) != text:
            bad.append("%s: the steps block is not the generated one (run tools/docs/life_of_a_change.py write)" % name)
    for step in STEPS:
        page, _, frag = step[4].partition("#")
        path = DOCS / page
        if not path.is_file():
            bad.append("%s: no such page" % step[4])
        elif frag:
            slugs = {slug for _, _, _, slug in anchors_of(front_matter_split(path.read_text())[1])}
            if frag not in slugs:
                bad.append("%s: no such anchor" % step[4])
    for b in bad:
        print(b)
    return 1 if bad else 0


if __name__ == "__main__":
    if sys.argv[1:] == ["write"]:
        cmd_write()
    elif sys.argv[1:] == ["check"]:
        sys.exit(cmd_check())
    else:
        sys.exit(__doc__)
