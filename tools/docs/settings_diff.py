#!/usr/bin/env python3
"""The settings of charts/clearance that a pull request adds, removes or gives another default or level.

  settings_diff.py --base REV [--head REV] [--text-file FILE]

The two sides are the merge base of REV and the head, and the head (the working tree, or --head). A setting is a name as the
pages of settings have it (settings_ref.py, whose reading this uses), so the total is the pages' own. The report goes to
$GITHUB_STEP_SUMMARY, or to stdout without it; when no setting differs and each has a level, nothing is written.

It fails when a setting has no level, and when a new top-level name is not in the pull request's title or description. There
is no limit on the number. In a pull request's run the text is asked of GitHub ($GH_TOKEN) at the time of the step, so a
re-run of the job sees an edit; the event a re-run gets still has the old text. --text-file is for a run by hand.
"""
import argparse
import html
import json
import os
import re
import subprocess
import sys
import urllib.request
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
import settings_ref as s  # noqa: E402

VALUES, DATA = s.CHART / "values.yaml", s.DATA
LONGEST = 200  # characters of a default shown in the summary


def settings(values_text, data_text, whole=()):
    """{name: (default, (level, feature) or None)}. A file that is not there is None: without the values there is no setting,
    and without the descriptions each leaf of the values is its own setting. `whole`: names the other side has; a map of
    that name that no description here reaches is one setting here too, so that a map is not counted two ways."""
    if not (values_text or "").strip() or yaml.safe_load(values_text) is None:
        return {}
    values, marks, _ = s.read_values(values_text)
    data = yaml.safe_load(data_text) if data_text else None
    out, covered = {}, set()
    entries = [e for p in (data or {}).get("pages", []) for x in p["sections"] for e in x["settings"]]
    for entry in entries:
        for name in [n for p in s.as_list(entry["set"]) for n in s.expand(p)]:
            if "default" in entry:  # described in a comment of values.yaml, under a key whose default is null
                parent = name.rsplit(".", 1)[0]
                if parent in marks and s.value_at(values, parent) is None:
                    out[name] = (entry["default"], marks[parent])
            elif name in marks:
                out[name] = (s.value_at(values, name), marks[name])
                covered.update(leaf for leaf, _ in s.leaves(out[name][0], name))
    for name in whole:
        if name in marks and name not in out:
            value = s.value_at(values, name)
            under = [leaf for leaf, _ in s.leaves(value, name)]
            if isinstance(value, dict) and value and not covered.intersection(under):
                out[name] = (value, marks[name])
                covered.update(under)
    for leaf, value in s.leaves(values):
        if leaf and leaf not in covered:
            out[leaf] = (value, marks.get(leaf))
    return out


def compare(base, head):
    """-> (added, removed, changed, moved): names, in order. `changed` have another default, `moved` another level (a level
    is the number and the feature); a name can be in both. A level that is gone is a setting without a level, not a move,
    and a side without any level (before there were marks) has none to compare."""
    both = sorted(set(base) & set(head))
    return (sorted(set(head) - set(base)), sorted(set(base) - set(head)),
            [n for n in both if not s.same(base[n][0], head[n][0])],
            [n for n in both if base[n][1] and head[n][1] and base[n][1] != head[n][1]])


def top(name):
    return name.split(".", 1)[0]


def mentioned(name, text):
    """The text names it: as a word of its own or before a dot, not inside a longer name, and not in an HTML comment."""
    visible = re.sub(r"<!--.*?-->", " ", text, flags=re.S)
    return re.search(r"(?<![\w.-])%s(?![\w-])" % re.escape(name), visible) is not None


def code(text):
    """Text from the pull request as inert inline code: every character that Markdown or HTML could read is an entity, and a
    newline or another unprintable character is shown as its escape."""
    text = "".join(c if c.isprintable() else c.encode("unicode_escape").decode() for c in text)
    return "<code>%s</code>" % "".join(c if (c.isascii() and c.isalnum()) or c in " .-" else "&#%d;" % ord(c) for c in text)


def default(value):
    text = s.literal(value)
    return code(text if len(text) <= LONGEST else text[:LONGEST] + " (cut)")


def level(mark):
    if not mark:
        return "none"
    return str(mark[0]) if mark[1] == "base" else "%d, %s" % (mark[0], html.escape(mark[1]))


def report(base, head, text_of_the_request):
    """-> (the summary in Markdown, or "" when there is nothing to say; the failures, one line of plain text each).
    text_of_the_request() is asked only when there is a new top-level name."""
    added, removed, changed, moved = compare(base, head)
    unlevelled = sorted(n for n, (_, mark) in head.items() if not mark)
    if not (added or removed or changed or moved or unlevelled):
        return "", []
    failures = []
    if unlevelled:
        failures.append(("No level", unlevelled, 'put a line `# @docs level=N feature=F` directly above the key in '
                         "charts/clearance/values.yaml (CONTRIBUTING.md)."))
    new_tops = sorted({top(n) for n in added} - {top(n) for n in base})
    note = ""
    if new_tops:
        text, note = text_of_the_request()
        unnamed = [n for n in new_tops if not mentioned(n, text)]
        if unnamed:
            failures.append(("New top-level name that the pull request's text does not mention", unnamed,
                             "name it in the title or the description and say why it does not belong under another name, "
                             "then re-run the failed jobs: the step reads the text again."))
    out = ["## Settings of charts/clearance", "",
           "%d added, %d removed, %d with another default, %d with another level. **Settings now: %d** (before: %d)." % (
               len(added), len(removed), len(changed), len(moved), len(head), len(base)), ""]
    for title, names, side in (("Added", added, head), ("Removed", removed, base)):
        if names:
            out += ["### " + title, "", "| Setting | Default | Level |", "|---|---|---|"]
            out += ["| %s | %s | %s |" % (code(n), default(side[n][0]), level(side[n][1])) for n in names] + [""]
    if changed:
        out += ["### Another default", "", "| Setting | Before | Now | Level |", "|---|---|---|---|"]
        out += ["| %s | %s | %s | %s |" % (code(n), default(base[n][0]), default(head[n][0]), level(head[n][1])) for n in changed]
        out.append("")
    if moved:
        out += ["### Another level", "", "| Setting | Before | Now |", "|---|---|---|"]
        out += ["| %s | %s | %s |" % (code(n), level(base[n][1]), level(head[n][1])) for n in moved] + [""]
    lines = []
    for title, names, what in failures:
        out += ["### Failed: " + title, "", ", ".join(code(n) for n in names), "", "To fix: " + what, ""]
        plain = ", ".join(re.sub(r"[^A-Za-z0-9_.-]", "?", n) for n in names)  # no workflow command from a name
        lines.append("%s: %s. To fix: %s" % (title, plain, what))
    if note:
        out += [note, ""]
    return "\n".join(out), lines


def request_text(text_file=None, opener=urllib.request.urlopen):
    """-> (title and description of the pull request, a note for the summary)."""
    if text_file:
        return Path(text_file).read_text(), ""
    event = os.environ.get("GITHUB_EVENT_PATH")
    pull = (json.loads(Path(event).read_text()).get("pull_request") if event else None) or {}
    note = ""
    if pull:
        try:
            url = "%s/repos/%s/pulls/%d" % (os.environ.get("GITHUB_API_URL", "https://api.github.com"),
                                            os.environ["GITHUB_REPOSITORY"], pull["number"])
            headers = {"Accept": "application/vnd.github+json"}
            if os.environ.get("GH_TOKEN"):
                headers["Authorization"] = "Bearer " + os.environ["GH_TOKEN"]
            with opener(urllib.request.Request(url, headers=headers), timeout=30) as answer:
                pull = json.load(answer)
        except (OSError, ValueError, KeyError) as e:
            note = ("GitHub did not give the pull request's text (%s), so this is the text as it was when the run started: "
                    "a re-run does not see a later edit." % html.escape(type(e).__name__))
    return "%s\n%s" % (pull.get("title") or "", pull.get("body") or ""), note


def git(*args):
    p = subprocess.run(["git", *args], capture_output=True)
    if p.returncode:
        sys.exit("git %s failed: %s" % (" ".join(args), p.stderr.decode(errors="replace").strip()))
    return p.stdout.decode()


def at(rev, path):
    """The file at the commit, or None when the commit does not have it."""
    return git("show", "%s:%s" % (rev, path)) if git("ls-tree", "--name-only", rev, "--", str(path)) else None


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--base", required=True)
    parser.add_argument("--head")
    parser.add_argument("--text-file")
    args = parser.parse_args(argv)
    merge_base = git("merge-base", args.base, args.head or "HEAD").strip()
    head_of = (lambda p: at(args.head, p)) if args.head else (lambda p: p.read_text() if p.is_file() else None)
    head = settings(head_of(VALUES), head_of(DATA))
    summary, failures = report(settings(at(merge_base, VALUES), at(merge_base, DATA), whole=head), head,
                               lambda: request_text(args.text_file))
    if summary:
        target = os.environ.get("GITHUB_STEP_SUMMARY")
        if target:
            with open(target, "a", encoding="utf-8") as f:
                f.write(summary + "\n")
        else:
            print(summary)
    for line in failures:
        print(line, file=sys.stderr)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
