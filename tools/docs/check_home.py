#!/usr/bin/env python3
"""Check the home page as a map (work package DOC-4), and write its role doors.

docs/index.md has four role doors (Material grid cards), one per audience: evaluate, operate, author, audit. Each
door lists the depth-2 pages whose front matter `audience` names it, with the page's `summary`. The list sits between
two marker lines (Markdown comments, `[//]: # (...)`, which Python-Markdown drops from the output):

  [//]: # (doors:begin evaluate)
  ...generated...
  [//]: # (doors:end)

`check_home.py --write` regenerates every marked list from the front matter; the plain run fails when a list is stale.
The lists are committed Markdown, not built by a hook, so they read the same in TechDocs (which drops mkdocs hooks)
and in `mkdocs build`. Checked on every run:

  1. the home page has at most PROSE_MAX_WORDS words of prose (the diagram, the generated lists, link targets,
     comments and code are not prose);
  2. every depth-2 page is linked from the door of each of its audiences, so it is one click from the home page (a link
     inside a door's "More" block counts: it is one click to open More and one to follow the link, the same page on the
     same screen); a door shows at most DOOR_MAX links, the five-minute pages first, and the AI pages sit under More;
     the set of depth-2 pages is derived from the front matter, so it stays true as pages are added;
  3. every marked list is the one the front matter produces.

Python standard library only. Usage: tools/docs/check_home.py [--docs docs] [--write]    exit 0 clean, 1 findings.
"""
import argparse
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import check_pages  # noqa: E402

PROSE_MAX_WORDS = 150
DOOR_MAX = 5   # links a door shows before its "More"
AUDIENCES = check_pages.AUDIENCES
BEGIN = re.compile(r"^([ \t]*)\[//\]: # \(doors:begin (\w+)\)[ \t]*$", re.M)
REGION = re.compile(r"^([ \t]*)\[//\]: # \(doors:begin (\w+)\)[ \t]*\n(.*?)^[ \t]*\[//\]: # \(doors:end\)[ \t]*$", re.S | re.M)
LINK = re.compile(r"\[([^\]]*)\]\(([^)\s]+)\)")
HEADING = re.compile(r"^# (.+?)(?:\s*\{#[^}\n]*\})?\s*$", re.M)  # without the heading's own anchor


def depth2_pages(docs):
    """[(file name, title, summary, audience list)] for every depth-2 page, in file name order."""
    out = []
    for p in sorted(Path(docs).rglob("*.md")):
        text = p.read_text(encoding="utf-8")
        fm, _ = check_pages.parse_front_matter(text)
        if not fm or fm.get("depth") != "2":
            continue
        body = text.split("\n---\n", 1)[-1]
        h = HEADING.search(check_pages.without_code(body))
        name = p.relative_to(docs).as_posix()
        title = h.group(1) if h else p.stem
        if name.startswith("start/"):
            title += " in five minutes"  # as in the nav, so it never repeats a reference page's title
        out.append((name, title, fm.get("summary", ""), fm.get("audience") or []))
    return out


def door_order(pages, audience):
    """The pages of one door in display order: the five-minute pages (start/), then the other pages, then the AI pages
    (ai/), each group in file name order."""
    mine = [p for p in pages if audience in p[3]]
    rank = lambda p: 0 if p[0].startswith("start/") else 2 if p[0].startswith("ai/") else 1
    return sorted(mine, key=lambda p: (rank(p), p[0]))


def door_list(pages, audience, indent=""):
    """At most DOOR_MAX links, then the rest in a collapsed "More". The AI pages are always in More."""
    mine = door_order(pages, audience)
    if not mine:
        return indent + "- Nothing at this depth yet."
    shown = [p for p in mine if not p[0].startswith("ai/")][:DOOR_MAX]
    more = [p for p in mine if p not in shown]
    link = lambda p: "%s- [%s](%s): %s" % (indent, p[1], p[0], p[2])
    lines = [link(p) for p in shown]
    if more:
        lines += ["", '%s<details markdown><summary>More</summary>' % indent, ""]
        lines += [link(p) for p in more]
        lines += ["", "%s</details>" % indent]
    return "\n".join(lines)


def regions(text):
    return [(m, m.group(2)) for m in REGION.finditer(text)]


def render(text, pages):
    def sub(m):
        ind = m.group(1)
        # Blank lines around the list: Markdown ends the paragraph at the comment only with them.
        return "%s[//]: # (doors:begin %s)\n\n%s\n\n%s[//]: # (doors:end)" % (ind, m.group(2), door_list(pages, m.group(2), ind), ind)
    return REGION.sub(sub, text)


def prose(text):
    """The prose of the home page: its body without front matter, comments, diagram figures, door lists and code."""
    body = text.split("\n---\n", 1)[-1] if text.startswith("---") else text
    body = check_pages.without_code(body)
    body = REGION.sub("", body)
    body = re.sub(r"<!--.*?-->|^\[//\]: #.*$", "", body, flags=re.S | re.M)
    body = check_pages.FIGURE.sub("", body)
    body = re.sub(r"<[^>]+>", " ", body)
    body = LINK.sub(lambda m: m.group(1), body)
    body = re.sub(r"\{[^}]*\}", " ", body)           # attr_list
    body = re.sub(r"^\s*-{3,}\s*$", " ", body, flags=re.M)   # the card rule
    body = re.sub(r"[#*`>|]", " ", body)
    return [w for w in body.split() if re.search(r"\w", w)]


def check(docs, text=None, write=False):
    index = Path(docs) / "index.md"
    text = index.read_text(encoding="utf-8") if text is None else text
    pages = depth2_pages(docs)
    findings = []
    n = len(prose(text))
    if n > PROSE_MAX_WORDS:
        findings.append("%s: %d words of prose, the limit is %d" % (index, n, PROSE_MAX_WORDS))
    doors = {a for _, a in regions(text)}
    for a in AUDIENCES:
        if a not in doors:
            findings.append("%s: no door for %s ([//]: # (doors:begin %s))" % (index, a, a))
    for _, a in regions(text):
        if a not in AUDIENCES:
            findings.append("%s: door %r is not an audience (one of %s)" % (index, a, ", ".join(AUDIENCES)))
    for m, a in regions(text):
        if a not in AUDIENCES:
            continue
        linked = {Path(t).as_posix() for _, t in LINK.findall(m.group(3))}
        for name, _, _, aud in pages:
            if a in aud and name not in linked:
                findings.append("%s: the %s door does not link %s, a depth-2 page for that audience" % (index, a, name))
    fresh = render(text, pages)
    if fresh != text:
        if write:
            index.write_text(fresh, encoding="utf-8")
            return check(docs)
        else:
            findings.append("%s: the door lists are stale: run `python3 tools/docs/check_home.py --write`" % index)
    return findings, n, len(pages)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--docs", default="docs")
    ap.add_argument("--write", action="store_true", help="rewrite the door lists from the front matter")
    args = ap.parse_args(argv)
    if not (Path(args.docs) / "index.md").is_file():
        print("check_home: %s/index.md not found (run from the repository root)" % args.docs, file=sys.stderr)
        return 2
    findings, n, pages = check(args.docs, write=args.write)
    for f in findings:
        print(f)
    if findings:
        print("check_home: %d finding(s)" % len(findings), file=sys.stderr)
        return 1
    print("check_home: %d words of prose (limit %d); all %d depth-2 pages are one click from a door"
          % (n, PROSE_MAX_WORDS, pages))
    return 0


if __name__ == "__main__":
    sys.exit(main())
