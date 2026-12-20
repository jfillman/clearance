#!/usr/bin/env python3
"""Check the docs pages' front matter and the navigation titles (work package DOC-1).

Every Markdown page under docs/ opens with YAML front matter holding:

  summary    one sentence, at most 25 words
  brief      the five-minute version, at most 150 words
  audience   one or more of evaluate, operate, author, audit
  depth      1, 2 or 3
  component  the part of Clearance the page is about (COMPONENTS below)
  ids        optional: card ids shown as a small label under the title

The navigation titles in mkdocs.yml carry no card id (OS-6, N-11, C-23 and the like).

Python standard library only. The front matter is read with a small parser for exactly the shapes used here
(plain, quoted and folded `>` scalars, and flow lists); mkdocs itself reads the same text with PyYAML.

Usage: tools/docs/check_pages.py [--docs docs] [--mkdocs mkdocs.yml]    exit 0 clean, 1 findings, 2 usage.
"""
import argparse
import re
import sys
from pathlib import Path

SUMMARY_MAX_WORDS = 25
BRIEF_MAX_WORDS = 150
AUDIENCES = ("evaluate", "operate", "author", "audit")
DEPTHS = ("1", "2", "3")
# The fixed list of parts a page may be about (DOC-13).
COMPONENTS = ("overview", "core", "evidence", "gate", "terraform", "agent-path", "observe", "api-cli-web",
              "install", "trust", "sdk")
REQUIRED = ("summary", "brief", "audience", "depth", "component")
KNOWN = REQUIRED + ("ids",)
# A card id: one to three capital letters, then dash-separated capitals or digits ending in a number (OS-6, N-11, G-TF-3).
CARD_ID = re.compile(r"\b[A-Z]{1,4}(?:-[A-Z]{1,4})*-\d+\b")


# A nav entry's key: a double- or single-quoted string (which may hold colons), or plain text up to the first
# colon that ends the key (a colon followed by a space or the end of the line).
NAV_KEY = re.compile(r"""^\s*-\s+("(?:[^"\\]|\\.)*"|'(?:[^']|'')*'|[^"'\s].*?)\s*:(?:\s|$)""")


def words(text):
    return len(text.split())


def unquote(value):
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        inner = value[1:-1]
        if value[0] == '"':
            inner = re.sub(r"\\(.)", lambda m: {"n": "\n", "t": "\t"}.get(m.group(1), m.group(1)), inner)
        else:
            inner = inner.replace("''", "'")
        return inner
    return value


def parse_front_matter(text):
    """Return (dict, error). dict is None when the page has no front matter."""
    lines = text.split("\n")
    if not lines or lines[0].rstrip() != "---":
        return None, None
    end = None
    for i in range(1, len(lines)):
        if lines[i].rstrip() == "---":
            end = i
            break
    if end is None:
        return None, "front matter is not closed with ---"
    out = {}
    i = 1
    while i < end:
        line = lines[i]
        if not line.strip() or line.lstrip().startswith("#"):
            i += 1
            continue
        m = re.match(r"^([A-Za-z_][\w-]*):(?:\s+(.*))?$", line)
        if not m:
            return None, "front matter line %d is not `key: value`: %r" % (i + 1, line)
        key, value = m.group(1), (m.group(2) or "").strip()
        i += 1
        if value[:1] in (">", "|"):
            parts = []
            while i < end and (lines[i].startswith(" ") or not lines[i].strip()):
                parts.append(lines[i].strip())
                i += 1
            sep = " " if value[0] == ">" else "\n"
            out[key] = sep.join(p for p in parts if p).strip()
        elif value.startswith("["):
            if not value.endswith("]"):
                return None, "%s: a list must be on one line, like [a, b]" % key
            inner = value[1:-1].strip()
            out[key] = [unquote(x) for x in inner.split(",") if x.strip()] if inner else []
        else:
            out[key] = unquote(value)
    return out, None


def check_page(path, text):
    findings = []
    fm, err = parse_front_matter(text)
    if err:
        return ["%s: %s" % (path, err)]
    if fm is None:
        return ["%s: no front matter (needs %s)" % (path, ", ".join(REQUIRED))]
    for key in fm:
        if key not in KNOWN:
            findings.append("%s: unknown front matter field %r (known: %s)" % (path, key, ", ".join(KNOWN)))
    for key in REQUIRED:
        v = fm.get(key)
        if v is None or v == "" or v == []:
            findings.append("%s: missing %s" % (path, key))
    summary, brief = fm.get("summary"), fm.get("brief")
    for key, v in (("summary", summary), ("brief", brief)):
        if v is not None and not isinstance(v, str):
            findings.append("%s: %s must be a string, not a list" % (path, key))
    if isinstance(summary, str) and summary and words(summary) > SUMMARY_MAX_WORDS:
        findings.append("%s: summary is %d words, the limit is %d" % (path, words(summary), SUMMARY_MAX_WORDS))
    if isinstance(brief, str) and brief and words(brief) > BRIEF_MAX_WORDS:
        findings.append("%s: brief is %d words, the limit is %d" % (path, words(brief), BRIEF_MAX_WORDS))
    aud = fm.get("audience")
    if isinstance(aud, str):
        findings.append("%s: audience must be a list like [operate]" % path)
    elif aud:
        for a in aud:
            if a not in AUDIENCES:
                findings.append("%s: unknown audience %r (one of %s)" % (path, a, ", ".join(AUDIENCES)))
        if len(set(aud)) != len(aud):
            findings.append("%s: audience repeats a value" % path)
    depth = fm.get("depth")
    if depth and depth not in DEPTHS:
        findings.append("%s: depth %r is not one of %s" % (path, depth, ", ".join(DEPTHS)))
    comp = fm.get("component")
    if comp and comp not in COMPONENTS:
        findings.append("%s: unknown component %r (one of %s)" % (path, comp, ", ".join(COMPONENTS)))
    ids = fm.get("ids")
    if ids is not None:
        if not isinstance(ids, list) or not ids:
            findings.append("%s: ids must be a non-empty list like [OS-6]" % path)
        else:
            for i in ids:
                if not CARD_ID.fullmatch(i):
                    findings.append("%s: %r is not a card id" % (path, i))
    return findings


def nav_titles(mkdocs_text):
    """The navigation title of every entry under `nav:` (a `- Title: file.md` or `- Title:` line)."""
    titles = []
    in_nav = False
    for n, line in enumerate(mkdocs_text.split("\n"), 1):
        if re.match(r"^nav:\s*$", line):
            in_nav = True
            continue
        if in_nav and line and not line.startswith((" ", "\t", "#")):
            break
        if in_nav:
            m = NAV_KEY.match(line)
            if m:
                titles.append((n, unquote(m.group(1))))
    return titles


def check_nav(mkdocs_path, mkdocs_text):
    findings = []
    titles = nav_titles(mkdocs_text)
    if not titles:
        findings.append("%s: no navigation found" % mkdocs_path)
    for n, title in titles:
        m = CARD_ID.search(title)
        if m:
            findings.append("%s:%d: navigation title %r carries the card id %s (put it in the page's ids)"
                            % (mkdocs_path, n, title, m.group(0)))
    return findings


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--docs", default="docs")
    ap.add_argument("--mkdocs", default="mkdocs.yml")
    args = ap.parse_args(argv)
    docs = Path(args.docs)
    mk = Path(args.mkdocs)
    if not docs.is_dir() or not mk.is_file():
        print("check_pages: %s or %s not found (run from the repository root)" % (docs, mk), file=sys.stderr)
        return 2
    findings = []
    pages = sorted(docs.rglob("*.md"))
    for p in pages:
        findings += check_page(p.as_posix(), p.read_text(encoding="utf-8"))
    findings += check_nav(mk.as_posix(), mk.read_text(encoding="utf-8"))
    for f in findings:
        print(f)
    if findings:
        print("check_pages: %d finding(s) in %d page(s)" % (len(findings), len(pages)), file=sys.stderr)
        return 1
    print("check_pages: %d pages and the navigation are clean" % len(pages))
    return 0


if __name__ == "__main__":
    sys.exit(main())
