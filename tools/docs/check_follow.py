#!/usr/bin/env python3
"""Check the pages that a reader follows step by step (work package DOC-19).

docs/start/follow-along.md is one path in numbered steps, and each five-minute page (docs/start/*.md) opens with one step
of its own, before its explanation. A step is a `##` section of exactly four parts, in this order, and nothing else:

  **What you do.**          one or two sentences, and a command or a file to copy (a ```shell, ```yaml or ```json block)
  **What you should see.**  a sentence, and the output (a ```text block); a ```shell block before it is the command that prints it
  **If you do not.**        what to do then
  **Read more:**            one link, and it is the only link of the step

Checked on every run:

  1. each step has its four parts, in order, each with its content, and no other text;
  2. a step is at most STEP_MAX_LINES lines that are not blank, so that it fits on one screen;
  3. the steps of follow-along.md are numbered 1, 2, 3 ... with the anchors #step-1, #step-2 ...;
  4. the page a step links to says, before its first `##`, how to get back to that step;
  5. the home page links follow-along.md above its doors;
  6. no command has a comment: zsh, the shell of macOS, does not treat `#` as one at its prompt, so a pasted comment fails.

`steps()` is also what CI reads the commands and outputs with, to run them (tools/chart-install-test/follow_along.py), so
the check and the test cannot disagree about what a step is.

Python standard library only. Usage: tools/docs/check_follow.py [--docs docs]    exit 0 clean, 1 findings, 2 usage.
"""
import argparse
import posixpath
import re
import sys
from pathlib import Path

PAGE = "start/follow-along.md"
DO, SEE, IF_NOT, MORE = PARTS = ("What you do.", "What you should see.", "If you do not.", "Read more:")
STEP_MAX_LINES = 45
DO_LANGS = ("shell", "yaml", "json")
FENCE = re.compile(r"^(`{3,})(\w*)[ \t]*$")
HEADING = re.compile(r"^## (?:(\d+)\. )?(.+?)(?: \{#([\w-]+)\})?$")
LABEL = re.compile(r"^\*\*([^*]+[.:])\*\*[ \t]*(.*)$")
LINK = re.compile(r"\[[^\]]+\]\(([^)\s]+)\)")


def has_comment(code):
    """Whether a shell command has a comment: a # that starts a word, outside quotes."""
    quote, start, i = "", True, 0
    while i < len(code):
        c = code[i]
        if c == "\\" and quote != "'":
            i, start = i + 2, False
            continue
        if quote:
            quote = "" if c == quote else quote
        elif c in "'\"":
            quote, start = c, False
        elif c == "#" and start:
            return True
        else:
            start = c.isspace() or c in ";&|()"
        i += 1
    return False


class Step:
    """One step: its heading, its parts as {label: (prose, [(language, text)])}, and `order`, the labels as written."""

    def __init__(self, number, title, anchor):
        self.number, self.title, self.anchor = number, title, anchor
        self.order, self.parts, self.stray, self.links, self.lines = [], {}, [], [], 0

    @property
    def name(self):
        return "step %d (%s)" % (self.number, self.title) if self.number else "the first section (%s)" % self.title

    def blocks(self, label):
        return self.parts.get(label, ("", []))[1]


def split_code(lines):
    """The lines as [("line", text) or ("code", language, text)], so that nothing in a code block is read as Markdown."""
    out, fence, lang, code = [], None, "", []
    for line in lines:
        m = FENCE.match(line)
        if fence:
            if m and m.group(1) == fence and not m.group(2):
                out.append(("code", lang, "\n".join(code)))
                fence = None
            else:
                code.append(line)
        elif m:
            fence, lang, code = m.group(1), m.group(2), []
        else:
            out.append(("line", line))
    return out


def parse(heading, items):
    m = HEADING.match(heading)
    step = Step(int(m.group(1)) if m.group(1) else None, m.group(2), m.group(3))
    step.lines = 1
    prose, label = {}, None
    for item in items:
        if item[0] == "code":
            step.lines += 2 + sum(1 for line in item[2].split("\n") if line.strip())
            if label is None:
                step.stray.append("a code block")
            else:
                step.parts[label][1].append(item[1:])
            continue
        line = item[1]
        step.lines += 1 if line.strip() else 0
        step.links += LINK.findall(line)
        new = LABEL.match(line)
        if new:
            label, line = new.groups()
            step.order.append(label)
            step.parts[label] = ("", [])
            prose[label] = []
        if label is not None:
            prose[label].append(line)
        elif line.strip():
            step.stray.append(line)
    step.parts = {k: ("\n".join(prose[k]).strip(), blocks) for k, (_, blocks) in step.parts.items()}
    return step


def steps(text):
    """Every `##` section of a page, as a Step."""
    out = []
    for item in split_code(text.split("\n")):
        if item[0] == "line" and item[1].startswith("## "):
            out.append((item[1], []))
        elif out:
            out[-1][1].append(item)
    return [parse(h, items) for h, items in out]


def check_step(step):
    out = ["%s has no part **%s**" % (step.name, label) for label in PARTS if label not in step.parts]
    if not out and step.order != list(PARTS):
        out.append("%s has the parts %s; a step has %s, in this order and once each"
                   % (step.name, " ".join(step.order), " ".join(PARTS)))
    if step.stray:
        out.append("%s has text before its first part: %s" % (step.name, step.stray[0][:60]))
    for label in (DO, SEE, IF_NOT):
        if label in step.parts and not step.parts[label][0]:
            out.append("%s says nothing in **%s**" % (step.name, label))
    if DO in step.parts and not any(lang in DO_LANGS and code.strip() for lang, code in step.blocks(DO)):
        out.append("%s has no command and no file to copy in **%s**" % (step.name, DO))
    if SEE in step.parts:
        langs = [lang for lang, _ in step.blocks(SEE)]
        if not any(lang == "text" and code.strip() for lang, code in step.blocks(SEE)):
            out.append("%s shows no output in **%s** (a text block)" % (step.name, SEE))
        elif set(langs) - {"shell", "text"} or any(a == "shell" and b != "text" for a, b in zip(langs, langs[1:] + [""])):
            out.append("%s: in **%s** each shell block is followed by the text block it prints" % (step.name, SEE))
    for label in (DO, SEE):
        if any(lang == "shell" and has_comment(code) for lang, code in step.blocks(label)):
            out.append("%s has a comment (#) in a command in **%s**: zsh does not know it when pasted; write it in the sentence" % (step.name, label))
    if step.blocks(IF_NOT):
        out.append("%s has a code block in **%s**: write the command in the sentence" % (step.name, IF_NOT))
    if MORE in step.parts:
        prose, code = step.parts[MORE]
        if code or not re.fullmatch(LINK, prose):
            out.append("%s: **%s** is one link and nothing else" % (step.name, MORE))
        elif len(step.links) != 1:
            out.append("%s has %d links; the one under **%s** is the only one" % (step.name, len(step.links), MORE))
    if step.lines > STEP_MAX_LINES:
        out.append("%s is %d lines, the limit is %d: it does not fit on one screen" % (step.name, step.lines, STEP_MAX_LINES))
    return out


def check_way_back(docs, step):
    """The page the step links to leads back to the step, before its first section."""
    target = posixpath.normpath(posixpath.join(posixpath.dirname(PAGE), step.links[0].split("#")[0]))
    linked = docs / target
    if not linked.is_file():
        return ["%s links %s, which is not a page" % (step.name, step.links[0])]
    back = "%s#step-%d" % (posixpath.relpath(PAGE, posixpath.dirname(target) or "."), step.number or 0)
    top = ""
    for item in split_code(linked.read_text(encoding="utf-8").split("\n")):
        if item[0] == "line" and item[1].startswith("## "):
            break
        top += item[1] + "\n" if item[0] == "line" else ""
    if "](%s)" % back in top:
        return []
    return ["%s has no line at its top that leads back to %s: link %s before the first section" % (linked, step.name, back)]


def check(docs):
    docs = Path(docs)
    page = docs / PAGE
    if not page.is_file():
        return ["%s: not found" % page], 0
    found = steps(page.read_text(encoding="utf-8"))
    findings = [] if found else ["%s: no steps" % page]
    for i, step in enumerate(found, 1):
        if step.number != i or step.anchor != "step-%d" % i:
            findings.append("%s: %s: the heading must be: ## %d. <title> {#step-%d}" % (page, step.name, i, i))
        findings += ["%s: %s" % (page, f) for f in check_step(step)]
        if len(step.links) == 1:
            findings += ["%s: %s" % (page, f) for f in check_way_back(docs, step)]
    for p in sorted((docs / "start").glob("*.md")):
        if p == page:
            continue
        first = steps(p.read_text(encoding="utf-8"))[:1]
        findings += ["%s: %s" % (p, f) for s in first for f in check_step(s)] if first else ["%s: no section" % p]
    index = docs / "index.md"
    home = index.read_text(encoding="utf-8") if index.is_file() else ""
    if "](%s)" % PAGE not in home.split("clr-doors")[0]:
        findings.append("%s: no link to %s above the doors" % (index, PAGE))
    return findings, len(found)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--docs", default="docs")
    args = ap.parse_args(argv)
    if not Path(args.docs).is_dir():
        print("check_follow: %s not found (run from the repository root)" % args.docs, file=sys.stderr)
        return 2
    findings, n = check(args.docs)
    for f in findings:
        print(f)
    if findings:
        print("check_follow: %d finding(s)" % len(findings), file=sys.stderr)
        return 1
    print("check_follow: %d steps, each with its four parts and a way back; every five-minute page opens with a step" % n)
    return 0


if __name__ == "__main__":
    sys.exit(main())
