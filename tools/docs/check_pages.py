#!/usr/bin/env python3
"""Check the docs pages' front matter and the navigation titles (work package DOC-1).

Every Markdown page under docs/ opens with YAML front matter holding:

  summary    one sentence, at most 25 words
  brief      the five-minute version, at most 150 words
  audience   one or more of evaluate, operate, author, audit
  depth      1, 2 or 3
  component  the part of Clearance the page is about: a part `id` in docs/visuals/components.yaml
  ids        optional: card ids shown as a small label under the title

The navigation titles in mkdocs.yml carry no card id (OS-6, N-11, C-23 and the like).

Size (DOC-14): no page is over 6,000 words, counted as `split_reference.py words --sizes` counts them (the whole file,
front matter included), and a page over 5,500 gets a warning. There are no exceptions.

Versions: an install or upgrade command takes the Clearance version from the build ({{ clearance_version }},
{{ clearance_tag }}, tools/docs/hooks.py), and so does an Argo CD Application's targetRevision for a Clearance chart (an
example under docs/examples/, which the build does not fill, says CLEARANCE_VERSION). One that names a fixed version is
a finding, because it goes stale with the next release. The upgrade notes (VERSION_NOTES) are about named releases, so
they may name one.

New items: a page never says "new in this release" (nor added in, from, since or before it), because the words are wrong
one release later. It names the release: the number after VERSION, a minor or a major, for something not released yet. A
"new in X.Y.Z" later than both is a finding. The upgrade notes (docs/upgrade/) keep the text they were released with.

Diagrams (DOC-2, docs/visuals/STYLE.md): every `<figure class="clr-diagram">` holds an image of an SVG under
docs/visuals/ with alt text, a <figcaption> and a text description (`<details class="clr-diagram-text">`), and every
`depth: 2` page has one before its first `##` heading. The depth-2 pages written before the rule are listed in
LEADING_DIAGRAM_PENDING until DOC-3 and DOC-5 give them their diagram; the list may only shrink (a listed page that
has its diagram is a finding, so the entry is removed in the same change).

The parts (DOC-13): docs/visuals/components.yaml is the one list of the parts of Clearance. A page's `component` must
be one of them; every part must be named by at least one page; each part's `page` (where the "you are here" map links
it) must exist and be about that part; and every code directory of the repository must be in a part's `paths` or in
`excluded`, so a new package is placed on the map when it is added. A docs tree without its own components.yaml (a
test's tree) is checked against this repository's list, and the whole-tree checks are skipped.

Python standard library only. The front matter is read with a small parser for exactly the shapes used here
(plain, quoted and folded `>` scalars, and flow lists); mkdocs itself reads the same text with PyYAML.

Usage: tools/docs/check_pages.py [--docs docs] [--mkdocs mkdocs.yml] [--components FILE] [--root DIR]    exit 0 clean, 1 findings, 2 usage.
"""
import argparse
import fnmatch
import os
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

SUMMARY_MAX_WORDS = 25
PAGE_MAX_WORDS = 6000
PAGE_WARN_WORDS = 5500
BRIEF_MAX_WORDS = 150
# A fixed Clearance version in a command: the chart with --version (in either order), or `clearance upgrade check --to`.
# The number may be in quotes (--version "0.75.0", --to='v0.75.0').
_QUOTE = "[\"']?"
_VERSION = _QUOTE + r"v?\d+\.\d+\.\d+"
# A match stays inside one command: it stops at ; & and |.
_SAME = r"[^\n;&|]"
FIXED_VERSION = re.compile(r"charts/clearance[\w-]*\b%(c)s*?--version[ =]+%(v)s|--version[ =]+%(v)s\b%(c)s*?charts/clearance"
                           r"|\bclearance upgrade check\b%(c)s*?--to[ =]+%(v)s"
                           r"|\bargocd app (?:create|set)\b(?=%(c)s*--helm-chart[ =]+%(q)sclearance)%(c)s*?--revision[ =]+%(v)s"
                           % {"v": _VERSION, "q": _QUOTE, "c": _SAME})
# The same in an Argo CD Application: a source of a Clearance chart (`chart: clearance...`, or a repoURL that ends in
# charts/clearance...) whose targetRevision is a fixed version, in a page's YAML or in a file under docs/examples/.
TARGET_REVISION = re.compile(r"\btargetRevision:\s*" + _VERSION)
CHART_SOURCE = re.compile(r"\bchart:\s*" + _QUOTE + r"clearance[\w-]*|\brepoURL:\s*" + _QUOTE + r"[^\s\"',}]*charts/clearance\b")
PLACEHOLDER = re.compile(r"\{\{.*?\}\}")
YAML_KEY = re.compile(r"^(\s*(?:- +)*)[\w./-]+:(?:\s|$)")
# What an example under docs/examples/ writes where a page writes {{ clearance_version }}: the build fills pages only.
EXAMPLE_VERSION = "CLEARANCE_VERSION"
VERSION_NOTES = ("upgrade/notes-by-release.md", "upgrade/notes-0-80-to-0-81.md", "upgrade/notes-0-79.md", "upgrade/notes-0-78.md", "upgrade/notes-0-76-to-0-77.md", "upgrade/notes-0-69-to-0-75.md")
# Words that stop being true with the next release, also across a line break, and a release named as the first with an item.
THIS_RELEASE = re.compile(r"\b(?:(?:new|added)\s+(?:in|with)|from|since|before)\s+this\s+release\b", re.I)
NEW_IN = re.compile(r"\bnew\s+in\s+v?(\d+)\.(\d+)\.(\d+)\b", re.I)
UPGRADE_NOTES = "upgrade/"  # under the docs directory: each note is about the release it was written for
REPO_VERSION = Path(__file__).resolve().parents[2] / "VERSION"
AUDIENCES = ("evaluate", "operate", "author", "audit")
DEPTHS = ("1", "2", "3")
COMPONENTS_FILE = Path("visuals") / "components.yaml"  # under the docs directory
REPO_COMPONENTS = Path(__file__).resolve().parents[2] / "docs" / COMPONENTS_FILE
REQUIRED = ("summary", "brief", "audience", "depth", "component")
KNOWN = REQUIRED + ("ids", "map")  # map: the page is an interactive map (tools/docs/maps.py)
# Depth-2 pages that predate the leading-diagram rule (DOC-2). Empty since DOC-5 gave each its diagram; do not add to it.
LEADING_DIAGRAM_PENDING = {}
FIGURE = re.compile(r"<figure\b[^>]*\bclass=\"[^\"]*\bclr-diagram\b[^\"]*\"[^>]*>(.*?)</figure>", re.S)
MD_IMAGE = re.compile(r"!\[([^\]]*)\]\(([^)\s]+)\)")
HTML_IMAGE = re.compile(r"<img\b[^>]*>", re.S)
FENCE = re.compile(r"^(```|~~~).*?^\1[ \t]*$", re.S | re.M)
# A card id: one to three capital letters, then dash-separated capitals or digits ending in a number (OS-6, N-11, G-TF-3).
CARD_ID = re.compile(r"\b[A-Z]{1,4}(?:-[A-Z]{1,4})*-\d+\b")

# Our own work-package numbers in a page's text, such as SDK-3, G-ARGO-10c and C-10: they say nothing to a reader. The families are
# named, so that P-256, UTF-8, SHA-256 or a CVE is none of them; `N-1` is arithmetic.
CARD_IN_TEXT = re.compile(r"(?<![\w/#.-])(?!N-1\b)(?:(?:SDK|CF|FS|GW|DOC|SEP|OS|WEB|OC|AN|AR|DX|EC|FL|UI|INF|ONE|G-ARGO|G-TF|[ACDINOPRW])-"
                          r"(?!256\b)\d{1,3}[a-z]?|AP-[A-Z]\d{1,2})(?![\w-]|\.\d)")
NO_CARDS_IN = ("adr/",)  # under the docs directory: records keep the numbers of their time
# Not seen by a reader: a heading's own anchor, which may hold an old number so that old links work, and a link's target.
UNSEEN = re.compile(r"\{#[^}\n]*\}|(?<=\])\([^)\s]*\)|<!--.*?-->", re.S)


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
        elif key in TEXT_FIELDS and _YAML_NONSTRING.match(value):
            out[key] = _yaml_scalar(value)  # unquoted 42, true or null is not text in YAML; "42" (quoted) is
        else:
            out[key] = unquote(value)
    return out, None


# The fields that must be text, and the plain scalars YAML reads as something else (a number, a boolean, null).
TEXT_FIELDS = ("summary", "brief")
_YAML_NONSTRING = re.compile(
    r"^(?:[-+]?(?:\d[\d_]*(?:\.\d*)?|\.\d+)(?:[eE][-+]?\d+)?|0x[0-9a-fA-F]+|0o[0-7]+|[-+]?\.(?:inf|Inf|INF)|\.(?:nan|NaN|NAN)"
    r"|true|True|TRUE|false|False|FALSE|yes|Yes|YES|no|No|NO|on|On|ON|off|Off|OFF|null|Null|NULL|~)$")


def _yaml_scalar(value):
    low = value.lower()
    if low in ("true", "yes", "on"):
        return True
    if low in ("false", "no", "off"):
        return False
    if low in ("null", "~"):
        return None
    try:
        return float(value.replace("_", "")) if any(c in value for c in ".eE") and not value.startswith("0x") else int(value.replace("_", ""), 0)
    except ValueError:
        return float("nan")


def parse_components(text):
    """The parts and the excluded directories of a components.yaml, read with a small parser for exactly its shapes
    (a `parts:` list of maps of scalars and flow lists, which may wrap over lines, and an `excluded:` list of
    scalars). Returns ({"parts": [dict, ...], "excluded": [str, ...]}, error)."""
    lines = [ln for ln in text.split("\n") if ln.strip() and not ln.lstrip().startswith("#")]
    out = {"parts": [], "excluded": []}
    section, i = None, 0
    while i < len(lines):
        line = lines[i]
        i += 1
        top = re.match(r"^([A-Za-z_]\w*):\s*(.*)$", line)
        if top:
            section = top.group(1) if top.group(1) in out else None
            continue
        if section == "excluded":
            m = re.match(r"^\s+-\s+(\S+)\s*$", line)
            if not m:
                return None, "excluded: %r is not `- dir`" % line.strip()
            out["excluded"].append(m.group(1))
            continue
        if section != "parts":
            continue
        m = re.match(r"^\s+(-\s+)?([A-Za-z_][\w-]*):\s*(.*)$", line)
        if not m:
            return None, "parts: %r is not `key: value`" % line.strip()
        if m.group(1):
            out["parts"].append({})
        elif not out["parts"]:
            return None, "parts: %r comes before the first `- id:`" % line.strip()
        key, value = m.group(2), m.group(3).strip()
        if value.startswith("["):
            while value.count("[") > value.count("]") and i < len(lines):
                value += " " + lines[i].strip()
                i += 1
            if not value.endswith("]"):
                return None, "parts: %s: the list is not closed" % key
            inner = value[1:-1].strip()
            out["parts"][-1][key] = [unquote(x) for x in inner.split(",") if x.strip()] if inner else []
        else:
            out["parts"][-1][key] = unquote(value)
    for n, p in enumerate(out["parts"], 1):
        if not p.get("id"):
            return None, "parts: entry %d has no id" % n
    return out, None


def load_components(path):
    """(components, error) for the components.yaml at `path`."""
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError as e:
        return None, str(e)
    comps, err = parse_components(text)
    if err:
        return None, "%s: %s" % (path, err)
    return comps, None


def component_ids(comps):
    return tuple(p["id"] for p in comps["parts"])


def _default_components():
    comps, err = load_components(REPO_COMPONENTS)
    return component_ids(comps) if comps else ()


# The parts a page may be about (DOC-13), from this repository's docs/visuals/components.yaml.
COMPONENTS = _default_components()


def code_dirs(root):
    """Every directory holding a file of the repository (git ls-files; a walk that skips hidden and build
    directories when `root` is not a git checkout), as posix paths from `root`."""
    root = Path(root)
    try:
        files = subprocess.run(["git", "-C", str(root), "ls-files", "-z"], check=True, capture_output=True,
                               text=True).stdout.split("\0")
    except (OSError, subprocess.CalledProcessError):
        files = []
        for d, sub, names in os.walk(root):
            sub[:] = [x for x in sub if not x.startswith(".") and x not in ("node_modules", "site", "__pycache__")]
            files += [Path(d, n).relative_to(root).as_posix() for n in names]
    dirs = set()
    for f in files:
        parts = f.split("/")[:-1]
        for k in range(1, len(parts) + 1):
            dirs.add("/".join(parts[:k]))
    return dirs


def check_placement(comps, dirs, where, root=None):
    """A code directory in no part's paths and not in excluded is a finding. A directory is placed when it, or a
    directory above it, matches a part's path (a trailing * matches any suffix) or an excluded entry; a directory
    that only holds placed directories (internal/, charts/, cmd/ ...) is looked into, not placed itself."""
    patterns = [p for part in comps["parts"] for p in part.get("paths") or []] + list(comps["excluded"])

    def placed(d):
        return any(fnmatch.fnmatchcase(d, pat) for pat in patterns)

    def container(d):
        return any(pat.startswith(d + "/") for pat in patterns)

    findings = []
    for d in sorted(dirs):
        parts = d.split("/")
        if any(placed("/".join(parts[:k])) for k in range(1, len(parts) + 1)):
            continue
        parent = "/".join(parts[:-1])
        if (not parent or container(parent)) and not container(d):
            findings.append("%s: the code directory %s is in no part's paths and not in excluded: place it in a "
                            "part (or, for the architect, under excluded)" % (where, d))
    for pat in patterns:
        # A listed directory that git ls-files did not show (a copy with no .git skips hidden directories such as
        # .github) still counts when it exists on disk.
        if pat.endswith("*") or pat in dirs or (root is not None and (Path(root) / pat).is_dir()):
            continue
        findings.append("%s: %s is listed but is not a directory of the repository" % (where, pat))
    return findings


def check_overview(comps, svg_path):
    """overview.svg keeps the map's contract: one `<g id="part-<id>" class="clr-part" data-part="<id>">` with a
    <title> child for every part (docs/visuals/STYLE.md, "The map on every page"), wherever the title sits among the
    group's children, as tools/docs/hooks_map.py reads it."""
    try:
        root = ET.parse(svg_path).getroot()
    except (OSError, ET.ParseError) as e:
        return ["%s: %s" % (svg_path, e)]

    def local(tag):
        return tag.rsplit("}", 1)[-1] if isinstance(tag, str) else ""

    found = {}
    for g in root.iter():
        gid = g.get("id") or ""
        if local(g.tag) == "g" and gid.startswith("part-"):
            found[gid[len("part-"):]] = g
    findings = []
    for pid in component_ids(comps):
        if pid not in found:
            findings.append('%s: no <g id="part-%s"> for the part %r (the map\'s contract)' % (svg_path, pid, pid))
            continue
        g = found[pid]
        if "clr-part" not in (g.get("class") or "").split() or g.get("data-part") != pid:
            findings.append('%s: part-%s needs class="clr-part" and data-part="%s"' % (svg_path, pid, pid))
        if not any(local(c.tag) == "title" for c in g):
            findings.append("%s: part-%s has no <title>" % (svg_path, pid))
    for pid in sorted(set(found) - set(component_ids(comps))):
        findings.append("%s: part-%s is not a part in components.yaml" % (svg_path, pid))
    return findings


def check_parts(comps, where, page_components, docs):
    """Each part is named by a page, and its map link (`page`) is a page about that part."""
    findings = []
    ids = component_ids(comps)
    if len(set(ids)) != len(ids):
        findings.append("%s: a part id is listed twice" % where)
    for part in comps["parts"]:
        pid = part["id"]
        if pid not in page_components.values():
            findings.append("%s: no page names the part %r (a page with `component: %s`)" % (where, pid, pid))
        target = part.get("page")
        if not target:
            findings.append("%s: part %r has no page for the map to link" % (where, pid))
        elif target not in page_components:
            findings.append("%s: part %r links %s, which is not a page under %s" % (where, pid, target, docs))
        elif page_components[target] != pid:
            findings.append("%s: part %r links %s, which is about %r" % (where, pid, target, page_components[target]))
    return findings


def without_code(text):
    """The page with fenced code blocks blanked (kept as empty lines, so line numbers hold)."""
    return FENCE.sub(lambda m: "\n" * m.group(0).count("\n"), text)


def figures(path, body, docs=None):
    """(findings, offsets): each clr-diagram figure checked; offsets are where the good ones start."""
    findings, good = [], []
    for m in FIGURE.finditer(body):
        inner, line = m.group(1), body.count("\n", 0, m.start()) + 1
        where = "%s:%d: diagram figure" % (path, line)
        images = [(a, s) for a, s in MD_IMAGE.findall(inner)]
        for tag in HTML_IMAGE.findall(inner):
            src = re.search(r'\bsrc="([^"]*)"', tag)
            alt = re.search(r'\balt="([^"]*)"', tag)
            images.append((alt.group(1) if alt else "", src.group(1) if src else ""))
        bad = len(findings)
        if len(images) != 1:
            findings.append("%s holds %d images (one SVG from docs/visuals/)" % (where, len(images)))
        else:
            alt, src = images[0]
            target = Path(os.path.normpath(Path(path).parent / src))
            if "://" in src or target.suffix != ".svg" or target.parent.name != "visuals" or (
                    docs is not None and target.parent != Path(os.path.normpath(Path(docs) / "visuals"))):
                findings.append("%s: %r is not an SVG under docs/visuals/" % (where, src))
            elif docs is not None and not target.is_file():
                findings.append("%s: %s does not exist" % (where, src))
            if not alt.strip():
                findings.append("%s: the image has no alt text" % where)
        cap = re.search(r"<figcaption>(.*?)</figcaption>", inner, re.S)
        if not cap or not cap.group(1).strip():
            findings.append("%s has no <figcaption>" % where)
        desc = re.search(r"<details\b[^>]*\bclass=\"[^\"]*\bclr-diagram-text\b[^\"]*\"[^>]*>(.*?)</details>", inner, re.S)
        if not desc or words(re.sub(r"<summary>.*?</summary>|<[^>]+>", " ", desc.group(1))) < 10:
            findings.append('%s has no text description (<details class="clr-diagram-text">, ten words or more)'
                            % where)
        if len(findings) == bad:
            good.append(m.start())
    return findings, good


def check_figures(path, text, fm, docs=None):
    findings = []
    body = without_code(text)
    figs, good = figures(path, body, docs)
    findings += figs
    name = Path(path).relative_to(docs).as_posix() if docs is not None else Path(path).name
    if fm and name in LEADING_DIAGRAM_PENDING and fm.get("depth") != "2":
        findings.append("%s: is no longer depth 2: remove it from LEADING_DIAGRAM_PENDING in tools/docs/check_pages.py"
                        % path)
    if fm and fm.get("depth") == "2":
        h2 = re.search(r"^##[ \t]", body, re.M)
        leads = any(h2 is None or g < h2.start() for g in good)
        if name in LEADING_DIAGRAM_PENDING:
            if leads:
                findings.append("%s: has its leading diagram now: remove it from LEADING_DIAGRAM_PENDING in "
                                "tools/docs/check_pages.py" % path)
        elif not leads:
            findings.append("%s: a depth: 2 page needs a diagram (<figure class=\"clr-diagram\">) before its first "
                            "## heading (docs/visuals/STYLE.md)" % path)
    return findings


def check_page(path, text, docs=None, components=None):
    components = COMPONENTS if components is None else components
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
        if key in fm and not isinstance(v, str):
            kind = "a list" if isinstance(v, list) else "empty" if v is None else type(v).__name__
            findings.append("%s: %s must be a string, not %s (quote it)" % (path, key, kind))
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
    if comp and comp not in components:
        findings.append("%s: unknown component %r (a part in docs/visuals/components.yaml: %s)"
                        % (path, comp, ", ".join(components)))
    ids = fm.get("ids")
    if ids is not None:
        if not isinstance(ids, list) or not ids:
            findings.append("%s: ids must be a non-empty list like [OS-6]" % path)
        else:
            for i in ids:
                if not CARD_ID.fullmatch(i):
                    findings.append("%s: %r is not a card id" % (path, i))
    return findings + check_figures(path, text, fm, docs)


def check_size(path, text):
    """(findings, warnings) for the length of one page."""
    n = words(text)
    if n > PAGE_MAX_WORDS:
        return ["%s: %d words, the limit is %d: split the page, or ask the docs owner" % (path, n, PAGE_MAX_WORDS)], []
    if n > PAGE_WARN_WORDS:
        return [], ["%s: %d words, near the limit of %d" % (path, n, PAGE_MAX_WORDS)]
    return [], []


def check_cards(path, name, text):
    """Findings for a work-package number that a reader of the page sees. The front matter's ids may hold them: the site does not
    show that field."""
    if name.startswith(NO_CARDS_IN):
        return []
    seen = UNSEEN.sub(lambda m: re.sub(r"[^\n]", " ", m.group(0)), re.sub(r"\A(---\n(?:.*\n)*?)ids:.*", r"\1", text))
    return ["%s:%d: %s is one of our work-package numbers: say what it is instead" % (path, seen.count("\n", 0, m.start()) + 1, m.group(0))
            for m in CARD_IN_TEXT.finditer(seen)]


def check_versions(path, name, text):
    """An install or upgrade command that names a fixed Clearance version (name: the page's path under docs/)."""
    if name in VERSION_NOTES:
        return []
    findings = ["%s:%d: a fixed Clearance version in an Argo CD Application: write targetRevision: {{ clearance_version }}"
                % (path, n) for n in fixed_target_revisions(text)]
    joined = re.sub(r"\\\n", "  ", text)  # a command continued with a backslash is one line; the offsets stay the same
    return findings + ["%s:%d: a fixed Clearance version in an install or upgrade command: write {{ clearance_version }} (the chart) "
            "or {{ clearance_tag }} (the release)" % (path, text.count("\n", 0, m.start()) + 1)
            for m in FIXED_VERSION.finditer(joined)]


def check_new_in(path, name, text, version):
    """Findings for `this release` where a number belongs, and for a number later than the next release."""
    if name.startswith(UPGRADE_NOTES):
        return []
    released, pre, _ = re.match(r"([\d.]+)(-?)(.*)", version.strip()).groups()  # 1.0.0-rc.1 is on the way to 1.0.0
    now = tuple(int(n) for n in released.split("."))
    minor, major = (now[0], now[1] + 1, 0), (now[0] + 1, 0, 0)
    say = released if pre else "%d.%d.%d (or %d.%d.%d, if it waits for that)" % (minor + major)
    out = []
    for m in THIS_RELEASE.finditer(text):
        out.append((m.start(), "says %r, which is wrong one release later; name the release: %s for something new now, or "
                    "the first release tag that has it" % (" ".join(m.group(0).split()), say)))
    for m in NEW_IN.finditer(text):
        named = tuple(int(n) for n in m.groups())
        if named > now and named not in (minor, major):
            out.append((m.start(), "says new in %d.%d.%d, but VERSION is %s and the next release is %s"
                        % (named + (version.strip(), say))))
    return ["%s:%d: %s" % (path, text.count("\n", 0, at) + 1, what) for at, what in sorted(out)]


def fixed_target_revisions(text):
    """The line numbers of each fixed targetRevision whose mapping (its sibling keys, or its own {...} in the flow style)
    names a Clearance chart. Another chart's version, or a Git revision, is not ours to check."""
    lines = text.split("\n")

    def column(i):  # where the line's key starts, past any "- "; None for a line that is not a `key:` line
        m = YAML_KEY.match(lines[i])
        return len(m.group(1)) if m else None

    def siblings(i):
        """The lines of the mapping line i is in: the ones at its column, up to a line further left or a new item."""
        col = column(i)
        if col is None:
            return [lines[i]]
        found = [lines[i]]
        for step in (-1, 1):
            j = i
            while True:
                if step == -1 and lines[j].lstrip().startswith("- ") and column(j) == col:
                    break  # the item's first key
                j += step
                if not 0 <= j < len(lines) or lines[j].lstrip().startswith(("```", "~~~")):
                    break
                if not lines[j].strip() or lines[j].lstrip().startswith("#"):
                    continue
                c, indent = column(j), len(lines[j]) - len(lines[j].lstrip())
                if step == 1 and indent < col:
                    break  # the next item, or the parent's next key
                if (c if c is not None else indent) < col:
                    break
                if c == col:
                    found.append(lines[j])
        return found

    def flow_mapping(line, at):
        """The keys of the flow mapping {...} around the position `at`, without the mappings inside it; None when there is
        none on the line."""
        line = PLACEHOLDER.sub(lambda m: "_" * len(m.group(0)), line)  # {{ clearance_version }} is not a mapping
        depth, start = 0, at
        while start > 0:
            start -= 1
            if line[start] == "}":
                depth += 1
            elif line[start] == "{":
                if depth == 0:
                    break
                depth -= 1
        else:
            return None
        own, depth = "", 0
        for ch in line[start + 1:]:
            if ch == "}" and depth == 0:
                break
            depth += (ch == "{") - (ch == "}")
            own += ch if depth == 0 else " "
        return own

    def ours(i, m):
        own = flow_mapping(lines[i], m.start())
        return any(CHART_SOURCE.search(s) for s in ([own] if own is not None else siblings(i)))

    return [i + 1 for i, line in enumerate(lines) if any(ours(i, m) for m in TARGET_REVISION.finditer(line))]


def check_examples(docs):
    """No example under docs/examples/ names a fixed version of a Clearance chart: the build does not fill these files,
    so they say CLEARANCE_VERSION, which the install guide tells the reader to replace."""
    return ["%s:%d: a fixed Clearance version in an example: write targetRevision: %s" % (p.as_posix(), n, EXAMPLE_VERSION)
            for p in sorted((docs / "examples").rglob("*")) if p.suffix in (".yaml", ".yml")
            for n in fixed_target_revisions(p.read_text(encoding="utf-8"))]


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
    ap.add_argument("--components", help="the parts list (default: DOCS/visuals/components.yaml)")
    ap.add_argument("--root", help="the repository root for the code-directory check (default: the parent of DOCS)")
    args = ap.parse_args(argv)
    docs = Path(args.docs)
    mk = Path(args.mkdocs)
    if not docs.is_dir() or not mk.is_file():
        print("check_pages: %s or %s not found (run from the repository root)" % (docs, mk), file=sys.stderr)
        return 2
    comp_path = Path(args.components) if args.components else docs / COMPONENTS_FILE
    if args.components and not comp_path.is_file():
        print("check_pages: %s not found" % comp_path, file=sys.stderr)
        return 2
    whole_tree = comp_path.is_file()
    comps, err = load_components(comp_path if whole_tree else REPO_COMPONENTS)
    if err:
        print("check_pages: %s" % err, file=sys.stderr)
        return 2
    findings, warnings = [], []
    pages = sorted(docs.rglob("*.md"))
    page_components = {}
    own_version = (Path(args.root) if args.root else docs.resolve().parent) / "VERSION"
    version = (own_version if own_version.is_file() else REPO_VERSION).read_text(encoding="utf-8")
    for p in pages:
        text = p.read_text(encoding="utf-8")
        findings += check_page(p.as_posix(), text, docs, component_ids(comps))
        too_long, near = check_size(p.as_posix(), text)
        findings += too_long
        findings += check_versions(p.as_posix(), p.relative_to(docs).as_posix(), text)
        findings += check_cards(p.as_posix(), p.relative_to(docs).as_posix(), text)
        findings += check_new_in(p.as_posix(), p.relative_to(docs).as_posix(), text, version)
        warnings += near
        fm, _ = parse_front_matter(text)
        if fm and isinstance(fm.get("component"), str):
            page_components[p.relative_to(docs).as_posix()] = fm["component"]
    if whole_tree:
        findings += check_parts(comps, comp_path.as_posix(), page_components, docs.as_posix())
        findings += check_overview(comps, (comp_path.parent / "overview.svg").as_posix())
        root = Path(args.root) if args.root else docs.resolve().parent
        findings += check_placement(comps, code_dirs(root), comp_path.as_posix(), root)
    findings += check_examples(docs)
    findings += check_nav(mk.as_posix(), mk.read_text(encoding="utf-8"))
    names = {p.relative_to(docs).as_posix() for p in pages}
    # A tree with none of the listed pages is not this repository's docs (a test's tree): nothing to compare.
    for name in sorted(LEADING_DIAGRAM_PENDING.keys() - names if names & LEADING_DIAGRAM_PENDING.keys() else ()):
        findings.append("tools/docs/check_pages.py: LEADING_DIAGRAM_PENDING names %s, which is not a page" % name)
    for w in warnings:
        print("warning: " + w)
    for f in findings:
        print(f)
    if findings:
        print("check_pages: %d finding(s) in %d page(s)" % (len(findings), len(pages)), file=sys.stderr)
        return 1
    print("check_pages: %d pages and the navigation are clean" % len(pages))
    return 0


if __name__ == "__main__":
    sys.exit(main())
