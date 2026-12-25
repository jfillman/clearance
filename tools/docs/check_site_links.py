#!/usr/bin/env python3
"""Link-check a built docs site, and prove every old anchor of the split pages still lands (work packages DOC-6 and
DOC-14).

  check_site_links.py --site SITE [--old-site OLDSITE ...]

1. Every internal link in every page of SITE (a path, with or without #fragment) must point at a file in SITE, and
   at an id on that page when it has a fragment.
2. With --old-site (a build of the docs before a split, `mkdocs build` of a commit in split_reference.OLD_REFS;
   repeat it for each commit), every heading id of each split page that OLDSITE still has whole (not yet a stub) is
   opened on the same page of SITE (a stub, or a page that had
   sections moved out): the stub's own
   JavaScript (docs/javascripts/reference-anchors.js) is run under node with that page path and fragment, and the
   place it moves to must exist in SITE, on a page whose heading has that id.

Python standard library, and node for 2 (not needed otherwise). Exit 0 clean, 1 findings.
"""
import argparse
import json
import re
import subprocess
import sys
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import unquote, urldefrag, urlparse

sys.path.insert(0, str(Path(__file__).parent))
import split_reference  # noqa: E402


class Page(HTMLParser):
    def __init__(self):
        super().__init__()
        self.ids, self.links = set(), []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if a.get("id"):
            self.ids.add(a["id"])
        if tag == "a" and a.get("name"):
            self.ids.add(a["name"])
        if tag == "a" and a.get("href"):
            self.links.append(a["href"])


def load(site):
    pages = {}
    for f in site.rglob("*.html"):
        p = Page()
        p.feed(f.read_text(errors="replace"))
        pages[f.relative_to(site).as_posix()] = p
    return pages


def resolve(rel, href):
    """The page file a link from page `rel` goes to, and its fragment; None for an external or mail link."""
    u = urlparse(href)
    if u.scheme or u.netloc or href.startswith(("mailto:", "javascript:", "data:")):
        return None
    path, frag = urldefrag(href)
    if not path:
        return rel, unquote(frag)
    base = Path(rel).parent
    parts = []
    for seg in (base / unquote(path)).as_posix().split("/"):
        if seg == "..":
            if parts:
                parts.pop()
        elif seg not in ("", "."):
            parts.append(seg)
    target = "/".join(parts)
    if path.endswith("/") or not Path(target).suffix:
        target = target.rstrip("/") + "/index.html" if target else "index.html"
    return target, unquote(frag)


NODE = r"""
const fs = require("fs"), vm = require("vm");
const src = fs.readFileSync(process.argv[1], "utf8");
const cases = JSON.parse(fs.readFileSync(0, "utf8"));
const out = [];
for (const [path, hash] of cases) {
  let dest = null;
  const location = { pathname: path, hash: hash, replace(u) { dest = u; } };
  vm.runInNewContext(src, { location, decodeURIComponent });
  out.push(dest);
}
console.log(JSON.stringify(out));
"""


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--site", required=True)
    ap.add_argument("--old-site", action="append", default=[])
    ap.add_argument("--js", default="docs/javascripts/reference-anchors.js")
    args = ap.parse_args()
    site = Path(args.site)
    pages = load(site)
    bad = []
    n = 0
    for rel, page in pages.items():
        for href in page.links:
            r = resolve(rel, href)
            if r is None:
                continue
            n += 1
            target, frag = r
            if target not in pages:
                if not (site / target).exists():
                    bad.append("%s: %s: no such page" % (rel, href))
            elif frag and frag not in pages[target].ids:
                bad.append("%s: %s: no such anchor %r on %s" % (rel, href, frag, target))
    print("%d pages, %d internal links checked, %d findings" % (len(pages), n, len(bad)))
    if args.old_site:
        cases, names, seen = [], [], []
        for old_site in args.old_site:
            old = load(Path(old_site))
            for name in [*split_reference.PLANS, *split_reference.MOVED]:
                page = old.get("%s/index.html" % name)
                if page is None or "links-to-the-old-page" in page.ids or name in seen:  # absent, or already a stub
                    continue
                seen.append(name)
                for i in sorted(page.ids):
                    if i and not i.startswith(("__", "toc", "md-")):
                        cases.append(["/%s/" % name, "#" + i])
                        names.append((name, i))
        for name in [*split_reference.PLANS, *split_reference.MOVED]:
            if name not in seen:
                print("old anchors: %s not checked (no --old-site has it whole)" % name)
        if not names:
            bad.append("--old-site: no split page is whole in %s" % ", ".join(args.old_site))
        out = json.loads(subprocess.run(["node", "-e", NODE, args.js], input=json.dumps(cases), text=True,
                                        capture_output=True, check=True).stdout)
        ok = stay = 0
        for (name, i), dest in zip(names, out):
            if not dest and "%s/index.html" % name in pages and i in pages["%s/index.html" % name].ids:
                stay += 1  # the page's own furniture (the map, the copy button), which the stub has too
                continue
            if not dest:
                bad.append("old anchor /%s/#%s: the stub does not move it" % (name, i))
                continue
            r = resolve("index.html", dest.lstrip("/"))
            target, frag = r
            if target not in pages or frag not in pages[target].ids:
                bad.append("old anchor /%s/#%s: moves to %s, which does not exist" % (name, i, dest))
            else:
                ok += 1
        print("old anchors: %d of %d land on their new place, %d are still on the stub (%s)" % (ok, len(names), stay, ", ".join(
            "%s %d" % (n, sum(1 for x, _ in names if x == n)) for n in seen)))
    for b in bad:
        print("  " + b)
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
