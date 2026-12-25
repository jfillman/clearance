"""MkDocs hook: the diagrams follow the header's light and dark switch (work package DOC-20).

A diagram is an image file that reads the computer's setting itself. Chrome passes the page's `color-scheme` to an
image; WebKit (Safari) does not, so a chosen look needs its own file. For each rendered diagram, docs/visuals/NAME.svg,
the build writes NAME.light.svg and NAME.dark.svg beside it (diagrams.fixed_look: the same drawing, one set of colours;
nothing new is committed), and each page's <img> of a diagram becomes

  <picture><source data-clr-look="light" media="not all" srcset="….light.svg">
           <source data-clr-look="dark"  media="not all" srcset="….dark.svg"><img src="….svg"></picture>

With the switch on "as the computer", or with no script, neither source applies and NAME.svg follows the computer. A
choice sets that look's `media` to "all" (overrides/partials/clr-scheme-head.html), as the page is parsed, so the other
look is never drawn.

Registered under `hooks:` in mkdocs.yml. Python standard library only.
"""
import posixpath
import re
import sys
from pathlib import Path

from mkdocs.exceptions import PluginError
from mkdocs.structure.files import File

sys.path.insert(0, str(Path(__file__).resolve().parent))
import diagrams  # noqa: E402

LOOKS = ("light", "dark")
IMG = re.compile(r'<img\b[^>]*?\bsrc="([^"]+)\.svg"[^>]*>')


def with_looks(html, page_url, names):
    """`html` with each <img> of a diagram (`names`: site paths without .svg) inside a <picture> offering both looks."""
    def repl(m):
        src = m.group(1)
        if "://" in src or posixpath.normpath(posixpath.join(posixpath.dirname(page_url), src)) not in names:
            return m.group(0)
        sources = "".join('<source data-clr-look="%s" media="not all" srcset="%s.%s.svg">' % (look, src, look)
                          for look in LOOKS)
        return "<picture>%s%s</picture>" % (sources, m.group(0))
    return IMG.sub(repl, html)


def on_files(files, config, **kwargs):
    names = set()
    for f in list(files):
        if not (f.src_uri.startswith("visuals/") and f.src_uri.endswith(".svg")):
            continue
        stem = f.src_uri[:-len(".svg")]
        for look in LOOKS:
            try:
                text = diagrams.fixed_look(f.content_string, look)
            except diagrams.Fail as e:
                raise PluginError("hooks_looks: %s: %s" % (f.src_uri, e))
            files.append(File.generated(config, "%s.%s.svg" % (stem, look), content=text))
        names.add(stem)
    config["extra"]["clr_diagrams"] = names
    return files


def on_page_content(html, page, config, **kwargs):
    return with_looks(html, page.url, config["extra"].get("clr_diagrams", ()))
