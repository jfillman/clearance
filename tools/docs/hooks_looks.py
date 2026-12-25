"""MkDocs hook: the diagrams follow the header's light and dark switch (work package DOC-20).

A diagram is an image file with its own query for the computer's setting, which the page cannot overrule everywhere:
Chromium passes the page's `color-scheme` to an image, WebKit (Safari) does not. WebKit under test has also drawn the
light colours in a dark page with no choice made. So the page picks the file itself. For each rendered diagram,
docs/visuals/NAME.svg, the build writes NAME.light.svg and NAME.dark.svg beside it (diagrams.fixed_look: the same
drawing, one set of colours; nothing new is committed), and each page's <img> of a diagram becomes

  <picture class="clr-screen"><source data-clr-look="light" media="(prefers-color-scheme: light)" srcset="….light.svg">
                              <source data-clr-look="dark"  media="(prefers-color-scheme: dark)"  srcset="….dark.svg">
                              <img src="….svg"></picture><img class="clr-print" src="….light.svg">

With the switch on "as the computer", or with no script, the source that matches the page's setting applies. A choice
sets that look's `media` to "all" and the other's to "not all" (overrides/partials/clr-scheme-head.html), as the page
is parsed, so the other look is never drawn.

Print is always light, and clearance.css shows the second <img> there instead of the <picture>. It is a second element
because printing does not pick a <picture>'s source again: with only `media` changed, Chromium's PDF kept the dark file.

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


def for_print(img, src):
    """The <img> again, holding the light file, which clearance.css shows in print only."""
    img = img.replace('src="%s.svg"' % src, 'src="%s.light.svg"' % src)
    if ' class="' in img:
        return img.replace(' class="', ' class="clr-print ', 1)
    return img.replace("<img", '<img class="clr-print"', 1)


def with_looks(html, page_url, names):
    """`html` with each <img> of a diagram (`names`: site paths without .svg) inside a <picture> offering both looks."""
    def repl(m):
        src = m.group(1)
        if "://" in src or posixpath.normpath(posixpath.join(posixpath.dirname(page_url), src)) not in names:
            return m.group(0)
        sources = "".join('<source data-clr-look="%s" media="(prefers-color-scheme: %s)" srcset="%s.%s.svg">'
                          % (look, look, src, look)
                          for look in LOOKS)
        return '<picture class="clr-screen">%s%s</picture>%s' % (sources, m.group(0), for_print(m.group(0), src))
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
