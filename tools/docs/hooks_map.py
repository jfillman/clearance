"""MkDocs hook: the "you are here" map at the top of every page (work package DOC-13).

docs/visuals/components.yaml lists the parts of Clearance (the values a page's `component` may take), each with its
label, summary, the page its area links to and its text equivalent. docs/visuals/overview.svg, the overview map, draws
each part as `<g id="part-<id>" class="clr-part" data-part="<id>">` with a `<title>`: that element is the whole
contract this hook relies on (not the picture's coordinates, colours or other ids), so the overview can be redrawn
freely.

The hook inlines overview.svg once per build, prepared for the page template (overrides/partials/clr-map.html):
each part's group is wrapped in a link to the part's page (`__CLR_BASE__` stands for the page's base URL, which the
template fills in), the picture's own palette block is dropped (the site has the fonts and the colours), and its
role="img" becomes a group so the links are reachable. The template marks the page's part; clearance.css highlights it and dims
the rest. No network, no diagram script.

Registered under `hooks:` in mkdocs.yml. Python standard library plus PyYAML, which mkdocs itself requires.
"""
import re
import xml.etree.ElementTree as ET
from pathlib import Path

import yaml
from mkdocs.exceptions import PluginError

COMPONENTS_FILE = "visuals/components.yaml"  # relative to docs_dir
OVERVIEW_FILE = "visuals/overview.svg"
SVG_NS = "http://www.w3.org/2000/svg"
XLINK_NS = "http://www.w3.org/1999/xlink"
BASE = "__CLR_BASE__"
KEYS = ("id", "label", "short", "summary", "page", "about")


def text_equivalent(part):
    """The sentence a screen reader (and a page's Markdown copy, DOC-7) gets for a page about `part`."""
    return "This page is about %s." % part["about"]


def _attr(text):
    return text.replace("&", "&amp;").replace('"', "&quot;").replace("<", "&lt;").replace(">", "&gt;")


def inline_svg(svg_text, parts):
    """overview.svg as one inline <svg> element, each part's group inside an <a> to its page. Raises PluginError
    when a part has no `part-<id>` group with a <title>."""
    ET.register_namespace("", SVG_NS)
    ET.register_namespace("xlink", XLINK_NS)
    try:
        root = ET.fromstring(svg_text)  # the leading stamp comment is skipped by the parser
    except ET.ParseError as e:
        raise PluginError("hooks_map: %s does not parse: %s" % (OVERVIEW_FILE, e))
    q = "{%s}" % SVG_NS
    parent = {c: p for p in root.iter() for c in p}
    groups = {g.get("id")[len("part-"):]: g for g in root.iter(q + "g") if (g.get("id") or "").startswith("part-")}
    for part in parts:
        g = groups.get(part["id"])
        if g is None or g.find(q + "title") is None or g.get("data-part") != part["id"]:
            raise PluginError('hooks_map: %s has no <g id="part-%s" data-part="%s"> with a <title> (the map\'s '
                              "contract, docs/visuals/STYLE.md)" % (OVERVIEW_FILE, part["id"], part["id"]))
        p = parent[g]
        a = ET.Element(q + "a", {
            "href": "%s/%s" % (BASE, part["url"]),
            "class": "clr-map__part",
            "data-part": part["id"],
            "data-label": part["label"],
            "data-summary": part["summary"],
            "aria-label": "%s: %s" % (part["label"], part["summary"]),
        })
        p.insert(list(p).index(g), a)
        p.remove(g)
        a.append(g)
    for k in ("role", "aria-labelledby", "aria-describedby", "width", "height"):
        root.attrib.pop(k, None)
    root.set("class", "clr-map__svg")
    root.set("role", "group")
    root.set("aria-label", "Map of Clearance: each part links to its page")
    # The picture's own title and description are for the figure on its page; here the page's sentence says it.
    for tag in ("title", "desc"):
        for el in root.findall(q + tag):
            root.remove(el)
    # The palette block (tools/docs/diagrams.py) is for the picture as a file: it embeds fonts the site already loads,
    # and sets the colours from the computer's setting, over the page's. Inline, the page's --clr-* colours apply, so
    # the map follows the header switch.
    for el in list(root.iter()):
        for style in el.findall(q + "style"):
            if style.get("id") == "clr-palette":
                el.remove(style)
    return ET.tostring(root, encoding="unicode")


def load(docs_dir, urls=None):
    """The map's data: the parts (with their pages' site URLs, when `urls` maps page paths to them) and, with urls,
    the inline SVG."""
    docs = Path(docs_dir)
    try:
        data = yaml.safe_load((docs / COMPONENTS_FILE).read_text(encoding="utf-8"))
        svg = (docs / OVERVIEW_FILE).read_text(encoding="utf-8")
    except OSError as e:
        raise PluginError("hooks_map: %s" % e)
    parts = []
    for p in data.get("parts") or []:
        for key in KEYS:
            if not p.get(key):
                raise PluginError("hooks_map: %s: part %r has no %s" % (COMPONENTS_FILE, p.get("id"), key))
        part = {k: p[k] for k in KEYS}
        part["text"] = text_equivalent(p)
        if urls is not None:
            if part["page"] not in urls:
                raise PluginError("hooks_map: part %r links %s, which is not a page of the site"
                                  % (part["id"], part["page"]))
            part["url"] = urls[part["page"]]
        parts.append(part)
    out = {
        "parts": parts,
        "by_id": {p["id"]: p for p in parts},
        # The phone strip lists the parts, not the whole (the overview part is the map's own title band).
        "strip": [p for p in parts if p["id"] != "overview"],
    }
    if urls is not None:
        out["svg"] = inline_svg(svg, parts)
    return out


def on_files(files, config, **kwargs):
    urls = {f.src_uri: f.url for f in files.documentation_pages()}
    config["extra"]["clr_map"] = load(config["docs_dir"], urls)
    return files


def on_page_context(context, page, config, **kwargs):
    """The map for this page: the inline SVG with the page's part marked and the links made relative to it."""
    m = config["extra"].get("clr_map")
    if not m:
        return context
    comp = (page.meta or {}).get("component")
    here = comp if comp in m["by_id"] else "overview"
    svg = m["svg"].replace(BASE, _attr(context.get("base_url") or "."))
    if here != "overview":
        svg = svg.replace('class="clr-map__part" data-part="%s"' % here,
                          'class="clr-map__part clr-map__part--here" aria-current="location" data-part="%s"' % here,
                          1)
    context["clr_map_here"] = m["by_id"][here]
    context["clr_map_svg"] = svg
    return context
