"""MkDocs hook: the data for the "you are here" map at the top of every page (work package DOC-13).

docs/visuals/components.yaml lists the parts of Clearance (the values a page's `component` may take), each with its
label, summary, the page its area links to and its text equivalent. docs/visuals/overview.svg, the overview diagram,
draws each part as the element id="part-<id>"; its first <rect> is the part's area. This hook reads both and puts the
parts, with their areas and the site address of their pages, into `config.extra.clr_map`, which
overrides/partials/clr-map.html draws as a small inline SVG (no network, no diagram script). The map follows the
overview: move a part in overview.svg and the small map moves with it.

Registered under `hooks:` in mkdocs.yml. Python standard library plus PyYAML, which mkdocs itself requires.
"""
import re
from pathlib import Path

import yaml
from mkdocs.exceptions import PluginError

COMPONENTS_FILE = "visuals/components.yaml"  # relative to docs_dir
OVERVIEW_FILE = "visuals/overview.svg"
PART_RX = re.compile(r'<g id="part-([a-z0-9-]+)"[^>]*>(.*?)</g>', re.S)
RECT_RX = re.compile(r'<rect x="([\d.]+)" y="([\d.]+)" width="([\d.]+)" height="([\d.]+)"')
FLOWS_RX = re.compile(r'<g id="overview-flows">(.*?)</g>', re.S)
PATH_RX = re.compile(r'<path class="(flow|rec)" d="([^"]+)"')
# The area of the overview the small map shows: every part but the whole-picture banner at the top.
MAP_TOP_MARGIN = 14


def text_equivalent(part):
    """The sentence a screen reader (and a page's Markdown copy, DOC-7) gets for a page about `part`."""
    return "This page is about %s." % part["about"]


def load(docs_dir):
    docs = Path(docs_dir)
    try:
        data = yaml.safe_load((docs / COMPONENTS_FILE).read_text(encoding="utf-8"))
        svg = (docs / OVERVIEW_FILE).read_text(encoding="utf-8")
    except OSError as e:
        raise PluginError("hooks_map: %s" % e)
    areas = {}
    for pid, body in PART_RX.findall(svg):
        m = RECT_RX.search(body)
        if m:
            areas[pid] = tuple(float(v) for v in m.groups())
    flows = []
    m = FLOWS_RX.search(svg)
    if m:
        flows = [{"kind": k, "d": d} for k, d in PATH_RX.findall(m.group(1))]
    parts = []
    for p in data.get("parts") or []:
        for key in ("id", "label", "short", "summary", "page", "about"):
            if not p.get(key):
                raise PluginError("hooks_map: %s: part %r has no %s" % (COMPONENTS_FILE, p.get("id"), key))
        if p["id"] not in areas:
            raise PluginError('hooks_map: %s has no area for part %r (id="part-%s" with a <rect>)'
                              % (OVERVIEW_FILE, p["id"], p["id"]))
        x, y, w, h = areas[p["id"]]
        part = {k: p[k] for k in ("id", "label", "short", "summary", "page", "about")}
        part.update(x=x, y=y, w=w, h=h, cx=x + w / 2, cy=y + h / 2, text=text_equivalent(p))
        parts.append(part)
    drawn = [p for p in parts if p["id"] != "overview"]
    x0 = min(p["x"] for p in drawn)
    y0 = min(p["y"] for p in drawn) - MAP_TOP_MARGIN
    x1 = max(p["x"] + p["w"] for p in drawn)
    y1 = max(p["y"] + p["h"] for p in drawn)
    return {
        "parts": parts,
        "by_id": {p["id"]: p for p in parts},
        "drawn": drawn,
        "flows": flows,
        "viewbox": "%g %g %g %g" % (x0, y0, x1 - x0, y1 - y0),
    }


def on_config(config, **kwargs):
    config["extra"]["clr_map"] = load(config["docs_dir"])
    return config


def on_files(files, config, **kwargs):
    """Resolve each part's page to its address on the site; a page that is not in the build fails it."""
    for part in config["extra"]["clr_map"]["parts"]:
        f = files.get_file_from_path(part["page"])
        if f is None or not f.is_documentation_page():
            raise PluginError("hooks_map: part %r links %s, which is not a page of the site"
                              % (part["id"], part["page"]))
        part["url"] = f.url
    return files
