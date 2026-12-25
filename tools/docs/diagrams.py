#!/usr/bin/env python3
"""Render the docs' diagrams and check that every SVG is the rendering of its committed source (ADR 0010, 0013).

  diagrams.py render [NAME ...] [--force]   re-render the diagrams in docs/visuals (Python standard library only)
  diagrams.py check                         CI: every SVG is the rendering of its source (standard library only)

Each diagram is drawn with the diagram-design skill (docs/visuals/STYLE.md, the clearance-docs profile in
docs/visuals/diagram-style.md) and committed as its source, beside the SVG it renders to:

  NAME.html  a diagram-design page holding one inline <svg>. Render takes that <svg> element as it is and changes
             only what post_process below changes, so the SVG is exactly the drawing in the HTML.

post_process: each light-palette colour becomes `var(--clr-NAME)`; one style block (`<style id="clr-palette">`)
embeds the fonts and defines those variables for light and, under `prefers-color-scheme: dark`, for dark, from
docs/stylesheets/clearance.css; the root gets an id and a size from its viewBox. So one file follows the reader's
theme whether it is loaded with <img> or inlined (the site
build also makes a light-only and a dark-only copy of each, fixed_look below, for the header switch). A colour outside the palette in the drawing fails the render.

Each SVG's first line is a stamp:

  <!-- clearance-diagram v1 source=NAME.html inputs=sha256:... svg=sha256:... ... -->

`inputs` hashes what the SVG was rendered from (the source, the palette, the renderer and this pipeline's version);
`svg` hashes the rest of the file. `check` recomputes both and renders every source again, so it fails when a source
(or the palette) changed and was not re-rendered, when an SVG was edited by hand, when a source has no SVG, and when
an SVG has no source.

Exit 0 clean, 1 findings, 2 usage or a render that failed.
"""
import argparse
import base64
import hashlib
import json
import re
import sys
from pathlib import Path

# This file's version: bump when post_process or the palette block changes what it writes, then re-render all.
PIPELINE = "2"
# The renderer: the <svg> element is taken from the HTML as it is (extract_svg below).
RENDERER = "html-svg-extract 1"
STAMP_RX = re.compile(r"^<!-- clearance-diagram v1 source=(\S+) inputs=sha256:([0-9a-f]{64}) svg=sha256:([0-9a-f]{64})"
                      r"(?: [^\n]*)? -->$")
# The fonts embedded in each SVG (an SVG loaded with <img> cannot use the page's fonts): Geist for names and prose,
# Geist Mono for technical labels (record kinds, routes, exit codes). A diagram uses only these weights.
FONTS = (("Geist", 400, "geist-latin-400-normal.woff2"), ("Geist", 600, "geist-latin-600-normal.woff2"),
         ("Geist Mono", 400, "geist-mono-latin-400-normal.woff2"))
COLOUR_RX = re.compile(r"#[0-9a-fA-F]{3,8}\b|\brgba?\([^)]*\)|\bhsla?\([^)]*\)")


class Fail(Exception):
    pass


def repo_root():
    return Path(__file__).resolve().parents[2]


def palette(css_text):
    """The --clr-* colours of clearance.css: (light, dark), each an ordered {name: value}."""
    dark_at = css_text.find("@media (prefers-color-scheme: dark)")
    if dark_at < 0:
        raise Fail("clearance.css has no prefers-color-scheme: dark block")
    rx = re.compile(r"--clr-([a-z0-9-]+):\s*(#[0-9a-fA-F]{6}(?:[0-9a-fA-F]{2})?)\s*;")
    light = dict(rx.findall(css_text[:dark_at]))
    end = css_text.find("\n}\n}", dark_at)
    dark = dict(rx.findall(css_text[dark_at:end if end > 0 else None]))
    if not light or set(light) != set(dark):
        raise Fail("clearance.css: the light and dark --clr-* colours must name the same variables")
    return {k: v.lower() for k, v in light.items()}, {k: v.lower() for k, v in dark.items()}


def palette_bytes(light, dark):
    return json.dumps({"light": light, "dark": dark}, sort_keys=True).encode()


def sha(*parts):
    h = hashlib.sha256()
    for p in parts:
        h.update(hashlib.sha256(p).digest())
    return h.hexdigest()


def inputs_hash(visuals, source, light, dark):
    """What an SVG was rendered from: its NAME.html source, the palette, the renderer and pipeline versions."""
    return sha(b"pipeline " + PIPELINE.encode(), palette_bytes(light, dark), b"renderer " + RENDERER.encode(),
               (visuals / source).read_bytes())


def split_stamp(text):
    first, sep, rest = text.partition("\n")
    m = STAMP_RX.match(first)
    return (m, rest) if m and sep else (None, text)


def stamp(source, inputs, body):
    svg = hashlib.sha256(body.encode()).hexdigest()
    return ("<!-- clearance-diagram v1 source=%s inputs=sha256:%s svg=sha256:%s rendered by tools/docs/diagrams.py: "
            "edit %s, not this file -->\n%s" % (source, inputs, svg, source, body))


def diagram_sources(visuals):
    """{name: source path} for every diagram source (NAME.html) in docs/visuals."""
    return {p.stem: p for p in sorted(visuals.glob("*.html"))}


# ---- check -----------------------------------------------------------------------------------------------------

def check(visuals, css, fonts_dir=None):
    light, dark = palette(css.read_text(encoding="utf-8"))
    fonts_dir = fonts_dir or css.parent / "fonts"
    findings = []
    sources = diagram_sources(visuals)
    svgs = {p.stem: p for p in visuals.glob("*.svg")}
    for name in sorted(set(sources) - set(svgs)):
        findings.append("%s: no %s.svg beside it: run `make docs-diagrams`" % (sources[name], name))
    for name, path in sorted(svgs.items()):
        if name not in sources:
            findings.append("%s: no %s.html beside it: every diagram is drawn from a diagram-design source "
                            "(docs/visuals/STYLE.md)" % (path, name))
            continue
        m, body = split_stamp(path.read_text(encoding="utf-8"))
        if not m:
            findings.append("%s: no clearance-diagram stamp on its first line: render it with `make docs-diagrams`"
                            % path)
            continue
        source, inputs, svg = m.groups()
        if source != sources[name].name:
            findings.append("%s: stamped from %s, which is not the source beside it" % (path, source))
            continue
        if inputs_hash(visuals, source, light, dark) != inputs:
            findings.append("%s: out of date with %s (the source, the palette or the pipeline changed since it was "
                            "rendered): run `make docs-diagrams`" % (path, source))
        if hashlib.sha256(body.encode()).hexdigest() != svg:
            findings.append("%s: edited after it was rendered (the file does not hash to its stamp): edit %s and "
                            "run `make docs-diagrams`" % (path, source))
            continue
        # The render needs only the standard library, so check renders the source again: the SVG must be exactly
        # the drawing in the HTML, whatever the stamp says.
        try:
            fresh = render_html(visuals / source, name, light, dark, fonts_dir)
        except Fail as e:
            findings.append("%s: %s" % (path, e))
            continue
        if fresh != body:
            findings.append("%s: not the rendering of %s: run `make docs-diagrams`" % (path, source))
    return findings


# ---- render ----------------------------------------------------------------------------------------------------

def light_hex_to_var(light):
    """{normalised colour: var(--clr-NAME)} for each opaque light colour, as hex and as rgb()."""
    out = {}
    for name, value in light.items():
        if len(value) != 7:
            continue  # a translucent colour (the rule) is not drawn with
        r, g, b = (int(value[i:i + 2], 16) for i in (1, 3, 5))
        out[value] = out["rgb(%d,%d,%d)" % (r, g, b)] = "var(--clr-%s)" % name
    return out


def norm_colour(c):
    c = c.lower().replace(" ", "")
    if re.fullmatch(r"#[0-9a-f]{3}", c):
        c = "#" + "".join(ch * 2 for ch in c[1:])
    if c.startswith("rgba(") and c.endswith(",1)"):
        c = "rgb(" + c[5:-3] + ")"
    return c


def palette_style(svg_id, light, dark, fonts_dir):
    def block(p):
        return "".join("--clr-%s:%s;" % kv for kv in p.items())
    faces = "".join(
        '@font-face{font-family:"%s";font-weight:%d;font-style:normal;src:url(data:font/woff2;base64,%s) '
        'format("woff2");}' % (fam, w, base64.b64encode((fonts_dir / f).read_bytes()).decode())
        for fam, w, f in FONTS)
    sel = "#" + svg_id
    return ('<style id="clr-palette">%s%s{%scolor-scheme:light dark;}'
            "@media (prefers-color-scheme: dark){%s{%s}}</style>" % (faces, sel, block(light), sel, block(dark)))


def fixed_look(svg_text, look):
    """A rendered SVG held to one look, "light" or "dark", whatever the computer is set to: for the site's header
    switch (tools/docs/hooks_looks.py), because WebKit does not pass the page's colour scheme to an image. The palette
    block palette_style wrote keeps only that look's colours; the stamp line, which no longer holds, is dropped."""
    _, body = split_stamp(svg_text)
    m = re.search(r"(#[\w-]+)\{([^{}]*?)color-scheme:light dark;\}@media \(prefers-color-scheme: dark\)"
                  r"\{\1\{([^{}]*)\}\}(?=</style>)", body)
    if not m or look not in ("light", "dark"):
        raise Fail("no palette block to make a %s file from" % look)
    sel, light, dark = m.groups()
    block = "%s{%scolor-scheme:%s;}" % (sel, light if look == "light" else dark, look)
    return body[:m.start()] + block + body[m.end():]


def post_process(svg, svg_id, light, dark, fonts_dir, origin):
    """The drawing with palette variables, the palette block and a sized root; a stray colour fails."""
    mapping = light_hex_to_var(light)
    svg = svg.replace("\r\n", "\n")

    def repl(m):
        return mapping.get(norm_colour(m.group(0)), m.group(0))
    svg = COLOUR_RX.sub(repl, svg)
    # The whole drawing is checked, an author's own <style> included: the palette block is added below, after this.
    stray = sorted(set(COLOUR_RX.findall(svg)))
    if stray:
        raise Fail("%s: colours outside the palette in the drawing: %s (use a --clr-* colour from "
                   "docs/visuals/diagram-style.md)" % (origin, ", ".join(stray)))
    m = re.search(r"<svg\b[^>]*>", svg)
    if not m:
        raise Fail("%s: no <svg> element" % origin)
    root = m.group(0)
    vb = re.search(r'viewBox="([-\d.]+) ([-\d.]+) ([\d.]+) ([\d.]+)"', root)
    if not vb:
        raise Fail("%s: the <svg> element has no viewBox" % origin)
    w, h = (round(float(x)) for x in vb.groups()[2:])
    new_root = re.sub(r'\s(width|height)="[^"]*"', "", root)
    new_root = re.sub(r'\sstyle="[^"]*"', "", new_root)
    new_root = re.sub(r'\sid="[^"]*"', "", new_root)
    new_root = new_root.replace("<svg", '<svg id="%s" width="%d" height="%d"' % (svg_id, w, h), 1)
    svg = svg.replace(root, new_root + palette_style(svg_id, light, dark, fonts_dir), 1)
    for need, why in (("<title", "a title (<title>, first in the <svg>)"), ("<desc", "a description (<desc>)")):
        if need not in svg:
            raise Fail("%s: no %s" % (origin, why))
    return svg.strip() + "\n"


def extract_svg(html, origin):
    """The one top-level <svg> element of a diagram-design HTML page, exactly as written there."""
    # Tags are matched in a copy with each comment blanked (same length, so the offsets hold): a comment may hold
    # "</svg>" or "<svg" and is not markup. The element returned is cut from the original, comments kept.
    text = re.sub(r"<!--.*?-->", lambda m: " " * len(m.group(0)), html, flags=re.S)
    starts = [m.start() for m in re.finditer(r"<svg\b", text)]
    if not starts:
        raise Fail("%s: no <svg> element" % origin)
    depth, i, start = 0, starts[0], starts[0]
    tag = re.compile(r"<(/?)svg\b[^>]*?(/?)>")
    while True:
        m = tag.search(text, i)
        if not m:
            raise Fail("%s: the <svg> element is not closed" % origin)
        if m.group(1):
            depth -= 1
        elif not m.group(2):
            depth += 1
        i = m.end()
        if depth == 0:
            break
    if re.search(r"<svg\b", text[i:]):
        raise Fail("%s: more than one top-level <svg> element: a diagram source holds one drawing" % origin)
    return html[start:i]


def render_html(src, name, light, dark, fonts_dir):
    """The SVG body (without the stamp) of a source: its <svg>, through post_process only."""
    svg = extract_svg(src.read_text(encoding="utf-8"), src)
    return post_process(svg, "d-" + name, light, dark, fonts_dir, src)


def render(visuals, css, fonts_dir, names, force):
    light, dark = palette(css.read_text(encoding="utf-8"))
    sources = diagram_sources(visuals)
    unknown = sorted(set(names) - set(sources))
    if unknown:
        raise Fail("no source for %s in %s" % (", ".join(unknown), visuals))
    for name, src in sorted(sources.items()):
        if names and name not in names:
            continue
        out = visuals / (name + ".svg")
        new = stamp(src.name, inputs_hash(visuals, src.name, light, dark),
                    render_html(src, name, light, dark, fonts_dir))
        if force or not out.exists() or out.read_text(encoding="utf-8") != new:
            out.write_text(new, encoding="utf-8")
            print("rendered %s -> %s" % (src, out))


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("render", help="re-render the diagrams")
    r.add_argument("names", nargs="*", help="only these diagrams (file names without extension)")
    r.add_argument("--force", action="store_true", help="rewrite SVGs that are already current")
    sub.add_parser("check", help="fail when an SVG is not the rendering of its committed source")
    ap.add_argument("--root", default=None, help="the repository root (default: this file's)")
    args = ap.parse_args(argv)
    root = Path(args.root) if args.root else repo_root()
    visuals, css = root / "docs/visuals", root / "docs/stylesheets/clearance.css"
    fonts = root / "docs/stylesheets/fonts"
    if not visuals.is_dir() or not css.is_file():
        print("diagrams: %s or %s not found" % (visuals, css), file=sys.stderr)
        return 2
    try:
        if args.cmd == "render":
            render(visuals, css, fonts, set(args.names), args.force)
        findings = check(visuals, css, fonts)
    except Fail as e:
        print("diagrams: %s" % e, file=sys.stderr)
        return 2
    for f in findings:
        print(f)
    if findings:
        print("diagrams: %d finding(s)" % len(findings), file=sys.stderr)
        return 1
    n = len(list(visuals.glob("*.svg")))
    print("diagrams: %d SVG(s) match their sources" % n)
    return 0


if __name__ == "__main__":
    sys.exit(main())
