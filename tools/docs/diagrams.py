#!/usr/bin/env python3
"""Render the docs' diagrams and check that every SVG is the rendering of its committed source (DOC-2).

  diagrams.py render [NAME ...] [--force]   re-render the diagrams in docs/visuals (authoring time; needs Node for
                                            Mermaid sources, through npx, never for the site build)
  diagrams.py check                         CI: every SVG matches its source (Python standard library only)

Sources live beside the SVG they render to, in docs/visuals/:

  NAME.mmd   a Mermaid source, rendered to NAME.svg by the pinned Mermaid CLI (MERMAID_CLI below) with the shared
             config (mermaid.json), theme CSS (theme.css) and node classes (classes.mmd)
  NAME.svg   with no NAME.mmd beside it: a hand-drawn SVG. Render checks its colours and restamps it

Render post-processes every SVG the same way: each light-palette colour becomes `var(--clr-NAME)`, and one style
block (`<style id="clr-palette">`) defines those variables for light and, under `prefers-color-scheme: dark`, for
dark, from docs/stylesheets/clearance.css. So one file follows the reader's theme whether it is loaded with <img> or
inlined. A colour outside the palette in the drawing fails the render.

Each SVG's first line is a stamp:

  <!-- clearance-diagram v1 source=NAME.mmd inputs=sha256:... svg=sha256:... ... -->

`inputs` hashes what the SVG was rendered from (the source, the shared config, theme and classes, the palette, the
renderer version and this pipeline's version); `svg` hashes the rest of the file. `check` recomputes both, so it
fails when a source (or the palette, or the config) changed and was not re-rendered, when an SVG was edited by hand
after rendering, and when a source has no SVG or an SVG no source and no hand-drawn stamp. It needs no Node.

Exit 0 clean, 1 findings, 2 usage or a render that failed.
"""
import argparse
import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

# The pinned renderer. Bumping it (or PIPELINE) changes every inputs hash: re-render all and commit the result.
MERMAID_CLI = "@mermaid-js/mermaid-cli@12.2.0"
# This file's post-processing version: bump when post_process or the palette block changes what it writes.
PIPELINE = "1"
STAMP_RX = re.compile(r"^<!-- clearance-diagram v1 source=(\S+) inputs=sha256:([0-9a-f]{64}) svg=sha256:([0-9a-f]{64})"
                      r"(?: [^\n]*)? -->$")
HAND_DRAWN = "hand-drawn"
SHARED = ("mermaid.json", "theme.css", "classes.mmd")
# The fonts embedded in each SVG for its labels (an SVG loaded with <img> cannot use the page's fonts).
FONTS = (("Geist", 400, "geist-latin-400-normal.woff2"), ("Geist", 600, "geist-latin-600-normal.woff2"))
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
    """What an SVG was rendered from. source is NAME.mmd, or HAND_DRAWN."""
    parts = [b"pipeline " + PIPELINE.encode(), palette_bytes(light, dark)]
    if source != HAND_DRAWN:
        parts += [b"renderer " + MERMAID_CLI.encode(), (visuals / source).read_bytes()]
        parts += [(visuals / s).read_bytes() for s in SHARED]
    return sha(*parts)


def split_stamp(text):
    first, sep, rest = text.partition("\n")
    m = STAMP_RX.match(first)
    return (m, rest) if m and sep else (None, text)


def stamp(source, inputs, body):
    svg = hashlib.sha256(body.encode()).hexdigest()
    how = ("hand-drawn: edit this file, then run make docs-diagrams" if source == HAND_DRAWN else
           "rendered by tools/docs/diagrams.py: edit %s, not this file" % source)
    return "<!-- clearance-diagram v1 source=%s inputs=sha256:%s svg=sha256:%s %s -->\n%s" % (
        source, inputs, svg, how, body)


# ---- check -----------------------------------------------------------------------------------------------------

def check(visuals, css):
    light, dark = palette(css.read_text(encoding="utf-8"))
    findings = []
    sources = {p.stem: p for p in visuals.glob("*.mmd") if p.name not in SHARED}
    svgs = {p.stem: p for p in visuals.glob("*.svg")}
    for name in sorted(set(sources) - set(svgs)):
        findings.append("%s: no %s.svg beside it: run `make docs-diagrams`" % (sources[name], name))
    for name, path in sorted(svgs.items()):
        m, body = split_stamp(path.read_text(encoding="utf-8"))
        if not m:
            findings.append("%s: no clearance-diagram stamp on its first line: render it with `make docs-diagrams`"
                            % path)
            continue
        source, inputs, svg = m.groups()
        if source == HAND_DRAWN:
            if name in sources:
                findings.append("%s: stamped hand-drawn but %s.mmd is beside it" % (path, name))
                continue
        elif source != name + ".mmd" or name not in sources:
            findings.append("%s: stamped from %s, which is not %s.mmd beside it" % (path, source, name))
            continue
        if inputs_hash(visuals, source, light, dark) != inputs:
            what = "its source, the shared config or the palette changed" if source != HAND_DRAWN else \
                "the palette or the pipeline changed"
            findings.append("%s: out of date with %s (%s since it was rendered): run `make docs-diagrams`"
                            % (path, source, what))
        if hashlib.sha256(body.encode()).hexdigest() != svg:
            findings.append("%s: edited after it was rendered (the file does not hash to its stamp): edit %s and "
                            "run `make docs-diagrams`" % (path, source if source != HAND_DRAWN else "it"))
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


def post_process(svg, svg_id, light, dark, fonts_dir, origin):
    """The rendered SVG with palette variables, the palette block, a sized root, and no stray colours."""
    mapping = light_hex_to_var(light)
    # Mermaid's own font embedding (Geist here) is replaced by the palette block's, which this pipeline controls.
    svg = re.sub(r'<style class="[^"]*font[^"]*">.*?</style>', "", svg, flags=re.S)
    svg = re.sub(r'<style id="clr-palette">.*?</style>', "", svg, flags=re.S)
    svg = svg.replace("\r\n", "\n")

    def repl(m):
        return mapping.get(norm_colour(m.group(0)), m.group(0))
    svg = COLOUR_RX.sub(repl, svg)
    # Unused effects Mermaid always defines (the drop shadows of its "neo" look) carry their own colours.
    svg = re.sub(r"<filter\b[^>]*>.*?</filter>", "", svg, flags=re.S)
    svg = re.sub(r"<defs>\s*</defs>", "", svg)
    # Colours left in the drawing (outside style blocks) are a finding; Mermaid's stylesheet keeps rules for
    # elements a flowchart never draws, and those are left alone.
    drawing = re.sub(r"<style\b.*?</style>", "", svg, flags=re.S)
    stray = sorted(set(COLOUR_RX.findall(drawing)))
    if stray:
        raise Fail("%s: colours outside the palette in the drawing: %s (use the classes in classes.mmd or a "
                   "--clr-* colour)" % (origin, ", ".join(stray)))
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
    for need, why in (("<title", "a title (accTitle: in a Mermaid source)"),
                      ("<desc", "a description (accDescr: in a Mermaid source)")):
        if need not in svg:
            raise Fail("%s: no %s" % (origin, why))
    return svg.strip() + "\n"


def mermaid_config(visuals, light):
    cfg = json.loads((visuals / "mermaid.json").read_text(encoding="utf-8"))

    def sub(v):
        if isinstance(v, dict):
            return {k: sub(x) for k, x in v.items()}
        if isinstance(v, str) and v.startswith("clr-") and v[4:] in light:
            return light[v[4:]]
        return v
    cfg = sub(cfg)
    cfg["themeCSS"] = (visuals / "theme.css").read_text(encoding="utf-8")
    return cfg


def with_classes(visuals, source_text, light):
    """The source with the shared node classes appended, their clr-NAME colours as light hex."""
    classes = (visuals / "classes.mmd").read_text(encoding="utf-8")
    classes = re.sub(r"\bclr-([a-z0-9-]+)\b", lambda m: light.get(m.group(1), m.group(0)), classes)
    return source_text.rstrip("\n") + "\n" + classes


def render(visuals, css, fonts_dir, names, force):
    light, dark = palette(css.read_text(encoding="utf-8"))
    sources = sorted(p for p in visuals.glob("*.mmd") if p.name not in SHARED)
    hand = sorted(p for p in visuals.glob("*.svg") if not (visuals / (p.stem + ".mmd")).exists())
    if names:
        sources = [p for p in sources if p.stem in names]
        hand = [p for p in hand if p.stem in names]
    todo = []
    for src in sources:
        out = visuals / (src.stem + ".svg")
        inputs = inputs_hash(visuals, src.name, light, dark)
        if not force and out.exists():
            m, body = split_stamp(out.read_text(encoding="utf-8"))
            if m and m.group(2) == inputs and hashlib.sha256(body.encode()).hexdigest() == m.group(3):
                continue
        text = src.read_text(encoding="utf-8")
        for need in ("accTitle:", "accDescr"):
            if need not in text:
                raise Fail("%s: needs %s (the SVG's title and text description)" % (src, need))
        todo.append((src, out, inputs))
    for p in hand:
        m, body = split_stamp(p.read_text(encoding="utf-8"))
        svg_id = "d-" + p.stem
        new = stamp(HAND_DRAWN, inputs_hash(visuals, HAND_DRAWN, light, dark),
                    post_process(body, svg_id, light, dark, fonts_dir, p))
        if new != p.read_text(encoding="utf-8"):
            p.write_text(new, encoding="utf-8")
            print("restamped %s (hand-drawn)" % p)
    if not todo:
        print("diagrams: every Mermaid source is current")
        return
    if not shutil.which("npx"):
        raise Fail("rendering Mermaid sources needs Node (npx): install Node, or render on a machine that has it")
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        font_css = tmp / "fonts.css"
        font_css.write_text("".join(
            '@font-face{font-family:"%s";font-weight:%d;font-style:normal;src:url(data:font/woff2;base64,%s) '
            'format("woff2");}\n' % (fam, w, base64.b64encode((fonts_dir / f).read_bytes()).decode())
            for fam, w, f in FONTS))
        jobs = []
        for src, out, _ in todo:
            inp = tmp / src.name
            inp.write_text(with_classes(visuals, src.read_text(encoding="utf-8"), light), encoding="utf-8")
            jobs.append({"id": "d-" + src.stem, "input": str(inp), "output": str(tmp / (src.stem + ".raw.svg"))})
        spec = tmp / "jobs.json"
        spec.write_text(json.dumps({"config": mermaid_config(visuals, light), "fontCss": str(font_css),
                                    "jobs": jobs}))
        script = Path(__file__).resolve().parent / "render_mermaid.mjs"
        r = subprocess.run(["npx", "-y", "-p", MERMAID_CLI, "node", str(script), str(spec)])
        if r.returncode != 0:
            raise Fail("the Mermaid render failed (exit %d)" % r.returncode)
        for (src, out, inputs), job in zip(todo, jobs):
            raw = Path(job["output"]).read_text(encoding="utf-8")
            body = post_process(raw, job["id"], light, dark, fonts_dir, src)
            out.write_text(stamp(src.name, inputs, body), encoding="utf-8")
            print("rendered %s -> %s" % (src, out))


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("render", help="re-render the diagrams (needs Node for Mermaid sources)")
    r.add_argument("names", nargs="*", help="only these diagrams (file names without extension)")
    r.add_argument("--force", action="store_true", help="re-render sources whose SVG is already current")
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
            findings = check(visuals, css)
        else:
            findings = check(visuals, css)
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
