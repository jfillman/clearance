#!/usr/bin/env python3
"""Tests for hooks_map.py: every part of docs/visuals/components.yaml has its `part-<id>` group in overview.svg (the
map's contract), a page and a text equivalent; the inline map links every part; a part with no group fails the build."""
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import hooks_map  # noqa: E402
from mkdocs.exceptions import PluginError  # noqa: E402

DOCS = Path(__file__).resolve().parents[2] / "docs"


def urls():
    return {p.relative_to(DOCS).as_posix(): p.relative_to(DOCS).with_suffix("").as_posix() + "/"
            for p in DOCS.rglob("*.md")}


class HooksMap(unittest.TestCase):
    def test_every_part_is_linked_in_the_inline_map(self):
        m = hooks_map.load(DOCS, urls())
        ids = [p["id"] for p in m["parts"]]
        self.assertEqual(len(ids), 11)
        self.assertNotIn("overview", [p["id"] for p in m["strip"]])
        svg = m["svg"]
        self.assertTrue(svg.startswith("<svg"), svg[:40])
        self.assertNotIn("@font-face", svg)
        self.assertNotIn("prefers-color-scheme", svg)  # inline, the map takes the page's colours (DOC-20)
        self.assertNotIn('role="img"', svg)
        for p in m["parts"]:
            self.assertTrue(p["text"].startswith("This page is about "), p["text"])
            self.assertTrue((DOCS / p["page"]).is_file(), p["page"])
            self.assertIn('href="%s/%s" class="clr-map__part" data-part="%s"'
                          % (hooks_map.BASE, p["url"], p["id"]), svg)

    def test_the_page_part_is_marked(self):
        m = hooks_map.load(DOCS, urls())

        class Page:
            meta = {"component": "gate"}

        ctx = hooks_map.on_page_context({"base_url": ".."}, Page(), {"extra": {"clr_map": m}})
        self.assertEqual(ctx["clr_map_here"]["id"], "gate")
        self.assertEqual(ctx["clr_map_svg"].count('aria-current="location"'), 1)
        self.assertIn('class="clr-map__part clr-map__part--here" aria-current="location" data-part="gate"',
                      ctx["clr_map_svg"])
        self.assertNotIn(hooks_map.BASE, ctx["clr_map_svg"])
        Page.meta = {"component": "overview"}
        ctx = hooks_map.on_page_context({"base_url": "."}, Page(), {"extra": {"clr_map": m}})
        self.assertNotIn("aria-current", ctx["clr_map_svg"])

    def test_a_part_with_no_group_fails(self):
        with tempfile.TemporaryDirectory() as d:
            vis = Path(d) / "visuals"
            vis.mkdir()
            shutil.copy(DOCS / "visuals" / "components.yaml", vis)
            svg = (DOCS / "visuals" / "overview.svg").read_text(encoding="utf-8")
            (vis / "overview.svg").write_text(svg.replace('id="part-sdk"', 'id="part-gone"'), encoding="utf-8")
            with self.assertRaises(PluginError) as cm:
                hooks_map.load(d, urls())
            self.assertIn('no <g id="part-sdk"', str(cm.exception))


if __name__ == "__main__":
    unittest.main()
