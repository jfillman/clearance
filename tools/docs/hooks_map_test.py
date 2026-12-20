#!/usr/bin/env python3
"""Tests for hooks_map.py: every part of docs/visuals/components.yaml has its area in overview.svg, a page and a text
equivalent; a part with no area fails the build."""
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import hooks_map  # noqa: E402
from mkdocs.exceptions import PluginError  # noqa: E402

DOCS = Path(__file__).resolve().parents[2] / "docs"


class HooksMap(unittest.TestCase):
    def test_every_part_has_an_area_and_a_sentence(self):
        m = hooks_map.load(DOCS)
        ids = [p["id"] for p in m["parts"]]
        self.assertEqual(ids[0], "overview")
        self.assertEqual(len(ids), 11)
        self.assertNotIn("overview", [p["id"] for p in m["drawn"]])
        for p in m["parts"]:
            self.assertGreater(p["w"], 0)
            self.assertTrue(p["text"].startswith("This page is about "), p["text"])
            self.assertTrue((DOCS / p["page"]).is_file(), p["page"])
        self.assertTrue(m["flows"])
        self.assertEqual(len(m["viewbox"].split()), 4)

    def test_a_part_with_no_area_fails(self):
        with tempfile.TemporaryDirectory() as d:
            vis = Path(d) / "visuals"
            vis.mkdir()
            shutil.copy(DOCS / "visuals" / "components.yaml", vis)
            svg = (DOCS / "visuals" / "overview.svg").read_text(encoding="utf-8")
            (vis / "overview.svg").write_text(svg.replace('id="part-sdk"', 'id="part-gone"'), encoding="utf-8")
            with self.assertRaises(PluginError) as cm:
                hooks_map.load(d)
            self.assertIn("no area for part 'sdk'", str(cm.exception))


if __name__ == "__main__":
    unittest.main()
