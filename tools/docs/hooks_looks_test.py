#!/usr/bin/env python3
"""Tests for the light and dark switch (DOC-20): the two dark blocks of clearance.css, the fixed-look diagrams and the
<picture> the pages get. Needs mkdocs installed (the hook imports it)."""
import re
import unittest
from pathlib import Path

import diagrams
import hooks_looks

REPO = Path(__file__).resolve().parents[2]


class Looks(unittest.TestCase):
    def test_the_two_dark_blocks_are_the_same(self):
        css = (REPO / "docs/stylesheets/clearance.css").read_text(encoding="utf-8")
        blocks = [re.search(re.escape(sel) + r" \{([^}]*)\}", css).group(1).strip()
                  for sel in (':root:not([data-clr-scheme="light"])', ':root[data-clr-scheme="dark"]')]
        self.assertEqual(blocks[0], blocks[1])

    def test_dark_is_for_the_screen_only(self):
        css = (REPO / "docs/stylesheets/clearance.css").read_text(encoding="utf-8")
        self.assertIn('@media (prefers-color-scheme: dark) {\n@media screen {\n:root:not([data-clr-scheme="light"]) {', css)
        self.assertIn('@media screen {\n:root[data-clr-scheme="dark"] {', css)
        self.assertEqual(css.count(':root[data-clr-scheme="dark"]'), 1)

    def test_every_diagram_gives_a_file_of_each_look(self):
        light, dark = diagrams.palette((REPO / "docs/stylesheets/clearance.css").read_text(encoding="utf-8"))
        for path in sorted((REPO / "docs/visuals").glob("*.svg")):
            for look, colours in (("light", light), ("dark", dark)):
                out = diagrams.fixed_look(path.read_text(encoding="utf-8"), look)
                self.assertTrue(out.startswith("<svg "), path.name)
                self.assertNotIn("prefers-color-scheme", out, path.name)
                self.assertIn("--clr-paper:%s;" % colours["paper"], out, path.name)
                self.assertEqual(out.count("--clr-paper:"), 1, path.name)
                self.assertIn("color-scheme:%s;}" % look, out, path.name)

    def test_a_file_without_a_palette_block_fails(self):
        with self.assertRaises(diagrams.Fail):
            diagrams.fixed_look("<svg></svg>", "dark")

    def test_a_diagram_image_gets_both_looks(self):
        out = hooks_looks.with_looks('<p><img alt="a" src="../../visuals/tiers.svg" /></p>', "start/tiers/",
                                     {"visuals/tiers"})
        self.assertIn('<picture class="clr-screen"><source data-clr-look="light" media="(prefers-color-scheme: light)" '
                      'srcset="../../visuals/tiers.light.svg"><source data-clr-look="dark" '
                      'media="(prefers-color-scheme: dark)" srcset="../../visuals/tiers.dark.svg">'
                      '<img alt="a" src="../../visuals/tiers.svg" /></picture>'
                      '<img class="clr-print" alt="a" src="../../visuals/tiers.light.svg" />', out)

    def test_other_images_are_left_alone(self):
        html = '<img src="assets/clearance-mark.svg"><img src="https://example.com/visuals/tiers.svg">'
        self.assertEqual(hooks_looks.with_looks(html, "", {"visuals/tiers"}), html)


if __name__ == "__main__":
    unittest.main()
