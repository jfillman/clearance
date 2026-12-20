#!/usr/bin/env python3
"""Tests for diagrams.py check (no Node): the committed set is clean, and each way an SVG can drift from its source
is a finding. Also the post-processing a render applies (palette variables, stray colours)."""
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import diagrams  # noqa: E402

REPO = Path(__file__).resolve().parents[2]


class Check(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        shutil.copytree(REPO / "docs/visuals", root / "docs/visuals")
        shutil.copytree(REPO / "docs/stylesheets", root / "docs/stylesheets")
        self.root, self.visuals = root, root / "docs/visuals"
        self.css = root / "docs/stylesheets/clearance.css"
        self.mmd = sorted(p for p in self.visuals.glob("*.mmd") if p.name not in diagrams.SHARED)[0]

    def tearDown(self):
        self.tmp.cleanup()

    def findings(self):
        return diagrams.check(self.visuals, self.css)

    def test_the_committed_set_is_clean(self):
        self.assertEqual(self.findings(), [])
        self.assertEqual(diagrams.main(["--root", str(self.root), "check"]), 0)

    def test_a_source_changed_without_a_render_fails(self):
        self.mmd.write_text(self.mmd.read_text() + "\n%% an edit\n")
        f = self.findings()
        self.assertEqual(len(f), 1, f)
        self.assertIn("out of date with %s" % self.mmd.name, f[0])
        self.assertEqual(diagrams.main(["--root", str(self.root), "check"]), 1)

    def test_a_shared_file_changed_fails_every_mermaid_svg(self):
        cls = self.visuals / "classes.mmd"
        cls.write_text(cls.read_text() + "\n")
        n = len([p for p in self.visuals.glob("*.mmd") if p.name not in diagrams.SHARED])
        self.assertEqual(len([x for x in self.findings() if "out of date" in x]), n)

    def test_a_palette_change_fails_every_svg(self):
        self.css.write_text(self.css.read_text().replace("--clr-green: #2e8b57;", "--clr-green: #2e8b58;"))
        self.assertEqual(len([x for x in self.findings() if "out of date" in x]), len(list(self.visuals.glob("*.svg"))))

    def test_an_svg_edited_by_hand_fails(self):
        svg = self.mmd.with_suffix(".svg")
        svg.write_text(svg.read_text().replace("</svg>", "<!-- x --></svg>"))
        f = self.findings()
        self.assertEqual(len(f), 1, f)
        self.assertIn("edited after it was rendered", f[0])

    def test_a_source_with_no_svg_fails(self):
        self.mmd.with_suffix(".svg").unlink()
        self.assertIn("no %s" % self.mmd.with_suffix(".svg").name, self.findings()[0])

    def test_an_svg_with_no_stamp_fails(self):
        (self.visuals / "stray.svg").write_text('<svg xmlns="http://www.w3.org/2000/svg"></svg>\n')
        self.assertIn("no clearance-diagram stamp", self.findings()[0])

    def test_a_hand_drawn_svg_edited_without_restamping_fails(self):
        hand = self.visuals / "hand.svg"
        hand.write_text('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 10"><title>t</title><desc>d</desc>'
                        '<rect fill="#2e8b57"/></svg>\n')
        self.assertEqual(diagrams.main(["--root", str(self.root), "render", "hand"]), 0)
        self.assertIn("var(--clr-green)", hand.read_text())
        hand.write_text(hand.read_text().replace("</svg>", "<rect/></svg>"))
        self.assertIn("edited after it was rendered", self.findings()[0])


class HtmlSource(unittest.TestCase):
    """A diagram-design source (NAME.html): its <svg> is taken as it is, and check renders it again."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        shutil.copytree(REPO / "docs/visuals", root / "docs/visuals")
        shutil.copytree(REPO / "docs/stylesheets", root / "docs/stylesheets")
        self.root, self.visuals = root, root / "docs/visuals"
        self.css = root / "docs/stylesheets/clearance.css"
        self.html = sorted(self.visuals.glob("*.html"))[0]
        self.svg = self.html.with_suffix(".svg")

    def tearDown(self):
        self.tmp.cleanup()

    def findings(self):
        return diagrams.check(self.visuals, self.css)

    def test_the_svg_is_the_drawing_in_the_html(self):
        drawing = diagrams.extract_svg(self.html.read_text(), self.html)
        _, body = diagrams.split_stamp(self.svg.read_text())
        # Everything after the root element's palette block is the drawing as written, colours aside.
        inner = drawing[drawing.index(">") + 1:]
        light, _ = diagrams.palette(self.css.read_text())
        for value, var in diagrams.light_hex_to_var(light).items():
            inner = inner.replace(value, var)
        self.assertTrue(body.rstrip("\n").endswith(inner.strip()), "the SVG is not the HTML's drawing")
        self.assertIn('source=%s ' % self.html.name, self.svg.read_text().split("\n")[0])

    def test_a_source_changed_without_a_render_fails(self):
        self.html.write_text(self.html.read_text().replace("</svg>", "<rect x=\"1\"/></svg>"))
        f = self.findings()
        self.assertTrue(any("out of date with %s" % self.html.name in x for x in f), f)

    def test_a_restamped_svg_that_is_not_the_drawing_fails(self):
        m, body = diagrams.split_stamp(self.svg.read_text())
        body = body.replace("</svg>", "<rect/></svg>")
        self.svg.write_text(diagrams.stamp(self.html.name, m.group(2), body))
        f = self.findings()
        self.assertEqual(len(f), 1, f)
        self.assertIn("not the rendering of %s" % self.html.name, f[0])

    def test_render_writes_what_check_expects(self):
        self.svg.unlink()
        self.assertEqual(diagrams.main(["--root", str(self.root), "render", self.html.stem]), 0)
        self.assertEqual(self.findings(), [])

    def test_two_sources_for_one_diagram_fail(self):
        (self.visuals / (self.html.stem + ".mmd")).write_text("flowchart TB\n")
        with self.assertRaises(diagrams.Fail):
            self.findings()


class ExtractSvg(unittest.TestCase):
    def test_nested_svg_is_kept_whole(self):
        page = '<html><body><p>x</p><svg viewBox="0 0 1 1"><svg x="0"><rect/></svg><circle/></svg></body></html>'
        self.assertEqual(diagrams.extract_svg(page, "x"),
                         '<svg viewBox="0 0 1 1"><svg x="0"><rect/></svg><circle/></svg>')

    def test_two_drawings_fail(self):
        with self.assertRaises(diagrams.Fail):
            diagrams.extract_svg("<svg></svg><svg></svg>", "x")

    def test_no_drawing_fails(self):
        with self.assertRaises(diagrams.Fail):
            diagrams.extract_svg("<html></html>", "x")


class PostProcess(unittest.TestCase):
    def setUp(self):
        self.light, self.dark = diagrams.palette((REPO / "docs/stylesheets/clearance.css").read_text())
        self.fonts = REPO / "docs/stylesheets/fonts"

    def svg(self, inner):
        return ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 50" width="100%%" style="max-width: 100px">'
                "<title>t</title><desc>d</desc>%s</svg>" % inner)

    def test_palette_colours_become_variables(self):
        out = diagrams.post_process(self.svg('<rect fill="#2E8B57" stroke="rgb(46, 123, 166)"/>'), "d-x",
                                    self.light, self.dark, self.fonts, "x")
        self.assertIn('fill="var(--clr-green)"', out)
        self.assertIn('stroke="var(--clr-sky)"', out)
        self.assertIn('<svg id="d-x" width="100" height="50"', out)
        self.assertIn("@media (prefers-color-scheme: dark){#d-x{", out)

    def test_a_colour_outside_the_palette_fails(self):
        with self.assertRaises(diagrams.Fail):
            diagrams.post_process(self.svg('<rect fill="#ff00ff"/>'), "d-x", self.light, self.dark, self.fonts, "x")

    def test_no_title_or_description_fails(self):
        with self.assertRaises(diagrams.Fail):
            diagrams.post_process('<svg viewBox="0 0 1 1"><desc>d</desc></svg>', "d-x", self.light, self.dark,
                                  self.fonts, "x")

    def test_light_and_dark_name_the_same_variables(self):
        self.assertEqual(set(self.light), set(self.dark))
        for name in ("amber", "green", "red", "sky", "ink", "paper"):
            self.assertIn(name, self.light)


if __name__ == "__main__":
    unittest.main()
