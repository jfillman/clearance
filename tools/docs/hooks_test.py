#!/usr/bin/env python3
"""Tests for hooks.py (work package DOC-7). Run: python tools/docs/hooks_test.py"""
import os
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import hooks  # noqa: E402


def page(uri, depth, audience, words, title=None):
    body = "# " + (title or uri) + "\n\n" + "word " * words
    return {"src_uri": uri, "title": title or uri, "body": body, "copy": "",
            "meta": {"summary": "S " + uri, "depth": depth, "audience": audience}}


class Hooks(unittest.TestCase):
    def test_figure_becomes_its_text(self):
        src = ('---\nsummary: x\n---\n# T\n\n<figure class="d"><svg><text>NOISE</text></svg>'
               '<img src="a.svg" alt="alt words"><figcaption>The caption.</figcaption>'
               '<p>Hidden &amp; described.</p></figure>\n\nAfter.\n')
        out = hooks.markdown_copy(src)
        self.assertTrue(out.startswith("---\nsummary: x\n---\n"))
        self.assertIn("> Diagram: alt words The caption. Hidden & described.", out)
        self.assertNotIn("NOISE", out)
        self.assertNotIn("<figure", out)

    def test_the_map_sentence_opens_the_copy(self):
        config = {"extra": {"clr_map": {"by_id": {
            "gate": {"id": "gate", "text": "This page is about the deployment gate."},
            "overview": {"id": "overview", "text": "This page is about the whole of Clearance."}}}}}
        src = "---\ncomponent: gate\n---\n# T\n\nBody.\n"
        here = hooks.here_text(config, {"component": "gate"})
        self.assertEqual(hooks.markdown_copy(src, here),
                         "---\ncomponent: gate\n---\nThis page is about the deployment gate.\n\n# T\n\nBody.\n")
        self.assertIsNone(hooks.here_text(config, {"component": "overview"}))
        self.assertIsNone(hooks.here_text({}, {"component": "gate"}))

    def test_tokens(self):
        self.assertEqual(hooks.tokens("a b c d"), 5)  # 4 x 1.35 = 5.4, nearest

    def test_depth_order_and_reduction(self):
        pages = [page("a.md", 3, ["operate"], 600), page("b.md", 2, ["operate"], 100), page("c.md", 3, ["audit"], 5)]
        text, mode, _ = hooks.build_bundle("operate", pages, "https://x/", 10000)
        self.assertEqual(mode, "full")
        self.assertLess(text.index("b.md"), text.index("a.md"))  # depth 2 before depth 3
        self.assertNotIn("c.md", text)
        text, mode, size = hooks.build_bundle("operate", pages, "https://x/", 400)
        self.assertEqual(mode, "depth 3 as summary")
        self.assertIn("Full page: https://x/a.md", text)
        self.assertLessEqual(size, 400)

    def test_over_limit_fails(self):
        pages = [page("b.md", 2, ["operate"], 1000)]
        with self.assertRaises(ValueError):
            hooks.build_bundle("operate", pages, "https://x/", 500)

    def test_code_examples_keep_their_markup(self):
        src = ("---\nsummary: s\n---\n# T\n\n```html\n<figure class=\"clr-diagram\">\n<img alt=\"x\" src=\"a.svg\">\n"
               "</figure>\n<script>keep()</script>\n```\n\n!!! note\n    ~~~\n    <svg>kept</svg>\n    ~~~\n\n"
               "Inline `<style>p{}</style>` stays.\n\n<figure><img alt=\"Real\" src=\"b.svg\"></figure>\n<script>gone()</script>\n")
        out = hooks.markdown_copy(src)
        self.assertIn('<figure class="clr-diagram">', out)
        self.assertIn("<script>keep()</script>", out)
        self.assertIn("<svg>kept</svg>", out)
        self.assertIn("`<style>p{}</style>`", out)
        self.assertIn("> Diagram: Real", out)
        self.assertNotIn("gone()", out)

    def test_standalone_svg_script_style_dropped(self):
        src = "---\nsummary: s\n---\n# T\n\n<svg><text>x</text></svg>\n<script>alert(1)</script>\n<style>p{}</style>\nkept\n"
        out = hooks.markdown_copy(src)
        for bad in ("<svg", "<script", "<style", "alert(1)"):
            self.assertNotIn(bad, out)
        self.assertIn("kept", out)

    def test_bundle_links_are_absolute(self):
        body = "See [p](packet.md#a), [e](../e/DG-X.md), [web](https://x.test/y), [top](#here) and [abs](/z.md)."
        out = hooks.absolute_links(body, "https://docs.example/", "guide/verify.md")
        self.assertIn("(https://docs.example/guide/packet.md#a)", out)
        self.assertIn("(https://docs.example/e/DG-X.md)", out)
        self.assertIn("(https://x.test/y)", out)
        self.assertIn("(#here)", out)
        self.assertIn("(/z.md)", out)

    def test_release_tag(self):
        os.environ.pop("CLEARANCE_RELEASE_TAG", None)
        self.assertEqual(hooks.release_tag("/nonexistent"), "main")
        os.environ["CLEARANCE_RELEASE_TAG"] = "v9.9.9"
        try:
            self.assertEqual(hooks.release_tag("/nonexistent"), "v9.9.9")
        finally:
            del os.environ["CLEARANCE_RELEASE_TAG"]

    def test_names_notice(self):
        for tag, want in {"v0.78.0": "0.78.0", "v0.78.9": "0.78.9", "v0.79.0": "", "v0.100.0": "", "v1.0.0": "", "main": ""}.items():
            self.assertEqual(hooks.names_notice(tag), want, tag)

    def test_bundle_names_the_version(self):
        text, _, _ = hooks.build_bundle("operate", [page("b.md", 2, ["operate"], 5)], "https://x/", 1000, "v1.2.3")
        self.assertIn("Clearance version: v1.2.3", text.split("\n---\n")[0])

    def setUp(self):
        self._registry = os.environ.pop("CLEARANCE_REGISTRY", None)  # the default registry, whatever the shell has

    def tearDown(self):
        if self._registry is not None:
            os.environ["CLEARANCE_REGISTRY"] = self._registry
        else:
            os.environ.pop("CLEARANCE_REGISTRY", None)  # leave the shell as it was

    def test_fill_release(self):
        text = "chart {{ clearance_version }}, image {{ clearance_registry }}/clearance:{{ clearance_tag }}, {{ clearance_repo }}"
        self.assertEqual(hooks.fill_release(text, "v1.2.3"),
                         "chart 1.2.3, image ghcr.io/jfillman/clearance:v1.2.3, jfillman/clearance")
        self.assertEqual(hooks.fill_release("no placeholder", "main"), "no placeholder")
        self.assertEqual(hooks.fill_release("{{ steps.hold.outputs.clearance }}", "main"),
                         "{{ steps.hold.outputs.clearance }}")  # a GitHub Actions expression is not ours

    def test_fill_release_refuses(self):
        for tag in ("main", "v1.2.3-rc.1", "1.2.3"):  # not a published release
            with self.assertRaises(ValueError):
                hooks.fill_release("{{ clearance_tag }}", tag)
        for typo in ("{{clearance_tag}}", "{{ clearance_tga }}", "{{ clearance-version }}", "{{  Clearance_tag }}",
                     "{{ clearance tag }}", "{{ clearance_ tag }}", "{{ clearance }}"):
            with self.assertRaises(ValueError, msg=typo):
                hooks.fill_release("x " + typo, "v1.2.3")

    def test_registry_override(self):
        os.environ["CLEARANCE_REGISTRY"] = "registry.example/team"
        self.assertEqual(hooks.fill_release("{{ clearance_registry }}", "v1.2.3"), "registry.example/team")

    def test_fill_meta(self):
        meta = {"summary": "Install {{ clearance_tag }}", "audience": ["operate"], "depth": 2}
        out = {k: hooks.fill_meta(v, "v1.2.3", k) for k, v in meta.items()}
        self.assertEqual(out["summary"], "Install v1.2.3")
        self.assertEqual(out["depth"], 2)
        with self.assertRaises(ValueError):
            hooks.fill_meta({"brief": "{{ clearance_tg }}"}, "v1.2.3", "brief")

if __name__ == "__main__":
    unittest.main()
