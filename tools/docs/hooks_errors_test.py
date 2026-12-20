#!/usr/bin/env python3
"""Tests for hooks_errors.py: every generated page passes check_pages.py, the index lists every code, bad YAML fails."""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import check_pages  # noqa: E402
import hooks_errors  # noqa: E402

ERRORS = Path(__file__).resolve().parents[2] / "docs" / "errors.yaml"
ENTRY = """codes:
  - code: DG-X
    component: gate
    where: HTTP 400
    meaning: "It means <this>."
    cause: "A cause."
    fix: "A fix."
"""


class HooksErrorsTest(unittest.TestCase):
    def test_every_page_passes_the_front_matter_check(self):
        pages = hooks_errors.pages(ERRORS)
        self.assertGreater(len(pages), 60)
        for path, text in pages.items():
            self.assertEqual(check_pages.check_page(path, text), [], path)

    def test_a_page_per_code_and_the_index_lists_each(self):
        codes = hooks_errors.load(ERRORS)
        pages = hooks_errors.pages(ERRORS)
        index = pages["e/index.md"]
        for e in codes:
            self.assertIn("e/%s.md" % e["code"], pages)
            self.assertIn("[`%s`](%s.md)" % (e["code"], e["code"]), index)
        self.assertEqual(len(pages), len(codes) + 1)

    def test_angle_brackets_are_escaped(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "errors.yaml"
            p.write_text(ENTRY)
            page = hooks_errors.pages(p)["e/DG-X.md"]
        self.assertIn("&lt;this&gt;", page)
        self.assertNotIn("<this>", page.split("---\n\n", 1)[1])

    def test_a_missing_field_or_unknown_prefix_fails(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "errors.yaml"
            p.write_text(ENTRY.replace('    fix: "A fix."\n', ""))
            with self.assertRaisesRegex(ValueError, "no fix"):
                hooks_errors.pages(p)
            p.write_text(ENTRY.replace("DG-X", "ZZ-X"))
            with self.assertRaisesRegex(ValueError, "no group"):
                hooks_errors.pages(p)


if __name__ == "__main__":
    unittest.main()
