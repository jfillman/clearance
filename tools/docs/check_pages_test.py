#!/usr/bin/env python3
"""Tests for check_pages.py: the negative cases (a 40-word summary, a card id in a navigation title)."""
import re
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import check_pages  # noqa: E402

GOOD = '''---
summary: "One short sentence."
brief: >-
  A short brief that
  wraps across lines.
audience: [operate, audit]
depth: 2
component: core
ids: [OS-6]
---
# Title
'''


def page(**over):
    """GOOD with the named fields replaced (a value) or removed (None), with a folded field's lines."""
    text = GOOD
    for k, v in over.items():
        text = re.sub(r"^%s:.*\n(?:[ ]+.*\n)*" % k, "", text, flags=re.M)
        if v is not None:
            text = text.replace("---\n", "---\n%s: %s\n" % (k, v), 1)
    return text


class CheckPages(unittest.TestCase):
    def test_good(self):
        self.assertEqual(check_pages.check_page("p.md", GOOD), [])

    def test_summary_of_40_words_fails(self):
        s = '"' + " ".join(["word"] * 40) + '"'
        f = check_pages.check_page("p.md", page(summary=s))
        self.assertEqual(len(f), 1)
        self.assertIn("summary is 40 words", f[0])

    def test_summary_of_25_words_passes(self):
        s = '"' + " ".join(["word"] * 25) + '"'
        self.assertEqual(check_pages.check_page("p.md", page(summary=s)), [])

    def test_brief_over_150_fails(self):
        text = GOOD.replace("A short brief that", " ".join(["word"] * 151))
        self.assertIn("brief is", check_pages.check_page("p.md", text)[0])

    def test_missing_field_fails(self):
        for key in check_pages.REQUIRED:
            f = check_pages.check_page("p.md", page(**{key: None}))
            self.assertTrue(any("missing " + key in x for x in f), (key, f))

    def test_no_front_matter_fails(self):
        self.assertIn("no front matter", check_pages.check_page("p.md", "# Title\n")[0])

    def test_unknown_audience_fails(self):
        self.assertIn("unknown audience", check_pages.check_page("p.md", page(audience="[operate, boss]"))[0])

    def test_bad_depth_and_component_fail(self):
        self.assertIn("depth", check_pages.check_page("p.md", page(depth="4"))[0])
        self.assertIn("unknown component", check_pages.check_page("p.md", page(component="nonsense"))[0])

    def test_nav_title_with_card_id_fails(self):
        mk = "site_name: x\nnav:\n  - Home: index.md\n  - Group:\n      - Installing on OpenShift (OS-6): a.md\n  - Verify (G-TF-3): b.md\ntheme:\n  name: material\n"
        f = check_pages.check_nav("mkdocs.yml", mk)
        self.assertEqual(len(f), 2)
        self.assertIn("OS-6", f[0])
        self.assertIn("G-TF-3", f[1])

    def test_nav_clean_and_scoped_to_nav(self):
        mk = "site_name: x\nnav:\n  - Home: index.md\n  - Group:\n      - The core: a.md\nextra:\n  - Thing (X-1): y\n"
        self.assertEqual(check_pages.check_nav("mkdocs.yml", mk), [])

    def test_list_summary_or_brief_fails(self):
        for key in ("summary", "brief"):
            f = check_pages.check_page("p.md", page(**{key: "[one, two]"}))
            self.assertTrue(any(key + " must be a string" in x for x in f), (key, f))

    def test_quoted_and_folded_text_stay_valid(self):
        text = page(summary="'It''s: a short one.'")
        self.assertEqual(check_pages.check_page("p.md", text), [])
        self.assertEqual(check_pages.check_page("p.md", GOOD.replace(">-", "|")), [])

    def test_nav_card_id_in_quoted_title_with_colon(self):
        mk = 'nav:\n  - "Verify: the gate (G-TF-3)": a.md\n  - \'Other: thing (OS-6)\': b.md\n  - "Fine: title": c.md\n'
        f = check_pages.check_nav("mkdocs.yml", mk)
        self.assertEqual(len(f), 2, f)
        self.assertIn("G-TF-3", f[0])
        self.assertIn("OS-6", f[1])

    def test_nav_scan_continues_past_column_zero_comment(self):
        mk = "nav:\n  - Home: index.md\n# a comment at column zero\n  - Verify (G-TF-3): b.md\ntheme:\n  - X (Y-1): z\n"
        f = check_pages.check_nav("mkdocs.yml", mk)
        self.assertEqual(len(f), 1, f)
        self.assertIn("G-TF-3", f[0])

    def test_nav_titles_parse_whole_keys(self):
        mk = 'nav:\n  - "A: b": x.md\n  - Plain Title: y.md\n  - Group:\n      - c.md\n'
        self.assertEqual([t for _, t in check_pages.nav_titles(mk)], ["A: b", "Plain Title", "Group"])

    def test_main_on_a_tree(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "docs").mkdir()
            (root / "docs" / "a.md").write_text(GOOD)
            (root / "mkdocs.yml").write_text("nav:\n  - A: a.md\n")
            self.assertEqual(check_pages.main(["--docs", str(root / "docs"), "--mkdocs", str(root / "mkdocs.yml")]), 0)
            (root / "docs" / "b.md").write_text("# no front matter\n")
            self.assertEqual(check_pages.main(["--docs", str(root / "docs"), "--mkdocs", str(root / "mkdocs.yml")]), 1)


if __name__ == "__main__":
    unittest.main()
