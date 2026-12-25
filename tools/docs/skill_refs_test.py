#!/usr/bin/env python3
"""Tests for skill_refs.py (work package DOC-12). Run: python tools/docs/skill_refs_test.py"""
import re
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import skill_refs  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
FAMILY = "Han" + "gar"  # built, not written: namecheck scans this file too
RX_SRC = (ROOT / skill_refs.NAMECHECK).read_text(encoding="utf-8")
SKILL = ROOT / skill_refs.SKILL_DIR

ERRORS = """# a comment
codes:
  # ---- a group
  - code: DG-X
    component: gate
    where: HTTP 400, with max_age in the body
    meaning: "It means <this>: \\"quoted\\"."
    cause: 'It''s the cause.'
    fix: A fix. # a trailing comment
    source: internal/x.go
"""


def page(summary, body, depth=2, audience="[operate]"):
    return ('---\nsummary: "%s"\nbrief: "A brief."\naudience: %s\ndepth: %d\ncomponent: install\n---\n\n%s\n'
            % (summary, audience, depth, body))


def tiny_root(tmp):
    """A repository with the pages skill_refs.py copies, a navigation and an errors.yaml."""
    root = Path(tmp)
    docs = root / "docs"
    uris = [src for src, _ in skill_refs.PROMPTS + skill_refs.PAGES]
    nav = "\n".join("  - Page %d: %s" % (i, u) for i, u in enumerate(uris))
    (root / "mkdocs.yml").write_text("site_name: x\nsite_url: https://docs.example.test\nnav:\n%s\ntheme: x\n" % nav)
    for u in uris:
        (docs / u).parent.mkdir(parents=True, exist_ok=True)
        (docs / u).write_text(page("About " + u, "# T\n\nSee [the other](other.md) for {{ clearance_registry }}, "
                                    "{{ clearance_tag }}."))
    (docs / "other.md").write_text(page("Other", "# Other\n\nauthor only", audience="[author]"))
    (docs / "errors.yaml").write_text(ERRORS)
    nc = root / skill_refs.NAMECHECK
    nc.parent.mkdir(parents=True, exist_ok=True)
    nc.write_text(RX_SRC)  # the pattern is read from namecheck's source
    return root


class Parse(unittest.TestCase):
    def test_errors_parser_matches_pyyaml_on_the_real_file(self):
        try:
            import yaml
        except ImportError:
            self.skipTest("PyYAML not installed (the docs CI job has it)")
        path = ROOT / "docs" / "errors.yaml"
        self.assertEqual(skill_refs.parse_errors(path.read_text(encoding="utf-8")),
                         yaml.safe_load(path.read_text(encoding="utf-8")))

    def test_errors_parser_shapes(self):
        e = skill_refs.parse_errors(ERRORS)["codes"][0]
        self.assertEqual(e["meaning"], 'It means <this>: "quoted".')
        self.assertEqual(e["cause"], "It's the cause.")
        self.assertEqual(e["fix"], "A fix.")
        self.assertEqual(e["where"], "HTTP 400, with max_age in the body")

    def test_errors_parser_refuses_what_it_cannot_read(self):
        with self.assertRaisesRegex(ValueError, "does not read"):
            skill_refs.parse_errors("codes:\n  - code: X\n    fix: >-\n      folded\n")
        with self.assertRaisesRegex(ValueError, "cannot read"):
            skill_refs.parse_errors("codes:\n  - code: X\n     fix: indented wrong\n")

    def test_blank_and_comment_only_fields_are_rejected(self):
        import hooks_errors
        base = "codes:\n  - code: X\n    component: c\n    where: w\n    meaning: m\n    cause: c\n"
        doc = skill_refs.parse_errors(base + "    fix: # TODO\n")
        with self.assertRaisesRegex(ValueError, "X has no fix"):
            hooks_errors.validate("errors.yaml", doc)
        with self.assertRaisesRegex(ValueError, "cannot read"):  # a bare `fix:` is refused by the parser itself
            skill_refs.parse_errors(base + "    fix:\n")
        with self.assertRaisesRegex(ValueError, "X has no component"):
            hooks_errors.validate("e.yaml", {"codes": [{"code": "X", "component": None, "where": "w",
                                                        "meaning": "m", "cause": "c", "fix": "f"}]})

    def test_nav(self):
        mk = 'nav:\n  - Home: index.md\n  - Group:\n      - "A: quoted": a/b.md\n  - Ext: https://x\ntheme: x\n'
        self.assertEqual(skill_refs.nav(mk), [("index.md", "Home"), ("a/b.md", "A: quoted")])


class Titles(unittest.TestCase):
    def test_only_a_first_block_heading_is_the_title(self):
        self.assertEqual(skill_refs._h1("\n# Real title\n\nText.\n"), "Real title")
        self.assertIsNone(skill_refs._h1("<!-- a note -->\n\n# Style Guide\n"))
        self.assertIsNone(skill_refs._h1("Text first.\n\n# Later\n"))

    def test_with_no_heading_the_title_is_the_file_name_as_mkdocs_makes_it(self):
        self.assertEqual(skill_refs._file_title("visuals/diagram-style.md"), "Diagram style")
        self.assertEqual(skill_refs._file_title("gate/index.md"), "Gate")


class HereText(unittest.TestCase):
    def test_here_texts_match_the_map(self):
        try:
            sys.path.insert(0, str(ROOT / "tools" / "docs"))
            import hooks_map
        except ImportError:
            self.skipTest("mkdocs and PyYAML not installed (the docs CI job has them)")
        want = {p["id"]: p["text"] for p in hooks_map.load(ROOT / "docs")["parts"] if p["id"] != "overview"}
        self.assertEqual(skill_refs.here_texts(ROOT / "docs"), want)


class Generate(unittest.TestCase):
    def test_write_then_check_then_stale(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = tiny_root(tmp)
            names = skill_refs.write(root)
            self.assertIn("operate-bundle.md", names)
            self.assertIn("errors.md", names)
            self.assertEqual(skill_refs.check(root), [])
            refs = root / skill_refs.SKILL_DIR / skill_refs.REFS
            install = (refs / "pages" / "install.md").read_text()
            self.assertIn("Source: https://docs.example.test/install/chart.md", install)
            self.assertIn("(https://docs.example.test/install/other.md)", install)  # relative link made absolute
            self.assertIn("ghcr.io/jfillman", install)  # the fixed placeholders are filled
            self.assertIn("{{ clearance_tag }}", install)  # the release ones are not
            bundle = (refs / "operate-bundle.md").read_text()
            self.assertNotIn("author only", bundle)
            errors = (refs / "errors.md").read_text()
            self.assertIn("### DG-X", errors)
            self.assertIn("Page: https://docs.example.test/e/DG-X/", errors)
            self.assertIn("/e/DG-X.md", bundle)  # the generated code page is in the bundle

            (root / "docs" / "install" / "chart.md").write_text(page("Changed", "# T\n\nnew words"))
            (refs / "stray.md").write_text("x")
            found = skill_refs.check(root)
            self.assertTrue(any("pages/install.md: differs" in f for f in found), found)
            self.assertTrue(any("stray.md: not generated" in f for f in found), found)
            skill_refs.write(root)
            self.assertEqual(skill_refs.check(root), [])
            self.assertFalse((refs / "stray.md").exists())


class Omission(unittest.TestCase):
    def test_a_page_naming_a_family_product_is_omitted_and_linked_live(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = tiny_root(tmp)
            (root / "docs" / "upgrade" / "notes-by-release.md").write_text(page("Up", "# Up\n\nRuns on the %s platform." % FAMILY))
            names = skill_refs.write(root)
            self.assertNotIn("pages/upgrade-notes-by-release.md", names)
            self.assertIn("pages/install.md", names)
            refs = root / skill_refs.SKILL_DIR / skill_refs.REFS
            self.assertFalse((refs / "pages" / "upgrade-notes-by-release.md").exists())
            index = (refs / "pages" / "README.md").read_text()
            self.assertIn("<https://docs.example.test/upgrade/notes-by-release/>", index)
            self.assertIn("`install.md`", index)
            self.assertNotIn(FAMILY, index)
            self.assertEqual(skill_refs.omitted_pages(root), [("upgrade/notes-by-release.md", "https://docs.example.test/upgrade/notes-by-release/")])
            self.assertEqual(skill_refs.check(root), [])

    def test_staleness_is_still_detected_when_a_page_becomes_omitted(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = tiny_root(tmp)
            skill_refs.write(root)
            self.assertEqual(skill_refs.check(root), [])
            (root / "docs" / "upgrade" / "notes-by-release.md").write_text(page("Up", "# Up\n\nSee %s.io." % FAMILY.lower()))
            found = skill_refs.check(root)
            self.assertTrue(any("pages/upgrade-notes-by-release.md: not generated" in f for f in found), found)
            self.assertTrue(any("pages/README.md: differs" in f for f in found), found)

    def test_live_url(self):
        self.assertEqual(skill_refs.live_url("a/b.md", "https://x/"), "https://x/a/b/")
        self.assertEqual(skill_refs.live_url("a/index.md", "https://x/"), "https://x/a/")
        self.assertEqual(skill_refs.live_url("index.md", "https://x/"), "https://x/")

    def test_pattern_is_read_from_namecheck(self):
        rx = skill_refs.family_names(ROOT)
        self.assertTrue(rx.search("see %s.io" % FAMILY.lower()) and rx.search("the %s platform" % FAMILY) and not rx.search(FAMILY.lower() + "s"))


class TheSkill(unittest.TestCase):
    def test_committed_references_are_current(self):
        self.assertEqual(skill_refs.check(ROOT), [])

    def test_skill_md_front_matter(self):
        text = (SKILL / "SKILL.md").read_text(encoding="utf-8")
        m = re.match(r"^---\n(.*?)\n---\n", text, re.S)
        self.assertIsNotNone(m, "SKILL.md opens with front matter")
        fields = dict(re.findall(r"^([a-z-]+):\s*(.*)$", m.group(1), re.M))
        self.assertEqual(fields.get("name"), SKILL.name)  # the open format: name matches the folder
        self.assertRegex(fields["name"], r"^[a-z0-9]+(-[a-z0-9]+)*$")
        self.assertTrue(0 < len(fields.get("description", "")) <= 1024)
        self.assertLess(len(text.split("\n")), 500, "keep SKILL.md short; deep content goes in references/")

    def test_every_reference_skill_md_names_exists_and_each_is_named(self):
        text = (SKILL / "SKILL.md").read_text(encoding="utf-8")
        named = set(re.findall(r"references/[\w./-]+\.md", text))
        for ref in named:
            self.assertTrue((SKILL / ref).is_file(), ref)
        generated = {"references/" + n for n in skill_refs.references(ROOT)}
        self.assertEqual(generated - named, set(), "SKILL.md names every reference")

    def test_skill_md_links_the_live_page_of_each_omitted_page(self):
        text = (SKILL / "SKILL.md").read_text(encoding="utf-8")
        for src, url in skill_refs.omitted_pages(ROOT):
            self.assertIn(url, text, src)
            self.assertNotIn("references/pages/" + src, text)

    def test_only_release_placeholders_are_left(self):
        for name, text in skill_refs.references(ROOT).items():
            left = set(re.findall(r"\{\{[^}]*\}\}", text))
            self.assertLessEqual(left, {"{{ clearance_tag }}", "{{ clearance_version }}"}, name)


if __name__ == "__main__":
    unittest.main()
