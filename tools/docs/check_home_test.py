#!/usr/bin/env python3
"""Tests for check_home.py: the prose limit, the one-click rule and the stale door lists."""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import check_home  # noqa: E402

FM = '---\nsummary: "%s"\nbrief: b\naudience: [%s]\ndepth: %s\ncomponent: core\n---\n# %s\n'


def doors(lists=None):
    lists = lists or {}
    out = ""
    for a in check_home.AUDIENCES:
        out += "- **%s**\n\n    [//]: # (doors:begin %s)\n%s\n    [//]: # (doors:end)\n\n" % (a, a, lists.get(a, ""))
    return out


class Home(unittest.TestCase):
    def tree(self, index_body, pages=()):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        root = Path(d.name)
        (root / "index.md").write_text(FM % ("Home.", "evaluate", "1", "Home") + index_body)
        for name, aud, depth in pages:
            (root / name).write_text(FM % ("About " + name + ".", aud, depth, "Title of " + name) + "\nBody.\n")
        return root

    def run_check(self, root, write=False):
        return check_home.check(root, write=write)[0]

    def test_clean_after_write(self):
        root = self.tree("Intro.\n\n" + doors(), [("a.md", "evaluate, audit", "2"), ("b.md", "operate", "3")])
        self.assertTrue(any("stale" in f for f in self.run_check(root)))
        self.assertEqual(self.run_check(root, write=True), [])
        self.assertEqual(self.run_check(root), [])
        text = (root / "index.md").read_text()
        self.assertEqual(text.count("(a.md)"), 2)        # evaluate and audit
        self.assertNotIn("b.md", text)                    # depth 3 is not on a door

    def test_missing_depth2_page_fails(self):
        root = self.tree("Intro.\n\n" + doors(), [("a.md", "operate", "2")])
        self.run_check(root, write=True)
        (root / "c.md").write_text(FM % ("New.", "operate", "2", "New") + "\nBody.\n")
        f = self.run_check(root)
        self.assertTrue(any("operate door does not link c.md" in x for x in f), f)

    def test_prose_limit(self):
        base = len(check_home.prose("# Home\n\n" + doors()))      # the heading and the door titles
        room = check_home.PROSE_MAX_WORDS - base
        root = self.tree(" ".join(["word"] * (room + 1)) + "\n\n" + doors())
        f = self.run_check(root)
        self.assertTrue(any("%d words of prose" % (check_home.PROSE_MAX_WORDS + 1) in x for x in f), f)
        root = self.tree(" ".join(["word"] * room) + "\n\n" + doors())
        self.run_check(root, write=True)
        self.assertEqual(self.run_check(root), [])

    def test_lists_figures_and_comments_are_not_prose(self):
        body = ('Intro.\n\n<figure class="clr-diagram" markdown>\n' + "long words " * 200 + "\n</figure>\n\n"
                + "<!-- " + "hidden " * 200 + "-->\n\n" + doors())
        root = self.tree(body, [("a.md", "evaluate", "2")])
        self.run_check(root, write=True)
        self.assertEqual(self.run_check(root), [])

    def test_missing_door(self):
        root = self.tree("Intro.\n")
        f = self.run_check(root)
        self.assertEqual(sum("no door for" in x for x in f), 4)


if __name__ == "__main__":
    unittest.main()
