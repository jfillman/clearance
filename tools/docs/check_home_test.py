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

    def test_cap_order_and_more(self):
        names = ["start/s%d.md" % i for i in range(3)] + ["m%d.md" % i for i in range(4)] + ["ai/x.md", "ai/y.md"]
        root = self.tree("Intro.\n\n" + doors(), [(n, "operate", "2") for n in names if "/" not in n])
        for sub in ("start", "ai"):
            (root / sub).mkdir()
        for n in names:
            if "/" in n:
                (root / n).write_text(FM % ("About " + n + ".", "operate", "2", "Title of " + n) + "\nBody.\n")
        self.assertEqual(self.run_check(root, write=True), [])    # a link inside More is still one click from the door
        text = (root / "index.md").read_text()
        top, more = text.split("<details markdown><summary>More</summary>")
        more = more.split("</details>")[0]
        self.assertEqual(top.count("(start/s"), 3)
        self.assertEqual(top.count("(m"), 2)                      # five links in all: start pages first, then the rest
        self.assertEqual(top.count("- ["), 5)
        self.assertEqual([l.split("](")[1].split(")")[0] for l in more.splitlines() if l.strip().startswith("- [")],
                         ["m2.md", "m3.md", "ai/x.md", "ai/y.md"])   # the AI pages come last, under More
        self.assertEqual(text.count("<details"), 1)               # only operate has more than five

    def test_ai_pages_under_more_even_when_few(self):
        root = self.tree("Intro.\n\n" + doors(), [("a.md", "audit", "2")])
        (root / "ai").mkdir()
        (root / "ai/p.md").write_text(FM % ("AI.", "audit", "2", "AI") + "\nBody.\n")
        self.run_check(root, write=True)
        top, more = (root / "index.md").read_text().split("<summary>More</summary>")
        self.assertIn("(a.md)", top)
        self.assertNotIn("ai/p.md", top)
        self.assertIn("(ai/p.md)", more)

    def test_a_page_missing_from_more_fails(self):
        names = ["m%d.md" % i for i in range(7)]
        root = self.tree("Intro.\n\n" + doors(), [(n, "operate", "2") for n in names])
        self.run_check(root, write=True)
        text = (root / "index.md").read_text()
        (root / "index.md").write_text("\n".join(l for l in text.splitlines() if "(m6.md)" not in l) + "\n")
        self.assertTrue(any("does not link m6.md" in x for x in self.run_check(root)))

    def test_missing_door(self):
        root = self.tree("Intro.\n")
        f = self.run_check(root)
        self.assertEqual(sum("no door for" in x for x in f), 4)


if __name__ == "__main__":
    unittest.main()
