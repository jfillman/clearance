#!/usr/bin/env python3
"""Tests of check_follow.py, with the negative cases: a step that lacks one of its four parts fails, and so on.

Usage: python3 tools/docs/check_follow_test.py
"""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import check_follow as cf  # noqa: E402

PARTS = {
    "do": "**What you do.** Run it.\n\n```shell\nmake it\n```\n",
    "see": "**What you should see.** One line.\n\n```shell\nshow it\n```\n\n```text\nok <n>\n## not a heading\n```\n",
    "fix": "**If you do not.** Run `make it` again.\n",
    "more": "**Read more:** [the page](../page.md)\n",
}


def body(**change):
    return "\n".join(v for v in dict(PARTS, **change).values() if v)


def step(n=1, **change):
    return "## %d. Title {#step-%d}\n\n%s" % (n, n, body(**change))


class CheckFollow(unittest.TestCase):
    def run_check(self, follow=None, page=None, home=None, five=None):
        with tempfile.TemporaryDirectory() as d:
            docs = Path(d)
            (docs / "start").mkdir()
            (docs / "start/follow-along.md").write_text("# Follow along\n\n" + (follow or step()))
            (docs / "page.md").write_text(page or "# Page\n\n[back](start/follow-along.md#step-1)\n\n## A\n")
            (docs / "index.md").write_text(home or "[Go](start/follow-along.md)\n<div class=\"grid clr-doors\">\n")
            if five:
                (docs / "start/five.md").write_text(five)
            return cf.check(docs)[0]

    def finds(self, findings, text):
        self.assertTrue(any(text in f for f in findings), "%r is not in %s" % (text, findings))

    def test_a_whole_step_passes(self):
        self.assertEqual(self.run_check(), [])

    def test_a_step_without_one_of_its_parts_fails(self):
        for key, label in zip(PARTS, cf.PARTS):
            with self.subTest(label):
                self.finds(self.run_check(follow=step(**{key: ""})), "step 1 (Title) has no part **%s**" % label)

    def test_a_second_step_is_checked_too(self):
        page = "# Page\n\n[1](start/follow-along.md#step-1) [2](start/follow-along.md#step-2)\n\n## A\n"
        self.assertEqual(self.run_check(follow=step() + "\n" + step(2), page=page), [])
        self.finds(self.run_check(follow=step() + "\n" + step(2, see=""), page=page), "step 2 (Title) has no part")

    def test_an_empty_part_fails(self):
        self.finds(self.run_check(follow=step(fix="**If you do not.**\n")), "says nothing in **If you do not.**")
        self.finds(self.run_check(follow=step(do="**What you do.** Think.\n")), "no command and no file to copy")
        self.finds(self.run_check(follow=step(see="**What you should see.** It works.\n")), "shows no output")

    def test_a_command_is_followed_by_what_it_prints(self):
        bad = "**What you should see.** It.\n\n```text\nok\n```\n\n```shell\nshow it\n```\n"
        self.finds(self.run_check(follow=step(see=bad)), "is followed by the text block it prints")

    def test_a_comment_in_a_command_fails(self):
        for command in ("make it   # your name here", "# first\nmake it", "make it #now", "#TODO", "make it;#now", "echo 'a' # b"):
            do = "**What you do.** Run it.\n\n```shell\n%s\n```\n" % command
            self.finds(self.run_check(follow=step(do=do)), "has a comment (#) in a command in **What you do.**")
        fine = "**What you do.** Run it.\n\n```shell\nmake it#1 '#x' ${#y}\nprint 'keep # this' \"and # this\"\n```\n"
        self.assertEqual(self.run_check(follow=step(do=fine)), [])

    def test_other_text_and_another_order_fail(self):
        first = step().replace("**What you do.**", "Some words first.\n\n**What you do.**")
        self.finds(self.run_check(follow=first), "text before its first part")
        self.finds(self.run_check(follow=step(do=PARTS["see"], see=PARTS["do"])), "in this order")
        self.finds(self.run_check(follow=step(fix=PARTS["fix"] + "\n**Also:** more\n")), "in this order")

    def test_read_more_is_one_link(self):
        two = "**Read more:** [the page](../page.md) and [the page](../page.md)\n"
        self.finds(self.run_check(follow=step(more=two)), "is one link and nothing else")
        after = PARTS["more"] + "\nAnd some more text.\n"
        self.finds(self.run_check(follow=step(more=after)), "is one link and nothing else")
        self.finds(self.run_check(follow=step(fix="**If you do not.** See [the page](../page.md).\n")), "has 2 links")

    def test_a_step_longer_than_a_screen_fails(self):
        long = "**What you do.** Run it.\n\n```shell\n%s\n```\n" % "\n".join(["make it"] * cf.STEP_MAX_LINES)
        self.finds(self.run_check(follow=step(do=long)), "does not fit on one screen")

    def test_the_numbers_and_anchors(self):
        self.finds(self.run_check(follow=step(2)), "the heading must be: ## 1. <title> {#step-1}")

    def test_the_way_back(self):
        self.finds(self.run_check(page="# Page\n\n## A\n\n[back](start/follow-along.md#step-1)\n"), "leads back to step 1")
        self.finds(self.run_check(page="# Page\n\n[back](start/follow-along.md#step-2)\n\n## A\n"), "leads back to step 1")
        code = "```text\n## not a section\n```\n\n"
        self.assertEqual(self.run_check(page="# Page\n\n" + code + "[back](start/follow-along.md#step-1)\n\n## A\n"), [])
        self.finds(self.run_check(page="# Page\n\n```text\n[back](start/follow-along.md#step-1)\n```\n\n## A\n"), "leads back to step 1")

    def test_the_home_page_links_it_above_the_doors(self):
        below = "<div class=\"grid clr-doors\">\n[Go](start/follow-along.md)\n"
        self.finds(self.run_check(home=below), "above the doors")

    def test_a_five_minute_page_opens_with_a_step(self):
        self.assertEqual(self.run_check(five="# Five\n\n## Do it\n\n" + body() + "\n## What it is\n\nWords.\n"), [])
        self.finds(self.run_check(five="# Five\n\n## What it is\n\nWords.\n"), "the first section (What it is) has no part")

    def test_the_repository(self):
        self.assertEqual(cf.check(Path(__file__).parents[2] / "docs")[0], [])


if __name__ == "__main__":
    unittest.main()
