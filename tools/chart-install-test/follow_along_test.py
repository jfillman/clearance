#!/usr/bin/env python3
"""Tests of follow_along.py without a cluster: what counts as the output the page shows, and that a step which fails is
seen to fail.

Usage: python3 tools/chart-install-test/follow_along_test.py
"""
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import follow_along as fa  # noqa: E402

STEP = "## 1. Title {#step-1}\n\n**What you do.** Do.\n\n```shell\n%s\n```\n\n**What you should see.** This.\n\n%s\n"


class Matching(unittest.TestCase):
    def test_same(self):
        self.assertTrue(fa.matches("Synced Healthy 1.2.3\nok <count> head <hash>", "Synced Healthy 1.2.3\nok 12 head 0ab\n"))
        self.assertTrue(fa.matches("web-<id>   2/2   Running", "web-7d9-x   2/2     Running\n"))
        self.assertTrue(fa.matches("...\nend <n>", "a\nb\nend 4\n"))
        self.assertTrue(fa.matches("... denied request...", "error: x denied request: because\n"))

    def test_not_the_same(self):
        self.assertFalse(fa.matches("Synced Healthy", "Synced Progressing\n"))
        self.assertFalse(fa.matches("Synced Healthy", "Synced Healthy\nand another line\n"))
        self.assertFalse(fa.matches("Synced Healthy", ""))
        self.assertFalse(fa.matches("ok <count>", "ok\n"))
        self.assertFalse(fa.matches("version 1.2.3", "version 1x2.3\n"))
        self.assertFalse(fa.matches("...\nend", "end\nmore\n"))


class Running(unittest.TestCase):
    def run_step(self, do, see):
        step = fa.check_follow.steps(STEP % (do, see))[0]
        with tempfile.TemporaryDirectory() as work:
            term = fa.Terminal(work)
            try:
                fa.do_step(term, step)
            finally:
                if term.sh.poll() is None:
                    term.sh.stdin.close()
                    term.sh.wait(timeout=10)

    def test_a_step_passes_and_the_terminal_keeps_its_variables(self):
        self.run_step("X=5\necho done $X", "```text\ndone <n>\n```\n\n```shell\necho $X\n```\n\n```text\n5\n```")

    def test_a_command_that_fails(self):
        with self.assertRaisesRegex(fa.Failed, "a command failed"):
            self.run_step("false\necho done", "```text\ndone\n```")

    def test_an_output_that_is_not_the_page_s(self):
        with self.assertRaisesRegex(fa.Failed, "not what the page shows"):
            self.run_step("echo no", "```text\nyes\n```")
        with self.assertRaisesRegex(fa.Failed, "after 0 seconds the output is not what the page shows"):
            self.run_step("true", "```shell\necho no\n```\n\n```text\nyes\n```")

    def test_it_asks_again_only_where_the_page_says_so(self):
        # The command prints "no" the first time and "yes" the second.
        do = "F=$(mktemp)"
        see = "%s```shell\nif [ -s $F ]; then echo yes; else echo x > $F; echo no; fi\n```\n\n```text\nyes\n```"
        before, fa.SEE_EVERY = fa.SEE_EVERY, 0.1
        try:
            self.run_step(do, see % "While it says no, ask again,\nfor up to 1 minute.\n\n")
            with self.assertRaisesRegex(fa.Failed, "after 0 seconds"):
                self.run_step(do, see % "It can take a while.\n\n")
        finally:
            fa.SEE_EVERY = before


if __name__ == "__main__":
    unittest.main()
