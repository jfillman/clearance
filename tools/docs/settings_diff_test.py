#!/usr/bin/env python3
"""Tests for settings_diff.py: what a pull request's summary says, and what fails it."""
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).parent))
import settings_diff as d  # noqa: E402
import settings_ref as s  # noqa: E402

BASE = """\
# @docs level=1 feature=base
gate:
  seconds: 60
  old: x
"""
ROOT = Path(__file__).resolve().parents[2]


def run(head, base=BASE, text="", data=None):
    asked = []

    def ask():
        asked.append(1)
        return text, ""

    summary, failures = d.report(d.settings(base, None), d.settings(head, data), ask)
    return summary, failures, len(asked)


class Report(unittest.TestCase):
    def test_no_change_gives_no_output_and_asks_for_no_text(self):
        self.assertEqual(run(BASE), ("", [], 0))
        self.assertEqual(run("# a comment\n" + BASE.replace("seconds: 60", "seconds: 60  # one minute")), ("", [], 0))

    def test_added_removed_and_changed(self):
        summary, failures, _ = run(BASE.replace("seconds: 60", "seconds: 90").replace("  old: x\n", "  new: true\n"))
        self.assertEqual(failures, [])
        self.assertIn("1 added, 1 removed, 1 with another default, 0 with another level. **Settings now: 2** (before: 2).", summary)
        self.assertIn("### Added\n\n| Setting | Default | Level |\n|---|---|---|\n| <code>gate.new</code> | <code>true</code> | 1 |", summary)
        self.assertIn("### Removed\n\n| Setting | Default | Level |\n|---|---|---|\n| <code>gate.old</code> | <code>x</code> | 1 |", summary)
        self.assertIn("| <code>gate.seconds</code> | <code>60</code> | <code>90</code> | 1 |", summary)

    def test_another_level_alone_is_shown_and_does_not_fail(self):
        for mark, now in (("level=4 feature=base", "4"), ("level=1 feature=slack", "1, slack")):
            summary, failures, asked = run(BASE.replace("level=1 feature=base", mark))
            self.assertEqual((failures, asked), ([], 0))
            self.assertIn("0 added, 0 removed, 0 with another default, 2 with another level. **Settings now: 2**", summary)
            self.assertIn("### Another level\n\n| Setting | Before | Now |\n|---|---|---|\n| <code>gate.old</code> | 1 | %s |\n" % now, summary)
            self.assertNotIn("### Another default", summary)
        # with another default too, it is in both tables
        both = run(BASE.replace("level=1", "level=2").replace("60", "90"))[0]
        self.assertIn("| <code>gate.seconds</code> | <code>60</code> | <code>90</code> | 2 |", both)
        self.assertIn("| <code>gate.seconds</code> | 1 | 2 |", both)

    def test_false_is_not_zero(self):
        self.assertIn("1 with another default", run(BASE.replace("60", "0"), BASE.replace("60", "false"))[0])

    def test_a_setting_with_no_level_fails(self):
        summary, failures, _ = run(BASE + "newThing: 5\n", text="adds newThing")
        self.assertEqual(len(failures), 1, failures)
        self.assertTrue(failures[0].startswith("No level: newThing."), failures)
        self.assertIn("| <code>newThing</code> | <code>5</code> | none |", summary)
        # and when the level line is all that went
        self.assertTrue(run(BASE.replace("# @docs level=1 feature=base\n", ""))[1])

    def test_a_new_top_level_name_needs_the_text(self):
        head = BASE + "# @docs level=3 feature=slack\nnewThing:\n  enabled: false\n"
        for text in ("", "Adds a thing.", "newThings and my.newThing and new-newThing", "<!-- newThing -->"):
            summary, failures, _ = run(head, text=text)
            self.assertEqual(len(failures), 1, text)
            self.assertIn("then re-run the failed jobs", failures[0])
            self.assertIn("### Failed: New top-level name", summary)
        for text in ("Adds newThing.", "`newThing.enabled` turns it on", "title\nnewThing: why"):
            summary, failures, _ = run(head, text=text)
            self.assertEqual(failures, [], text)
            self.assertIn("| 3, slack |", summary)

    def test_a_new_name_under_an_old_one_needs_no_text(self):
        self.assertEqual(run(BASE + "  new: 1\n")[1:], ([], 0))

    def test_no_base_file(self):
        summary, failures, _ = run(BASE, base=None, text="gate")
        self.assertEqual(failures, [])
        self.assertIn("2 added, 0 removed", summary)

    def test_a_base_without_the_marks_or_the_descriptions(self):
        base = "a:\n  resources:\n    cpu: 1\n    memory: 2\n"
        head = "# @docs level=4 feature=base\n" + base
        described = "pages: [{sections: [{settings: [{set: a.resources, text: x}]}]}]"
        whole = d.settings(head, described)
        self.assertEqual(d.report(d.settings(base, None, whole=whole), whole, None), ("", []))
        self.assertEqual(sorted(d.settings(base, None)), ["a.resources.cpu", "a.resources.memory"])

    def test_hostile_names_defaults_and_text_are_escaped(self):
        head = BASE + '# @docs level=4 feature=base\n"a|b`c\\n::error::<img src=x>##[x]": "|`\\n</code><script>@x [y](http://z)"\n'
        summary, failures, _ = run(head, text="$(id) `x` ${{ github.token }}")
        row = next(line for line in summary.split("\n") if line.startswith("| <code>a"))
        self.assertEqual(row.count("|"), 4, row)
        for bad in ("<img", "<script", "`", "](", "http://", "::error", "@x"):
            self.assertNotIn(bad, summary)
        self.assertEqual(len(failures), 1)
        for bad in ("\n", "::", "##[", "<", "`"):
            self.assertNotIn(bad, failures[0])
        # a name that is a regular expression is looked for as it is written
        self.assertFalse(d.mentioned(".*", "anything"))

    def test_a_long_default_is_cut(self):
        summary = d.report({}, {"a": ("x" * 1000, (1, "base"))}, lambda: ("a", ""))[0]
        self.assertIn("x" * d.LONGEST + " &#40;cut&#41;</code>", summary)
        self.assertNotIn("x" * (d.LONGEST + 1), summary)


class Text(unittest.TestCase):
    """The pull request's text: GitHub's answer now, else the event's."""

    def ask(self, opener):
        with tempfile.TemporaryDirectory() as tmp:
            event = Path(tmp) / "event.json"
            event.write_text(json.dumps({"pull_request": {"number": 7, "title": "old", "body": None}}))
            with mock.patch.dict(os.environ, {"GITHUB_EVENT_PATH": str(event), "GITHUB_REPOSITORY": "o/r", "GH_TOKEN": "t"}):
                return d.request_text(opener=opener)

    def test_github_is_asked(self):
        seen = []

        def opener(request, timeout):
            seen.append((request.full_url, request.get_header("Authorization")))
            return io.BytesIO(json.dumps({"title": "new", "body": "newThing"}).encode())

        self.assertEqual(self.ask(opener), ("new\nnewThing", ""))
        self.assertTrue(seen[0][0].endswith("/repos/o/r/pulls/7"), seen)
        self.assertEqual(seen[0][1], "Bearer t")

    def test_without_an_answer_the_event_s_text_and_a_note(self):
        def opener(request, timeout):
            raise OSError("no network")

        text, note = self.ask(opener)
        self.assertEqual(text, "old\n")
        self.assertIn("a re-run does not see a later edit", note)


class Chart(unittest.TestCase):
    def test_the_total_is_the_pages(self):
        os.chdir(ROOT)
        head = d.settings(d.VALUES.read_text(), d.DATA.read_text())
        self.assertEqual(sorted(head), sorted(s.page_defaults()))
        said = [int(n) for p in s.OUT.glob("*.md") for n in re.findall(r"with (\d+) settings\.", p.read_text())]
        self.assertEqual(len(head), sum(said))
        self.assertEqual([n for n, (_, mark) in head.items() if not mark], [])

    def test_a_run_by_hand_between_the_commit_and_itself_writes_nothing(self):
        p = subprocess.run([sys.executable, "tools/docs/settings_diff.py", "--base", "HEAD", "--head", "HEAD"], cwd=ROOT,
                           capture_output=True, text=True, env={k: v for k, v in os.environ.items() if k != "GITHUB_STEP_SUMMARY"})
        self.assertEqual((p.returncode, p.stdout, p.stderr), (0, "", ""))


if __name__ == "__main__":
    unittest.main()
