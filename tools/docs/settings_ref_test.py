#!/usr/bin/env python3
"""Tests for settings_ref.py: what fails the check, on the real chart with one thing changed, and how a row reads."""
import copy
import json
import sys
import unittest
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).parent))
import settings_ref as s  # noqa: E402

VALUES = (s.CHART / "values.yaml").read_text()
SCHEMA = json.loads((s.CHART / "values.schema.json").read_text())
DATA = yaml.safe_load(s.DATA.read_text())


class Check(unittest.TestCase):
    def problems(self, values=VALUES, data=DATA):
        try:
            s.build(values, SCHEMA, data)
        except s.Problems as e:
            return str(e).split("\n")
        return []

    def changed(self, old, new):
        self.assertEqual(VALUES.count(old), 1, old)
        return VALUES.replace(old, new)

    def entry(self, data, name):
        return next(e for p in data["pages"] for x in p["sections"] for e in x["settings"] if e["set"] == name)

    def test_the_chart_as_it_is_passes(self):
        self.assertEqual(self.problems(), [])

    def test_a_new_top_level_key_without_a_level_fails(self):
        bad = self.problems(VALUES + "\nnewThing: 5\n")
        self.assertTrue(any(b.startswith("newThing: no level") for b in bad), bad)

    def test_a_new_setting_with_no_text_fails(self):
        with_level = self.problems(VALUES + "\n# @docs level=4 feature=base\nnewThing: 5\n")
        self.assertEqual(with_level, ["newThing: no text. Add it to tools/docs/settings.yaml"])
        nested = self.problems(self.changed("  expireSeconds: 60\n", "  expireSeconds: 60\n  newThing: 5\n"))
        self.assertEqual(nested, ["gate.newThing: no text. Add it to tools/docs/settings.yaml"])

    def test_an_entry_with_empty_text_fails(self):
        data = copy.deepcopy(DATA)
        self.entry(data, "productDomain")["text"] = " "
        self.assertEqual(self.problems(data=data), ["productDomain: no text, or more than one line"])

    def test_an_empty_default_with_no_class_fails(self):
        for klass in (None, "sometimes", {"default": "1", "means": "2", "from": "VERSION: ."}):
            data = copy.deepcopy(DATA)
            self.entry(data, "gate.agentLogins")["empty"] = klass
            self.assertIn("gate.agentLogins: its default is empty. Say which kind", self.problems(data=data)[0])

    def test_a_condition_that_brings_its_own_with_or_backticks_fails(self):
        for text, ok in (("with web.enabled", False), ("`web.enabled`", False), ("web.enabled, or the route's own `enabled`", True)):
            bad = []
            sr.empty_words("x", {"required": text}, bad)
            self.assertEqual(not bad, ok, text)

    def test_a_default_that_becomes_empty_needs_a_class(self):
        for empty in ('""', "[]", "{}", "0", "null"):
            bad = self.problems(self.changed("  expireSeconds: 60\n", "  expireSeconds: %s\n" % empty))
            self.assertIn("gate.expireSeconds: its default is empty", bad[0])

    def test_a_class_on_a_default_that_is_not_empty_fails(self):
        bad = self.problems(self.changed('  breakglassMaxTTL: ""\n', "  breakglassMaxTTL: 2h\n"))
        self.assertEqual(bad, ["gate.breakglassMaxTTL: it says what empty means, and its default is not empty"])

    def test_a_program_default_is_tied_to_its_source(self):
        data = copy.deepcopy(DATA)
        empty = self.entry(data, "gate.breakglassMaxTTL")["empty"]
        empty["from"] = "internal/gate/breakglass.go: MaxBreakglassTTL = 5 * time.Hour"
        self.assertIn("internal/gate/breakglass.go no longer has", self.problems(data=data)[0])
        del empty["from"]
        self.assertIn("needs `from`", self.problems(data=data)[0])

    def test_a_setting_that_is_gone_fails(self):
        bad = self.problems(self.changed("  expireSeconds: 60\n", ""))
        self.assertEqual(bad, ["gate.expireSeconds: it is in tools/docs/settings.yaml and not in the chart"])

    def test_two_entries_for_one_setting_fail(self):
        data = copy.deepcopy(DATA)
        data["pages"][0]["sections"][0]["settings"].append({"set": "gate.expireSeconds", "text": "Again."})
        self.assertEqual(self.problems(data=data), ["gate.expireSeconds: two entries describe it"])

    def test_a_level_line_must_sit_on_a_key_and_name_a_known_feature(self):
        self.assertIn("this @docs line is not directly above a key", self.problems(VALUES + "\n# @docs level=4 feature=base\n")[0])
        bad = self.problems(VALUES.replace("# @docs level=3 feature=slack\nslack:", "# @docs level=3 feature=slak\nslack:"))
        self.assertTrue(any("its feature 'slak' is not in" in b for b in bad), bad)

    def test_a_feature_that_is_on_by_default_fails(self):
        bad = self.problems(self.changed("web:\n  enabled: false\n", "web:\n  enabled: true\n"))
        self.assertEqual(bad, ["feature web: web.enabled is on by default, so the feature is not off until you turn it on"])

    def test_every_feature_names_its_switch(self):
        """PyYAML reads a bare `on:` as true, so a misspelt key would quietly check nothing."""
        for f in DATA["features"]:
            self.assertIn("switch", f if not f.get("chart") else {"switch": 1}, f["id"])
            self.assertTrue(f.get("with") or f["switch"], f["id"])


class Rows(unittest.TestCase):
    def test_braces(self):
        self.assertEqual(s.expand("{a,b}.x.{c,d}"), ["a.x.c", "a.x.d", "b.x.c", "b.x.d"])

    def test_a_default_reads_back_as_itself(self):
        for value in ("", "off", "1h", "8080", "53", "a: b", "true", [], {}, None, 0, 5, False, ["0.0.0.0/0"], {"a": "b"}):
            self.assertTrue(s.same(yaml.safe_load(s.literal(value)), value), value)

    def test_a_row_reads_back_from_the_page(self):
        m = s.ROW.match("| `a.b`<br>`c.d` | `x` or `y` | `[443, 6443]`, then `9` | 4 | Text. |")
        self.assertEqual(m.groups(), ("`a.b`<br>`c.d`", "[443, 6443]"))

    def test_levels(self):
        self.assertEqual(s.level_words([(1, "base")], DATA), "1")
        self.assertEqual(s.level_words([(3, "slack")], DATA), "3, Slack")
        self.assertEqual(s.level_words([(4, "base"), (3, "web"), (3, "slack")], DATA), "4; 3 with Web UI, Slack")

    def test_a_wrong_default_on_a_page_is_found(self):
        """What `rendered` compares, without helm."""
        given = {"a": {"b": 5, "c": False}, "d": ""}
        self.assertEqual(s.compare_defaults(given, {"a.b": 5, "a.c": False, "d": "", "gone": None})[1], [])
        self.assertEqual(s.compare_defaults(given, {"a.b": 6, "a.c": 0})[1], [
            "a.b: Helm gives 5, the pages say 6", "a.c: Helm gives False, the pages say 0", "d: Helm gives '', the pages say nothing"])

    def test_the_pages_hold_every_setting(self):
        shown = s.page_defaults()
        for leaf, value in s.leaves(yaml.safe_load(VALUES)):
            parent = next((n for n in shown if leaf == n or leaf.startswith(n + ".")), None)
            self.assertIsNotNone(parent, leaf)
            if parent == leaf:
                self.assertTrue(s.same(shown[leaf], value), leaf)


if __name__ == "__main__":
    unittest.main()
