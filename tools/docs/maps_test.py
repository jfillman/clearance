#!/usr/bin/env python3
"""Tests for maps.py and hooks_maps.py: the map of the repository is right, and each thing the check is for is found."""
import copy
import json
import re
import sys
import unittest
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
import maps  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
DOCS = ROOT / "docs"


class Maps(unittest.TestCase):
    def setUp(self):
        self.data = maps.load("operate")

    def step(self, sid):
        return next(s for _, s in maps.steps(self.data) if s["id"] == sid)

    def found(self):
        return maps.check_map(self.data, DOCS, ROOT)

    def one(self, needle):
        f = self.found()
        self.assertTrue(any(needle in x for x in f), (needle, f))

    def test_the_map_is_right(self):
        self.assertEqual(self.found(), [])

    def test_a_setting_that_the_example_does_not_have(self):
        self.data["files"][0]["parts"][0]["text"] += "productDomian: x\n"
        self.one("productDomian is not in the example file")

    def test_a_setting_that_the_map_lost(self):
        parts = self.data["files"][1]["parts"]
        parts.remove(next(p for p in parts if p["id"] == "tls"))
        self.step("tls")["puts"] = []
        self.one("tls is in the example file and not here")

    def test_a_command_that_its_page_does_not_have(self):
        self.step("check")["code"][0]["text"] = "kubectl -n clearance exec deploy/clearance-core -- /clearance chain check"
        self.one("does not have: kubectl -n clearance exec")

    def test_a_link_to_no_section_and_to_no_page(self):
        self.step("disk")["link"] = ["start/installing.md#no-such", "x"]
        self.data["parts"]["core"]["link"] = ["no-such.md", "x"]
        self.one("no such section: start/installing.md#no-such")
        self.one("no such page: no-such.md")

    def test_too_many_words(self):
        self.step("disk")["text"] = "word " * 46
        self.one("46 words, the limit is 45")

    def test_a_field_that_asks_for_a_secret(self):
        self.data["fields"]["ns"]["label"] = "The password of your database"
        self.one("asks for a secret")

    def test_names_that_do_not_exist(self):
        self.step("disk").update(part="nowhere", fields=["nothing"])
        self.step("check")["text"] = "Ask [[nobody]]."
        for needle in ("no such part nowhere", "no such field nothing", "[[nobody]] is no field"):
            self.one(needle)

    def test_the_calculator_says_what_the_preflight_says(self):
        day, gb, ledger, days = maps.disk(self.data)
        page = (DOCS / "start/installing.md").read_text(encoding="utf-8")
        self.assertIn("about 8 GB a year", page)
        self.assertEqual((round(gb), round(day, -3)), (8, 7000))
        self.assertIn("full in about 100 days", page)
        self.assertEqual(round(days, -1), 100)
        self.assertLess(ledger, 1)

    def test_answers_go_into_the_files(self):
        one = yaml.safe_load(maps.files(self.data, {"ns": "build", "cidr": "10.9.0.0/16"})["clearance-values.yaml"])
        self.assertEqual(one["verifiers"], ["build/deploy-gate"])
        self.assertEqual(one["networkPolicy"]["postgres"]["to"][0]["ipBlock"]["cidr"], "10.9.0.0/16")

    def test_the_last_step_lets_the_plugin_and_the_waiting_job_in_and_keeps_the_ci_job(self):
        two = yaml.safe_load(maps.files(self.data, {"ns": "build", "appns": "shop"})["clearance-production-values.yaml"])
        self.assertEqual(two["verifiers"], ["build/deploy-gate", "argocd/argocd-repo-server"])
        self.assertEqual(two["providers"][0]["principals"], ["shop/default"])
        core = two["networkPolicy"]["core"]
        self.assertEqual(core["from"][0], {"namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "build"}}})
        self.assertEqual((len(core["from"]), len(core["metricsFrom"])), (3, 1))
        self.assertEqual(sorted(two["networkPolicy"]), ["core", "extraEgress"])

    def test_the_script_has_the_commands_and_no_settings(self):
        text = maps.script(self.data, ["install-it"], {})
        self.assertTrue(text.rstrip().endswith("/clearance chain verify"))
        self.assertNotIn("repoURL", text)

    def test_a_long_stage_is_in_groups(self):
        text = maps.block(self.data)
        self.assertIn("- People who can approve: steps 1 to 4", text)
        self.assertIn("- Switch it on and prove it: steps 10 to 13", text)
        del self.step("sign-in")["group"]
        self.one("ready-for-production: its first step is in no group")
        for _, s in maps.steps(self.data):
            s.pop("group", None)
        self.one("ready-for-production: 13 steps and no groups")

    def test_every_step_is_in_the_list(self):
        text = maps.block(self.data)
        for _, s in maps.steps(self.data):
            self.assertIn("**%s**" % s["title"], text)
            self.assertTrue(not s.get("link") or "](%s)" % s["link"][0] in text, s["id"])
        self.assertNotRegex(text, r"\[\[\w+\]\]")

    def test_the_prompt_gives_no_example_as_an_answer(self):
        self.assertIn("(none yet)", maps.block(self.data))

    def test_the_pages_data_runs_nothing_and_has_the_release(self):
        import hooks_maps
        data = hooks_maps.page_data(copy.deepcopy(self.data), lambda p: p[:-3] + "/")
        data["finish"]["text"] = "</script><script>alert(1)</script>"
        text = hooks_maps.script(data, "v9.8.7")
        self.assertEqual(text.count("<"), 2)
        out = json.loads(re.search(r">(.*)</script>$", text, re.S).group(1))
        self.assertEqual(self.link(out), "core/ledger/#ledger-alerts")
        self.assertIn("v9.8.7", out["routes"]["upgrade"]["steps"][0]["code"][0]["text"])

    def link(self, data):
        return next(s for _, s in maps.steps(data) if s["id"] == "alerts")["link"][0]


if __name__ == "__main__":
    unittest.main()
