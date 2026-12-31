#!/usr/bin/env python3
"""Tests of rename.py: python3 tools/modulepath/rename_test.py"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from rename import rewrite  # noqa: E402

OLD, NEW = "github.com/jfillman/clearance", "clearancehq.dev/clearance"


class Rewrite(unittest.TestCase):
    def check(self, path, before, after, release=False):
        got, _ = rewrite(path, before, release)
        self.assertEqual(got, after)
        self.assertEqual(rewrite(path, got, release)[0], got, "a second run changes it again")

    def test_the_path_is_rewritten(self):
        for before in ('import "%s/client"\n', "module %s\n", "module %s/extauthz\n", 'const m = "%s"\n',
                       "one module, `%s`, built\n", "%s/sdk/gate\n", "go install %s/tools/x@vX.Y.Z\n"):
            self.check("a.txt", before % OLD, before % NEW)

    def test_a_link_an_image_and_a_longer_name_stay(self):
        for text in (f"https://{OLD}/blob/main/x.md", "ghcr.io/jfillman/clearance:v1.2.3", f"{OLD}-ui/x", f"{OLD}.git",
                     f"example.{OLD}", f"[{OLD}](https://{OLD})", "jfillman/clearance/gate@abc"):
            self.check("a.md", text, text)

    def test_the_path_inside_a_regular_expression(self):
        self.check("a.yaml", r"'^github\.com/jfillman/clearance/(a|b)$'", r"'^clearancehq\.dev/clearance/(a|b)$'")

    def test_a_released_version_keeps_the_path_its_tag_declares(self):
        text = f"go install {OLD}/cmd/clearance@v0.76.0"
        self.check("a.md", text, text)
        self.check("a.md", text, text, release=True)

    def test_the_latest_release_is_held_until_the_release_change(self):
        for version in ("latest", "{{ clearance_tag }}", "v$RELEASE"):
            text = f'go install "{OLD}/cmd/clearance@{version}"'
            self.check("a.md", text, text)
            self.check("a.md", text, text.replace(OLD, NEW), release=True)

    def test_no_go_file_keeps_the_old_path(self):
        self.check("a.go", f"// {OLD}/cmd/clearance-verify@latest", f"// {NEW}/cmd/clearance-verify@latest")

    def test_history_stays(self):
        self.check("CHANGELOG.md", f"`{OLD}/client`", f"`{OLD}/client`")

    def test_the_upgrade_note_names_both_paths(self):
        note = f"## Go module path {{#go-module-path}}\n\n`{OLD}`, github\\.com/jfillman/clearance(?!x)\n\n"
        self.check("a.md", f"{OLD}\n{note}## Next\n{OLD}\n", f"{NEW}\n{note}## Next\n{NEW}\n")
        self.check("changes/breaking/sep-19-module-path.md", f"`{OLD}`", f"`{OLD}`")

    def test_a_kept_mention_names_its_line_and_reason(self):
        self.assertEqual(rewrite("a.md", f"x\n{OLD}/cmd/clearance@latest\n")[1], [(2, "held")])


if __name__ == "__main__":
    unittest.main()
