#!/usr/bin/env python3
"""Tests for check_pages.py: the negative cases (a 40-word summary, a card id in a navigation title, a depth-2 page
with no leading diagram, a component that is not a part, a part no page names, an unplaced code directory)."""
import io
import re
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest import mock
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import check_pages  # noqa: E402

GOOD = '''---
summary: "One short sentence."
brief: >-
  A short brief that
  wraps across lines.
audience: [operate, audit]
depth: 3
component: core
ids: [OS-6]
---
# Title
'''


FIGURE = """<figure class="clr-diagram" markdown>
![The life of a change](visuals/x.svg)
<figcaption>The life of a change.</figcaption>
<details class="clr-diagram-text"><summary>The diagram in words</summary>
A change is described, held or cleared, applied, reported, and recorded at every step.
</details>
</figure>
"""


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

    def test_a_card_number_in_the_text_fails(self):
        for text in ("Since C-10 the feed is signed.", "## Kind packs (SDK-2, beta)", "the G-ARGO-10c switch", "AP-C1 fields",
                     "```\nclearance gate drift   # experimental (SDK-11)\n```", "| G-TF-2 | the outcome route |"):
            f = check_pages.check_cards("docs/p.md", "p.md", GOOD + text + "\n")
            self.assertEqual(len(f), 1, (text, f))
            self.assertIn("docs/p.md:%d: " % (GOOD.count("\n") + text.count("\n", 0, text.find("SDK-11")) + 1), f[0])

    def test_what_is_not_a_card_number_passes(self):
        for text in ("ECDSA P-256 over SHA-256, UTF-8", "rule R007 and DG-STATE", "## The feed {#the-feed-c-10}",
                     "[the feed](gate/x.md#the-feed-c-10)", "CVE-2026-1", "levels L1 and L2, tier T0", "version 1-2", "count=N: record N-1"):
            self.assertEqual(check_pages.check_cards("docs/p.md", "p.md", GOOD + text + "\n"), [], text)
        self.assertEqual(check_pages.check_cards("docs/adr/0001.md", "adr/0001.md", "C-10 was decided"), [])

    def test_a_fixed_version_in_a_command_fails(self):
        for cmd in ("helm install clearance oci://ghcr.io/jfillman/charts/clearance --version 0.75.0 -n clearance",
                    "helm upgrade clearance --version=0.75.0 oci://ghcr.io/jfillman/charts/clearance",
                    "helm upgrade clearance oci://ghcr.io/jfillman/charts/clearance \\\n  --version 0.75.0",
                    "clearance upgrade check --url https://c.example.com \\\n  --to v0.75.0"):
            f = check_pages.check_versions("docs/p.md", "p.md", GOOD + "\n" + cmd + "\n")
            self.assertEqual(len(f), 1, (cmd, f))
            self.assertIn("docs/p.md:%d: a fixed Clearance version" % (GOOD.count("\n") + 2), f[0])

    def test_a_fixed_version_in_quotes_fails(self):
        chart = "oci://ghcr.io/jfillman/charts/clearance"
        app = "argocd app create clearance --repo ghcr.io/jfillman/charts "
        source = "sources:\n  - chart: clearance\n    targetRevision: "
        for q in "\"'":
            for text in ("helm install clearance %s --version %s0.75.0%s" % (chart, q, q),
                         "helm upgrade clearance --version=%s0.75.0%s %s" % (q, q, chart),
                         "helm upgrade clearance %s%s%s --version %sv0.75.0%s" % (q, chart, q, q, q),
                         "clearance upgrade check --to %sv0.75.0%s" % (q, q),
                         "clearance upgrade check --to=%sv0.75.0%s" % (q, q),
                         app + "--helm-chart clearance --revision %s0.75.0%s" % (q, q),
                         app + "--revision=%s0.75.0%s --helm-chart %sclearance%s" % (q, q, q, q),
                         source + "%s0.75.0%s" % (q, q)):
                f = check_pages.check_versions("docs/p.md", "p.md", text + "\n")
                self.assertEqual(len(f), 1, (text, f))

    def test_quoted_placeholders_and_other_charts_pass(self):
        chart = "oci://ghcr.io/jfillman/charts/clearance"
        other = "argocd app create db --repo https://charts.example.com "
        source = "sources:\n  - chart: %s\n    targetRevision: "
        for q in "\"'":
            for text in ("helm install clearance %s --version %s{{ clearance_version }}%s" % (chart, q, q),
                         "helm install db oci://registry.example.com/charts/postgres --version %s1.2.3%s" % (q, q),
                         "clearance upgrade check --to %s{{ clearance_tag }}%s" % (q, q),
                         "argocd app set clearance --helm-chart clearance --revision %s{{ clearance_version }}%s" % (q, q),
                         other + "--helm-chart %spostgres%s --revision %s1.2.3%s" % (q, q, q, q),
                         source % "clearance" + "%s{{ clearance_version }}%s" % (q, q),
                         source % "postgres" + "%s1.2.3%s" % (q, q)):
                self.assertEqual(check_pages.check_versions("docs/p.md", "p.md", text + "\n"), [], text)

    def test_each_command_on_a_line_is_judged_alone(self):
        ours = "helm install clearance oci://ghcr.io/jfillman/charts/clearance --version "
        other = "helm install db oci://registry.example.com/charts/postgres --version 1.2.3"
        for sep in ("; ", " && ", " || ", " | "):
            for text in (ours + "{{ clearance_version }}" + sep + other, other + sep + ours + "{{ clearance_version }}",
                         "clearance upgrade check --url https://c.example.com" + sep + "tool --to 1.2.3"):
                self.assertEqual(check_pages.check_versions("docs/p.md", "p.md", text + "\n"), [], text)
            for text in (ours + "0.75.0" + sep + other, other + sep + ours + "0.75.0"):
                self.assertEqual(len(check_pages.check_versions("docs/p.md", "p.md", text + "\n")), 1, text)

    def test_a_version_from_the_build_or_in_prose_passes(self):
        text = ("helm install clearance oci://ghcr.io/jfillman/charts/clearance --version {{ clearance_version }}\n"
                "clearance upgrade check --to {{ clearance_tag }} --provider argocd-agent=0.74.0\n"
                "Since 0.75.0 the chart refuses to render without `productDomain`.\n")
        self.assertEqual(check_pages.check_versions("docs/p.md", "p.md", text), [])
        note = "helm upgrade clearance oci://ghcr.io/jfillman/charts/clearance --version 0.76.1\n"
        self.assertEqual(check_pages.check_versions("docs/n.md", "upgrade/notes-by-release.md", note), [])

    def test_a_fixed_version_in_an_application_fails(self):
        chart = "repoURL: ghcr.io/jfillman/charts", "chart: clearance"
        for lines, n in (
                (("sources:", "  - " + chart[0], "    " + chart[1], "    targetRevision: 0.75.0"), 4),
                (("sources:", "  - targetRevision: \"0.75.0\"", "    helm:", "      valueFiles:", "        - $values/v.yaml",
                  "    # the chart", "    chart: clearance-observe-k8s"), 2),
                (("source:", "  repoURL: oci://ghcr.io/jfillman/charts/clearance", "  path: .", "  targetRevision: v0.75.0"), 4),
                (("sources: [{%s, %s, targetRevision: 0.75.0}]" % chart,), 1),
                (("argocd app create clearance --repo ghcr.io/jfillman/charts --helm-chart clearance --revision 0.75.0",), 1)):
            text = "\n".join(lines) + "\n"
            f = check_pages.check_versions("docs/p.md", "p.md", text)
            self.assertEqual(len(f), 1, (text, f))
            self.assertIn("docs/p.md:%d: a fixed Clearance version" % n, f[0])

    def test_another_charts_version_or_one_from_the_build_passes(self):
        text = ("sources:\n  - repoURL: ghcr.io/jfillman/charts\n    chart: clearance\n"
                "    targetRevision: {{ clearance_version }}\n"
                "  - repoURL: https://charts.example.com\n    chart: postgres\n    targetRevision: 1.2.3\n"
                "  - repoURL: https://git.example.com/platform/gitops.git\n    targetRevision: 1.2.3\n    ref: values\n")
        self.assertEqual(check_pages.check_versions("docs/p.md", "p.md", text), [])

    def test_two_flow_style_sources_on_a_line_are_judged_alone(self):
        ours = "{repoURL: ghcr.io/jfillman/charts, chart: clearance, helm: {valueFiles: [v.yaml]}, targetRevision: %s}"
        other = "{repoURL: https://git.example.com/platform/gitops.git, targetRevision: 1.2.3, ref: values}"
        for version, n in (("{{ clearance_version }}", 0), ("0.75.0", 1), ('"0.75.0"', 1)):
            for pair in ((ours % version, other), (other, ours % version)):
                for text in ("sources: [%s, %s]\n" % pair, "spec: {project: default, sources: [%s, %s]}\n" % pair):
                    f = check_pages.check_versions("docs/p.md", "p.md", text)
                    self.assertEqual(len(f), n, (text, f))

    def test_a_fixed_version_in_an_example_fails(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "examples" / "argocd" / "apps" / "clearance.yaml"
            f.parent.mkdir(parents=True)
            app = "sources:\n  - chart: clearance\n    targetRevision: %s\n"
            f.write_text(app % check_pages.EXAMPLE_VERSION)
            self.assertEqual(check_pages.check_examples(Path(d)), [])
            f.write_text(app % "0.75.0")
            found = check_pages.check_examples(Path(d))
            self.assertEqual(len(found), 1)
            self.assertIn("clearance.yaml:3: a fixed Clearance version in an example", found[0])

    def test_the_argocd_page_shows_the_example_files(self):
        """docs/install/argocd.md shows the Application and the values of docs/examples/argocd, comments left out."""
        docs = Path(__file__).resolve().parents[2] / "docs"
        page_text = (docs / "install" / "argocd.md").read_text(encoding="utf-8")
        blocks = re.findall(r"^```yaml\n(.*?)^```$", page_text, re.S | re.M)
        for name in ("apps/clearance-app.yaml", "values/clearance-values.yaml"):
            text = (docs / "examples" / "argocd" / name).read_text(encoding="utf-8")
            text = text.replace(check_pages.EXAMPLE_VERSION, "{{ clearance_version }}")
            lines = [re.sub(r"(^|\s+)#.*$", "", x) for x in text.split("\n")]
            self.assertIn("\n".join(x for x in lines if x.strip()) + "\n", blocks, name)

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

    def test_unquoted_number_or_boolean_summary_fails(self):
        for key, value in (("summary", "42"), ("brief", "true"), ("summary", "null"), ("brief", "1.5")):
            f = check_pages.check_page("p.md", page(**{key: value}))
            self.assertTrue(any(key + " must be a string" in x for x in f), (key, value, f))
        self.assertEqual(check_pages.check_page("p.md", page(summary='"42"')), [])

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

    def test_depth_2_without_a_leading_diagram_fails(self):
        f = check_pages.check_page("p.md", page(depth="2") + "Intro.\n\n## First section\n")
        self.assertEqual(len(f), 1, f)
        self.assertIn("needs a diagram", f[0])

    def test_depth_2_with_the_diagram_after_the_first_section_fails(self):
        text = page(depth="2") + "Intro.\n\n## First section\n\n" + FIGURE
        self.assertIn("needs a diagram", check_pages.check_page("p.md", text)[0])

    def test_depth_2_with_a_leading_diagram_passes(self):
        text = page(depth="2") + "Intro.\n\n" + FIGURE + "\n## First section\n"
        self.assertEqual(check_pages.check_page("p.md", text), [])

    def test_a_figure_in_a_code_block_does_not_count(self):
        text = page(depth="2") + "```html\n" + FIGURE + "```\n\n## First section\n"
        self.assertIn("needs a diagram", check_pages.check_page("p.md", text)[0])

    def test_depth_3_needs_no_diagram(self):
        self.assertEqual(check_pages.check_page("p.md", page(depth="3") + "## Section\n"), [])

    def test_a_figure_without_caption_description_or_alt_fails(self):
        bare = '<figure class="clr-diagram" markdown>\n![](visuals/x.svg)\n</figure>\n'
        f = check_pages.check_page("p.md", page(depth="3") + bare)
        self.assertEqual(len(f), 3, f)
        self.assertTrue(any("alt text" in x for x in f))
        self.assertTrue(any("figcaption" in x for x in f))
        self.assertTrue(any("text description" in x for x in f))
        # And a figure that is not good does not satisfy the depth-2 rule.
        self.assertTrue(any("needs a diagram" in x
                            for x in check_pages.check_page("p.md", page(depth="2") + bare + "## S\n")))

    def test_a_figure_of_an_image_outside_visuals_fails(self):
        f = check_pages.check_page("p.md", page(depth="3") + FIGURE.replace("visuals/x.svg", "img/x.png"))
        self.assertIn("not an SVG under docs/visuals/", f[0])

    def test_the_pending_map_is_empty(self):
        self.assertEqual(check_pages.LEADING_DIAGRAM_PENDING, {})

    def test_pending_pages_may_only_shrink(self):
        name = "pending.md"
        with mock.patch.dict(check_pages.LEADING_DIAGRAM_PENDING, {name: "DOC-X"}):
            self.assertEqual(check_pages.check_page(name, page(depth="2") + "## S\n"), [])
            f = check_pages.check_page(name, page(depth="2") + FIGURE + "## S\n")
            self.assertIn("remove it from LEADING_DIAGRAM_PENDING", f[0])

    def test_main_on_a_tree(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "docs").mkdir()
            (root / "docs" / "a.md").write_text(GOOD)
            (root / "mkdocs.yml").write_text("nav:\n  - A: a.md\n")
            self.assertEqual(check_pages.main(["--docs", str(root / "docs"), "--mkdocs", str(root / "mkdocs.yml")]), 0)
            (root / "docs" / "b.md").write_text("# no front matter\n")
            self.assertEqual(check_pages.main(["--docs", str(root / "docs"), "--mkdocs", str(root / "mkdocs.yml")]), 1)


class Size(unittest.TestCase):
    def run_tree(self, name, n):
        """check_pages over a tree whose one page `name` has n words in the whole file, front matter included."""
        text = GOOD + " ".join(["word"] * (n - check_pages.words(GOOD)))
        self.assertEqual(len(text.split()), n)
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "docs").mkdir()
            (root / "docs" / name).write_text(text)
            (root / "mkdocs.yml").write_text("nav:\n  - A: %s\n" % name)
            out = io.StringIO()
            with redirect_stdout(out), mock.patch("sys.stderr", new=io.StringIO()):
                code = check_pages.main(["--docs", str(root / "docs"), "--mkdocs", str(root / "mkdocs.yml")])
            return code, out.getvalue()

    def test_6000_words_passes_with_a_warning(self):
        code, out = self.run_tree("a.md", 6000)
        self.assertEqual(code, 0, out)
        self.assertIn("warning:", out)

    def test_6001_words_fails(self):
        code, out = self.run_tree("a.md", 6001)
        self.assertEqual(code, 1, out)
        self.assertIn("6001 words, the limit is 6000", out)

    def test_the_warning_starts_above_5500(self):
        self.assertNotIn("warning:", self.run_tree("a.md", 5500)[1])
        code, out = self.run_tree("a.md", 5501)
        self.assertEqual(code, 0, out)
        self.assertIn("warning:", out)


COMPONENTS_YAML = """# a comment
version: 1
parts:
  - id: overview
    label: Overview
    page: index.md
    paths: []
  - id: core
    label: Core
    summary: "decides; records"
    page: a.md
    paths: [internal/core,
            internal/decide]
excluded:
  - docs
"""


OVERVIEW_SVG = """<svg xmlns="http://www.w3.org/2000/svg"><g id="flows"><path d="M0,0"/></g>
<g id="part-overview" class="clr-part" data-part="overview"><title>Overview</title><rect/></g>
<g id="part-core" class="clr-part" data-part="core"><title>Core</title><g><rect/></g></g>
</svg>"""


class Components(unittest.TestCase):
    def tree(self, d, components=COMPONENTS_YAML, pages=None, overview=None):
        overview = OVERVIEW_SVG if overview is None else overview
        root = Path(d)
        (root / "docs" / "visuals").mkdir(parents=True)
        (root / "docs" / "visuals" / "components.yaml").write_text(components)
        (root / "docs" / "visuals" / "overview.svg").write_text(overview)
        for name, text in (pages or {"index.md": page(component="overview"), "a.md": GOOD}).items():
            (root / "docs" / name).write_text(text)
        for code in ("internal/core", "internal/decide/x"):
            (root / code).mkdir(parents=True)
            (root / code / "f.go").write_text("package x\n")
        (root / "mkdocs.yml").write_text("nav:\n  - A: a.md\n")
        return root

    def run_main(self, root):
        return check_pages.main(["--docs", str(root / "docs"), "--mkdocs", str(root / "mkdocs.yml"),
                                 "--root", str(root)])

    def test_parse(self):
        comps, err = check_pages.parse_components(COMPONENTS_YAML)
        self.assertIsNone(err)
        self.assertEqual(check_pages.component_ids(comps), ("overview", "core"))
        self.assertEqual(comps["parts"][1]["paths"], ["internal/core", "internal/decide"])
        self.assertEqual(comps["parts"][1]["summary"], "decides; records")
        self.assertEqual(comps["excluded"], ["docs"])

    def test_the_repository_list_is_the_default(self):
        self.assertIn("gate", check_pages.COMPONENTS)
        self.assertIn("overview", check_pages.COMPONENTS)

    def test_component_nonsense_fails(self):
        f = check_pages.check_page("p.md", page(component="nonsense"))
        self.assertEqual(len(f), 1)
        self.assertIn("unknown component 'nonsense'", f[0])

    def test_a_clean_tree_passes(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(self.run_main(self.tree(d)), 0)

    def test_a_part_no_page_names_fails(self):
        with tempfile.TemporaryDirectory() as d:
            root = self.tree(d, pages={"index.md": page(component="overview"), "a.md": page(component="overview")})
            out = io.StringIO()
            with redirect_stdout(out):
                self.assertEqual(self.run_main(root), 1)
            self.assertIn("no page names the part 'core'", out.getvalue())
            self.assertIn("part 'core' links a.md, which is about 'overview'", out.getvalue())

    def test_a_tree_component_list_is_used(self):
        with tempfile.TemporaryDirectory() as d:
            root = self.tree(d, pages={"index.md": page(component="overview"), "a.md": GOOD,
                                       "b.md": page(component="gate")})
            out = io.StringIO()
            with redirect_stdout(out):
                self.assertEqual(self.run_main(root), 1)
            self.assertIn("unknown component 'gate'", out.getvalue())

    def test_a_missing_link_page_fails(self):
        with tempfile.TemporaryDirectory() as d:
            root = self.tree(d, COMPONENTS_YAML.replace("page: a.md", "page: gone.md"))
            out = io.StringIO()
            with redirect_stdout(out):
                self.assertEqual(self.run_main(root), 1)
            self.assertIn("links gone.md, which is not a page", out.getvalue())

    def test_an_unplaced_code_directory_fails(self):
        with tempfile.TemporaryDirectory() as d:
            root = self.tree(d)
            (root / "internal" / "newpkg").mkdir()
            (root / "internal" / "newpkg" / "f.go").write_text("package newpkg\n")
            (root / "newtop").mkdir()
            (root / "newtop" / "x.txt").write_text("x\n")
            out = io.StringIO()
            with redirect_stdout(out):
                self.assertEqual(self.run_main(root), 1)
            self.assertIn("internal/newpkg is in no part's paths", out.getvalue())
            self.assertIn("newtop is in no part's paths", out.getvalue())
            self.assertNotIn("internal/core is", out.getvalue())

    def test_a_listed_path_that_is_gone_fails(self):
        with tempfile.TemporaryDirectory() as d:
            root = self.tree(d, COMPONENTS_YAML.replace("internal/decide]", "internal/decide, internal/gone]"))
            out = io.StringIO()
            with redirect_stdout(out):
                self.assertEqual(self.run_main(root), 1)
            self.assertIn("internal/gone is listed but is not a directory", out.getvalue())

    def test_the_overview_contract(self):
        with tempfile.TemporaryDirectory() as d:
            bad = OVERVIEW_SVG.replace("<title>Core</title>", "").replace(
                '<g id="part-overview" class="clr-part"', '<g id="part-overview" class="x"')
            root = self.tree(d, overview=bad)
            out = io.StringIO()
            with redirect_stdout(out):
                self.assertEqual(self.run_main(root), 1)
            self.assertIn("part-core has no <title>", out.getvalue())
            self.assertIn('part-overview needs class="clr-part"', out.getvalue())
        with tempfile.TemporaryDirectory() as d:
            root = self.tree(d, overview=OVERVIEW_SVG.replace('id="part-core"', 'id="part-kore"'))
            out = io.StringIO()
            with redirect_stdout(out):
                self.assertEqual(self.run_main(root), 1)
            self.assertIn("no <g id=\"part-core\">", out.getvalue())
            self.assertIn("part-kore is not a part", out.getvalue())


    def test_a_title_after_a_nested_group_counts(self):
        with tempfile.TemporaryDirectory() as d:
            svg = OVERVIEW_SVG.replace("<title>Core</title><g><rect/></g>", "<g><rect/></g><title>Core</title>")
            root = self.tree(d, overview=svg)
            out = io.StringIO()
            with redirect_stdout(out):
                self.assertEqual(self.run_main(root), 0, out.getvalue())

    def test_a_missing_components_file_named_on_the_command_line_fails(self):
        with tempfile.TemporaryDirectory() as d:
            root = self.tree(d)
            with mock.patch("sys.stderr", new=io.StringIO()):
                self.assertEqual(check_pages.main(["--docs", str(root / "docs"), "--mkdocs", str(root / "mkdocs.yml"),
                                                   "--root", str(root), "--components", str(root / "missing.yaml")]), 2)

    def test_a_listed_directory_that_exists_but_git_did_not_list_is_placed(self):
        comps, err = check_pages.parse_components(COMPONENTS_YAML)
        self.assertIsNone(err)
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "docs").mkdir()
            self.assertEqual(check_pages.check_placement(comps, {"internal/core", "internal/decide"}, "c.yaml", d), [])
            self.assertIn("docs is listed but is not a directory",
                          " ".join(check_pages.check_placement(comps, {"internal/core", "internal/decide"}, "c.yaml")))


class NewInTest(unittest.TestCase):
    def found(self, text, version="0.80.0", name="page.md"):
        return check_pages.check_new_in("docs/" + name, name, text, version)

    def test_this_release_is_refused_and_the_number_is_given(self):
        for text in ("x\nIt is new in this release.", "x\nNew in\n  this release; more", "x\nadded in this release",
                     "x\nregistered from this release on", "x\nsince this\nrelease", "x\nas before this release"):
            got = self.found(text)
            self.assertEqual(len(got), 1, text)
            self.assertTrue(got[0].startswith("docs/page.md:2: "), got[0])
            self.assertIn("0.81.0 (or 1.0.0", got[0])

    def test_the_helm_release_is_no_finding(self):
        self.assertEqual(self.found("Only this release's series, and nothing outside this release. Not in this release."), [])

    def test_a_number_may_be_released_or_the_next_minor_or_major(self):
        for v in ("0.40.1", "0.80.0", "v0.79.0", "0.81.0", "1.0.0"):
            self.assertEqual(self.found("new in %s" % v), [], v)
        for v in ("0.80.1", "0.81.1", "0.82.0", "1.1.0", "2.0.0"):
            got = self.found("new in %s" % v)
            self.assertEqual(len(got), 1, v)
            self.assertIn("VERSION is 0.80.0", got[0])

    def test_after_a_patch_release_the_next_minor_is_right(self):
        self.assertEqual(self.found("new in 0.81.0", "0.80.1\n"), [])
        self.assertEqual(len(self.found("new in 0.80.2", "0.80.1\n")), 1)

    def test_a_pre_release_or_build_version_is_read_without_its_suffix(self):
        self.assertEqual(self.found("new in 1.0.0, new in 1.1.0", "1.0.0-rc.1\n"), [])
        self.assertIn("name the release: 1.0.0 for", self.found("new in this release", "1.0.0-rc.1\n")[0])
        self.assertEqual(len(self.found("new in 1.2.0", "1.0.0-rc.1\n")), 1)
        self.assertEqual(self.found("new in 0.81.0", "0.80.0+build.5\n"), [])
        self.assertIn("name the release: 0.81.0 (or 1.0.0", self.found("new in this release", "0.80.0+build-5\n")[0])

    def test_the_upgrade_notes_keep_their_text(self):
        self.assertEqual(self.found("holds from this release.", name="upgrade/notes-0-76-to-0-77.md"), [])

    def test_the_whole_check_reads_the_pages(self):
        with tempfile.TemporaryDirectory() as d:
            docs = Path(d) / "docs"
            docs.mkdir()
            (docs / "a.md").write_text(GOOD + "\nNew in\nthis release.\n")
            (Path(d) / "VERSION").write_text("3.4.0\n")
            (Path(d) / "mkdocs.yml").write_text("nav:\n  - A page: a.md\n")
            out = io.StringIO()
            with redirect_stdout(out), mock.patch("sys.stderr", new=io.StringIO()):
                code = check_pages.main(["--docs", str(docs), "--mkdocs", str(Path(d) / "mkdocs.yml")])
            self.assertEqual(code, 1)
            self.assertIn("name the release: 3.5.0", out.getvalue())


if __name__ == "__main__":
    unittest.main()
