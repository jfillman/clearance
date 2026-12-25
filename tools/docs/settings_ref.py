#!/usr/bin/env python3
"""The full list of the chart's settings, and the table of features (work package DOC-17).

docs/install/settings/*.md lists every setting of charts/clearance: name, type, default, level and one line. Nothing in it is
typed by hand:

  charts/clearance/values.yaml           the names, the defaults, and each key's level and feature, in a "# @docs level=N feature=F"
                                         line directly above it (a key without one takes its parent's)
  charts/clearance/values.schema.json    the types and the allowed words, where the schema has them
  tools/docs/settings.yaml               one line of text for each setting, and what an empty default means

docs/install/settings.md holds the features' table between two markers.

  settings_ref.py write       write the pages and the table
  settings_ref.py check       fail when they are stale, or when a setting has no level, no text, or an empty default with no class
  settings_ref.py rendered    (needs helm) prove that the defaults in the pages are the chart's own; rendered() says what it proves

Needs PyYAML (it comes with mkdocs). Run it from the repository root.
"""
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
from split_reference import anchors_of, front_matter_split  # noqa: E402

CHART = Path("charts/clearance")
DATA = Path("tools/docs/settings.yaml")
MAIN = Path("docs/install/settings.md")
OUT = Path("docs/install/settings")
PICTURE = Path("docs/visuals/settings-features.svg")
BEGIN, END = "<!-- features:begin (tools/docs/settings_ref.py) -->", "<!-- features:end -->"
MARK = re.compile(r"^\s*# @docs level=([1-4]) feature=([a-z0-9]+)\s*$")
CLASSES = ("default", "required", "means")


class Problems(Exception):
    """Every problem found, one per line."""


def is_empty(value):
    return value is None or value in ("", [], {}) or (value == 0 and not isinstance(value, bool))


def same(a, b):
    """Equal, and false is not 0."""
    return json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True)


def expand(pattern):
    """a.{b,c}.d -> [a.b.d, a.c.d]; the braces do not nest."""
    m = re.search(r"\{([^{}]*)\}", pattern)
    if not m:
        return [pattern]
    return [x for alt in m.group(1).split(",") for x in expand(pattern[:m.start()] + alt.strip() + pattern[m.end():])]


def as_list(x):
    return x if isinstance(x, list) else [x]


# -- The chart's side: names, defaults, levels, types ----------------------------------------------------------------

def read_values(text):
    """values.yaml -> (values, {path: (level, feature)}, problems). A path is there for every map and every leaf."""
    lines, values, marks, bad, used = text.split("\n"), yaml.safe_load(text), {}, [], set()

    def walk(node, path, inherited):
        for key, child in node.value:
            here, line = path + [key.value], key.start_mark.line
            name = ".".join(here)
            m = MARK.match(lines[line - 1]) if line else None
            if m:
                used.add(line - 1)
            own = (int(m.group(1)), m.group(2)) if m else inherited
            if own is None:
                bad.append('%s: no level. Put a line "# @docs level=N feature=F" directly above it in values.yaml' % name)
            marks[name] = own
            if isinstance(child, yaml.MappingNode):
                walk(child, here, own)

    walk(yaml.compose(text), [], None)
    for n, line in enumerate(lines):
        if re.match(r"^\s*#\s*@docs", line) and n not in used:
            bad.append('values.yaml:%d: this @docs line is not directly above a key, or is not "# @docs level=N feature=F"' % (n + 1))
    return values, marks, bad


def leaves(value, path=""):
    if isinstance(value, dict) and value:
        for k, v in value.items():
            yield from leaves(v, path + "." + str(k) if path else str(k))
    else:
        yield path, value


def value_at(values, path):
    for part in path.split("."):
        if not isinstance(values, dict) or part not in values:
            raise KeyError(path)
        values = values[part]
    return values


def schema_at(schema, path):
    node = schema
    for part in path.split("."):
        node = node.get("properties", {}).get(part)
        if node is None:
            return {}
    return node


TYPE_WORDS = {"string": "text", "integer": "number", "number": "number", "boolean": "true or false", "array": "list", "object": "map"}


def type_of(value, node, given):
    """The type in words: the given one, else the allowed words or the type in the schema, else the default's own."""
    if given:
        return given
    if node.get("enum"):
        return " or ".join("`%s`" % x for x in node["enum"] if x != "")
    declared = [TYPE_WORDS[t] for t in as_list(node.get("type", [])) if t in TYPE_WORDS]
    if declared:
        return " or ".join(dict.fromkeys(declared))
    if isinstance(value, bool):
        return "true or false"
    if isinstance(value, (int, float)):
        return "number"
    return {list: "list", dict: "map"}.get(type(value), "text")


def literal(value):
    """A default as the page shows it: YAML that reads back as the same value."""
    if isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9/][A-Za-z0-9._:/@-]*", value) and same(yaml.safe_load(value), value):
        return value
    return json.dumps(value)


# -- The text's side ---------------------------------------------------------------------------------------------------

def squeeze(text):
    return re.sub(r"\s+", " ", text)


def check_source(name, source, root, bad):
    file, _, wanted = source.partition(": ")
    path = root / file
    if not wanted or not path.is_file():
        bad.append('%s: its source %r is not "file: text" of a file that exists' % (name, source))
    elif squeeze(wanted) not in squeeze(path.read_text()):
        bad.append("%s: %s no longer has %r. Read the default there and correct tools/docs/settings.yaml" % (name, file, wanted))


SETTING = re.compile(r"\b[a-z][A-Za-z]*(?:\.[A-Za-z]+)+(?:: [a-z]+)?")


def empty_words(name, empty, bad):
    """The words after an empty default."""
    if empty == "unused":
        return "not used until you set it"
    kinds = [k for k in CLASSES if empty.get(k)] if isinstance(empty, dict) else []
    if len(kinds) != 1:
        bad.append("%s: its default is empty. Say which kind of empty in tools/docs/settings.yaml: unused, default, required or means" % name)
        return ""
    text = str(empty[kinds[0]])
    if kinds[0] == "default":
        if not empty.get("from"):
            bad.append("%s: an empty default the program fills needs `from`, where its value is set" % name)
        return "then " + (text if " " in text else "`%s`" % text)
    if kinds[0] == "required":
        if text.startswith("with ") or re.search("`" + SETTING.pattern, text):
            bad.append("%s: write `required` without `with` in front and without backticks around a setting: the page adds both" % name)
        when = SETTING.sub(lambda m: "`%s`" % m.group(0), text)
        return "**you fill it in**" + (when[len("always"):] if when.startswith("always") else ", with " + when)
    return text


def build(values_text, schema, data, root=Path(".")):
    """-> [(page, [(section, [row])])]. A row: names, type, default, words, its (level, feature) pairs, text. Raises Problems."""
    values, marks, bad = read_values(values_text)
    known = {f["id"] for f in data["features"]} | set(data["levels"])
    bad += ["%s: its feature %r is not in tools/docs/settings.yaml" % (n, m[1]) for n, m in marks.items() if m and m[1] not in known]
    all_leaves = dict(leaves(values))
    covered, pages = set(), []

    def one(name, entry):
        """(value, mark) of one setting, or None when the chart does not have it."""
        if "default" in entry:  # described in a comment of values.yaml, under a key whose default is null
            parent = name.rsplit(".", 1)[0]
            if marks.get(parent) is None or value_at(values, parent) is not None:
                bad.append("%s: `default` is only for a setting under one whose default is null" % name)
                return None
            if not re.search(r"#\s+%s: " % re.escape(name.split(".", 1)[1]), values_text):
                bad.append("%s: values.yaml's comments no longer describe it" % name)
            if not is_empty(entry["default"]) and "from" not in entry:
                bad.append("%s: needs `from`, where its default is set" % name)
            return entry["default"], marks[parent]
        mine = [x for x in all_leaves if x == name or x.startswith(name + ".")]
        if not mine:
            bad.append("%s: it is in tools/docs/settings.yaml and not in the chart" % name)
            return None
        bad.extend("%s: two entries describe it" % leaf for leaf in mine if leaf in covered)
        covered.update(mine)
        return value_at(values, name), marks[name]

    for page in data["pages"]:
        sections = []
        for section in page["sections"]:
            rows = []
            for entry in section["settings"]:
                names = [n for p in as_list(entry["set"]) for n in expand(p)]
                text, empty = str(entry.get("text") or "").strip(), entry.get("empty")
                if not text or "\n" in text:
                    bad.append("%s: no text, or more than one line" % ", ".join(names))
                for source in as_list(entry.get("from", [])) + (as_list(empty.get("from", [])) if isinstance(empty, dict) else []):
                    check_source(names[0], source, root, bad)
                grouped, any_empty = {}, False
                for name in names:
                    found = one(name, entry)
                    if found is None:
                        continue
                    value, mark = found
                    any_empty = any_empty or is_empty(value)
                    words = empty_words(name, empty, bad) if is_empty(value) else ""
                    kind = type_of(value, schema_at(schema, name), entry.get("type"))
                    grouped.setdefault((kind, literal(value), words), []).append((name, mark or (0, "")))
                if empty and grouped and not any_empty:
                    bad.append("%s: it says what empty means, and its default is not empty" % names[0])
                rows += [(tuple(n for n, _ in v),) + k + (tuple(dict.fromkeys(m for _, m in v)), text) for k, v in grouped.items()]
            sections.append((section, rows))
        pages.append((page, sections))
    bad += ["%s: no text. Add it to tools/docs/settings.yaml" % leaf for leaf in all_leaves if leaf not in covered]
    bad += check_features(values, marks, data)
    if bad:
        raise Problems("\n".join(dict.fromkeys(bad)))
    return pages


def check_features(values, marks, data):
    bad, used = [], {m for m in marks.values() if m}
    for f in data["features"]:
        bad += ["feature %s: no `%s`" % (f["id"], key) for key in ("group", "name", "does", "sign", "more") if not f.get(key)]
        if not f.get("chart") and (3, f["id"]) not in used:
            bad.append("feature %s: no setting has level 3 and this feature" % f["id"])
        for name in [n for p in f.get("switch", []) for n in expand(p)]:
            try:
                value = value_at(values, name)
            except KeyError:
                bad.append("feature %s: %s is not a setting" % (f["id"], name))
                continue
            if value is not False and not is_empty(value):
                bad.append("feature %s: %s is on by default, so the feature is not off until you turn it on" % (f["id"], name))
            if marks[name] != (3, f["id"]):
                bad.append("feature %s: %s is marked %s" % (f["id"], name, marks[name]))
    bad += ["feature %s has a setting of level 3 and no row in `features`" % f for level, f in used if level == 3 and f in data["levels"]]
    return bad


# -- The pages -----------------------------------------------------------------------------------------------------------

def cell(text):
    return text.replace("|", "\\|")


def level_words(marks, data):
    """"1", "3, Slack", or for a row of several services "4; 3 with Slack, Web UI"."""
    names = dict(data["levels"], **{f["id"]: f["name"] for f in data["features"]})
    if len(marks) == 1:
        level, feature = marks[0]
        return str(level) if feature == "base" else "%d, %s" % (level, names[feature])
    out = []
    for level in dict.fromkeys(level for level, _ in marks):
        with_ = ", ".join(names[f] for n, f in marks if n == level and f != "base")
        out.append("%d with %s" % (level, with_) if with_ else str(level))
    return "; ".join(out)


def page_text(page, sections, data):
    count = sum(len(r[0]) for _, rows in sections for r in rows)
    out = ["---", 'summary: "%s"' % page["summary"], "brief: >-",
           "  A lookup list, made from the chart's own values file. Each row has the setting's name, its type, its default, the",
           "  level at which you need it, and one line on what it does. An empty default says what empty means: not used, filled",
           "  by the program, for you to fill in, or with a meaning of its own. Read the page on levels first: an install",
           "  needs about six of these.",
           "audience: [operate]", "depth: 3", "component: install", "ids: [DOC-17]", "---", "",
           "<!-- Generated by tools/docs/settings_ref.py from charts/clearance/values.yaml and tools/docs/settings.yaml. Do not edit. -->", "",
           "# " + page["title"], "",
           "You do not need this page to install Clearance: [start with the levels](../settings.md). This is one of four lists to look a "
           "setting up in, with %d settings." % count, "",
           "**Level**: 1 everyone, 2 before production, 3 when you need the feature named, 4 rarely changed. **Default**: when it is "
           "empty, the words after it say what empty means. *Then* gives the value used instead.", "",
           '<div class="clr-settings" markdown>', ""]
    for section, rows in sections:
        out += ["## " + section["title"], "", "More: %s." % section["see"], "",
                "| Setting | Type | Default | Level | What it does |", "|---|---|---|---|---|"]
        for paths, kind, default, words, marks, text in rows:
            out.append("| %s | %s | %s | %s | %s |" % (
                "<br>".join("`%s`" % p for p in paths), kind, cell("`%s`" % default + (", " + words if words else "")),
                level_words(marks, data), cell(text)))
        out.append("")
    return "\n".join(out + ["</div>"]) + "\n"


def features_block(data):
    out = [BEGIN, ""]
    for group in data["groups"]:
        out += ["### " + group["title"], "", "| Feature | What it does | The sign that you need it | Turn it on with |", "|---|---|---|---|"]
        for f in data["features"]:
            if f["group"] == group["id"]:
                on = f.get("with") or ", ".join("`%s`" % p for p in f["switch"])
                out.append("| [%s](%s) | %s | %s | %s |" % (f["name"], f["more"], cell(f["does"]), cell(f["sign"]), cell(on)))
        out.append("")
    return "\n".join(out + [END])


def with_block(text, data):
    a, b = text.find(BEGIN), text.find(END)
    if a < 0 or b < 0:
        raise Problems("%s has no features markers" % MAIN)
    return text[:a] + features_block(data) + text[b + len(END):]


def check_links(path, text):
    """Each link in a written page: its page and its anchor exist."""
    bad = []
    for target in sorted(set(re.findall(r"\]\(([^)\s]+)\)", text))):
        if target.startswith("http"):
            continue
        file, _, frag = target.partition("#")
        page = (path.parent / file).resolve() if file else path
        if not page.is_file():
            bad.append("%s: no such page %s" % (path, target))
        elif frag:
            whole = page.read_text()
            if "{#%s}" % frag not in whole and frag not in {slug for _, _, _, slug in anchors_of(front_matter_split(whole)[1])}:
                bad.append("%s: no such anchor %s" % (path, target))
    return bad


def outputs():
    data = yaml.safe_load(DATA.read_text())
    pages = build((CHART / "values.yaml").read_text(), json.loads((CHART / "values.schema.json").read_text()), data)
    files = {OUT / page["file"]: page_text(page, sections, data) for page, sections in pages}
    files[MAIN] = with_block(MAIN.read_text(), data)
    return files, data


def cmd_write():
    files, _ = outputs()
    OUT.mkdir(exist_ok=True)
    for path, text in files.items():
        path.write_text(text)
        print("wrote", path)


def cmd_check():
    files, data = outputs()
    bad = []
    for path, text in files.items():
        if not path.is_file() or path.read_text() != text:
            bad.append("%s is stale: run tools/docs/settings_ref.py write" % path)
        else:
            bad += check_links(path, text)
    bad += ["%s: not a page tools/docs/settings.yaml names" % p for p in sorted(OUT.glob("*.md")) if p not in files]
    drawn = re.findall(r"<text[^>]*>([^<]*)</text>", PICTURE.read_text())
    bad += ["%s does not name the feature %s" % (PICTURE, f["name"]) for f in data["features"] if not any(f["name"] in t for t in drawn)]
    if bad:
        raise Problems("\n".join(bad))


# -- The proof that the defaults are the chart's -------------------------------------------------------------------------

ROW = re.compile(r"^\| (`[^|]*`) \| (?:[^|]|\\\|)* \| `([^`]*)`")


def page_defaults():
    """{name: default}, read back from the committed pages and not from values.yaml."""
    found = {}
    for path in sorted(OUT.glob("*.md")):
        for m in filter(None, map(ROW.match, path.read_text().split("\n"))):
            for name in re.findall(r"`([^`]+)`", m.group(1)):
                found[name] = yaml.safe_load(m.group(2).replace("\\|", "|"))
    return found


def compare_defaults(given, shown):
    """What Helm gives the templates against what the pages say, setting by setting. Helm drops a key whose default is null,
    so there no key and null are the same."""
    given, listed = dict(leaves(given)), {}
    for name, value in shown.items():
        listed.update(leaves(value, name))
    return listed, ["%s: Helm gives %r, the pages say %s" % (n, given.get(n), repr(listed[n]) if n in listed else "nothing")
                    for n in sorted(set(given) | set(listed)) if n not in listed or not same(given.get(n), listed[n])]


def nested(flat):
    out = {}
    for name, value in flat.items():
        node, parts = out, name.split(".")
        for part in parts[:-1]:
            node = node.setdefault(part, {})
        node[parts[-1]] = value
    return out


def helm(chart, *args):
    p = subprocess.run(["helm", "template", "clearance", str(chart), "-n", "clearance", *args], capture_output=True, text=True)
    if p.returncode:
        raise Problems("helm template failed: " + p.stderr.strip())
    return p.stdout


def rendered():
    """Two checks of the defaults in the committed pages against Helm.

    1. What the templates are given. A copy of the chart, with one template that prints .Values in place of its own, is rendered
       with no values at all: Helm itself says each default. (The chart's own templates refuse to render without productDomain
       and a database Secret; the copy has none of them.) Every setting Helm gives must be in the pages with that default.
    2. What the chart makes of them. The real chart is rendered with only those two filled in, and again with every default of
       the pages passed as an explicit value beside them. The two manifests must be the same, byte for byte.

    It does not prove what a program does with an empty value: `check` ties that text to the line of source it was read from. The
    ledger.key.* rows are not in values.yaml (the chart's default for ledger.key is null), so only `check` covers them.
    """
    data = yaml.safe_load(DATA.read_text())
    described = {n for page in data["pages"] for s in page["sections"] for e in s["settings"] if "default" in e
                 for p in as_list(e["set"]) for n in expand(p)}
    shown = {k: v for k, v in page_defaults().items() if k not in described}
    with tempfile.TemporaryDirectory() as tmp:
        copy, explicit = Path(tmp) / "clearance", Path(tmp) / "defaults.yaml"
        (copy / "templates").mkdir(parents=True)
        for name in ("Chart.yaml", "values.yaml"):
            (copy / name).write_text((CHART / name).read_text())
        (copy / "templates" / "values.yaml").write_text("values: {{ .Values | toJson }}\n")
        listed, bad = compare_defaults(yaml.safe_load(helm(copy))["values"], shown)
        need = ["--set", "productDomain=clearancehq.dev", "--set", "database.existingSecret=clearance-db"]
        explicit.write_text(yaml.safe_dump(nested(listed)))
        alone, full = helm(CHART, *need), helm(CHART, "-f", str(explicit), *need)
    objects = len(re.findall(r"^kind: ", alone, re.M))
    if alone != full or not objects:
        bad.append("the chart renders differently when the listed defaults are passed as values, or renders nothing")
    if bad:
        raise Problems("\n".join(bad))
    print("%d defaults equal what Helm gives the templates; passed explicitly they change none of the %d objects" % (len(listed), objects))


if __name__ == "__main__":
    commands = {"write": cmd_write, "check": cmd_check, "rendered": rendered}
    if len(sys.argv) != 2 or sys.argv[1] not in commands:
        sys.exit(__doc__)
    try:
        commands[sys.argv[1]]()
    except Problems as e:
        sys.exit(str(e))
