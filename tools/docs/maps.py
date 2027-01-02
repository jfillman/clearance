#!/usr/bin/env python3
"""The interactive maps of the docs (DOC-23): one data file for each, tools/docs/maps/<id>.yaml.

A map is a picture of parts with routes over it. Each step of a route is done on one part, and its text, commands, settings and
link stand in the data file, once. From it come:
  - the numbered list in the map's page, between two markers. It is committed, so a reader without JavaScript, the page's
    Markdown copy, the bundle for assistants and the operating skill all have every step;
  - the interactive page: tools/docs/hooks_maps.py puts the same data into the built page, and docs/javascripts/maps.js draws it.

  maps.py write                 put each map's list into its page
  maps.py check                 fail when a list is stale, or the data is wrong (see check_map)
  maps.py files ID --out DIR    write the map's files with the example answers, for `helm lint` and `helm template`
  maps.py script ID ROUTE...    print the routes' shell commands, one bash script, for the test on a cluster
       [--answer KEY=VALUE]     an answer in place of the example (files, script)

In a text, [[name]] is an answer of the reader: an entry of `fields`, whose `example` stands there until there is one.
Python standard library plus PyYAML (mkdocs requires it). Run it from the repository root.
"""
import argparse
import re
import sys
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
from split_reference import anchors_of, front_matter_split  # noqa: E402

HERE = Path(__file__).resolve().parent
BEGIN, END = "<!-- map:begin (tools/docs/maps.py write) -->", "<!-- map:end -->"
STEP_MAX_WORDS = 45
UNGROUPED_MAX = 7     # a route with more steps than this is in groups, so that its end stays in sight
ANSWER = re.compile(r"\[\[(\w+)\]\]")
SECRET = re.compile(r"\b(password|secret|token|private|credential|dsn|connection string)\b|\bkey\b", re.I)
STEP_KEYS = {"id", "part", "also", "title", "text", "care", "see", "expect", "fields", "list", "code", "puts", "optional", "disk", "prompt", "link", "group"}
STEP_NEEDS = ("id", "part", "title", "text")
ROUTE_KEYS = {"title", "gives", "have", "any", "steps"}


def load(map_id, root=HERE / "maps"):
    return yaml.safe_load((root / (map_id + ".yaml")).read_text(encoding="utf-8"))


def map_ids():
    return sorted(p.stem for p in (HERE / "maps").glob("*.yaml"))


def examples(data):
    return {k: f["example"] for k, f in data["fields"].items()}


def fill(text, answers):
    return ANSWER.sub(lambda m: answers[m.group(1)], text)


def route_order(data):
    return [data["first"]] + data["chain"] + data["later"]


def steps(data):
    for rid in route_order(data):
        for s in data["routes"][rid]["steps"]:
            yield rid, s


def groups(route):
    """[(title, number of its first step, number of its last step)]: a step with `group` starts a group."""
    starts = [(s["group"], n) for n, s in enumerate(route["steps"], 1) if s.get("group")]
    return [(t, n, (starts[i + 1][1] - 1) if i + 1 < len(starts) else len(route["steps"])) for i, (t, n) in enumerate(starts)]


def file_text(parts, answers):
    """The parts as one file. Parts that share a key of `under` stand under that key once, where the first of them stands."""
    def nest(some, depth):
        done, out, ind = set(), [], "  " * depth
        for p in some:
            path = p["under"].split(".") if p.get("under") else []
            if len(path) == depth:
                out += [ind + line for line in p["text"].rstrip("\n").split("\n")]
            elif path[depth] not in done:
                done.add(path[depth])
                out.append(ind + path[depth] + ":")
                out += nest([q for q in some if (q.get("under") or "").split(".")[depth:depth + 1] == [path[depth]]], depth + 1)
        return out
    return fill("\n".join(nest(parts, 0)), answers) + "\n"


def files(data, answers=None):
    answers = dict(examples(data), **(answers or {}))
    return {f["name"]: file_text(f["parts"], answers) for f in data["files"]}


def part_index(data):
    return {p["id"]: (f["name"], p) for f in data["files"] for p in f["parts"]}


def f1(n):
    return "%.0f" % n if n >= 10 else "%.1f" % n


def disk(data):
    """The calculator with the example numbers: (records a day, GB of Postgres a year, GB of ledger a year, days until it is full)."""
    d, ex = data["disk"], examples(data)
    day = sum(float(ex[k]) * n for k, n in d["records"].items())
    return day, day * 365 * d["postgres"] / 1e9, day * 365 * d["ledger"] / 1e9, d["starts"] / (day * d["postgres"])


# ---- the numbered list ------------------------------------------------------------------------------------------------

def _fence(text, lang, ind):
    return ["", ind + "```" + lang] + [(ind + line).rstrip() for line in text.rstrip("\n").split("\n")] + [ind + "```"]


def _prose(text):
    return text.replace("<", "&lt;").replace(">", "&gt;").replace("*", "\\*")


def block(data):
    ex, parts = examples(data), part_index(data)
    out = [BEGIN, ""]
    out += [_prose(data["about"].strip()), ""]
    for rid in route_order(data):
        r = data["routes"][rid]
        stage = "Stage %d: " % (data["chain"].index(rid) + 1) if rid in data["chain"] else ""
        out += ["## %s%s {#%s}" % (stage, r["title"], rid), ""]
        if r.get("gives"):
            out += [r["gives"], ""]
        if groups(r):
            out += ["Its steps are in %d groups:" % len(groups(r)), ""]
            out += ["- %s: step%s" % (t, " %d" % a if a == b else "s %d to %d" % (a, b)) for t, a, b in groups(r)] + ["", "The steps:", ""]
        for n, s in enumerate(r["steps"], 1):
            ind = "    "
            head = "%d. **%s** (%s)" % (n, s["title"], data["parts"][s["part"]]["name"])
            if r.get("any"):
                head = "- **%s** (%s)" % (s["title"], data["parts"][s["part"]]["name"])
            out += [head, "", ind + _prose(fill(s["text"], ex))]
            if s.get("care"):
                out += ["", ind + "**Take care.** " + _prose(s["care"])]
            if s.get("list"):
                out.append("")
                out += [ind + "- %s: %s" % (a, b) for a, b in s["list"]]
            if s.get("disk"):
                day, gb, ledger, days = disk(data)
                f = data["fields"]
                out += ["", ind + "An example: %s. That is %s records a day, about %s GB of Postgres and %s GB of ledger volume a year. The "
                        "database that the chart can make starts with 2Gi, and would be full in about %.0f days: set `cnpg.storage.size`."
                        % (", ".join("%s: %s" % (f[k]["label"], ex[k]) for k in s["fields"]), "{:,.0f}".format(day), f1(gb), f1(ledger), days)]
            for c in s.get("code") or []:
                out += _fence(fill(c["text"], ex), c.get("lang", "shell"), ind)
            if s.get("prompt"):
                out += _fence(s["prompt"].replace("[[answers]]", "(none yet)"), "text", ind)
            if s.get("puts"):
                name = parts[s["puts"][0]][0]
                out += ["", ind + "In `%s`, with your own names:" % name]
                out += _fence(file_text([parts[p][1] for p in s["puts"]], ex), "yaml", ind)
            if s.get("optional"):
                out += ["", ind + "%s: leave this step out." % s["optional"]]
            if s.get("see"):
                out += ["", ind + "You should see: `%s`" % s["see"]]
            if s.get("expect"):
                out += ["", ind + "You should see: " + s["expect"]]
            if s.get("link"):
                out += ["", ind + "Go deeper: [%s](%s)" % (s["link"][1], s["link"][0])]
            out.append("")
        if r.get("have"):
            out += ["**What you have now.** " + r["have"], ""]
        if rid == data["chain"][-1]:
            f = data["finish"]
            out += [f["text"] + " **Try it:** " + f["try"] + " Go deeper: [%s](%s)" % (f["link"][1], f["link"][0]), ""]
    out += ["## The parts {#parts}", ""]
    out += ["- **%s**: %s [%s](%s)" % (p["name"], p["is"], p["link"][1], p["link"][0]) for p in data["parts"].values()]
    out += ["", END]
    return "\n".join(out)


def replace_block(text, data):
    a, b = text.find(BEGIN), text.find(END)
    return None if a < 0 or b < 0 else text[:a] + block(data) + text[b + len(END):]


# ---- the checks -------------------------------------------------------------------------------------------------------

def links(data):
    for pid, p in data["parts"].items():
        yield "part " + pid, p["link"]
    for rid, s in steps(data):
        if s.get("link"):
            yield "%s/%s" % (rid, s["id"]), s["link"]
    yield "finish", data["finish"]["link"]


def _plain(text):
    """A page's or a command's text on one line, as a reader would type it: joined lines, no comment at a line's end, one space."""
    text = re.sub(r"\\\n\s*", " ", text)
    text = "\n".join(re.sub(r"(^|\s)#.*$", "", line) for line in text.split("\n"))
    return re.sub(r"\s+", " ", text)


def check_map(data, docs=Path("docs"), root=Path(".")):
    """What is wrong with the data, one line each: an unknown name, a link to no page or section, a step with too many words, a
    command that its page does not have, a file that is not the example file, an answer that is a secret."""
    bad, ids, used, put = [], set(), set(), []
    parts, fields, blocks = data["parts"], data["fields"], part_index(data)
    ex = examples(data)
    for rid, s in steps(data):
        where = "%s/%s" % (rid, s.get("id"))
        bad += ["%s: unknown key %s" % (where, k) for k in sorted(set(s) - STEP_KEYS)]
        bad += ["%s: no %s" % (where, k) for k in STEP_NEEDS if not s.get(k)]
        if s.get("id") in ids:
            bad.append("%s: the id is used twice" % where)
        ids.add(s.get("id"))
        bad += ["%s: no such part %s" % (where, p) for p in [s.get("part")] + (s.get("also") or []) if p not in parts]
        bad += ["%s: no such field %s" % (where, f) for f in s.get("fields") or [] if f not in fields]
        bad += ["%s: no such piece of a file %s" % (where, p) for p in s.get("puts") or [] if p not in blocks]
        used |= set(s.get("fields") or [])
        put += s.get("puts") or []
        n = len((str(s.get("text", "")) + " " + str(s.get("care", ""))).split())
        if n > STEP_MAX_WORDS:
            bad.append("%s: %d words, the limit is %d" % (where, n, STEP_MAX_WORDS))
        for c in s.get("code") or []:
            if not c.get("from"):
                continue
            # What the page writes in place of an answer is the answer's example; both may write <...> for a name or a number.
            have = [_plain((docs / p).read_text(encoding="utf-8")) for p in c["from"]]
            want = [w for w in (_plain(x).strip() for x in re.sub(r"\\\n\s*", " ", fill(c["text"], ex)).split("\n")) if w]
            for w in want:
                if "REPLACE-WITH-" in w:
                    continue
                for p, text in zip(c["from"], have):
                    if w not in text:
                        bad.append("%s: %s does not have: %s" % (where, p, w))
    for rid, r in data["routes"].items():
        bad += ["%s: unknown key %s" % (rid, k) for k in sorted(set(r) - ROUTE_KEYS)]
        if len(r["steps"]) > UNGROUPED_MAX and not groups(r):
            bad.append("%s: %d steps and no groups" % (rid, len(r["steps"])))
        if groups(r) and groups(r)[0][1] != 1:
            bad.append("%s: its first step is in no group" % rid)
    bad += ["%s: a route in no list" % r for r in data["routes"] if r not in route_order(data)]
    bad += ["the piece %s is in %d steps, not one" % (b, put.count(b)) for b in blocks if put.count(b) != 1]
    for name, f in fields.items():
        if name not in used:
            bad.append("the field %s is in no step" % name)
        if SECRET.search(re.sub(r"public key", "", f["label"], flags=re.I)):
            bad.append("the field %s asks for a secret: %s" % (name, f["label"]))
    for text in [yaml.safe_dump(data, allow_unicode=True, width=10 ** 6)]:
        bad += ["[[%s]] is no field" % m for m in sorted(set(ANSWER.findall(text)) - set(fields) - {"answers"})]
    for where, (target, _) in links(data):
        page, _, frag = target.partition("#")
        path = docs / page
        if not path.is_file():
            bad.append("%s: no such page: %s" % (where, target))
        elif frag and frag not in {a[3] for a in anchors_of(front_matter_split(path.read_text(encoding="utf-8"))[1])}:
            bad.append("%s: no such section: %s" % (where, target))
    for f, (name, text) in zip(data["files"], files(data).items()):
        try:
            mine = yaml.safe_load(text)
        except yaml.YAMLError as e:
            bad.append("%s: not YAML: %s" % (name, e))
            continue
        if Path(f["example"]).name != name:
            bad.append("%s: its example has another name: %s" % (name, f["example"]))
        bad += ["%s: %s" % (name, d) for d in differences(mine, yaml.safe_load((root / f["example"]).read_text(encoding="utf-8")))]
    return bad


def differences(mine, example, at=""):
    """Where the map's file and the example file do not set the same."""
    if isinstance(mine, dict) and isinstance(example, dict):
        out = []
        for k in list(mine) + [k for k in example if k not in mine]:
            here = (at + "." if at else "") + str(k)
            if k not in example:
                out.append("%s is not in the example file" % here)
            elif k not in mine:
                out.append("%s is in the example file and not here" % here)
            else:
                out += differences(mine[k], example[k], here)
        return out
    return [] if mine == example else ["%s is %r, in the example file %r" % (at, mine, example)]


def script(data, routes, answers):
    """The routes' commands in order, as a reader runs them: each block by itself."""
    answers = dict(examples(data), **answers)
    out = ["set -eo pipefail"]
    for rid in routes:
        for s in data["routes"][rid]["steps"]:
            for c in s.get("code") or []:
                if c.get("lang", "shell") == "shell":
                    out += ["echo '== %s/%s'" % (rid, s["id"]), fill(c["text"], answers).rstrip("\n")]
    return "\n".join(out) + "\n"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("write")
    sub.add_parser("check")
    for name in ("files", "script"):
        p = sub.add_parser(name)
        p.add_argument("id")
        p.add_argument("--answer", action="append", default=[], metavar="KEY=VALUE")
        if name == "files":
            p.add_argument("--out", required=True)
        else:
            p.add_argument("routes", nargs="+")
    args = ap.parse_args(argv)
    if args.cmd in ("files", "script"):
        data = load(args.id)
        answers = dict(a.split("=", 1) for a in args.answer)
        unknown = sorted(set(answers) - set(data["fields"]))
        if unknown:
            sys.exit("maps: no such field: %s" % ", ".join(unknown))
        if args.cmd == "script":
            print(script(data, args.routes, answers), end="")
            return 0
        Path(args.out).mkdir(parents=True, exist_ok=True)
        for name, text in files(data, answers).items():
            (Path(args.out) / name).write_text(text, encoding="utf-8")
            print(Path(args.out) / name)
        return 0
    bad = 0
    for mid in map_ids():
        data = load(mid)
        page = Path("docs") / data["page"]
        text = page.read_text(encoding="utf-8")
        new = replace_block(text, data)
        if new is None:
            sys.exit("maps: %s has no map markers" % page)
        found = check_map(data)
        if args.cmd == "write":
            page.write_text(new, encoding="utf-8")
        elif new != text:
            found.append("%s: the list is not the one from the data (run tools/docs/maps.py write)" % page)
        for f in found:
            print("maps/%s.yaml: %s" % (mid, f))
        bad += len(found)
        if not found:
            print("maps: %s: %d steps, %d links, %d files" % (mid, len(list(steps(data))), len(list(links(data))), len(data["files"])))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
