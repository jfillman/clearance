"""MkDocs hook: one page per error and refusal code, and an index (work package DOC-8).

docs/errors.yaml holds every code with what it means, the usual cause and the fix. This hook turns each entry into a
generated page at /e/<CODE>/ and adds an index at /e/ grouped by prefix. The pages are never written to docs/: they
exist only in the build, so the YAML is the one place to edit. The Go test internal/tools/errorcodes keeps the YAML in
step with the codes in the source.

Registered under `hooks:` in mkdocs.yml. Python standard library plus PyYAML, which mkdocs itself requires (so this
adds no package to tools/docs/requirements.txt). PyYAML is imported in load() only, so tools/docs/skill_refs.py can use
the page functions with the standard library alone.
"""
import json
from pathlib import Path

ERRORS_FILE = "errors.yaml"  # relative to docs_dir
OUT_DIR = "e"

# The prefix groups, in index order: prefix, heading and what the group is about.
GROUPS = (
    ("DG", "The deployment gate (DG-)", "Refusals and decisions of the gate: registering a change, clearing and denying "
     "it, break glass, observations, policy and the people behind a change."),
    ("DF", "Agent definitions (DF-)", "Problems found when an agent definition is reviewed or pinned."),
    ("PK", "Packets, receipts and sampling (PK-)", "Refusals when a packet is read, a receipt is recorded, a key or "
     "delivery is revoked, or a sample is drawn."),
    ("CMP", "The Argo CD plugin (CMP-)", "Errors the plugin shows as the Application's ComparisonError: its own faults, "
     "unavailable dependencies, renders that fail and refusals by Clearance."),
    ("R", "Agent policy rules (R)", "The rule id of a denied agent call (R007 and the like): which rule refused it."),
)
INDEX_SUMMARY = ("Every error and refusal code Clearance raises, grouped by prefix, each with its meaning, usual cause "
                 "and fix.")
INDEX_BRIEF = ("A refusal from the gate, a problem in an agent definition review or a refusal reading a packet carries a "
               "code such as DG-UNBOUND. Each code has one short page: what it means, the usual cause and the fix. The "
               "gate's refusal body carries the page's address in its docs field.")


def _esc_plain(text):
    return (text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("*", "\\*")
            .replace("|", "\\|"))


def esc(text):
    """Text for a Markdown page: angle brackets, ampersands, asterisks and pipes would otherwise be read as markup.
    `code spans` are kept as they are (a pipe in one is still escaped, for a table cell)."""
    parts = text.split("`")
    for i, part in enumerate(parts):
        if i % 2 == 1 and i < len(parts) - 1:  # inside a closed code span
            parts[i] = part.replace("|", "\\|")
        else:
            parts[i] = _esc_plain(part)
    return "`".join(parts)


def front_matter(summary, brief, component):
    # json.dumps writes a double-quoted scalar that is also valid YAML; tools/docs/check_pages.py reads the same text.
    return "---\nsummary: %s\nbrief: %s\naudience: [operate]\ndepth: 3\ncomponent: %s\n---\n\n" % (
        json.dumps(summary, ensure_ascii=False), json.dumps(brief, ensure_ascii=False), component)


def load(path):
    import yaml

    with open(path, encoding="utf-8") as f:
        doc = yaml.safe_load(f)
    return validate(path, doc)


def validate(path, doc):
    """The codes of a parsed errors.yaml, each with every required field; raises ValueError otherwise."""
    codes = doc.get("codes") if isinstance(doc, dict) else None
    if not codes:
        raise ValueError("%s: no codes" % path)
    seen = set()
    for e in codes:
        for key in ("code", "component", "where", "meaning", "cause", "fix"):
            v = e.get(key)
            if v is None or not str(v).strip():
                raise ValueError("%s: %s has no %s" % (path, e.get("code", "an entry"), key))
        if e["code"] in seen:
            raise ValueError("%s: %s appears twice" % (path, e["code"]))
        seen.add(e["code"])
    return codes


def clip(text, limit):
    """At most limit words, cut at the limit with an ellipsis."""
    words = text.split()
    return text if len(words) <= limit else " ".join(words[:limit - 1]) + " ..."


def first_sentence(text):
    head, sep, _ = text.partition(". ")
    return head + ("." if sep and not head.endswith(".") else "")


def code_page(e):
    brief = clip("%s Usual cause: %s Fix: %s" % (e["meaning"], e["cause"], e["fix"]), 150)
    body = ("# %s\n\n**Where you see it:** %s.\n\n## What it means\n\n%s\n\n## The usual cause\n\n%s\n\n"
            "## The fix\n\n%s\n\n" % (e["code"], esc(e["where"].rstrip(".")), esc(e["meaning"]), esc(e["cause"]),
                                       esc(e["fix"])))
    body += "All codes: [error and refusal codes](index.md).\n"
    return front_matter(clip(first_sentence(e["meaning"]), 25), brief, e["component"]) + body


def index_page(codes):
    out = [front_matter(INDEX_SUMMARY, INDEX_BRIEF, "overview"), "# Error and refusal codes\n\n",
           "A refusal or a problem report carries a code such as `DG-UNBOUND`. Each code below has a page: what it "
           "means, the usual cause and the fix. The gate's refusal body carries the page's address in its `docs` field "
           "(`{\"error\", \"rule\", \"hint\", \"docs\"}`); a core older than the field sends none.\n\n"]
    grouped = {p: [] for p, _, _ in GROUPS}
    for e in codes:
        prefix = e["code"].split("-")[0] if "-" in e["code"] else "R"
        if prefix not in grouped:
            raise ValueError("%s: no group for the prefix %s-; add it to GROUPS in hooks_errors.py" % (e["code"], prefix))
        grouped[prefix].append(e)
    for prefix, heading, about in GROUPS:
        out.append("## %s\n\n%s\n\n| Code | Where you see it | What it means |\n| --- | --- | --- |\n" % (heading, about))
        for e in sorted(grouped[prefix], key=lambda x: x["code"]):
            out.append("| [`%s`](%s.md) | %s | %s |\n" % (e["code"], e["code"], esc(e["where"]), esc(e["meaning"])))
        out.append("\n")
    return "".join(out)


def pages(path):
    """Return {path under docs: text} for the index and every code page."""
    codes = load(path)
    out = {"%s/index.md" % OUT_DIR: index_page(codes)}
    for e in codes:
        out["%s/%s.md" % (OUT_DIR, e["code"])] = code_page(e)
    return out


def on_files(files, config):
    from mkdocs.structure.files import File

    for src_uri, text in pages(Path(config["docs_dir"]) / ERRORS_FILE).items():
        files.append(File.generated(config, src_uri, content=text))
    return files
