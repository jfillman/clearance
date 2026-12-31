#!/usr/bin/env python3
"""Move the Go module path from github.com/jfillman/clearance to clearancehq.dev/clearance (SEP-19).

    python3 tools/modulepath/rename.py             # rewrite the tree, then run the generators
    python3 tools/modulepath/rename.py --check     # change nothing; exit 1 if a rewrite is due or a mention is unexplained
    python3 tools/modulepath/rename.py --release   # in the release change: also the commands that install the latest release

It works on any version of main, and a second run changes nothing. It rewrites the module path only: a link
(https://github.com/jfillman/clearance/...), an image, a chart and the signing identity belong to the repository's own
move and stay. What a person decides (the CI job, the upgrade note, the changelog entry) is in commits beside this script.

A mention that stays has a reason, one of:
  history    CHANGELOG.md is frozen at each tag; the copy of the last release's chart is what that release shipped
  the note   the changelog entry and the upgrade note about this rename name both paths
  link text  [github.com/jfillman/clearance](https://...) names the repository
  old tag    a path at a version before the rename: that tag's go.mod declares the old path, so only the old path installs it
  held       a path at the latest release (@latest, @{{ clearance_tag }}, @v$RELEASE): the new path answers only from the
             rename release's tag, so these change in the release change, with --release
Generated files are not edited here: their own tools write them (GENERATED, GENERATORS).
"""
import argparse
import re
import subprocess
import sys
from pathlib import Path

OLD = "github.com/jfillman/clearance"
NEW = "clearancehq.dev/clearance"

HISTORY = ("CHANGELOG.md", "internal/tools/charttest/testdata/lastrelease/")
SELF = "tools/modulepath/"
ENTRY = "changes/breaking/sep-19-module-path.md"
# The upgrade note's section, in whichever page it is: from its heading to the next one of its level.
NOTE = re.compile(r"^## [^\n]*\{#go-module-path\}$.*?(?=^## |\Z)", re.M | re.S)
GENERATED = re.compile(r"sdk/gate/testdata/api\.golden|contract/clearance-(core|api)\.json|"
                       r"clients/python/src/clearance_client/_(models|version)\.py|skills/clearance-operator/references/.*")
GENERATORS = (
    ("go", "test", "-count=1", "./sdk/gate", "-run", "^TestAPIGolden$", "-update"),
    ("go", "generate", "./internal/server", "./internal/api"),
    ("go", "run", "./tools/pyclient"),
    ("python3", "tools/docs/skill_refs.py", "write"),
)

# The path itself, not a longer name (clearance-ui, clearance.git) and not a URL. The second form is the path inside a regular
# expression, where its dots are escaped.
_END = r"(?![\w-]|\.git\b)"
PLAIN = re.compile(r"(?<!://)(?<![\w.-])" + re.escape(OLD) + _END)
ESCAPED = re.compile(re.escape(OLD.replace(".", r"\.")) + _END)
AT_VERSION = re.compile(r"[\w./-]*@(\{\{ clearance_tag \}\}|v\$RELEASE\b|latest\b|v\d+\.\d+\.\d+)")


def why_kept(path, text, match, release):
    """The reason this mention stays as it is, or None when it is to be rewritten."""
    if path.startswith(HISTORY):
        return "history"
    if path == ENTRY or any(note.start() <= match.start() < note.end() for note in NOTE.finditer(text)):
        return "the note"
    after = text[match.end():]
    if text[match.start() - 1:match.start()] == "[" and after.startswith("](https://"):
        return "link text"
    if path.endswith(".go"):
        return None  # a Go file is code of this tree, whatever version a comment names
    if version := AT_VERSION.match(after):
        if version[1][:1] == "v" and version[1][1:2].isdigit():
            return "old tag"
        if not release:
            return "held"
    return None


def rewrite(path, text, release=False):
    """The new text, and the mentions that stay as (line number, reason)."""
    kept = []

    def plain(match):
        if reason := why_kept(path, text, match, release):
            kept.append((text.count("\n", 0, match.start()) + 1, reason))
            return match[0]
        return NEW

    def escaped(match):
        if why_kept(path, match.string, match, release) in ("history", "the note"):
            return match[0]
        return NEW.replace(".", r"\.")

    return ESCAPED.sub(escaped, PLAIN.sub(plain, text)), kept


def run(*cmd, root):
    print("+", " ".join(cmd), flush=True)
    subprocess.run(cmd, cwd=root, check=True)


def tracked(root):
    out = subprocess.run(["git", "ls-files", "-z"], cwd=root, check=True, capture_output=True, text=True).stdout
    for name in filter(None, out.split("\0")):
        file = root / name
        if name.startswith(SELF) or file.is_symlink() or not file.is_file():
            continue
        data = file.read_bytes()
        if b"\0" in data:
            continue
        try:
            yield name, file, data.decode("utf-8")
        except UnicodeDecodeError:
            continue


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--check", action="store_true", help="change nothing; exit 1 if there is something to change")
    ap.add_argument("--release", action="store_true", help="also rewrite the commands that install the latest release")
    ap.add_argument("--no-generate", action="store_true", help="do not run the generators")
    ap.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2])
    args = ap.parse_args()

    changed, gofiles = [], []
    for name, file, text in tracked(args.root):
        new, kept = rewrite(name, text, args.release)
        for line, reason in kept:
            if reason not in ("history", "the note"):
                print(f"stays ({reason}): {name}:{line}")
        if new == text:
            continue
        if GENERATED.fullmatch(name) and not args.check:
            continue
        changed.append(name)
        if not args.check:
            # Bytes, so that no line ending is translated.
            file.write_bytes(new.encode("utf-8"))
            if name.endswith(".go"):
                gofiles.append(name)

    if args.check:
        for name in changed:
            print("old module path:", name)
        print(f"{len(changed)} files to change")
        return 1 if changed else 0

    print(f"{len(changed)} files rewritten")
    # The new path sorts elsewhere among a file's imports.
    for i in range(0, len(gofiles), 200):
        subprocess.run(["gofmt", "-w", *gofiles[i:i + 200]], cwd=args.root, check=True)
    if not args.no_generate:
        for cmd in GENERATORS:
            run(*cmd, root=args.root)
    left = [name for name, _, text in tracked(args.root) if rewrite(name, text, args.release)[0] != text]
    for name in left:
        print("still has the old module path:", name)
    return 1 if left else 0


if __name__ == "__main__":
    sys.exit(main())
