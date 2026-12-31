#!/usr/bin/env python3
"""Compares the Helm and kustomize versions this repository pins with what Argo CD ships and with published advisories.

    tools/tool-pins/check.py [--details] [REPORT]     # needs gh, signed in or with GH_TOKEN; run from the repository's root

A pin is behind when
  - the newest patch of one of Argo CD's three newest minor releases ships a newer version of the same major, or
  - a published advisory names a fixed version that the pin does not have.
Exit 0: no pin is behind. Exit 1: at least one is, and REPORT holds the text for the issue. Exit 2: the check could not be done.
The text names no advisory, because the issue and the run's log are public before a pin is moved. --details adds the advisories:
use it on your own machine, never in a workflow.

The advisories come from two lists, because each has some that the other lacks: the project's own, which has a new one first,
and GitHub's reviewed database. The project's version ranges are free text, so a pin is compared with the fixed versions; of a range only its start is read,
and below it a pin counts as not affected only when the whole text is one plain range.
"""
import json
import re
import subprocess
import sys

REPOS = {"helm": "helm/helm", "kustomize": "kubernetes-sigs/kustomize"}
MODULES = {"helm": "helm.sh/helm/v{}", "kustomize": "sigs.k8s.io/kustomize/kustomize/v{}"}
VERSION = re.compile(r"v?(\d+)\.(\d+)\.(\d+)")
ONE_RANGE = re.compile(r"\s*(>=?)\s*(v?\d+\.\d+\.\d+)\s*(?:,?\s*<=?\s*v?\d+\.\d+\.\d+\s*)?")


class CheckError(Exception):
    pass


def parse(version):
    m = VERSION.fullmatch(version.strip())
    if not m:
        raise CheckError(f"not a version: {version!r}")
    return tuple(int(x) for x in m.groups())


def show(v):
    return ".".join(map(str, v))


def pins(dockerfile, workflows):
    """{(where, tool): version}. workflows is {name: text}."""
    out = {}
    for tool in REPOS:
        found = re.findall(rf"^ARG {tool.upper()}_VERSION=(\S+)$", dockerfile, re.M)
        if len(found) != 1:
            raise CheckError(f"the plugin's Dockerfile pins {tool} {len(found)} times, not once")
        out["the Argo CD plugin image", tool] = parse(found[0])
    ci = {}
    for name, text in workflows.items():
        for v in re.findall(r"^\s*HELM_VERSION:\s*(\S+)", text, re.M) + re.findall(r"azure/setup-helm@[^\n]*\n\s*with:\s*\n\s*version:\s*(v?\d\S*)", text):
            ci.setdefault(parse(v), set()).add(name)
    if not ci:
        raise CheckError("no workflow pins Helm")
    for v, names in ci.items():
        where = "CI" if len(ci) == 1 else "CI (" + ", ".join(sorted(names)) + ")"
        if (where, "helm") in out:  # another version in the same files
            where += f", {show(v)}"
        out[where, "helm"] = v
    return out


def newest_patches(tags, minors=3):
    """The newest patch of each of the newest minor releases, newest first. A pre-release tag is no release."""
    best = {}
    for t in tags:
        m = VERSION.fullmatch(t)
        if m:
            v = parse(t)
            best[v[:2]] = max(best.get(v[:2], v), v)
    if len(best) < minors:
        raise CheckError(f"only {len(best)} minor releases of Argo CD found")
    return [best[k] for k in sorted(best, reverse=True)[:minors]]


def tool_versions(script):
    """The versions in Argo CD's hack/tool-versions.sh."""
    out = {}
    for tool in REPOS:
        found = re.findall(rf"^{tool.upper()}_VERSION=(\S+)$", script, re.M)
        if len(found) != 1:
            raise CheckError(f"Argo CD's tool-versions.sh names {tool} {len(found)} times, not once")
        out[tool] = parse(found[0])
    return out


def lacks_fix(pin, fixed, affected=""):
    """Whether a pin lacks the fix, from the texts that name the fixed and the affected versions; None when no fix is named or a person has to read the range."""
    vs = [tuple(map(int, m)) for m in VERSION.findall(fixed or "")]
    if not vs:
        return None
    one = ONE_RANGE.fullmatch(affected or "")
    if one and (pin < parse(one[2]) or one[1] == ">" and pin == parse(one[2])):
        return False  # older than the fault
    same = [v for v in vs if v[0] == pin[0]]
    if not same:
        if min(vs)[0] < pin[0]:
            return False  # fixed in an earlier major, so before this one
        starts = [tuple(map(int, m)) for m in re.findall(r">=?\s*v?(\d+)\.(\d+)\.(\d+)", affected or "")]
        # Fixed only in a later major, so this one is affected; when the text seems to start after it but is not one plain range, a person reads it.
        return None if starts and pin < min(starts) else True
    line = [v for v in same if v[1] == pin[1]]
    return pin < (min(line) if line else max(same))


def advisory(pin, tool, a):
    """Whether one of the project's advisories applies to a pin; None when it cannot be read."""
    answers = []
    for v in a["vulnerabilities"]:
        name = ((v.get("package") or {}).get("name") or "").strip()
        major = re.search(r"/v(\d+)$", name)
        if major and int(major[1]) != pin[0]:
            continue
        answers.append(lacks_fix(pin, v.get("patched_versions"), v.get("vulnerable_version_range")))
    if True in answers:
        return True
    return None if None in answers else False


def problems(pinned, argo, own, reviewed, details=False):
    """The lines of the report; the advisories only with details. argo: {release: {tool: version}}; own: {tool: advisories}; reviewed: {(tool, version): advisories}."""
    out = []
    for (where, tool), pin in sorted(pinned.items()):
        lines = []
        newer = [(r, v[tool]) for r, v in argo.items() if v[tool][0] == pin[0] and v[tool] > pin]
        if newer:
            lines.append("Argo CD ships a newer one: " + ", ".join(f"{show(v)} in {show(r)}" for r, v in newer))
        found, lacks, unread = {}, False, False
        for a in own[tool]:
            hit = advisory(pin, tool, a)
            if hit is not False:
                note = "" if hit else " (the check cannot tell whether it applies: read it)"
                found[a["ghsa_id"]] = f"[{a['ghsa_id']}](https://github.com/{REPOS[tool]}/security/advisories/{a['ghsa_id']}), {a['severity']}{note}"
                lacks, unread = lacks or hit is True, unread or hit is None
        for a in reviewed[tool, pin]:
            fixed = any(v["first_patched_version"] for v in a["vulnerabilities"] if v["package"]["name"] == MODULES[tool].format(pin[0]))
            lacks, unread = lacks or fixed, unread or not fixed
            found.setdefault(a["ghsa_id"], f"[{a['ghsa_id']}](https://github.com/advisories/{a['ghsa_id']}), {a['severity']}")
        if lacks:
            lines.append(f"a later release has fixes that this version lacks: https://github.com/{REPOS[tool]}/releases")
        if unread:
            lines.append("the check could not read everything that is published about this version: a person has to look, with `--details`")
        if details:
            lines += found.values()
        if lines:
            out += [f"**{where}: {tool} {show(pin)}**", ""] + [f"- {x}" for x in lines] + [""]
    return out


def gh(path, *args):
    p = subprocess.run(["gh", "api", path, *args], capture_output=True, text=True)
    if p.returncode:
        raise CheckError(f"gh api {path}: {p.stderr.strip()[:300]}")
    return p.stdout


def pages(path):
    return [x for page in json.loads(gh(path, "--paginate", "--slurp")) for x in page]


def main(args):
    import pathlib
    details = "--details" in args
    report = next((a for a in args if a != "--details"), None)
    workflows = {p.name: p.read_text() for p in sorted(pathlib.Path(".github/workflows").glob("*.y*ml"))}
    pinned = pins(pathlib.Path("providers/argocd/cmp/Dockerfile").read_text(), workflows)
    tags = [r["tag_name"] for r in json.loads(gh("repos/argoproj/argo-cd/releases?per_page=100")) if not r["prerelease"] and not r["draft"]]
    argo = {r: tool_versions(gh(f"repos/argoproj/argo-cd/contents/hack/tool-versions.sh?ref=v{show(r)}", "-H", "Accept: application/vnd.github.raw"))
            for r in newest_patches(tags)}
    own = {tool: pages(f"repos/{repo}/security-advisories?state=published&per_page=100") for tool, repo in REPOS.items()}
    if not own["helm"]:
        raise CheckError("Helm's list of advisories is empty")
    reviewed = {(tool, pin): pages(f"advisories?ecosystem=go&per_page=100&affects={MODULES[tool].format(pin[0])}@{show(pin)}")
                for _, tool in pinned for pin in [pinned[_, tool]]}
    for (where, tool), pin in sorted(pinned.items()):
        print(f"pinned: {tool} {show(pin)} in {where}")
    for r, v in argo.items():
        print(f"Argo CD {show(r)}: helm {show(v['helm'])}, kustomize {show(v['kustomize'])}")
    print(f"advisories read: helm {len(own['helm'])}, kustomize {len(own['kustomize'])}")
    lines = problems(pinned, argo, own, reviewed, details)
    if not lines:
        print("no pin is behind")
        return 0
    text = "\n".join(["A tool version that this repository pins is behind.", ""] + lines + [
        "For the details, run `python3 tools/tool-pins/check.py --details` on your own machine, with `gh` signed in. Run it again before you choose the version: this text does not change with every new finding.",
        "The image's pins, with their checksums, are in `providers/argocd/cmp/Dockerfile`; CI's Helm is in `.github/workflows/`.",
        "Before you move the image's Helm or kustomize, run the parity suite (`docs/gate/render-any-source.md`): another version can render another object.", ""])
    print("\n" + text)
    if report:
        pathlib.Path(report).write_text(text)
    return 1


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except Exception as e:  # Python would exit with 1, which means "a pin is behind"
        print(f"the check could not be done: {type(e).__name__}: {e}", file=sys.stderr)
        sys.exit(2)
