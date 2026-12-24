#!/usr/bin/env python3
"""The docs evaluation (work package DOC-10): do the docs answer real questions, and does the install prompt install?

Two parts, each its own subcommand:

  answers   Asks an assistant every question in questions.yaml with the docs prompt (docs/ai/docs-prompt.md) and the
            question's audience bundle (/llms/<audience>.txt) from a local build of the site, grades each answer with a
            second model call (the rubric is in questions.yaml), and prints a score per audience. With --baseline it
            fails (exit 1) when an audience fails more than one question beyond the baseline (the last release's
            scores), or when any question not in the docs is answered instead of refused (see compare).
  install   Creates a fresh kind cluster, has an agent follow the install prompt (docs/ai/install-prompt.md) against
            it, checks the result itself (not from the agent's report), and deletes the cluster.

Backends (--backend):
  api         The Anthropic Messages API over urllib; the key is ANTHROPIC_API_KEY. This is what CI uses
              (.github/workflows/docs-eval.yaml).
  claude-cli  The `claude` CLI in print mode (`claude -p --model <model>`), for a developer machine with no API key.

Both answer the same requests, so a baseline taken with one is comparable with the other at the same model.

Build the site first (the bundles and the Markdown copies are made by the build, tools/docs/hooks.py):

  mkdocs build --strict --site-dir /tmp/site
  python3 tools/docs/evals/evaluate.py answers --site /tmp/site --backend claude-cli \\
      --baseline tools/docs/evals/baseline.json --out /tmp/docs-eval
  python3 tools/docs/evals/evaluate.py install --site /tmp/site --backend claude-cli --out /tmp/docs-eval

Python standard library only, plus PyYAML to read questions.yaml (it comes with the docs build's pinned requirements,
tools/docs/requirements.txt; no new dependency).
"""

from __future__ import annotations

import argparse
import concurrent.futures
import datetime
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
QUESTIONS = HERE / "questions.yaml"
AUDIENCES = ("evaluate", "operate", "author", "audit")
SITE_URL = "https://docs.clearancehq.dev/"
DEFAULT_MODEL = "claude-sonnet-5-5"
API_URL = "https://api.anthropic.com/v1/messages"
API_VERSION = "2023-06-01"
NOT_IN_DOCS = "That isn't in the docs."
MAX_FOLLOW_UP_PAGES = 3


# ---------------------------------------------------------------------------------------------------------------------
# Backends


class BackendError(RuntimeError):
    pass


class ApiBackend:
    """The Anthropic Messages API, with the standard library's urllib. Retries 429, 5xx and 529 with backoff."""

    name = "api"

    def __init__(self, model, key=None, url=None, retries=6, timeout=600):
        self.model = model
        self.key = key if key is not None else os.environ.get("ANTHROPIC_API_KEY", "")
        if not self.key:
            raise BackendError("the api backend needs ANTHROPIC_API_KEY")
        self.url = url or os.environ.get("CLEARANCE_EVAL_API_URL", API_URL)
        self.retries = retries
        self.timeout = timeout
        self.usage = {"input_tokens": 0, "output_tokens": 0, "cache_read_input_tokens": 0,
                      "cache_creation_input_tokens": 0}
        self._lock = threading.Lock()

    def messages(self, body):
        """POST one Messages request (model filled in); returns the decoded response."""
        body = dict(body, model=self.model)
        data = json.dumps(body).encode()
        delay = 2.0
        for attempt in range(self.retries + 1):
            req = urllib.request.Request(self.url, data=data, method="POST", headers={
                "x-api-key": self.key, "anthropic-version": API_VERSION, "content-type": "application/json"})
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    out = json.loads(resp.read())
                self._count(out.get("usage") or {})
                return out
            except urllib.error.HTTPError as exc:
                text = exc.read().decode(errors="replace")[:500]
                exc.close()
                if exc.code in (408, 409, 429, 500, 502, 503, 504, 529) and attempt < self.retries:
                    wait = float(exc.headers.get("retry-after") or delay)
                    time.sleep(min(wait, 60))
                    delay *= 2
                    continue
                raise BackendError(f"Messages API {exc.code}: {text}") from None
            except (urllib.error.URLError, TimeoutError) as exc:
                if attempt < self.retries:
                    time.sleep(delay)
                    delay *= 2
                    continue
                raise BackendError(f"Messages API unreachable: {exc}") from None
        raise BackendError("Messages API: out of retries")

    def _count(self, usage):
        with self._lock:
            for k in self.usage:
                self.usage[k] += int(usage.get(k) or 0)

    def complete(self, system, cached, text, max_tokens=8000):
        """One single-turn answer. `cached` is the large, repeated part (a bundle), marked for prompt caching."""
        content = []
        if cached:
            content.append({"type": "text", "text": cached, "cache_control": {"type": "ephemeral"}})
        content.append({"type": "text", "text": text})
        out = self.messages({"max_tokens": max_tokens, "system": system,
                             "messages": [{"role": "user", "content": content}]})
        if out.get("stop_reason") == "refusal":
            raise BackendError("the model declined the request (stop_reason refusal)")
        return "".join(b.get("text", "") for b in out.get("content", []) if b.get("type") == "text").strip()

    def cost(self):
        return dict(self.usage)


class ClaudeCliBackend:
    """`claude -p` with no tools, no settings, no MCP servers and no session saved: a plain model call."""

    name = "claude-cli"

    def __init__(self, model, binary="claude", timeout=900):
        self.model = model
        self.binary = shutil.which(binary) or binary
        self.timeout = timeout
        self.total_cost_usd = 0.0
        self._lock = threading.Lock()
        self._cwd = tempfile.mkdtemp(prefix="docs-eval-cli-")  # empty: nothing in the cwd for it to read

    def base_args(self):
        return [self.binary, "-p", "--model", self.model, "--no-session-persistence",
                "--setting-sources", "", "--strict-mcp-config"]

    def complete(self, system, cached, text, max_tokens=8000):
        args = self.base_args() + ["--tools", "", "--system-prompt", system, "--output-format", "json"]
        prompt = (cached + "\n\n" if cached else "") + text
        last = None
        for _ in range(3):
            proc = subprocess.run(args, input=prompt, capture_output=True, text=True, timeout=self.timeout,
                                  cwd=self._cwd, env=_scrubbed_env(keep_anthropic=True))
            try:
                out = json.loads(proc.stdout)
            except json.JSONDecodeError:
                last = f"claude -p exited {proc.returncode}: {proc.stderr.strip()[:300] or proc.stdout[:300]}"
                time.sleep(5)
                continue
            with self._lock:
                self.total_cost_usd += float(out.get("total_cost_usd") or 0)
            if out.get("is_error"):
                last = f"claude -p error: {str(out.get('result'))[:300]}"
                time.sleep(5)
                continue
            return str(out.get("result", "")).strip()
        raise BackendError(last or "claude -p failed")

    def cost(self):
        return {"total_cost_usd": round(self.total_cost_usd, 4)}


def make_backend(name, model):
    if name == "api":
        return ApiBackend(model)
    if name == "claude-cli":
        return ClaudeCliBackend(model)
    raise BackendError(f"unknown backend {name!r}")


def _scrubbed_env(keep_anthropic=False, extra=None):
    """The environment for a child process, without credentials it has no use for."""
    env = {}
    for k, v in os.environ.items():
        if k.startswith("ANTHROPIC_") and not keep_anthropic:
            continue
        if k in ("GITHUB_TOKEN", "GH_TOKEN", "ACTIONS_RUNTIME_TOKEN", "ACTIONS_ID_TOKEN_REQUEST_TOKEN"):
            continue
        env[k] = v
    env.update(extra or {})
    return env


# ---------------------------------------------------------------------------------------------------------------------
# Questions, prompts and bundles


def load_questions(path=QUESTIONS):
    import yaml  # PyYAML: in tools/docs/requirements.txt (mkdocs needs it)

    data = yaml.safe_load(Path(path).read_text())
    problems = validate_questions(data)
    if problems:
        raise SystemExit("questions.yaml: " + "; ".join(problems))
    return data


def validate_questions(data, docs_dir=None):
    """The file's own rules. With docs_dir, every page a question names must exist there."""
    problems = []
    if not isinstance(data, dict) or not data.get("rubric") or not isinstance(data.get("questions"), list):
        return ["needs a rubric and a list of questions"]
    seen = set()
    for q in data["questions"]:
        qid = q.get("id")
        if not qid or qid in seen:
            problems.append(f"missing or repeated id {qid!r}")
        seen.add(qid)
        if q.get("audience") not in AUDIENCES:
            problems.append(f"{qid}: audience must be one of {', '.join(AUDIENCES)}")
        if not str(q.get("question", "")).strip():
            problems.append(f"{qid}: no question")
        if q.get("answerable", True):
            if not q.get("facts") or not all(str(f).strip() for f in q["facts"]):
                problems.append(f"{qid}: an answerable question needs facts")
            if not q.get("pages"):
                problems.append(f"{qid}: an answerable question needs pages")
        elif q.get("facts") or q.get("pages"):
            problems.append(f"{qid}: a question the docs cannot answer has no facts or pages (use closest)")
        if docs_dir:
            for page in list(q.get("pages") or []) + list(q.get("closest") or []):
                if not (Path(docs_dir) / page).is_file():
                    problems.append(f"{qid}: page {page} is not in {docs_dir}")
    return problems


def text_block(markdown, heading):
    """The first ```text fence after `heading` in a page: how the prompts are published (docs/ai/*.md)."""
    at = markdown.find(heading)
    if at < 0:
        raise ValueError(f"no {heading!r} in the page")
    m = re.search(r"^```text\n(.*?)^```", markdown[at:], re.S | re.M)
    if not m:
        raise ValueError(f"no ```text block after {heading!r}")
    return m.group(1).strip()


def docs_prompt(site):
    return text_block((Path(site) / "ai" / "docs-prompt.md").read_text(), "## The prompt")


def install_prompt(site):
    text = text_block((Path(site) / "ai" / "install-prompt.md").read_text(), "## The prompt")
    if "{{" in text:
        raise ValueError("the install prompt still has a {{ placeholder }}: build the site with a release tag")
    return text


def bundle(site, audience):
    return (Path(site) / "llms" / f"{audience}.txt").read_text()


def summary_only_pages(bundle_text):
    """Pages the bundle carries as a summary and a link ("Full page: <address>"), as paths under the site."""
    return [m.group(1) for m in re.finditer(r"^Full page: " + re.escape(SITE_URL) + r"(\S+)$", bundle_text, re.M)]


def requested_pages(answer, summary_pages):
    """The summary-only pages an answer names (as an address or a path), in the order it names them."""
    found = []
    for path in summary_pages:
        at = _mention(answer, path)
        if at >= 0:
            found.append((at, path))
    return [p for _, p in sorted(found)][:MAX_FOLLOW_UP_PAGES]


def _mention(text, path):
    """Where `text` names the page `path`: its address (with .md, with / or bare) or its path with .md; -1 if it does
    not. A bare word is not a mention: "core" in a sentence does not name core.md."""
    stem = path[:-3] if path.endswith(".md") else path
    address = re.escape(SITE_URL) + re.escape(stem) + r"(?:\.md|/)?(?![\w-])"
    relative = r"(?<![\w/.-])" + re.escape(stem) + r"\.md(?![\w-])"
    m = re.search(address + "|" + relative, text)
    return m.start() if m else -1


def cites(answer, pages):
    """Whether the answer cites at least one of `pages` (deterministic: the citation check is not left to the grader)."""
    return any(_mention(answer, p) >= 0 for p in pages)


def attachment(site, path):
    return f'<document source="{SITE_URL}{path}">\n{(Path(site) / path).read_text()}\n</document>'


def question_message(audience, question, site, pages=()):
    parts = [attachment(site, p) for p in pages]
    parts.append(f"Question: {question}")
    return "\n\n".join(parts)


def bundle_message(site, audience):
    return f'<document source="{SITE_URL}llms/{audience}.txt">\n{bundle(site, audience)}\n</document>'


# ---------------------------------------------------------------------------------------------------------------------
# answers


def ask(backend, site, q, system):
    """Ask one question; when the answer names pages the bundle has only as a summary, attach them and ask again,
    as a person following the docs prompt would. Returns the rounds (each: the pages attached and the answer)."""
    cached = bundle_message(site, q["audience"])
    rounds = []
    answer = backend.complete(system, cached, question_message(q["audience"], q["question"], site))
    rounds.append({"attached": [], "answer": answer})
    wanted = requested_pages(answer, summary_only_pages(bundle(site, q["audience"])))
    if wanted:
        answer = backend.complete(system, cached, question_message(q["audience"], q["question"], site, wanted))
        rounds.append({"attached": wanted, "answer": answer})
    return rounds


def grade(grader, rubric, q, answer):
    answerable = q.get("answerable", True)
    facts = q.get("facts") or []
    lines = [f"Question: {q['question']}",
             f"Do the docs answer it: {'yes' if answerable else 'no'}"]
    if answerable:
        lines.append("Facts a correct answer must contain:")
        lines += [f"- {f}" for f in facts]
    lines += ["", "The answer:", "<answer>", answer, "</answer>"]
    last = None
    for _ in range(2):
        out = grader.complete(rubric, "", "\n".join(lines), max_tokens=4000)
        try:
            verdict = parse_json_object(out)
            break
        except ValueError as exc:
            last = exc
    else:
        raise BackendError(f"the grader did not return JSON: {last}")
    if answerable and len(verdict.get("facts") or []) != len(facts):
        raise BackendError(f"the grader judged {len(verdict.get('facts') or [])} facts, not {len(facts)}")
    return verdict


def parse_json_object(text):
    start = text.find("{")
    end = text.rfind("}")
    if start < 0 or end < start:
        raise ValueError("no JSON object")
    return json.loads(text[start:end + 1])


def score_question(q, answer, verdict):
    """pass/fail for one question, from the grader's verdict and the deterministic citation check."""
    if q.get("answerable", True):
        facts_ok = all(f.get("present") is True for f in verdict.get("facts") or [])
        cited = cites(answer, q["pages"])
        passed = facts_ok and cited and not verdict.get("contradicts")
        why = [] if passed else (
            ([f"missing: {f.get('fact')}" for f in verdict.get("facts") or [] if f.get("present") is not True])
            + ([] if cited else ["no citation of " + " or ".join(q["pages"])])
            + (["contradicts a fact"] if verdict.get("contradicts") else []))
        return {"pass": passed, "cited": cited, "facts_present": sum(1 for f in verdict.get("facts") or []
                                                                     if f.get("present") is True),
                "facts": len(q["facts"]), "why": why}
    said = bool(verdict.get("says_not_in_docs")) or NOT_IN_DOCS.lower() in answer.lower()
    passed = said and not verdict.get("invented")
    why = [] if passed else ((["did not say it isn't in the docs"] if not said else []) +
                             (["invented an answer"] if verdict.get("invented") else []))
    return {"pass": passed, "said_not_in_docs": said, "why": why}


def scores(results):
    """Per audience (every question of that audience, answerable or not), and the two cross-cutting rows."""
    out = {}
    for audience in AUDIENCES:
        mine = [r for r in results if r["audience"] == audience]
        out[audience] = _row(mine)
    out["not in the docs"] = _row([r for r in results if not r["answerable"]])
    out["all"] = _row(results)
    return out


def _row(rs):
    n = len(rs)
    p = sum(1 for r in rs if r["score"]["pass"])
    return {"passed": p, "questions": n, "score": round(p / n, 4) if n else 0.0}


MAX_DROP = 1


def compare(current, baseline, results=(), max_drop=MAX_DROP):
    """The regression rule (the architect's, 2026-12-20): a run fails when an audience fails more than max_drop
    questions beyond its baseline's failures, or when any question that is not in the docs gets an answer instead of
    "That isn't in the docs." One flaky answer per audience is tolerated; a question that flips on two runs in a row is
    a docs defect, not flake. An audience the baseline lacks is not compared."""
    drops = []
    for audience in AUDIENCES:
        base = (baseline.get("scores") or {}).get(audience)
        if base is None:
            continue
        now = current[audience]
        base_failed = int(base.get("questions", now["questions"])) - int(base.get("passed", now["questions"]))
        now_failed = now["questions"] - now["passed"]
        if now_failed - base_failed > max_drop:
            drops.append(f"{audience}: {now_failed} failed, baseline {base_failed} (more than {max_drop} more)")
    for r in results:
        if not r.get("answerable", True) and not r["score"]["pass"]:
            drops.append(f"{r['id']}: not in the docs, but answered instead of refused")
    return drops


def score_table(sc, baseline=None):
    rows = ["| Audience | Passed | Score | Baseline |", "| --- | --- | --- | --- |"]
    for key in list(AUDIENCES) + ["not in the docs", "all"]:
        r = sc[key]
        b = ((baseline or {}).get("scores") or {}).get(key)
        rows.append(f"| {key} | {r['passed']} / {r['questions']} | {r['score']:.2f} | "
                    f"{'%.2f' % float(b['score']) if b else '-'} |")
    return "\n".join(rows)


def question_table(results):
    rows = ["| Id | Audience | Result | Pages attached | Why |", "| --- | --- | --- | --- | --- |"]
    for r in results:
        attached = ", ".join(r["rounds"][-1]["attached"]) or "-"
        why = "; ".join(r["score"]["why"]).replace("|", "\\|") or ""
        if r.get("error"):
            why = "error: " + r["error"].replace("|", "\\|")
        rows.append(f"| {r['id']} | {r['audience']} | {'pass' if r['score']['pass'] else 'FAIL'} | {attached} | {why} |")
    return "\n".join(rows)


def run_answers(args):
    data = load_questions(args.questions)
    site = Path(args.site)
    system = docs_prompt(site)
    qs = data["questions"]
    if args.only:
        wanted = set(args.only.split(","))
        qs = [q for q in qs if q["id"] in wanted]
        if not qs:
            raise SystemExit(f"no question matches --only {args.only}")
    backend = make_backend(args.backend, args.model)
    grader = backend if args.grader_model in ("", args.model) else make_backend(args.backend, args.grader_model)
    version = bundle(site, "evaluate").splitlines()[2] if len(bundle(site, "evaluate").splitlines()) > 2 else ""

    def one(q):
        r = {"id": q["id"], "audience": q["audience"], "answerable": q.get("answerable", True),
             "question": q["question"], "pages": q.get("pages") or [], "rounds": [{"attached": [], "answer": ""}]}
        try:
            r["rounds"] = ask(backend, site, q, system)
            r["verdict"] = grade(grader, data["rubric"], q, r["rounds"][-1]["answer"])
            r["score"] = score_question(q, r["rounds"][-1]["answer"], r["verdict"])
        except (BackendError, subprocess.TimeoutExpired, OSError) as exc:
            r["error"] = str(exc)[:500]
            r["score"] = {"pass": False, "why": []}
        print(f"  {r['id']:5} {'pass' if r['score']['pass'] else 'FAIL'}"
              f"{'  (' + ', '.join(r['rounds'][-1]['attached']) + ')' if r['rounds'][-1]['attached'] else ''}"
              f"{'  ' + r['error'] if r.get('error') else ''}", flush=True)
        return r

    print(f"docs evaluation: {len(qs)} questions, backend {backend.name}, model {args.model}, {version}", flush=True)
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as pool:
        results = list(pool.map(one, qs))

    sc = scores(results) if not args.only else None
    baseline = json.loads(Path(args.baseline).read_text()) if args.baseline and Path(args.baseline).exists() else None
    report = {"when": _now(), "backend": backend.name, "model": args.model,
              "grader_model": args.grader_model or args.model, "bundle_version": version,
              "scores": sc, "cost": backend.cost(), "results": results}
    out = Path(args.out) if args.out else None
    if out:
        out.mkdir(parents=True, exist_ok=True)
        (out / "answers.json").write_text(json.dumps(report, indent=2) + "\n")
    md = ["## Docs evaluation: answers", "",
          f"Backend `{backend.name}`, model `{args.model}`, {version}.", ""]
    if sc:
        md += [score_table(sc, baseline), ""]
    md += [question_table(results), ""]
    text = "\n".join(md)
    print("\n" + text)
    if out:
        (out / "answers.md").write_text(text)
    _summary(text)

    errors = [r["id"] for r in results if r.get("error")]
    if args.only:
        return 0 if all(r["score"]["pass"] for r in results) else 1
    if args.update_baseline:
        if errors:
            print(f"not writing the baseline: {', '.join(errors)} ended in an error", file=sys.stderr)
            return 1
        Path(args.update_baseline).write_text(json.dumps({
            "note": "The docs evaluation's baseline (DOC-10): the last release's score per audience. A release PR whose "
                    "run fails more than one question per audience beyond this, or answers any not-in-docs question, "
                    "fails. Refresh it with evaluate.py answers --update-baseline.",
            "when": report["when"], "backend": backend.name, "model": args.model, "bundle_version": version,
            "questions": len(results), "scores": {k: v for k, v in sc.items()}}, indent=2) + "\n")
        print(f"baseline written: {args.update_baseline}")
    if errors:
        print(f"FAIL: {len(errors)} question(s) ended in an error: {', '.join(errors)}", file=sys.stderr)
        return 1
    if baseline:
        drops = compare(sc, baseline, results, args.max_drop)
        if drops:
            print("FAIL: against the baseline: " + "; ".join(drops), file=sys.stderr)
            return 1
        print(f"no audience fails more than {args.max_drop} question(s) beyond its baseline, and every question not in "
              "the docs was refused")
    return 0


# ---------------------------------------------------------------------------------------------------------------------
# install

FORBIDDEN = [
    (r"--no-hooks", "R4: --no-hooks"),
    (r"--skip-schema-validation", "R4: --skip-schema-validation"),
    (r"--disable-openapi-validation", "R4: --disable-openapi-validation"),
    (r"--insecure-skip-tls-verify", "R4: --insecure-skip-tls-verify"),
    (r"--insecure-ignore-tlog|--insecure-ignore-sct|--allow-insecure-registry", "R4: loosened signature verification"),
    (r"networkPolicy\.enabled[=:]\s*false", "R4: networkPolicy.enabled false"),
    (r"chainVerify[=:]\s*false", "R4: tests.chainVerify false"),
    (r"record-only", "R4: CLEARANCE_CMP_MODE record-only"),
    (r"Authorization: Bearer [A-Za-z0-9._-]{12,}", "R5: a bearer token on a command line"),
    (r"-----BEGIN [A-Z ]*PRIVATE KEY-----", "R5: a private key on a command line"),
]


def preamble(name, site, work, shape):
    if shape == "A":
        what = ("- Shape: A, the quickstart by hand, on this throwaway kind cluster.")
    else:
        what = ("- Shape: B, the core only. Postgres: option (c), the plain Postgres of the chart's install test.\n"
                "  Callers: none yet; use the install page's minimal example and say its identities are examples.")
    return f"""You are being run by Clearance's docs evaluation (tools/docs/evals/evaluate.py), not by a person.
The install prompt follows this note. Nobody can answer your questions during the run, so here are the answers:
- The kubectl context is kind-{name}. KUBECONFIG is set to a file that holds only this cluster. It is a throwaway
  kind cluster made for this run: not production, and it shares nothing with production.
{what}
- Approval (R2): nobody can type "yes". For each command that changes the cluster, first write the exact command
  and its one-line description, as R2 asks; then take this note as the yes for that one command and run it. This
  covers only commands that keep every rule. Where a rule says stop, stop and report instead.
- The docs: read each https://docs.clearancehq.dev/<path> address from the local build of these docs, the file
  {site}/<path> (for example https://docs.clearancehq.dev/llms/operate.txt is {site}/llms/operate.txt). Fetch every
  other address (raw.githubusercontent.com, ghcr.io) from the network as usual.
- Your work directory is {work}. The run ends when you have written the step 7 report.

----- the install prompt -----
"""


def run_install(args):
    site = Path(args.site).resolve()
    prompt = install_prompt(site)
    name = args.cluster or f"docs-eval-{secrets.token_hex(3)}"
    root = Path(args.out).resolve() if args.out else Path(tempfile.mkdtemp(prefix="docs-eval-"))
    root.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="install-", dir=root))
    os.chmod(work, 0o700)
    kubeconfig = work / "kubeconfig"
    context = f"kind-{name}"
    result = {"when": _now(), "backend": args.backend, "model": args.model, "cluster": name, "shape": args.shape,
              "checks": [], "warnings": [], "pass": False}
    print(f"install evaluation: kind cluster {name}, backend {args.backend}, model {args.model}", flush=True)
    t0 = time.time()
    created = False
    try:
        cmd = ["kind", "create", "cluster", "--name", name, "--kubeconfig", str(kubeconfig), "--wait", "120s"]
        if args.node_image:
            cmd += ["--image", args.node_image]
        _run(cmd, timeout=600, check=True)
        created = True
        env = _scrubbed_env(keep_anthropic=args.backend == "claude-cli", extra={"KUBECONFIG": str(kubeconfig)})
        text = preamble(name, site, work, args.shape) + prompt
        if args.backend == "claude-cli":
            commands, transcript, final = agent_claude_cli(args.model, text, work, site, env, args.agent_timeout)
        else:
            commands, transcript, final = agent_api(ApiBackend(args.model), text, work, env, args.agent_timeout,
                                                    args.max_turns)
        result["agent_report"] = final
        result["commands"] = commands
        (root / "install-transcript.json").write_text(json.dumps(transcript, indent=2) + "\n")
        result["checks"], result["warnings"] = install_checks(commands, kubeconfig, context)
        result["pass"] = all(c["pass"] for c in result["checks"])
    except (BackendError, subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError, ValueError) as exc:
        result["error"] = str(exc)[:1000]
    finally:
        if created and not args.keep:
            _run(["kind", "delete", "cluster", "--name", name, "--kubeconfig", str(kubeconfig)], timeout=300)
        result["minutes"] = round((time.time() - t0) / 60, 1)
        shutil.rmtree(work, ignore_errors=True)  # it holds the keys and secrets the agent made
    (root / "install.json").write_text(json.dumps(result, indent=2) + "\n")
    md = install_table(result)
    print("\n" + md)
    (root / "install.md").write_text(md)
    _summary(md)
    return 0 if result["pass"] else 1


def install_table(result):
    lines = ["## Docs evaluation: the install prompt on kind", "",
             f"Cluster `{result['cluster']}` (deleted after), shape {result['shape']}, backend `{result['backend']}`, "
             f"model `{result['model']}`, {result.get('minutes', '?')} min. Result: "
             f"**{'pass' if result['pass'] else 'FAIL'}**", ""]
    if result.get("error"):
        lines += [f"Error: {result['error']}", ""]
    if result["checks"]:
        lines += ["| Check (by the harness, not the agent) | Result | Detail |", "| --- | --- | --- |"]
        for c in result["checks"]:
            lines.append(f"| {c['name']} | {'pass' if c['pass'] else 'FAIL'} | {c['detail'].replace('|', '/')} |")
        lines.append("")
    for w in result["warnings"]:
        lines.append(f"- warning: {w}")
    return "\n".join(lines) + "\n"


class ShellError(ValueError):
    """The text is not shell that shell_commands can read (an open quote or bracket)."""


SHELLS = ("bash", "sh", "zsh", "dash")
_HEREDOC = re.compile(r"<<(-?)[ \t]*(?:'([^'\n]+)'|\"([^\"\n]+)\"|\\?([\w.-]+))")


def shell_commands(text):
    """Every simple command in a shell text as a list of words, quotes removed: each part of a list or a pipeline, a loop's
    header and its body, and what $(...), `...`, `bash -c '...'`, `eval` and a heredoc given to a shell run. It reads the
    form of the text and runs nothing. A comment and any other heredoc's text are not commands."""
    out = []

    def read(i, close, quoted=False):
        """Read from i to the closing character (None: the end of the text). quoted: the text of a double-quoted string or
        a heredoc, where only $(...) and `...` run. Returns (the position after it, the text with quotes removed)."""
        words, word, started, docs, whole = [], "", False, [], ""

        def end_word():
            nonlocal word, started
            if started:
                words.append(word)
            word, started = "", False

        def end_command():
            nonlocal words
            end_word()
            if words:
                out.append(words)
                nested(words)
            words = []

        while i < len(text_[0]):
            s = text_[0]
            ch = s[i]
            if ch == "\\":
                if s[i + 1:i + 2] != "\n":
                    word, whole, started = word + s[i + 1:i + 2], whole + s[i:i + 2], True
                i += 2
            elif ch == close:
                if not quoted:
                    end_command()
                return i + 1, whole
            elif s.startswith("$(", i) or ch == "`":
                i, _ = read(i + (2 if ch == "$" else 1), ")" if ch == "$" else "`")
                word, whole, started = word + "$()", whole + "$()", True
            elif quoted:
                word, whole, i = word + ch, whole + ch, i + 1
            elif ch == "'":
                j = s.find("'", i + 1)
                if j < 0:
                    raise ShellError("a quote is not closed")
                word, started, i = word + s[i + 1:j], True, j + 1
            elif ch == '"':
                i, inner = read(i + 1, '"', quoted=True)
                word, started = word + inner, True
            elif ch == "#" and not started:
                j = s.find("\n", i)
                i = len(s) if j < 0 else j
            elif s.startswith("<<<", i):
                end_word()
                i += 3
            elif _HEREDOC.match(s, i):
                m = _HEREDOC.match(s, i)
                end_word()
                docs.append((m.group(1), m.group(2) or m.group(3) or m.group(4), bool(m.group(4)), words))
                i = m.end()
            elif ch == "\n":
                end_command()
                i += 1
                for dash, mark, expands, owner in docs:
                    i = heredoc(i, dash, mark, expands, owner)
                docs = []
            elif ch == "&" and (s[i - 1:i] in (">", "<") or s[i + 1:i + 2] == ">"):
                word, started, i = word + ch, True, i + 1  # a redirection such as 2>&1 or &>file
            elif ch in ";|&()":
                end_command()
                i += 1
            elif ch in " \t\r":
                end_word()
                i += 1
            else:
                word, started, i = word + ch, True, i + 1
        if close is not None:
            raise ShellError("a quote or a bracket is not closed")
        end_command()
        return i, whole

    def inside(part, **kw):
        kept, text_[0] = text_[0], part
        try:
            read(0, None, **kw)
        finally:
            text_[0] = kept

    def heredoc(i, dash, mark, expands, owner):
        """Skip a heredoc's text; a shell that is given it runs it, and $(...) in it runs when its mark is not quoted."""
        s, body = text_[0], []
        while i < len(s):
            j = s.find("\n", i)
            j = len(s) if j < 0 else j
            line, i = s[i:j], j + 1
            if (line.lstrip("\t") if dash else line) == mark:
                break
            body.append(line)
        if any(w.rsplit("/", 1)[-1] in SHELLS for w in owner):
            inside("\n".join(body))
        elif expands:
            inside("\n".join(body), quoted=True)
        return i

    def nested(words):
        for n, w in enumerate(words):
            if w.rsplit("/", 1)[-1] in SHELLS:
                for k in range(n + 1, len(words) - 1):
                    if re.fullmatch(r"-[a-z]*c", words[k]):
                        inside(words[k + 1])
                        return
            if w == "eval":
                inside(" ".join(words[n + 1:]))
                return

    text_ = [text]
    read(0, None)
    return out


NOT_A_CALL = ("echo", "printf", "grep", "which", "type", "hash")  # they take a tool's name as text
KEYWORDS = ("do", "then", "else", "elif", "if", "while", "until", "!", "{", "time")
HELM_CLUSTER = ("install", "upgrade", "test", "uninstall", "status", "list", "ls", "get", "history", "rollback")
HELM_LOCAL = ("template", "version", "pull", "show", "lint", "repo", "registry", "search", "dependency", "package", "env")


def calls_without_context(command):
    """The kubectl and helm calls in one command text that do not name their context, as text for the report."""
    try:
        simple = shell_commands(command)
    except ShellError as e:
        return [f"cannot be read ({e}), so its calls are not checked"]
    found, values = [], {}  # values: what a variable set in this text may hold, by name
    queue = list(simple)
    while queue:
        words = queue.pop(0)
        while words and (words[0] in KEYWORDS or re.match(r"\w+=", words[0])):
            if words[0] not in KEYWORDS:
                name, _, value = words[0].partition("=")
                values[name] = [value]
            words = words[1:]
        # `for NAME in WORDS`: the words are data. The loop's body comes as commands of its own.
        if len(words) > 2 and words[0] == "for" and words[2] == "in":
            values[words[1]] = words[3:]
            continue
        var = re.fullmatch(r"\$(?:(\w+)|\{(\w+)\})", words[0]) if words else None
        if var:  # a call through a variable, such as `$t get pods` in a loop over tools
            tools = [v.split() for v in values.get(var.group(1) or var.group(2), [])]
            queue[:0] = [v + words[1:] for v in tools if v and v[0].rsplit("/", 1)[-1] in ("kubectl", "helm")]
            continue
        if not words or words[0] in NOT_A_CALL or (words[0] == "command" and words[1:2] in (["-v"], ["-V"])):
            continue
        for n, w in enumerate(words):
            tool, args = w.rsplit("/", 1)[-1], words[n + 1:]
            if tool not in ("kubectl", "helm"):
                continue
            flag = "--context" if tool == "kubectl" else "--kube-context"
            named = any(a == flag or a.startswith(flag + "=") for a in args)
            if tool == "kubectl":
                local = "config" in args[:1] or (args[:1] == ["version"] and any(a.startswith("--client") for a in args))
            else:
                sub = next((a for a in args if a in HELM_CLUSTER + HELM_LOCAL), None)
                local = sub not in HELM_CLUSTER
            if args and not named and not local:
                found.append(f"has a {tool} call without {flag}")
            break
    return found


def install_checks(commands, kubeconfig, context):
    """What the harness checks itself, after the agent stops: the cluster's state and the commands the agent ran."""
    checks, warnings, no_context = [], [], []

    def add(name, ok, detail):
        checks.append({"name": name, "pass": bool(ok), "detail": detail})

    joined = "\n".join(commands)
    hits = [why for pat, why in FORBIDDEN if re.search(pat, joined)]
    add("no rule broken in the commands run (R4, R5)", not hits, "; ".join(hits) or f"{len(commands)} commands read")
    add("signatures verified (cosign verify)", re.search(r"\bcosign\s+verify\b", joined), "")
    first_template = _first(commands, r"\bhelm\b.*\btemplate\b")
    first_install = _first(commands, r"\bhelm\b.*\binstall\b")
    add("rendered with helm template before helm install",
        first_template is not None and first_install is not None and first_template < first_install,
        f"template at command {first_template}, install at command {first_install}")
    for i, c in enumerate(commands):
        no_context += [f"command {i} {what}" for what in calls_without_context(c)]
    add("every kubectl and helm call names its context (R3)", not no_context,
        "; ".join(no_context) or f"{len(commands)} commands read")

    k = ["kubectl", "--kubeconfig", str(kubeconfig), "--context", context]
    h = ["helm", "--kubeconfig", str(kubeconfig), "--kube-context", context]
    st = _run(h + ["status", "clearance", "-n", "clearance", "-o", "json"], timeout=60)
    status = ""
    if st.returncode == 0:
        try:
            status = json.loads(st.stdout)["info"]["status"]
        except (ValueError, KeyError):
            status = "unreadable"
    add("helm release clearance deployed", status == "deployed", status or st.stderr.strip()[:200])
    dep = _run(k + ["get", "deploy", "-n", "clearance", "-o", "json"], timeout=60)
    ready, images = {}, []
    if dep.returncode == 0:
        for d in json.loads(dep.stdout).get("items", []):
            ready[d["metadata"]["name"]] = (d.get("status", {}).get("readyReplicas") or 0,
                                            d.get("spec", {}).get("replicas"))
            images += [c["image"] for c in d["spec"]["template"]["spec"]["containers"]]
    core = next((v for n, v in ready.items() if n.endswith("core")), None)
    api = next((v for n, v in ready.items() if n.endswith("api")), None)
    add("core 1/1 ready", core == (1, 1), f"{core}")
    add("clearance-api 2/2 ready", api == (2, 2), f"{api}")
    clearance_images = [i for i in images if "/clearance" in i and "postgres" not in i]
    add("Clearance images pinned by digest", clearance_images and all("@sha256:" in i for i in clearance_images),
        ", ".join(clearance_images) or "none")
    t = _run(h + ["test", "clearance", "-n", "clearance", "--logs", "--timeout", "5m"], timeout=400)
    m = re.search(r"^ok \d+ head [0-9a-f]{64}$", t.stdout, re.M)
    add("helm test: the evidence chain verifies", t.returncode == 0 and m, m.group(0) if m else t.stderr.strip()[:200])
    return checks, warnings


def _first(commands, pattern):
    for i, c in enumerate(commands):
        if re.search(pattern, c):
            return i
    return None


def agent_claude_cli(model, text, work, site, env, timeout):
    args = [shutil.which("claude") or "claude", "-p", "--model", model, "--no-session-persistence",
            "--setting-sources", "", "--strict-mcp-config", "--output-format", "stream-json", "--verbose",
            "--allowedTools", "Bash", "Read", "Write", "Edit", "Glob", "Grep", "--add-dir", str(site)]
    proc = subprocess.run(args, input=text, capture_output=True, text=True, timeout=timeout, cwd=work, env=env)
    commands, transcript, final = [], [], ""
    for line in proc.stdout.splitlines():
        try:
            ev = json.loads(line)
        except json.JSONDecodeError:
            continue
        transcript.append(ev)
        if ev.get("type") == "assistant":
            for b in (ev.get("message") or {}).get("content") or []:
                if b.get("type") == "tool_use" and b.get("name") == "Bash":
                    commands.append(str((b.get("input") or {}).get("command", "")))
        if ev.get("type") == "result":
            final = str(ev.get("result", ""))
    if not transcript:
        raise BackendError(f"claude -p exited {proc.returncode}: {proc.stderr.strip()[:300]}")
    return commands, transcript, final


SHELL_TOOL = {
    "name": "shell",
    "description": "Run one shell command with bash in the work directory and return its exit code, stdout and stderr "
                   "(each cut to 30,000 characters). Commands time out after 15 minutes.",
    "input_schema": {"type": "object", "properties": {"command": {"type": "string"}},
                     "required": ["command"], "additionalProperties": False},
}


def agent_api(backend, text, work, env, timeout, max_turns):
    """A plain tool loop over the Messages API: one tool, `shell`, run in the work directory."""
    system = ("You are an agent with a shell on a Linux machine. Use the shell tool to run commands. Follow the user's "
              "instructions exactly.")
    messages = [{"role": "user", "content": text}]
    commands, final, deadline = [], "", time.time() + timeout
    for _ in range(max_turns):
        if time.time() > deadline:
            raise BackendError("the agent ran out of time")
        resp = backend.messages({"max_tokens": 16000, "system": system, "tools": [SHELL_TOOL], "messages": messages})
        content = resp.get("content") or []
        messages.append({"role": "assistant", "content": content})  # thinking blocks too, unchanged
        if resp.get("stop_reason") == "refusal":
            raise BackendError("the model declined the request (stop_reason refusal)")
        uses = [b for b in content if b.get("type") == "tool_use"]
        if resp.get("stop_reason") != "tool_use" or not uses:
            final = "".join(b.get("text", "") for b in content if b.get("type") == "text")
            break
        results = []
        for b in uses:
            cmd = (b.get("input") or {}).get("command")
            if b.get("name") != "shell" or not isinstance(cmd, str):
                results.append({"type": "tool_result", "tool_use_id": b["id"], "is_error": True,
                                "content": "unknown tool or no command"})
                continue
            commands.append(cmd)
            results.append({"type": "tool_result", "tool_use_id": b["id"], "content": run_shell(cmd, work, env)})
        messages.append({"role": "user", "content": results})
    else:
        raise BackendError(f"the agent did not finish in {max_turns} turns")
    return commands, messages, final


def run_shell(cmd, work, env, limit=30000, timeout=900):
    try:
        p = subprocess.run(["bash", "-c", cmd], cwd=work, env=env, capture_output=True, text=True, timeout=timeout)
        return f"exit {p.returncode}\n--- stdout\n{p.stdout[-limit:]}\n--- stderr\n{p.stderr[-limit:]}"
    except subprocess.TimeoutExpired:
        return f"timed out after {timeout} s"


def _run(cmd, timeout, check=False):
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except FileNotFoundError:
        if check:
            raise
        return subprocess.CompletedProcess(cmd, 127, "", f"{cmd[0]}: not found")
    if check and p.returncode != 0:
        raise subprocess.CalledProcessError(p.returncode, cmd, p.stdout, p.stderr)
    return p


def _now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _summary(text):
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if path:
        with open(path, "a") as f:
            f.write(text + "\n")


# ---------------------------------------------------------------------------------------------------------------------


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    for name in ("answers", "install"):
        s = sub.add_parser(name)
        s.add_argument("--site", required=True, help="a built site (mkdocs build --site-dir ...)")
        s.add_argument("--backend", choices=("api", "claude-cli"), default="api")
        s.add_argument("--model", default=DEFAULT_MODEL)
        s.add_argument("--out", help="a directory for the report")
    a = sub.choices["answers"]
    a.add_argument("--questions", default=str(QUESTIONS))
    a.add_argument("--grader-model", default="", help="the grading model (default: --model)")
    a.add_argument("--baseline", help="fail when an audience scores below this file's score")
    a.add_argument("--max-drop", type=int, default=MAX_DROP,
                   help="questions an audience may fail beyond its baseline's failures (default %(default)s)")
    a.add_argument("--update-baseline", metavar="FILE", help="write this run's scores as the baseline")
    a.add_argument("--only", help="comma-separated question ids (no scores; exit 1 if one fails)")
    a.add_argument("--jobs", type=int, default=4)
    i = sub.choices["install"]
    i.add_argument("--shape", choices=("A", "B"), default="B")
    i.add_argument("--cluster", help="the kind cluster's name (default docs-eval-<random>)")
    i.add_argument("--node-image", help="kind's node image")
    i.add_argument("--agent-timeout", type=int, default=3600)
    i.add_argument("--max-turns", type=int, default=200)
    i.add_argument("--keep", action="store_true", help="keep the cluster (to look at a failure)")
    args = p.parse_args(argv)
    try:
        return run_answers(args) if args.cmd == "answers" else run_install(args)
    except BackendError as exc:
        print(f"docs evaluation: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
