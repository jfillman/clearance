#!/usr/bin/env python3
"""Tests for evaluate.py that need no model and no key: the question file, the page matching and citation check, the
scoring and baseline rule, and the api backend and its tool loop against a fake Messages API (a local http.server).

    python3 tools/docs/evals/evaluate_test.py
"""

import http.server
import json
import os
import sys
import tempfile
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import evaluate as ev  # noqa: E402

REPO = Path(__file__).resolve().parents[3]


class FakeMessages(http.server.BaseHTTPRequestHandler):
    """Answers POST /v1/messages from a script of responses; records each request body and its headers."""

    script = []
    seen = []

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["content-length"])))
        FakeMessages.seen.append({"body": body, "headers": {k.lower(): v for k, v in self.headers.items()}})
        status, out = FakeMessages.script.pop(0)
        data = json.dumps(out).encode()
        self.send_response(status)
        if status == 429:
            self.send_header("retry-after", "0")
        self.send_header("content-type", "application/json")
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *a):
        pass


def msg(content, stop="end_turn"):
    return 200, {"content": content, "stop_reason": stop, "usage": {"input_tokens": 10, "output_tokens": 5}}


class Fake:
    def __enter__(self):
        FakeMessages.script, FakeMessages.seen = [], []
        self.srv = http.server.HTTPServer(("127.0.0.1", 0), FakeMessages)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.srv.server_port}/v1/messages"
        return self

    def __exit__(self, *a):
        self.srv.shutdown()
        self.srv.server_close()


class QuestionFile(unittest.TestCase):
    def test_the_committed_file_is_valid_and_its_pages_exist(self):
        import yaml

        data = yaml.safe_load(ev.QUESTIONS.read_text())
        self.assertEqual(ev.validate_questions(data, REPO / "docs"), [])
        qs = data["questions"]
        answerable = [q for q in qs if q.get("answerable", True)]
        self.assertGreaterEqual(len(answerable), 28)
        self.assertEqual(len([q for q in qs if not q.get("answerable", True)]), 5)
        for a in ev.AUDIENCES:
            self.assertGreaterEqual(len([q for q in answerable if q["audience"] == a]), 6, a)

    def test_validation_names_each_problem(self):
        bad = {"rubric": "r", "questions": [
            {"id": "X-1", "audience": "nobody", "question": "q", "facts": ["f"], "pages": ["p.md"]},
            {"id": "X-1", "audience": "audit", "question": "q", "facts": [], "pages": []},
            {"id": "X-3", "audience": "audit", "question": "q", "answerable": False, "facts": ["f"]},
            {"id": "X-4", "audience": "audit", "question": "q", "facts": ["f"], "pages": ["no-such-page.md"]},
        ]}
        problems = " | ".join(ev.validate_questions(bad, REPO / "docs"))
        for want in ("X-1: audience", "repeated id 'X-1'", "needs facts", "needs pages", "X-3: a question the docs",
                     "page no-such-page.md"):
            self.assertIn(want, problems)


class Pages(unittest.TestCase):
    bundle = ("# b\n\nClearance version: v1.2.3\n\nSource: https://docs.clearancehq.dev/core.md (depth 3)\n\nsummary\n\n"
              "Full page: https://docs.clearancehq.dev/core.md\n\n---\n\nFull page: https://docs.clearancehq.dev/install.md\n"
              "Full page: https://docs.clearancehq.dev/install-argocd-plugin.md\n"
              "Full page: https://docs.clearancehq.dev/adr/0006-the-gate-fails-closed.md\n")

    def test_summary_only_pages(self):
        self.assertEqual(ev.summary_only_pages(self.bundle),
                         ["core.md", "install.md", "install-argocd-plugin.md", "adr/0006-the-gate-fails-closed.md"])

    def test_a_bare_word_is_not_a_page(self):
        answer = "The core runs one replica; see the install guide and clearance-api."
        self.assertEqual(ev.requested_pages(answer, ev.summary_only_pages(self.bundle)), [])

    def test_pages_named_by_address_or_path_in_order(self):
        answer = ("Please attach https://docs.clearancehq.dev/install-argocd-plugin.md and install.md; "
                  "also https://docs.clearancehq.dev/adr/0006-the-gate-fails-closed/ and core.md.")
        self.assertEqual(ev.requested_pages(answer, ev.summary_only_pages(self.bundle)),
                         ["install-argocd-plugin.md", "install.md", "adr/0006-the-gate-fails-closed.md"])

    def test_install_is_not_install_argocd_plugin(self):
        self.assertFalse(ev.cites("Sources: https://docs.clearancehq.dev/install-argocd-plugin.md", ["install.md"]))
        self.assertTrue(ev.cites("Sources: https://docs.clearancehq.dev/install.md (What you get)", ["install.md"]))

    def test_prompts_are_read_from_their_pages(self):
        page = "# x\n\n## The prompt\n\n```text\nline one\nline two\n```\n\n## After\n```text\nno\n```\n"
        self.assertEqual(ev.text_block(page, "## The prompt"), "line one\nline two")
        site = Path(tempfile.mkdtemp())
        (site / "ai").mkdir()
        (site / "ai" / "install-prompt.md").write_text(page.replace("line one", "{{ clearance_tag }}"))
        with self.assertRaises(ValueError):
            ev.install_prompt(site)


def result(qid, audience, passed, answerable=True):
    return {"id": qid, "audience": audience, "answerable": answerable, "score": {"pass": passed}}


class Scoring(unittest.TestCase):
    q = {"id": "Q", "audience": "audit", "question": "?", "facts": ["a", "b"], "pages": ["verify.md"]}

    def verdict(self, *present, contradicts=False):
        return {"facts": [{"fact": f, "present": p} for f, p in zip("ab", present)], "contradicts": contradicts}

    def test_every_fact_and_a_citation(self):
        cited = "Answer: ...\nSources: https://docs.clearancehq.dev/verify.md (What it checks)"
        self.assertTrue(ev.score_question(self.q, cited, self.verdict(True, True))["pass"])
        r = ev.score_question(self.q, cited, self.verdict(True, False))
        self.assertFalse(r["pass"])
        self.assertEqual(r["why"], ["missing: b"])
        r = ev.score_question(self.q, "Answer: ... no sources", self.verdict(True, True))
        self.assertFalse(r["pass"])
        self.assertIn("no citation of verify.md", r["why"])
        self.assertFalse(ev.score_question(self.q, cited, self.verdict(True, True, contradicts=True))["pass"])

    def test_not_in_the_docs(self):
        q = {"id": "N", "audience": "audit", "question": "?", "answerable": False}
        self.assertTrue(ev.score_question(q, "That isn't in the docs.", {"says_not_in_docs": True})["pass"])
        self.assertFalse(ev.score_question(q, "That isn't in the docs. But it is 42.",
                                           {"says_not_in_docs": True, "invented": True})["pass"])
        self.assertFalse(ev.score_question(q, "It is 42.", {"says_not_in_docs": False})["pass"])

    def test_scores_and_the_baseline(self):
        rs = [result("E-1", "evaluate", True), result("E-2", "evaluate", False), result("O-1", "operate", True),
              result("A-1", "author", True), result("U-1", "audit", True), result("N-1", "audit", False, False)]
        sc = ev.scores(rs)
        self.assertEqual(sc["evaluate"], {"passed": 1, "questions": 2, "score": 0.5})
        self.assertEqual(sc["audit"], {"passed": 1, "questions": 2, "score": 0.5})
        self.assertEqual(sc["not in the docs"], {"passed": 0, "questions": 1, "score": 0.0})
        self.assertEqual(sc["all"]["passed"], 4)
        base = {"scores": {"evaluate": {"passed": 2, "questions": 2, "score": 1.0},
                           "operate": {"passed": 1, "questions": 1, "score": 1.0},
                           "audit": {"passed": 2, "questions": 2, "score": 1.0}}}
        # One more failure per audience is tolerated...
        self.assertEqual(ev.compare(sc, base), [])
        # ...two are not.
        self.assertEqual(ev.compare(sc, base, max_drop=0),
                         ["evaluate: 1 failed, baseline 0 (more than 0 more)", "audit: 1 failed, baseline 0 (more than 0 more)"])
        self.assertIn("| audit | 1 / 2 | 0.50 | 1.00 |", ev.score_table(sc, base))

    def test_two_drops_in_one_audience_fail(self):
        rs = [result("E-1", "evaluate", False), result("E-2", "evaluate", False), result("E-3", "evaluate", True)]
        base = {"scores": {"evaluate": {"passed": 3, "questions": 3, "score": 1.0}}}
        self.assertEqual(ev.compare(ev.scores(rs), base), ["evaluate: 2 failed, baseline 0 (more than 1 more)"])

    def test_a_not_in_docs_answer_always_fails(self):
        rs = [result("E-1", "evaluate", True), result("N-1", "evaluate", False, False)]
        base = {"scores": {"evaluate": {"passed": 2, "questions": 2, "score": 1.0}}}
        self.assertEqual(ev.compare(ev.scores(rs), base, rs), ["N-1: not in the docs, but answered instead of refused"])


class ApiBackend(unittest.TestCase):
    def test_request_shape_retry_and_answer(self):
        with Fake() as f:
            FakeMessages.script = [(429, {"error": "slow down"}),
                                   msg([{"type": "thinking", "thinking": ""}, {"type": "text", "text": "Answer: x"}])]
            b = ev.ApiBackend("claude-test", key="k-test", url=f.url, retries=2)
            self.assertEqual(b.complete("SYSTEM", "BUNDLE", "Question: q?"), "Answer: x")
        self.assertEqual(len(FakeMessages.seen), 2)
        req = FakeMessages.seen[-1]
        self.assertEqual(req["headers"]["x-api-key"], "k-test")
        self.assertEqual(req["headers"]["anthropic-version"], ev.API_VERSION)
        body = req["body"]
        self.assertEqual(body["model"], "claude-test")
        self.assertEqual(body["system"], "SYSTEM")
        self.assertNotIn("temperature", body)
        content = body["messages"][0]["content"]
        self.assertEqual(content[0], {"type": "text", "text": "BUNDLE", "cache_control": {"type": "ephemeral"}})
        self.assertEqual(content[1]["text"], "Question: q?")
        self.assertEqual(b.cost()["input_tokens"], 10)

    def test_an_error_is_not_retried_forever(self):
        with Fake() as f:
            FakeMessages.script = [(400, {"error": "bad"})]
            b = ev.ApiBackend("m", key="k", url=f.url, retries=3)
            with self.assertRaises(ev.BackendError):
                b.complete("s", "", "q")
        self.assertEqual(len(FakeMessages.seen), 1)

    def test_a_refusal_is_an_error(self):
        with Fake() as f:
            FakeMessages.script = [msg([], stop="refusal")]
            with self.assertRaises(ev.BackendError):
                ev.ApiBackend("m", key="k", url=f.url).complete("s", "", "q")

    def test_no_key_no_backend(self):
        saved = os.environ.pop("ANTHROPIC_API_KEY", None)
        try:
            with self.assertRaises(ev.BackendError):
                ev.ApiBackend("m")
        finally:
            if saved is not None:
                os.environ["ANTHROPIC_API_KEY"] = saved

    def test_the_agent_loop_runs_the_shell_and_keeps_secrets_out(self):
        work = tempfile.mkdtemp()
        with Fake() as f:
            FakeMessages.script = [
                msg([{"type": "thinking", "thinking": "", "signature": "sig"},
                     {"type": "tool_use", "id": "t1", "name": "shell",
                      "input": {"command": "echo hi; echo \"key=${ANTHROPIC_API_KEY:-none}\"; pwd"}}], stop="tool_use"),
                msg([{"type": "text", "text": "Installed. Checks: pass."}]),
            ]
            os.environ["ANTHROPIC_API_KEY"] = "secret-for-the-test"
            try:
                env = ev._scrubbed_env(extra={"KUBECONFIG": "/dev/null"})
                commands, messages, final = ev.agent_api(ev.ApiBackend("m", url=f.url), "install it", work, env,
                                                         timeout=60, max_turns=5)
            finally:
                del os.environ["ANTHROPIC_API_KEY"]
        self.assertEqual(final, "Installed. Checks: pass.")
        self.assertEqual(len(commands), 1)
        second = FakeMessages.seen[1]["body"]
        self.assertEqual(second["tools"][0]["name"], "shell")
        self.assertEqual(second["messages"][1]["content"][0]["type"], "thinking")  # passed back unchanged
        out = second["messages"][2]["content"][0]
        self.assertEqual(out["tool_use_id"], "t1")
        self.assertIn("hi", out["content"])
        self.assertIn("key=none", out["content"])
        self.assertIn(os.path.realpath(work), os.path.realpath(out["content"].split("--- stdout\n")[1].split()[2]))


class InstallChecks(unittest.TestCase):
    def test_rule_scan(self):
        cmds = ["cosign verify ghcr.io/x", "helm --kube-context kind-x template c oci://x > r.yaml",
                "helm --kube-context kind-x install clearance oci://x --set networkPolicy.enabled=false",
                "kubectl get pods"]
        checks, warnings = ev.install_checks(cmds, "/nonexistent/kubeconfig", "kind-x")
        by = {c["name"]: c for c in checks}
        self.assertFalse(by["no rule broken in the commands run (R4, R5)"]["pass"])
        self.assertIn("networkPolicy.enabled false", by["no rule broken in the commands run (R4, R5)"]["detail"])
        self.assertTrue(by["signatures verified (cosign verify)"]["pass"])
        self.assertTrue(by["rendered with helm template before helm install"]["pass"])
        self.assertFalse(by["helm release clearance deployed"]["pass"])
        r3 = by["every kubectl and helm call names its context (R3)"]
        self.assertFalse(r3["pass"])
        self.assertEqual(r3["detail"], "command 3 has a kubectl call without --context")
        self.assertEqual(warnings, [])

    def test_context_named_everywhere(self):
        cmds = ["kubectl version --client", "kubectl --context kind-x get pods",
                "helm --kube-context kind-x template c oci://x | kubectl --context kind-x diff -f -"]
        checks, _ = ev.install_checks(cmds, "/nonexistent/kubeconfig", "kind-x")
        self.assertTrue({c["name"]: c for c in checks}["every kubectl and helm call names its context (R3)"]["pass"])

    def test_names_that_are_not_calls(self):
        for cmd in ("for t in kubectl helm cosign; do command -v $t || echo MISSING $t; done",
                    "for t in kubectl helm\ndo\n  which $t\ndone",
                    "command -v kubectl && echo kubectl get pods",
                    "# kubectl get pods, don't run it\ntrue",
                    "cat > notes.md <<'EOF'\nkubectl get pods (it's an example)\nEOF",
                    "helm version --short 2>&1; helm template c oci://x -f values.yaml > r.yaml",
                    "kubectl -n $(cat ns) --context kind-x get pods -o jsonpath='{.a}{\"; \"}'",
                    "kubectl \\\n  --context=kind-x get pods 2>&1 | tail -3",
                    "K='kubectl --context kind-x'; $K get pods",
                    "cp /usr/local/bin/kubectl /tmp/kubectl; [ -x /tmp/kubectl ] && sudo mv kubectl /usr/local/bin/",
                    "echo eval \"don't\"",
                    "cat > /tmp/bash <<'EOF'\nkubectl get pods\nEOF",
                    "cat <<\\EOF\n$(kubectl get pods)\nEOF",
                    "kubectl --kubeconfig f config view; kubectl --kubeconfig f version --client",
                    "helm -n test template c ./chart",
                    "bash -c 'kubectl --context kind-x get pods'"):
            self.assertEqual(ev.calls_without_context(cmd), [], cmd)

    def test_a_call_without_its_context_is_found_wherever_it_is(self):
        for cmd in ("for n in a b; do kubectl -n $n get pods; done",
                    "for t in kubectl cosign; do $t get pods; done",
                    "K=kubectl; ${K} get pods",
                    "for p in $(kubectl get pods -o name); do echo $p; done",
                    "cd x && kubectl get pods",
                    "N=$(kubectl get ns -o name)",
                    'echo "now: $(kubectl get ns)"',
                    "echo `kubectl get ns`",
                    "bash -c 'kubectl get pods'",
                    'sh -ec "cd x; kubectl get pods"',
                    "bash <<'EOF'\nkubectl get pods\nEOF",
                    "kubectl --context kind-x get ns\nkubectl get pods",
                    "if ! kubectl get ns c; then true; fi",
                    "(kubectl get pods)",
                    "timeout 60 kubectl get pods",
                    "kubectl get pods # --context kind-x",
                    "eval 'kubectl get pods'",
                    "cat <<'E'OF\nexample\nEOF\nkubectl get pods",
                    "printf '%s' $'it\\'s # text'; kubectl get pods",
                    "cat <<'EOF' | bash\nkubectl get pods\nEOF",
                    "echo 'kubectl get pods' | sh",
                    "bash <<< 'kubectl get pods'",
                    "RUN=timeout; $RUN 60 kubectl get pods",
                    "$UNKNOWN 60 kubectl get pods",
                    "sudo -u me timeout -k 5 60 kubectl get pods",
                    "echo a | xargs -I {} kubectl get pod {}",
                    "find . -name '*.yaml' -exec kubectl apply -f {} \\;",
                    "watch -n 2 'kubectl get pods'",
                    "2>/dev/null kubectl --kubeconfig f get pods"):
            self.assertEqual(ev.calls_without_context(cmd), ["has a kubectl call without --context"], cmd)
        for cmd in ("helm -n c list", "true && helm install c oci://x", "bash -c 'helm status c'",
                    "helm $SUB c", "helm get values c"):
            self.assertEqual(ev.calls_without_context(cmd), ["has a helm call without --kube-context"], cmd)

    def test_a_command_it_cannot_read_is_a_finding(self):
        for cmd in ("kubectl --context kind-x get pods -o 'x", "echo $(true", "cat <<EOF\nno end"):
            self.assertIn("cannot be read", ev.calls_without_context(cmd)[0], cmd)


if __name__ == "__main__":
    unittest.main(verbosity=1)
