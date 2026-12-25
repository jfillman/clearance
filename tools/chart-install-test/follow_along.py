#!/usr/bin/env python3
"""Do what docs/start/follow-along.md says, and compare what it prints with what the page says (work package DOC-19).

The commands and the outputs are read from the page itself (tools/docs/check_follow.py `steps`), so the page and this test
cannot drift. Every block runs in one bash, as a reader's do in one terminal: a `cd`, a variable or a background process
of one step is there in the next. The log is the transcript.

  - The blocks under **What you do** run in order. A command that fails ends the test.
  - The block under **What you should see** runs once, and must print exactly the text block below it. It runs again only where the
    page tells the reader to ask again, "for up to N minutes", and only for that long. A text block with no command above it is what **What you do** printed.
  - In a text block, `<word>` is any one word, `...` is any text in its line, and a line of only `...` is any lines. Spaces
    count as one, and empty lines are left out. Everything else must be the same: a line the page does not show fails.

What differs from a reader's run is in SUBSTITUTE and `Browser`, and in tools/chart-install-test/follow-along.sh.

Usage: follow_along.py --release X.Y.Z --steps 2-10 [--git-url URL]    in the directory the reader starts in
"""
import argparse
import http.cookiejar
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tools/docs"))
import check_follow  # noqa: E402
import hooks  # noqa: E402

DO_TIMEOUT = 1500
WAIT = re.compile(r"ask again\b.*?\bfor up to (\d+) minutes?\b")   # the page's words for a wait, in **What you should see**
SEE_EVERY = 5
# The one value of the page that a reader replaces: the address of their Git repository.
SUBSTITUTE = "https://git.example.com/platform/gitops.git"


def pattern(expected):
    """The text block of the page as a regular expression for the whole output."""
    out = []
    for line in expected.split("\n"):
        line = " ".join(line.split())
        if not line:
            continue
        if line == "...":
            out.append(r"(?:.*\n)*")
            continue
        parts = re.split(r"(<[^<>\s]+>|\.\.\.)", line)
        out.append("".join(".*" if p == "..." else r"\S+" if re.fullmatch(r"<[^<>\s]+>", p) else re.escape(p) for p in parts) + r"\n")
    return "".join(out)


def matches(expected, output):
    lines = [" ".join(line.split()) for line in output.split("\n")]
    return re.fullmatch(pattern(expected), "".join(line + "\n" for line in lines if line)) is not None


class Failed(Exception):
    pass


class Browser(threading.Thread):
    """The person at the browser while `clearance login` waits: it takes the link and the code from what the command
    printed, enters the code, and signs in with the name and the password that the page gives."""

    def __init__(self, output, login, password):
        super().__init__(daemon=True)
        self.output, self.login, self.password = output, login, password

    def run(self):
        for _ in range(DO_TIMEOUT):
            text = self.output.read_text(errors="replace")
            uri, code = re.search(r"To sign in, open\s+(\S+)", text), re.search(r"and enter the code\s+(\S+)", text)
            if uri and code:
                break
            time.sleep(1)
        else:
            return
        try:
            opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))

            def post(url, **form):
                with opener.open(url, urllib.parse.urlencode(form).encode(), timeout=30) as r:
                    return r.geturl(), r.read().decode(errors="replace")

            page, _ = post(uri.group(1).rstrip("/") + "/auth/verify_code", user_code=code.group(1))
            _, body = post(page, login=self.login, password=self.password)
            print("[browser] %s" % ("signed in as " + self.login if "Login Successful" in body else "sign-in failed: " + body[:2000]), flush=True)
        except OSError as e:
            print("[browser] failed: %s" % e, flush=True)


class Terminal:
    """One bash that stays open. `do` runs a block in it; `see` runs one in a subshell of it."""

    def __init__(self, work):
        self.work, self.n = Path(work), 0
        self.sh = subprocess.Popen(["bash", "--noprofile", "--norc"], stdin=subprocess.PIPE, text=True)

    def _run(self, code, wrap, timeout, live, person=None):
        self.n += 1
        block, out, rc = (self.work / ("%d.%s" % (self.n, x)) for x in ("sh", "out", "rc"))
        block.write_text(code + "\n")
        out.touch()
        if person:
            Browser(out, *person).start()
        self.sh.stdin.write(wrap % {"block": block, "out": out, "rc": rc})
        self.sh.stdin.flush()
        end, shown = time.time() + timeout, 0
        while True:
            done = rc.exists() and rc.read_text().endswith("\n") or self.sh.poll() is not None
            if live:
                text = out.read_text(errors="replace")
                sys.stdout.write(text[shown:])
                sys.stdout.flush()
                shown = len(text)
            if done:
                break
            if time.time() > end:
                raise Failed("a command did not end in %d seconds" % timeout)
            time.sleep(0.5)
        if not rc.exists():
            raise Failed("a command failed")
        return out.read_text(errors="replace")

    def do(self, code, person=None):
        # errexit and pipefail end this bash on a failure, and with it the test.
        return self._run(code, "set -eo pipefail\n. '%(block)s' < /dev/null > '%(out)s' 2>&1\nset +eo pipefail\necho 0 > '%(rc)s'\n",
                         DO_TIMEOUT, True, person)

    def see(self, code):
        return self._run(code, "( . '%(block)s' ) < /dev/null > '%(out)s' 2>&1\necho $? > '%(rc)s'\n", 120, False)


def show(title, text):
    print("--- %s\n%s" % (title, text.rstrip("\n")), flush=True)


def patience(step):
    """How many seconds the page tells the reader to go on asking; 0 when it does not say."""
    m = WAIT.search(" ".join(step.parts[check_follow.SEE][0].split()))
    return 60 * int(m.group(1)) if m else 0


def do_step(term, step):
    print("\n================ %s" % step.name, flush=True)
    login = re.search(r"The person is `([^`]+)` and the password is `([^`]+)`", " ".join(step.parts[check_follow.DO][0].split()))
    printed = ""
    for _, code in step.blocks(check_follow.DO):
        show("What you do", "\n".join("$ " + line for line in code.split("\n")))
        person = login.groups() if login and re.search(r"^clearance login$", code, re.M) else None
        printed += term.do(code, person)
    wait = patience(step)
    command = None
    for lang, text in step.blocks(check_follow.SEE):
        if lang == "shell":
            command = text
            continue
        if command is None:
            show("What you should see (printed above)", text)
            if not matches(text, printed):
                raise Failed("the output above is not what the page shows")
        else:
            show("What you should see", "\n".join("$ " + line for line in command.split("\n")) + "\n" + text)
            end = time.time() + wait
            while True:
                got = term.see(command)
                if matches(text, got):
                    break
                if time.time() + SEE_EVERY > end:  # every attempt starts within the time the page gives
                    show("What it printed", got)
                    raise Failed("after %d seconds the output is not what the page shows" % wait)
                time.sleep(SEE_EVERY)
            show("What it printed", got)
        print("--- the same", flush=True)
        command = None


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--release", required=True, help="the published release the page names (X.Y.Z)")
    ap.add_argument("--steps", required=True, help="N or N-M")
    ap.add_argument("--git-url", default="", help="the Git repository Argo CD reads")
    args = ap.parse_args()
    first, _, last = args.steps.partition("-")
    text = hooks.fill_release((ROOT / "docs" / check_follow.PAGE).read_text(encoding="utf-8"), "v" + args.release, check_follow.PAGE)
    if text.count(SUBSTITUTE) != 1:
        sys.exit("follow_along: the page does not have %r once: change SUBSTITUTE with it" % SUBSTITUTE)
    if args.git_url:
        text = text.replace(SUBSTITUTE, args.git_url)
    intro = re.split(r"^## ", text, maxsplit=1, flags=re.M)[0]
    start = [item[2] for item in check_follow.split_code(intro.split("\n")) if item[0] == "code" and item[1] == "shell"]
    steps = check_follow.steps(text)
    chosen = [s for s in steps if int(first) <= s.number <= int(last or first)]
    if not chosen or chosen[-1].number != int(last or first):
        sys.exit("follow_along: the page has the steps 1 to %d, not %s" % (len(steps), args.steps))
    summary = open(os.environ.get("GITHUB_STEP_SUMMARY", os.devnull), "a", encoding="utf-8")
    print("### Follow along, release %s, steps %s of 1-%d" % (args.release, args.steps, len(steps)), file=summary, flush=True)
    began = time.time()
    with tempfile.TemporaryDirectory() as work:
        term = Terminal(work)
        try:
            for code in start:
                show("Before the first step", "\n".join("$ " + line for line in code.split("\n")))
                term.do(code)
            for step in chosen:
                step_began = time.time()
                try:
                    do_step(term, step)
                except Failed as e:
                    line = "FAIL %s: %s" % (step.name, e)
                    print("\n" + line, flush=True)
                    print("- " + line, file=summary, flush=True)
                    return 1
                line = "PASS %s: what it printed is what the page says (%d s)" % (step.name, time.time() - step_began)
                print(line, flush=True)
                print("- " + line, file=summary, flush=True)
        finally:
            if term.sh.poll() is None:
                term.sh.stdin.close()
                term.sh.wait(timeout=30)
    print("\nfollow_along: steps %s as the page says, in %d s" % (args.steps, time.time() - began))
    return 0


if __name__ == "__main__":
    sys.exit(main())
