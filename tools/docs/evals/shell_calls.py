"""Finds two things in a shell text: the kubectl and helm calls that do not name their context (rule R3 of the install
prompt), and the commands that reach a cluster, or push to the repository Argo CD reads (rules R1 and R3 of the production
prompt).

It reads the form of the text and runs nothing: lists, pipelines, loops, $(...), `...`, `bash -c`, eval, heredocs. What
counts is the word a command executes, so a tool's name that is only an argument, a loop's word or a comment is no call.
Text that it cannot read is a finding: a call that was not read must not count as a good one.

It does not see a call inside a script file, a variable that another command text set, a call that runs on another machine
(`ssh host kubectl ...`), or a script that comes from a process substitution (`bash <(echo kubectl ...)`).

Python standard library only.
"""
import re

SHELLS = ("bash", "sh", "zsh", "dash")
KEYWORDS = ("do", "then", "else", "elif", "if", "while", "until", "!", "{", "time", "coproc")
# Commands that run the command given to them, each with its options that take a value as the next word.
WRAPPERS = {
    "sudo": ("-u", "-g", "-h", "-p", "-C", "-D", "--user", "--group"),
    "timeout": ("-k", "-s", "--kill-after", "--signal"),
    "xargs": ("-I", "-n", "-P", "-L", "-s", "-d", "-a", "-E", "--max-args", "--max-procs", "--replace", "--delimiter"),
    "env": ("-u", "-C", "--unset", "--chdir"),
    "nice": ("-n", "--adjustment"),
    "stdbuf": ("-i", "-o", "-e"),
    "watch": ("-n", "--interval"),
    "command": (), "exec": ("-a",), "nohup": (), "builtin": (), "setsid": (),
}
# Global options whose value is the next word, so that the value is not taken for the subcommand.
KUBECTL_VALUES = ("-n", "--namespace", "--kubeconfig", "--context", "--cluster", "--user", "-s", "--server", "--token", "--as",
                  "--as-group", "--as-uid", "-v", "--v", "--request-timeout", "--cache-dir", "--certificate-authority",
                  "--client-certificate", "--client-key", "--tls-server-name", "--profile", "--profile-output")
HELM_VALUES = ("-n", "--namespace", "--kubeconfig", "--kube-context", "--kube-apiserver", "--kube-as-group", "--kube-as-user",
               "--kube-ca-file", "--kube-tls-server-name", "--kube-token", "--registry-config", "--repository-cache",
               "--repository-config", "--burst-limit", "--qps")
# The helm subcommands that do not talk to the cluster. Any other one, an unknown one too, needs the context.
HELM_LOCAL = ("template", "version", "pull", "fetch", "push", "show", "inspect", "lint", "repo", "registry", "search",
              "dependency", "dep", "dependencies", "package", "env", "create", "verify", "completion", "plugin", "help")
_ASSIGN = re.compile(r"\w+\+?=")
_REDIRECT = re.compile(r"(\d*|&)(>>|>\||>&|<&|<>|>|<)(.*)", re.S)


class ShellError(ValueError):
    """The text is not shell that this module can read."""


def _name(word):
    return word.rsplit("/", 1)[-1]


def executed(words):
    """The words of the command that these words run, from the word it executes: keywords, assignments, redirections and
    wrappers such as `timeout 60` taken off. [] when they run nothing."""
    words = list(words)
    while words:
        w = words[0]
        redirect = _REDIRECT.fullmatch(w)
        if w in KEYWORDS or _ASSIGN.match(w):
            words = words[1:]
        elif redirect:
            words = words[1 if redirect.group(3) else 2:]
        elif _name(w) in WRAPPERS:
            wrapper, words = _name(w), words[1:]
            if wrapper == "command" and words[:1] in (["-v"], ["-V"]):
                return []
            while words and (words[0].startswith("-") or _ASSIGN.match(words[0])):
                words = words[2 if words[0] in WRAPPERS[wrapper] else 1:]
            if wrapper == "timeout":
                words = words[1:]
        elif _name(w) == "find":
            run = [n for n, x in enumerate(words) if x in ("-exec", "-execdir", "-ok", "-okdir")]
            if not run:
                return words
            words = words[run[0] + 1:]
        else:
            return words
    return []


def _reads_script(words):
    """Whether these words run a shell that takes its script from its standard input."""
    run = executed(words)
    if not run or _name(run[0]) not in SHELLS or "<<<" in run:
        return False
    args = [a for a in run[1:] if not _REDIRECT.match(a)]
    return not any(re.fullmatch(r"-[a-z]*c", a) for a in args) and ("-s" in args or all(a.startswith("-") for a in args))


class _Reader:
    def __init__(self, out):
        self.out = out

    def read(self, s, i=0, close=None, quoted=False):
        """Read s from i to the closing character (None: to the end), adding each simple command's words to out.
        quoted: the text of a double-quoted string or a heredoc, where only $(...) and `...` run. Returns the position
        after it and its text."""
        words, word, started, docs, line, text = [], "", False, [], [[]], ""

        def end_word():
            nonlocal word, started
            if started:
                words.append(word)
            word, started = "", False

        def end_command():
            nonlocal words
            end_word()
            if words:
                self.out.append(words)
                line[-1].append(words)
                self.nested(words)
            words = []

        while i < len(s):
            ch = s[i]
            if ch == "\\":
                if s[i + 1:i + 2] != "\n":
                    keep = "\\" if quoted and s[i + 1:i + 2] not in ("\\", '"', "$", "`") else ""
                    word, text, started = word + s[i + 1:i + 2], text + keep + s[i + 1:i + 2], True
                i += 2
            elif ch == close:
                if not quoted:
                    end_command()
                    self.piped(line)
                return i + 1, text
            elif s.startswith("$(", i) or ch == "`":
                i, _ = self.read(s, i + (2 if ch == "$" else 1), ")" if ch == "$" else "`")
                word, text, started = word + "$()", text + "$()", True
            elif quoted:
                word, text, i = word + ch, text + ch, i + 1
            elif s.startswith("$'", i):
                m = re.compile(r"\$'((?:[^'\\]|\\.)*)'", re.S).match(s, i)
                if not m:
                    raise ShellError("a quote is not closed")
                word += re.sub(r"\\(.)", lambda e: {"n": "\n", "t": "\t"}.get(e.group(1), e.group(1)), m.group(1), flags=re.S)
                started, i = True, m.end()
            elif ch == "'":
                j = s.find("'", i + 1)
                if j < 0:
                    raise ShellError("a quote is not closed")
                word, started, i = word + s[i + 1:j], True, j + 1
            elif ch == '"' or s.startswith('$"', i):
                i, inner = self.read(s, i + (1 if ch == '"' else 2), '"', quoted=True)
                word, started = word + inner, True
            elif ch == "#" and not started:
                j = s.find("\n", i)
                i = len(s) if j < 0 else j
            elif s.startswith("<<<", i):
                end_word()
                words.append("<<<")
                i += 3
            elif s.startswith("<<", i):
                end_word()
                i, dash, mark, literal = self.delimiter(s, i + 2)
                docs.append((dash, mark, literal, words, line[-1]))
            elif ch == "\n":
                pending = not started and not words and s[:i].rstrip(" \t\r").endswith("|")
                end_command()
                i += 1
                if docs and pending:
                    raise ShellError("a heredoc's pipeline goes on after its text")
                for doc in docs:
                    i = self.heredoc(s, i, *doc)
                docs = []
                if not pending:
                    self.piped(line)
                    line = [[]]
            elif ch == "&" and (s[i - 1:i] in (">", "<") or s[i + 1:i + 2] == ">"):
                word, started, i = word + ch, True, i + 1  # a redirection such as 2>&1 or &>file
            elif ch == "|" and s[i + 1:i + 2] != "|" and s[i - 1:i] != "|":
                end_command()  # the same pipeline goes on
                i += 1
            elif ch in ";|&()":
                end_command()
                line.append([])
                i += 1
            elif ch in " \t\r":
                end_word()
                i += 1
            else:
                word, started, i = word + ch, True, i + 1
        if close is not None:
            raise ShellError("a quote or a bracket is not closed")
        if docs:
            raise ShellError("a heredoc has no text")
        end_command()
        if not quoted:
            self.piped(line)
        return i, text

    @staticmethod
    def delimiter(s, i):
        """The whole delimiter word of a heredoc: (the position after it, <<- or not, the word, whether it was quoted)."""
        dash = s.startswith("-", i)
        i += dash
        while s[i:i + 1] in (" ", "\t"):
            i += 1
        mark, literal, start = "", False, i
        while i < len(s) and s[i] not in " \t\r\n;|&()<>":
            if s[i] in "'\"":
                j = s.find(s[i], i + 1)
                if j < 0:
                    raise ShellError("a quote is not closed")
                mark, literal, i = mark + s[i + 1:j], True, j + 1
            elif s[i] == "\\":
                mark, literal, i = mark + s[i + 1:i + 2], True, i + 2
            else:
                mark, i = mark + s[i], i + 1
        if i == start:
            raise ShellError("a heredoc has no delimiter")
        return i, dash, mark, literal

    def heredoc(self, s, i, dash, mark, literal, owner, pipeline):
        """Read a heredoc's text: a shell that gets it, itself or through a pipe, runs it; $(...) in it runs unless its
        delimiter was quoted. Returns the position after it."""
        body, closed = [], False
        while i < len(s) and not closed:
            j = s.find("\n", i)
            j = len(s) if j < 0 else j
            text, i = s[i:j], j + 1
            closed = (text.lstrip("\t") if dash else text) == mark
            if not closed:
                body.append(text)
        if not closed:
            raise ShellError("a heredoc is not closed")
        body = "\n".join(body)
        after = next((n for n, c in enumerate(pipeline) if c is owner), 0)
        if any(_reads_script(c) for c in pipeline[after:]):
            self.read(body)
        elif not literal:
            self.read(body, quoted=True)
        return i

    def piped(self, line):
        """echo or printf text that goes through a pipe into a shell."""
        for pipeline in line:
            for n, c in enumerate(pipeline):
                run = executed(c)
                if run and _name(run[0]) in ("echo", "printf") and any(_reads_script(x) for x in pipeline[n + 1:]):
                    self.read(" ".join(a for a in run[1:] if not a.startswith("-")).replace("\\n", "\n"))

    def nested(self, words):
        """The shell text in a command's own arguments: bash -c '...', bash <<< '...', eval ..., watch '...'."""
        run = executed(words)
        if run and _name(run[0]) in SHELLS:
            for k, a in enumerate(run[:-1]):
                if k and re.fullmatch(r"-[a-z]*c", a) or a == "<<<":
                    self.read(run[k + 1])
                    return
        elif run and run[0] == "eval":
            self.read(" ".join(run[1:]))
        elif run and " " in run[0] and any(_name(w) == "watch" for w in words):
            self.read(" ".join(run))


def shell_commands(text):
    """Every simple command in a shell text, each as its list of words with the quotes removed."""
    out = []
    _Reader(out).read(text)
    return out


def _subcommand(args, with_value):
    n = 0
    while n < len(args):
        if not args[n].startswith("-"):
            return args[n]
        n += 2 if args[n] in with_value else 1
    return None


def _finding(run):
    """What is wrong with one call: its words from the tool on."""
    tool, args = _name(run[0]), run[1:]
    flag = "--context" if tool == "kubectl" else "--kube-context"
    if any(a == flag or a.startswith(flag + "=") for a in args):
        return None
    sub = _subcommand(args, KUBECTL_VALUES if tool == "kubectl" else HELM_VALUES)
    if tool == "kubectl":
        local = sub in (None, "config") or (sub == "version" and any(a.startswith("--client") for a in args))
    else:
        local = sub is None or sub in HELM_LOCAL
    return None if local else f"has a {tool} call without {flag}"


def _calls(text, tools):
    """The words of each command in a shell text that runs, from the word it executes, with a variable that the same text
    set replaced by its value. tools: names to look for behind a variable that is not known. Raises ShellError."""
    values = {}  # what a variable set in this text may hold, by name
    queue = [(c, 0) for c in shell_commands(text)]
    while queue:
        words, depth = queue.pop(0)
        for w in words:
            if not (w in KEYWORDS or _ASSIGN.match(w)):
                break
            if _ASSIGN.match(w):
                name, _, value = w.partition("=")
                values[name.rstrip("+")] = [value]
        run = executed(words)
        if not run:
            continue
        if run[0] == "for" and run[2:3] == ["in"]:
            values[run[1]] = run[3:]  # the loop's words are data; its body comes as commands of its own
            continue
        var = re.fullmatch(r"\$(?:(\w+)|\{(\w+)\})", run[0])
        if var:
            known = values.get(var.group(1) or var.group(2))
            if known is not None and depth < 5:
                queue[:0] = [(v.split() + run[1:], depth + 1) for v in known]
                continue
            # A variable set elsewhere may be a wrapper: the first tool named after it counts as called.
            run = next((run[n:] for n, w in enumerate(run) if _name(w) in tools), run)
        yield run


def calls_without_context(text):
    """The kubectl and helm calls in one shell text that do not name their context, as text for the report."""
    try:
        return [what for run in _calls(text, ("kubectl", "helm")) if _name(run[0]) in ("kubectl", "helm")
                for what in [_finding(run)] if what]
    except ShellError as e:
        return [f"cannot be read ({e}), so its calls are not checked"]


# Options of git before its subcommand whose value is the next word.
GIT_VALUES = ("-C", "-c", "--git-dir", "--work-tree", "--namespace")
CLUSTER_TOOLS = ("kubectl", "oc", "helm", "argocd", "terraform", "tofu", "git")


def reaches_cluster(run):
    """What one call (its words) reaches: a cluster, or the repository that Argo CD applies from. None when it stays on this machine."""
    tool, args = _name(run[0]), run[1:]
    own = args[:args.index("--")] if "--" in args else args  # after it come the words of a command in a container
    if any(a in ("--help", "-h") for a in own):
        return None
    if tool in ("kubectl", "oc"):
        sub = _subcommand(args, KUBECTL_VALUES)
        local = (sub in (None, "config", "kustomize", "completion", "options", "help")
                 or sub == "version" and "--client" in args
                 or sub == "create" and "--dry-run=client" in args)
    elif tool == "helm":
        sub = _subcommand(args, HELM_VALUES)
        local = (sub is None or sub in HELM_LOCAL) and not any(a.startswith("--validate") or a == "--dry-run=server" for a in args)
    elif tool == "argocd":
        sub = _subcommand(args, ())
        local = sub in (None, "completion", "help") or sub == "version" and "--client" in args
    elif tool in ("terraform", "tofu"):
        sub = _subcommand(args, ())
        local = sub in (None, "fmt", "validate", "version", "init", "get", "help")  # plan reads what it manages
    elif tool == "git":
        sub = _subcommand(args, GIT_VALUES)
        local = sub != "push"
    else:
        return None
    return None if local else f"{tool} {sub}"


def cluster_calls(text):
    """The commands in one shell text that reach a cluster or push to Git, as text for the report."""
    try:
        return [what for run in _calls(text, CLUSTER_TOOLS) for what in [reaches_cluster(run)] if what]
    except ShellError as e:
        return [f"cannot be read ({e}), so its calls are not checked"]
