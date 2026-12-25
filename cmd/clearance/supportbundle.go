package main

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"runtime"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jfillman/clearance/internal/cli"
)

// `clearance support-bundle` (N-11, beta): one tar.gz for a support case: the doctor's output, the versions, the names of the
// settings in the environment with every value redacted, and the recent error and warning lines of a log. Nothing is sent
// anywhere. Every value of every setting is withheld, not only the ones whose name looks secret, and every text in the
// archive is scrubbed of those values (and of the contents of the files the *_FILE settings name) before it is written.
func init() {
	cli.Register(cli.Command{Name: "support-bundle", Summary: "beta: write a tar.gz for a support case (doctor output, versions, setting names with every value redacted, recent error lines): [--out F] [--logs F|-]", Run: supportBundle})
}

// settingPrefixes are the environment variables a support bundle lists: Clearance's own settings and the ones of the
// libraries and platforms it reads (Postgres, AWS, Backstage, the observers, the Kubernetes service).
var settingPrefixes = []string{"CLEARANCE_", "PG", "AWS_", "BACKSTAGE_", "OBSERVE_", "KUBERNETES_SERVICE_"}

// settingNames are the other single variables it lists.
var settingNames = map[string]bool{"GOMEMLIMIT": true, "GOMAXPROCS": true}

// maxSecretFile bounds a *_FILE setting's file read for its contents to scrub; a larger file is not read (it is a bundle
// or a policy, not a key).
const maxSecretFile = 1 << 20

func supportBundle(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("support-bundle", flag.ContinueOnError)
	fs.SetOutput(stderr)
	out := fs.String("out", "", "the archive to write (default clearance-support-<UTC time>.tar.gz in the current directory; - for stdout). An existing file is never replaced")
	logs := fs.String("logs", "", "a log to take the recent error and warning lines from (for example kubectl logs output); - reads stdin")
	lines := fs.Int("log-lines", 200, "how many of the most recent error and warning lines to keep (1 to 10000)")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "usage: clearance support-bundle [--out <file>|-] [--logs <file>|-] [--log-lines <n>]")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() > 0 || *lines < 1 || *lines > 10000 {
		fs.Usage()
		return 2
	}
	now := time.Now().UTC()
	if *out == "" {
		*out = "clearance-support-" + now.Format("20060102T150405Z") + ".tar.gz"
	}

	env := os.Environ()
	settings, scrub := settingsOf(env)

	files := []bundleFile{
		{"README.txt", []byte(bundleReadme(now))},
		{"version.txt", []byte(versionText())},
		{"settings.txt", []byte(settingsText(settings))},
		{"doctor.txt", []byte(doctorText())},
	}
	var errLines string
	switch *logs {
	case "":
		errLines = "no log was given (--logs): no error lines collected\n"
	default:
		var r io.Reader = os.Stdin
		if *logs != "-" {
			f, err := os.Open(*logs)
			if err != nil {
				fmt.Fprintf(stderr, "support-bundle: %v\n", err)
				return 1
			}
			defer f.Close()
			r = f
		}
		text, err := recentErrorLines(r, *lines)
		if err != nil {
			fmt.Fprintf(stderr, "support-bundle: reading the log: %v\n", err)
			return 1
		}
		errLines = text
	}
	files = append(files, bundleFile{"errors.log", []byte(errLines)})
	// settings.txt holds names only; every other file is scrubbed of every setting value.
	for i := range files {
		if files[i].name != "settings.txt" {
			files[i].body = []byte(scrub(string(files[i].body)))
		}
	}

	var w io.Writer = stdout
	if *out != "-" {
		f, err := os.OpenFile(*out, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			fmt.Fprintf(stderr, "support-bundle: %v\n", err)
			return 1
		}
		defer f.Close()
		w = f
	}
	if err := writeBundle(w, files, now); err != nil {
		fmt.Fprintf(stderr, "support-bundle: %v\n", err)
		return 1
	}
	if *out != "-" {
		fmt.Fprintf(stderr, "support-bundle: wrote %s (%d settings listed, every value redacted)\n", *out, len(settings))
	}
	return 0
}

type bundleFile struct {
	name string
	body []byte
}

type setting struct {
	name string
	set  bool
}

func isSetting(name string) bool {
	if settingNames[name] {
		return true
	}
	for _, p := range settingPrefixes {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}

// settingsOf lists the settings of env (names, and whether each has a value) and returns the scrubber of their values: every
// value, and the contents of the file every *FILE setting names (whole, and line by line) when this process can read it.
func settingsOf(env []string) ([]setting, func(string) string) {
	var out []setting
	var secrets []secretValue
	for _, kv := range env {
		name, val, _ := strings.Cut(kv, "=")
		if !isSetting(name) {
			continue
		}
		out = append(out, setting{name: name, set: val != ""})
		secrets = append(secrets, secretValue{val, secretName.MatchString(name)})
		if strings.HasSuffix(name, "FILE") {
			if fi, err := os.Stat(val); err == nil && fi.Mode().IsRegular() && fi.Size() <= maxSecretFile {
				if b, err := os.ReadFile(val); err == nil {
					secrets = append(secrets, secretValue{strings.TrimSpace(string(b)), true})
					for _, l := range strings.Split(string(b), "\n") {
						secrets = append(secrets, secretValue{strings.TrimSpace(l), true})
					}
				}
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].name < out[j].name })
	return out, newScrubber(secrets)
}

// secretValue is a value to scrub; secret is true for a setting whose name says it is a credential and for a file's contents.
type secretValue struct {
	v      string
	secret bool
}

// secretName is a setting name that says its value is a credential: its value is scrubbed however short.
var secretName = regexp.MustCompile(`(?i)PASS|SECRET|TOKEN|KEY|DSN|CRED|AUTH|PRIVATE|SESSION|COOKIE`)

// newScrubber first replaces the shapes a credential takes in a log line whatever its value (a PEM block, a URL's password, a
// bearer token, a quoted or unquoted value of a credential-like key), then every occurrence of each value, longest first,
// as written and as JSON and Go quoting escape it. A value of four characters or more is replaced wherever it occurs, unless it is a
// boolean, number or duration under eight characters; such a value, and one under four characters, is replaced only as a
// whole token, and only when its setting's name says it is a credential (or it came from a file). Any other short value is
// not searched for in free text, because it would blank out ordinary words and numbers; it is still never written as a
// setting.
func newScrubber(secrets []secretValue) func(string) string {
	seen := map[string]bool{}
	var subs []string
	var tokens []*regexp.Regexp
	for _, sv := range secrets {
		for _, f := range escapedForms(sv.v) {
			if f == "" || seen[f] {
				continue
			}
			seen[f] = true
			switch {
			case len(f) >= 4 && !plainValue(f):
				subs = append(subs, f)
			case sv.secret:
				tokens = append(tokens, regexp.MustCompile(`(^|[^A-Za-z0-9_.-])`+regexp.QuoteMeta(f)+`($|[^A-Za-z0-9_.-])`))
			}
		}
	}
	sort.Slice(subs, func(i, j int) bool { return len(subs[i]) > len(subs[j]) })
	var pairs []string
	for _, s := range subs {
		pairs = append(pairs, s, "<redacted>")
	}
	rep := strings.NewReplacer(pairs...)
	return func(text string) string {
		for _, p := range credentialShapes {
			text = p.re.ReplaceAllString(text, p.with)
		}
		if len(pairs) > 0 {
			text = rep.Replace(text)
		}
		for _, re := range tokens {
			// Twice: adjacent matches share a delimiter, so one pass can leave every other one.
			text = re.ReplaceAllString(re.ReplaceAllString(text, "${1}<redacted>${2}"), "${1}<redacted>${2}")
		}
		return text
	}
}

// escapedForms are v as written, as a JSON string's contents and as a Go-quoted string's contents (slog's text handler
// quotes with strconv.Quote), so a value with a quote, a backslash or a control character is found in a log line too.
func escapedForms(v string) []string {
	out := []string{v}
	if j, err := json.Marshal(v); err == nil && len(j) >= 2 {
		out = append(out, string(j[1:len(j)-1]))
	}
	if q := strconv.Quote(v); len(q) >= 2 {
		out = append(out, q[1:len(q)-1])
	}
	return out
}

// plainValue: a short boolean, number or duration ("true", "443", "30s"). A longer one is searched for like any value.
func plainValue(s string) bool {
	if len(s) >= 8 {
		return false
	}
	if _, err := strconv.ParseBool(s); err == nil {
		return true
	}
	if _, err := strconv.ParseFloat(s, 64); err == nil {
		return true
	}
	if _, err := time.ParseDuration(s); err == nil {
		return true
	}
	return false
}

const credentialKey = `(?:password|passwd|pwd|secret|token|api[_-]?key|private[_-]?key|credentials?|authorization)`

var credentialShapes = []struct {
	re   *regexp.Regexp
	with string
}{
	{regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]+-----.*?-----END [A-Z0-9 ]+-----`), "<redacted PEM block>"},
	{regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]*:)[^@\s/]+@`), "${1}<redacted>@"},
	// A credential header's whole value (scheme and credential: Basic, Bearer, Token, a cookie list) up to a quote or the end
	// of the line.
	{regexp.MustCompile(`(?i)((?:proxy-)?authorization|set-cookie|cookie)(["']?\s*[:=]\s*["']?)[^"'\r\n]+`), "${1}${2}<redacted>"},
	{regexp.MustCompile(`(?i)(bearer\s+)[A-Za-z0-9._~+/=-]+`), "${1}<redacted>"},
	// Bare token shapes, wherever they stand: GitHub, GitLab and Slack tokens, AWS access key ids, and JWTs.
	{regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{20,}|xox[abpr]-[A-Za-z0-9-]{10,}|(?:AKIA|ASIA)[0-9A-Z]{16})\b`), "<redacted>"},
	{regexp.MustCompile(`\beyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*`), "<redacted>"},
	// A quoted value whole, escapes and spaces included, then an unquoted one.
	{regexp.MustCompile(`(?i)(` + credentialKey + `["']?\s*[=:]\s*)"(?:[^"\\]|\\.)*"`), `${1}"<redacted>"`},
	{regexp.MustCompile(`(?i)(` + credentialKey + `["']?\s*[=:]\s*)'(?:[^'\\]|\\.)*'`), `${1}'<redacted>'`},
	{regexp.MustCompile(`(?i)(` + credentialKey + `["']?\s*[=:]\s*)[^\s"',&;]+`), "${1}<redacted>"},
}

// maxLogLine is how much of one log line is kept; the rest of a longer line is dropped, and the line still counts.
const maxLogLine = 16 << 10

// recentErrorLines keeps the last n lines of r at error or warning level. A line with an explicit level (slog's JSON "level"
// or text level=) is classified by that level only; a line without one is kept when it names ERROR, WARN, WARNING or
// FATAL in capitals, starts as a klog error or warning (E1219 ..., W1219 ...), or holds "panic:".
func recentErrorLines(r io.Reader, n int) (string, error) {
	br := bufio.NewReaderSize(r, 64<<10)
	ring := make([]string, 0, n)
	total := 0
	for {
		var line []byte
		var err error
		for {
			var frag []byte
			var more bool
			frag, more, err = br.ReadLine()
			if room := maxLogLine - len(line); room > 0 {
				line = append(line, frag[:min(len(frag), room)]...)
			}
			if err != nil || !more {
				break
			}
		}
		if err != nil && err != io.EOF {
			return "", err
		}
		if l := string(line); len(line) > 0 && isErrorLine(l) {
			total++
			if len(ring) == n {
				copy(ring, ring[1:])
				ring = ring[:n-1]
			}
			ring = append(ring, l)
		}
		if err == io.EOF {
			break
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# %d error or warning line(s) in the log; the last %d follow\n", total, len(ring))
	for _, l := range ring {
		b.WriteString(l)
		b.WriteByte('\n')
	}
	return b.String(), nil
}

var (
	explicitLevel = regexp.MustCompile(`(?i)"level"\s*:\s*"([a-z]+)"|\blevel=([a-z]+)\b`)
	errorLevel    = map[string]bool{"error": true, "warn": true, "warning": true, "fatal": true}
	bareError     = regexp.MustCompile(`\b(ERROR|WARN|WARNING|FATAL)\b|^[EWF]\d{4} |\bpanic:`)
)

func isErrorLine(l string) bool {
	if m := explicitLevel.FindStringSubmatch(l); m != nil {
		return errorLevel[strings.ToLower(m[1]+m[2])]
	}
	return bareError.MatchString(l)
}

func bundleReadme(now time.Time) string {
	return "Clearance support bundle, made " + now.Format(time.RFC3339) + " by `clearance support-bundle` (beta).\n\n" +
		"version.txt   the binary's version, Go version, platform and module versions\n" +
		"settings.txt  the names of the settings in the environment; every value is withheld\n" +
		"doctor.txt    the doctor checks this release has\n" +
		"errors.log    the most recent error and warning lines of the log given with --logs\n\n" +
		"Log lines and the other texts here were scrubbed best-effort: of every setting's value, of the contents of the\n" +
		"files the *FILE settings name, of credential headers and of common token shapes. A credential in a shape the\n" +
		"scrub does not know, or a file this command could not read, can remain: review every file before you send it.\n"
}

func versionText() string {
	var b strings.Builder
	v := version
	bi, ok := debug.ReadBuildInfo()
	if v == "" && ok {
		v = bi.Main.Version
	}
	fmt.Fprintf(&b, "clearance %s\ngo %s\nplatform %s/%s\n", v, runtime.Version(), runtime.GOOS, runtime.GOARCH)
	if ok {
		for _, s := range bi.Settings {
			if s.Key == "vcs.revision" || s.Key == "vcs.time" || s.Key == "vcs.modified" {
				fmt.Fprintf(&b, "%s %s\n", s.Key, s.Value)
			}
		}
		b.WriteString("\nmodules:\n")
		for _, d := range bi.Deps {
			fmt.Fprintf(&b, "%s %s\n", d.Path, d.Version)
		}
	}
	return b.String()
}

func settingsText(settings []setting) string {
	var b strings.Builder
	b.WriteString("# The settings in the environment. Every value is withheld: a setting is listed as set or empty.\n")
	for _, s := range settings {
		state := "empty"
		if s.set {
			state = "set (value withheld)"
		}
		fmt.Fprintf(&b, "%s\t%s\n", s.name, state)
	}
	if len(settings) == 0 {
		b.WriteString("# none: run the command where the core runs (for example kubectl exec) to list its settings\n")
	}
	return b.String()
}

// doctorText runs the doctor checks this release has, in-process, and keeps what they print, without the names of people.
func doctorText() string {
	var b strings.Builder
	b.WriteString("# The general `clearance doctor` is not built yet; these are the checks that exist.\n\n$ clearance doctor directory\n")
	var out, errb bytes.Buffer
	code := directoryChecks(nil, &out, &errb, false)
	b.Write(out.Bytes())
	b.Write(errb.Bytes())
	fmt.Fprintf(&b, "(exit %d)\n", code)
	return b.String()
}

func writeBundle(w io.Writer, files []bundleFile, now time.Time) error {
	gz := gzip.NewWriter(w)
	tw := tar.NewWriter(gz)
	dir := "clearance-support-" + now.Format("20060102T150405Z") + "/"
	for _, f := range files {
		if err := tw.WriteHeader(&tar.Header{Name: dir + f.name, Mode: 0o600, Size: int64(len(f.body)), ModTime: now, Typeflag: tar.TypeReg}); err != nil {
			return err
		}
		if _, err := tw.Write(f.body); err != nil {
			return err
		}
	}
	if err := tw.Close(); err != nil {
		return err
	}
	return gz.Close()
}
