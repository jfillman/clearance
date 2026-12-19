package main

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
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
		{"doctor.txt", []byte(doctorText(ctx))},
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
// value, and the contents of the file every *_FILE setting names (whole, and line by line).
func settingsOf(env []string) ([]setting, func(string) string) {
	var out []setting
	var secrets []string
	for _, kv := range env {
		name, val, _ := strings.Cut(kv, "=")
		if !isSetting(name) {
			continue
		}
		out = append(out, setting{name: name, set: val != ""})
		secrets = append(secrets, val)
		if strings.HasSuffix(name, "FILE") {
			if fi, err := os.Stat(val); err == nil && fi.Mode().IsRegular() && fi.Size() <= maxSecretFile {
				if b, err := os.ReadFile(val); err == nil {
					secrets = append(secrets, strings.TrimSpace(string(b)))
					for _, l := range strings.Split(string(b), "\n") {
						secrets = append(secrets, strings.TrimSpace(l))
					}
				}
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].name < out[j].name })
	return out, newScrubber(secrets)
}

// newScrubber replaces every occurrence of a secret with <redacted>, longest first, then the shapes a credential takes in a
// log line whatever its value: a URL's password, a key=value or "key": "value" of a credential-like key, a bearer token and a
// PEM block. A value under four characters, or a boolean, number or duration under eight, is not searched for in free text (it would
// blank out ordinary words and numbers); it is still never written as a setting.
func newScrubber(secrets []string) func(string) string {
	seen := map[string]bool{}
	var list []string
	for _, s := range secrets {
		if len(s) < 4 || seen[s] || plainValue(s) {
			continue
		}
		seen[s] = true
		list = append(list, s)
	}
	sort.Slice(list, func(i, j int) bool { return len(list[i]) > len(list[j]) })
	pairs := make([]string, 0, 2*len(list))
	for _, s := range list {
		pairs = append(pairs, s, "<redacted>")
	}
	rep := strings.NewReplacer(pairs...)
	return func(text string) string {
		if len(pairs) > 0 {
			text = rep.Replace(text)
		}
		for _, p := range credentialShapes {
			text = p.re.ReplaceAllString(text, p.with)
		}
		return text
	}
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

var credentialShapes = []struct {
	re   *regexp.Regexp
	with string
}{
	{regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]+-----.*?-----END [A-Z0-9 ]+-----`), "<redacted PEM block>"},
	{regexp.MustCompile(`([a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]*:)[^@\s/]+@`), "${1}<redacted>@"},
	{regexp.MustCompile(`(?i)(bearer\s+)[A-Za-z0-9._~+/=-]+`), "${1}<redacted>"},
	{regexp.MustCompile(`(?i)((?:password|passwd|pwd|secret|token|api[_-]?key|private[_-]?key|credentials?|authorization)["']?\s*[=:]\s*["']?)[^\s"',&;]+`), "${1}<redacted>"},
}

// recentErrorLines keeps the last n lines of r at error or warning level: a JSON log line's "level" or a text log line's
// level=, as slog writes them, or a line that names ERROR, WARN or panic.
func recentErrorLines(r io.Reader, n int) (string, error) {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	ring := make([]string, 0, n)
	total := 0
	for sc.Scan() {
		l := sc.Text()
		if !isErrorLine(l) {
			continue
		}
		total++
		if len(ring) == n {
			copy(ring, ring[1:])
			ring = ring[:n-1]
		}
		ring = append(ring, l)
	}
	if err := sc.Err(); err != nil {
		return "", err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# %d error or warning line(s) in the log; the last %d follow\n", total, len(ring))
	for _, l := range ring {
		b.WriteString(l)
		b.WriteByte('\n')
	}
	return b.String(), nil
}

var errorLine = regexp.MustCompile(`(?i)"level"\s*:\s*"(error|warn|warning|fatal)"|\blevel=(error|warn|warning|fatal)\b|\b(ERROR|WARN|WARNING|FATAL)\b|\bpanic:`)

func isErrorLine(l string) bool { return errorLine.MatchString(l) }

func bundleReadme(now time.Time) string {
	return "Clearance support bundle, made " + now.Format(time.RFC3339) + " by `clearance support-bundle` (beta).\n\n" +
		"version.txt   the binary's version, Go version, platform and module versions\n" +
		"settings.txt  the names of the settings in the environment; every value is withheld\n" +
		"doctor.txt    the doctor checks this release has\n" +
		"errors.log    the most recent error and warning lines of the log given with --logs\n\n" +
		"Every text here was scrubbed of every setting's value and of the contents of the files the *_FILE settings\n" +
		"name, and of the shapes a credential takes in a log line. Read it before you send it.\n"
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

// doctorText runs the doctor checks this release has, in-process, and keeps what they print.
func doctorText(ctx context.Context) string {
	var b strings.Builder
	b.WriteString("# The general `clearance doctor` is not built yet; these are the checks that exist.\n\n$ clearance doctor directory\n")
	var out, errb bytes.Buffer
	code := doctorDirectory(ctx, nil, &out, &errb)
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
