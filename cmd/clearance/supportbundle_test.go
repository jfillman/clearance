package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// settingNamesInSource is every CLEARANCE_* name the repository's Go code mentions, plus the other settings the code reads:
// the test seeds each with a secret.
func settingNamesInSource(t *testing.T) []string {
	t.Helper()
	re := regexp.MustCompile(`"(CLEARANCE_[A-Z0-9_]*[A-Z0-9])"`)
	seen := map[string]bool{}
	root := filepath.Join("..", "..")
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (d.Name() == ".git" || d.Name() == "node_modules" || d.Name() == ".worktrees") {
			return filepath.SkipDir
		}
		if d.IsDir() || !strings.HasSuffix(p, ".go") {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		for _, m := range re.FindAllStringSubmatch(string(b), -1) {
			seen[m[1]] = true
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"PGPASSWORD", "PGHOST", "PGPASSFILE", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN",
		"AWS_ROLE_ARN", "AWS_WEB_IDENTITY_TOKEN_FILE", "BACKSTAGE_URL", "OBSERVE_TRAIL_ROLE_ARN", "KUBERNETES_SERVICE_HOST", "GOMEMLIMIT"} {
		seen[n] = true
	}
	var out []string
	for n := range seen {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

func readBundle(t *testing.T, path string) map[string]string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gz)
	out := map[string]string{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		out[filepath.Base(h.Name)] = string(b)
	}
	return out
}

// N-11 done when: the support bundle carries no secret value. Every setting the code reads is seeded with a known secret,
// the log carries every one of them in error lines, and the archive is searched for each.
func TestSupportBundleCarriesNoSecretValue(t *testing.T) {
	names := settingNamesInSource(t)
	if len(names) < 100 {
		t.Fatalf("only %d settings found in the source: the scan is broken", len(names))
	}
	dir := t.TempDir()
	// A key file a *_FILE setting names: its contents are secret too.
	keyFile := filepath.Join(dir, "signing-key.pem")
	const fileSecret = "c2VjcmV0LWtleS1tYXRlcmlhbC1pbi1hLWZpbGU"
	if err := os.WriteFile(keyFile, []byte("-----BEGIN EC PRIVATE KEY-----\n"+fileSecret+"\n-----END EC PRIVATE KEY-----\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// Values that are short, numeric, or need escaping; a user name that is also a URL scheme.
	special := map[string]string{
		"PGPASSWORD":            "123456",
		"AWS_SESSION_TOKEN":     "x9",
		"AWS_SECRET_ACCESS_KEY": `ab"cd\ef-ghij`,
		"PGHOST":                "postgres",
	}
	secrets := map[string]string{}
	var log strings.Builder
	for i, n := range names {
		v := fmt.Sprintf("s3cr3t-%04d-%s-Qx7", i, strings.ToLower(n))
		if s, ok := special[n]; ok {
			v = s
		}
		if n == "CLEARANCE_SIGNING_KEY_FILE" {
			v = keyFile
		}
		secrets[n] = v
		t.Setenv(n, v)
		jv, _ := json.Marshal(v)
		fmt.Fprintf(&log, `{"time":"2026-12-19T00:00:00Z","level":"ERROR","msg":"failed with %s","value":%s}`+"\n", n, jv)
		fmt.Fprintf(&log, "time=2026-12-19T00:00:00Z level=WARN msg=retry setting=%s value=%q\n", n, v)
		fmt.Fprintf(&log, "time=2026-12-19T00:00:00Z level=WARN msg=retry setting=%s value=%s\n", n, v)
		fmt.Fprintf(&log, "time=2026-12-19T00:00:00Z level=INFO msg=ignored value=%s\n", v)
	}
	// Credentials that are in no setting, in the shapes a log line carries them.
	shaped := []string{"pw-literal-77ab", "hunter2-hunter2", "tok-abc123def456", "battery staple"}
	fmt.Fprintf(&log, "level=ERROR msg=\"connect postgres://clearance:%s@db.example:5432/clearance\"\n", shaped[0])
	fmt.Fprintf(&log, "level=ERROR msg=\"login\" password=\"correct horse %s\"\n", shaped[3])
	// Credential headers whole, and bare token shapes.
	headers := []string{"Basic dXNlcjpwYXNzd29yZC1iYXNpYw==", "Bearer tok-bearer-0123456789", "Token tok-token-0123456789",
		"session=cookie-secret-0123; theme=dark", "id=set-cookie-secret-0123; HttpOnly"}
	fmt.Fprintf(&log, "level=ERROR msg=upstream header=\"Authorization: %s\"\n", headers[0])
	fmt.Fprintf(&log, "level=ERROR msg=upstream header=\"Proxy-Authorization: %s\"\n", headers[1])
	fmt.Fprintf(&log, `{"level":"ERROR","msg":"upstream","Authorization":"%s"}`+"\n", headers[2])
	fmt.Fprintf(&log, "level=ERROR msg=upstream Cookie: %s\n", headers[3])
	fmt.Fprintf(&log, "level=ERROR msg=upstream Set-Cookie: %s\n", headers[4])
	tokens := []string{"ghp_" + strings.Repeat("A1b2", 9), "github_pat_" + strings.Repeat("Z9_y", 15), "glpat-" + strings.Repeat("x-Y_", 6),
		"xoxb-1234567890-abcdefghij", "AKIAABCDEFGHIJKLMNOP",
		"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.c2lnbmF0dXJlLXZhbHVl"}
	for _, tk := range tokens {
		fmt.Fprintf(&log, "level=ERROR msg=\"failed\" detail=\"used %s here\"\n", tk)
	}
	shaped = append(shaped, "dXNlcjpwYXNzd29yZC1iYXNpYw==", "tok-bearer-0123456789", "tok-token-0123456789", "cookie-secret-0123",
		"set-cookie-secret-0123", "c2lnbmF0dXJlLXZhbHVl")
	shaped = append(shaped, tokens...)
	// An info line that says "error" is not an error line; a line longer than the line cap does not stop the read.
	fmt.Fprintf(&log, "level=INFO msg=\"no error\"\n")
	fmt.Fprintf(&log, "level=ERROR msg=%s\n", strings.Repeat("x", 2<<20))
	fmt.Fprintf(&log, "level=ERROR msg=\"login\" password=%s\n", shaped[1])
	fmt.Fprintf(&log, "level=ERROR msg=\"upstream\" header=\"Authorization: Bearer %s\"\n", shaped[2])
	fmt.Fprintf(&log, "level=ERROR msg=\"key\" file=%s\n", fileSecret)
	logFile := filepath.Join(dir, "core.log")
	if err := os.WriteFile(logFile, []byte(log.String()), 0o600); err != nil {
		t.Fatal(err)
	}

	out := filepath.Join(dir, "bundle.tar.gz")
	code, stdout, stderr := runCLI("support-bundle", "--out", out, "--logs", logFile, "--log-lines", "10000")
	if code != 0 {
		t.Fatalf("exit %d: %s%s", code, stdout, stderr)
	}
	if fi, err := os.Stat(out); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("the archive's mode: %v %v", fi, err)
	}
	files := readBundle(t, out)
	for _, f := range []string{"README.txt", "version.txt", "settings.txt", "doctor.txt", "errors.log"} {
		if _, ok := files[f]; !ok {
			t.Fatalf("no %s in the bundle: %v", f, files)
		}
	}
	var all strings.Builder
	for _, b := range files {
		all.WriteString(b)
	}
	// Not vacuous: the lines and the names are there, only the values are gone.
	if !strings.Contains(files["settings.txt"], "CLEARANCE_DSN\tset (value withheld)") || !strings.Contains(files["settings.txt"], "PGPASSWORD\t") {
		t.Fatalf("settings.txt:\n%s", files["settings.txt"])
	}
	if n := strings.Count(files["errors.log"], "\n"); n < 3*len(names) {
		t.Fatalf("errors.log has %d lines, want at least %d", n, 3*len(names))
	}
	if strings.Contains(files["errors.log"], "level=INFO") {
		t.Fatal("an info line is in errors.log")
	}
	if !strings.Contains(files["README.txt"], "best-effort") {
		t.Fatalf("README.txt does not say the scrub is best-effort:\n%s", files["README.txt"])
	}
	if !strings.Contains(files["doctor.txt"], "doctor directory") {
		t.Fatalf("doctor.txt:\n%s", files["doctor.txt"])
	}
	for n, v := range secrets {
		forms := []string{v}
		if j, _ := json.Marshal(v); len(j) > 2 {
			forms = append(forms, string(j[1:len(j)-1]))
		}
		if q := strconv.Quote(v); len(q) > 2 {
			forms = append(forms, q[1:len(q)-1])
		}
		for _, f := range forms {
			if len(f) < 4 { // a short value: only as a whole token (below)
				continue
			}
			if strings.Contains(all.String(), f) {
				t.Errorf("the value of %s (%q) is in the bundle", n, f)
			}
		}
	}
	// The short secret "x9" is gone as a token: no "value=x9" and no "value=\"x9\"".
	if strings.Contains(all.String(), "value=x9") || strings.Contains(all.String(), `"x9"`) {
		t.Error("the short token value is in the bundle")
	}
	for _, v := range append(shaped, fileSecret) {
		if strings.Contains(all.String(), v) {
			t.Errorf("%q is in the bundle", v)
		}
	}
	// Never replaces a file.
	if code, _, _ := runCLI("support-bundle", "--out", out); code != 1 {
		t.Fatalf("an existing archive was replaced: exit %d", code)
	}
}

func TestSupportBundleToStdout(t *testing.T) {
	var out, errb bytes.Buffer
	code := supportBundle(t.Context(), []string{"--out", "-"}, &out, &errb)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	p := filepath.Join(t.TempDir(), "b.tar.gz")
	if err := os.WriteFile(p, out.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	if files := readBundle(t, p); !strings.Contains(files["errors.log"], "no log was given") {
		t.Fatalf("%v", files)
	}
}

func TestSupportBundleUsage(t *testing.T) {
	for _, args := range [][]string{
		{"support-bundle", "extra"},
		{"support-bundle", "--log-lines", "0"},
		{"support-bundle", "--log-lines", "10001"},
	} {
		if code, _, _ := runCLI(args...); code != 2 {
			t.Errorf("%q: exit %d", args, code)
		}
	}
}
