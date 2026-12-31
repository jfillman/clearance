package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/decide/decidetest"
)

// loadCaseFiles writes a case's bundles and sources to files: the bundle files in order, and the source files by name.
func loadCaseFiles(t *testing.T, c decidetest.LoadCase) (files []string, sources map[string]string) {
	t.Helper()
	dir := t.TempDir()
	write := func(name string, b []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	for i, b := range c.Bundles {
		files = append(files, write(fmt.Sprintf("bundle-%d.json", i), b))
	}
	sources = map[string]string{}
	for name, b := range c.Sources {
		sources[name] = write("source-"+name+".json", b)
	}
	return files, sources
}

// memoryCore starts `clearance core --memory` on the bundles: "" when it serves, else the refusal it ended with.
func memoryCore(t *testing.T, files []string, sources map[string]string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	conf := map[string]map[string]string{}
	for name, f := range sources {
		conf[name] = map[string]string{"file": f}
	}
	src, err := json.Marshal(conf)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, binPath, "core", "--memory", "--listen", "127.0.0.1:0")
	cmd.Env = []string{"HOME=" + t.TempDir(), "CLEARANCE_PRODUCT_DOMAIN=clearance.hangar.io",
		"CLEARANCE_BUNDLES=" + strings.Join(files, ","), "CLEARANCE_BUNDLE_SOURCES=" + string(src)}
	pipe, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	const refused = "core: core: loading the policy: "
	served, refusal := false, []string(nil)
	sc := bufio.NewScanner(pipe)
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		line := sc.Text()
		if strings.Contains(line, `"msg":"clearance core serving"`) {
			served = true
			cancel()
			break
		}
		if strings.HasPrefix(line, refused) || refusal != nil { // a CEL message has more than one line
			refusal = append(refusal, strings.TrimPrefix(line, refused))
		}
	}
	_, _ = io.Copy(io.Discard, pipe)
	_ = cmd.Wait()
	if !served && refusal == nil {
		t.Fatalf("the core neither served nor refused the policy")
	}
	return strings.Join(refusal, "\n")
}

func checkArgs(files []string, sources map[string]string, flags ...string) []string {
	args := append([]string{"policy", "check"}, flags...)
	for name, f := range sources {
		args = append(args, "--source", name+"="+f)
	}
	return append(args, files...)
}

// The command and a core of the same version agree on every bundle of the repository's tests, with one message.
func TestPolicyCheckAgreesWithTheCore(t *testing.T) {
	accepted, refused := 0, 0
	for _, c := range decidetest.LoadCases(t) {
		if c.Accepted {
			accepted++
		} else {
			refused++
		}
		t.Run(c.Name, func(t *testing.T) {
			t.Parallel()
			files, sources := loadCaseFiles(t, c)
			want := memoryCore(t, files, sources)
			if (want == "") != c.Accepted || !strings.Contains(want, c.Want) {
				t.Fatalf("the core: %q; the case says accepted=%v and %q", want, c.Accepted, c.Want)
			}
			code, out, errs := runBin(t, nil, checkArgs(files, sources)...)
			if c.Accepted {
				if code != 0 || errs != "" || strings.Count(out, "ok   ") != len(files) {
					t.Fatalf("the core accepts it; the command: exit %d\n%s%s", code, out, errs)
				}
				return
			}
			if code != 1 || !strings.HasPrefix(out, "FAIL "+want+"\n") {
				t.Fatalf("the core refuses it with %q; the command: exit %d\n%s%s", want, code, out, errs)
			}
		})
	}
	if accepted < 10 || refused < 10 {
		t.Errorf("%d accepted and %d refused cases: the table is cut short", accepted, refused)
	}
}

func fixtureCase(t *testing.T) decidetest.LoadCase {
	t.Helper()
	cases := decidetest.LoadCases(t)
	i := slices.IndexFunc(cases, func(c decidetest.LoadCase) bool { return c.Name == "the fixture" })
	if i < 0 {
		t.Fatal("no case named the fixture")
	}
	return cases[i]
}

func TestPolicyCheckPrintsTheBundleAndItsHighestCost(t *testing.T) {
	files, sources := loadCaseFiles(t, fixtureCase(t))
	code, out, errs := runBin(t, nil, checkArgs(files, sources)...)
	if code != 0 || errs != "" {
		t.Fatalf("exit %d\n%s%s", code, out, errs)
	}
	for _, rx := range []string{`(?m)^ok   sample version 1\.0\.0 digest [0-9a-f]{64} \(`,
		`(?m)^  rules         [1-9]\d*, highest worst-case cost [1-9]\d* of 100000 \(rule R\d+\)$`,
		`(?m)^  source        forge version 1 \(`} {
		if !regexp.MustCompile(rx).MatchString(out) {
			t.Errorf("the output does not match %s:\n%s", rx, out)
		}
	}
	if strings.Contains(out, "NOT CHECKED") {
		t.Errorf("everything was given:\n%s", out)
	}
}

// Without its source a bundle is refused, and --without-sources checks the rest and says what it left out. A rule over
// the limit is still found.
func TestPolicyCheckWithoutSources(t *testing.T) {
	files, _ := loadCaseFiles(t, fixtureCase(t))
	code, out, errs := runBin(t, nil, checkArgs(files, nil)...)
	if code != 1 || !strings.Contains(out, "source forge: ") || !strings.Contains(errs, "--source forge=FILE") || !strings.Contains(errs, "--without-sources") {
		t.Fatalf("no source given: exit %d\n%s%s", code, out, errs)
	}
	code, out, errs = runBin(t, nil, checkArgs(files, nil, "--without-sources")...)
	if code != 0 || errs != "" || !strings.Contains(out, "NOT CHECKED   source forge: that its version is one the bundle accepts, and the rules it holds for: ") ||
		!strings.Contains(out, "highest worst-case cost") || !strings.Contains(out, "the digest above is without those sources") {
		t.Fatalf("--without-sources: exit %d\n%s%s", code, out, errs)
	}
	costly := filepath.Join(t.TempDir(), "costly.json")
	if err := os.WriteFile(costly, []byte(decidetest.CostlyRule), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, _ = runBin(t, nil, checkArgs(append(files, costly), nil, "--without-sources")...)
	if code != 1 || !strings.Contains(out, "rule EX001: worst-case cost ") {
		t.Fatalf("a rule over the limit beside a bundle without its source: exit %d\n%s", code, out)
	}
}

// The environment of a core does not reach the command, and it needs none.
func TestPolicyCheckReadsNoVariable(t *testing.T) {
	files, sources := loadCaseFiles(t, fixtureCase(t))
	_, plain, _ := runBin(t, nil, checkArgs(files, sources)...)
	code, out, errs := runBin(t, []string{"CLEARANCE_PRODUCT_DOMAIN=", "CLEARANCE_BUNDLES=/nowhere.json", "CLEARANCE_BUNDLE_SOURCES={",
		"CLEARANCE_ENV_LOWER_NAMES=x"}, checkArgs(files, sources)...)
	if code != 0 || errs != "" || out != plain {
		t.Fatalf("exit %d\n%s%s\nwithout the variables:\n%s", code, out, errs, plain)
	}
}

func TestPolicyCheckUsage(t *testing.T) {
	files, sources := loadCaseFiles(t, fixtureCase(t))
	f, src := files[0], sources["forge"]
	for _, c := range []struct {
		name string
		args []string
		want string
	}{
		{"no bundle", nil, "usage: clearance policy check"},
		{"unknown flag", []string{"--nope", f}, "usage: clearance policy check"},
		{"a source without a file", []string{"--source", "forge", f}, "is not NAME=FILE"},
		{"a source given twice", []string{"--source", "forge=" + src, "--source", "forge=" + src, f}, "given twice"},
		{"a source no bundle names", []string{"--source", "forge=" + src, "--source", "forgee=" + src, f}, "no bundle names the source forgee"},
		{"a flag after a bundle", []string{f, "--without-sources"}, "flags go first"},
	} {
		if code, out, errs := runBin(t, nil, append([]string{"policy", "check"}, c.args...)...); code != 2 || out != "" || !strings.Contains(errs, c.want) {
			t.Errorf("%s: exit %d, want 2 and %q\n%s%s", c.name, code, c.want, out, errs)
		}
	}
	if code, out, _ := runBin(t, nil, "policy", "check", "/no/such/bundle.json"); code != 1 || !strings.Contains(out, "/no/such/bundle.json") {
		t.Errorf("a bundle file that is not there: exit %d\n%s", code, out)
	}
}
