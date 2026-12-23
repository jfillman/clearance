// Package boundary checks what the Clearance core is not (the boundary rule, R-3 and R-5). Clearance decides and
// records; the AI gateway (Autopilot) enforces. So the core holds no session store, no MCP server and no tool
// dispatch, imports no MCP or model-provider SDK, and carries no Hangar vocabulary: Hangar's policy is a bundle a
// deployment loads (CLEARANCE_BUNDLES) and its names are configuration (internal/vocab, CLEARANCE_ENV_*).
//
// The core is the module's non-test Go source under internal/, cmd/, client/ and sdk/ (the gate SDK, SDK-3), its
// embedded data files, and the Python client it publishes (clients/python/src). Comments are not code or data: they may say where a port came
// from. Tests and the test-support packages (a directory ending in "test": decidetest, vocabtest, deftest,
// storetest) hold the lab deployment's values, which is what they test against.
package boundary

import (
	"bufio"
	"bytes"
	"fmt"
	"go/scanner"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const root = "../.."

var coreDirs = []string{"internal", "cmd", "client", "sdk"}

// ---- what the core contains ---------------------------------------------------------------------------------------

type tok struct {
	line int
	kind token.Token
	text string // a literal's value (unquoted) or an identifier
}

// goTokens is every identifier and string or char literal in Go source, comments skipped.
func goTokens(name string, src []byte) ([]tok, error) {
	fs := token.NewFileSet()
	f := fs.AddFile(name, -1, len(src))
	var s scanner.Scanner
	var errs []string
	s.Init(f, src, func(pos token.Position, msg string) { errs = append(errs, pos.String()+": "+msg) }, 0)
	var out []tok
	for {
		pos, t, lit := s.Scan()
		if t == token.EOF {
			break
		}
		switch t {
		case token.IDENT:
			out = append(out, tok{fs.Position(pos).Line, t, lit})
		case token.STRING, token.CHAR:
			v, err := strconv.Unquote(lit)
			if err != nil {
				v = lit
			}
			out = append(out, tok{fs.Position(pos).Line, t, v})
		}
	}
	if len(errs) > 0 {
		return nil, fmt.Errorf("%s", strings.Join(errs, "; "))
	}
	return out, nil
}

func isTestSupport(rel string) bool {
	if strings.HasSuffix(rel, "_test.go") {
		return true
	}
	parts := strings.Split(filepath.ToSlash(rel), "/")
	for _, p := range parts[:len(parts)-1] {
		if strings.HasSuffix(p, "test") || p == "testdata" {
			return true
		}
	}
	return false
}

// isProviderOrTool is the provider libraries and test tools that live under internal/ so they are not importable
// (V-1). They were outside the core's directories before the move and stay outside it: the provider's own check is
// TestTheArgoProviderNamesNoHangarDomain.
func isProviderOrTool(rel string) bool {
	rel = filepath.ToSlash(rel)
	return strings.HasPrefix(rel, "internal/providers/") || strings.HasPrefix(rel, "internal/tools/")
}

// trackedUnder is the files git tracks under dir (a path relative to the module root), by path relative to it. The
// walks read only tracked files, so git-ignored generated output (the docs corpus) never trips them. A guard that
// cannot ask git fails instead of skipping.
func trackedUnder(t *testing.T, dir string) []string {
	t.Helper()
	top, err := exec.Command("git", "-C", root, "rev-parse", "--show-toplevel").Output()
	if err != nil {
		t.Fatalf("git rev-parse --show-toplevel: %v", err)
	}
	// Read the git index itself, so the test cache keys on it and a newly tracked file is not hidden by a cached pass.
	if idx, err := exec.Command("git", "-C", root, "rev-parse", "--path-format=absolute", "--git-path", "index").Output(); err == nil {
		_, _ = os.ReadFile(strings.TrimSpace(string(idx)))
	}
	prefix, err := exec.Command("git", "-C", root, "rev-parse", "--show-prefix").Output()
	if err != nil {
		t.Fatalf("git rev-parse --show-prefix: %v", err)
	}
	if strings.TrimSpace(string(prefix)) != "" {
		t.Fatalf("the module root %s is not the repository root %s", root, strings.TrimSpace(string(top)))
	}
	out, err := exec.Command("git", "-C", root, "ls-files", "-z", "--", dir).Output()
	if err != nil {
		t.Fatalf("git ls-files %s: %v", dir, err)
	}
	var files []string
	for _, p := range strings.Split(string(out), "\x00") {
		if p == "" {
			continue
		}
		fi, err := os.Stat(filepath.Join(root, p))
		if os.IsNotExist(err) {
			continue // deleted but not yet staged
		}
		if err != nil {
			t.Fatalf("%s: %v", p, err) // a guard that cannot read a tracked file fails, as the directory walk did
		}
		if !fi.Mode().IsRegular() {
			continue // a submodule, or a symlink to a directory
		}
		files = append(files, p)
	}
	return files
}

// coreFiles is every non-test file under the core's directories, by path relative to the module root.
func coreFiles(t *testing.T) []string {
	t.Helper()
	var out []string
	for _, d := range coreDirs {
		for _, rel := range trackedUnder(t, d) {
			if !isTestSupport(rel) && !isProviderOrTool(rel) {
				out = append(out, rel)
			}
		}
	}
	return out
}

func read(t *testing.T, rel string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, rel))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func tokens(t *testing.T, rel string) []tok {
	t.Helper()
	ts, err := goTokens(rel, read(t, rel))
	if err != nil {
		t.Fatal(err)
	}
	return ts
}

func lines(b []byte) []string {
	var out []string
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 1<<20), 1<<24)
	for sc.Scan() {
		out = append(out, sc.Text())
	}
	return out
}

// ---- no Hangar vocabulary (R-5) -----------------------------------------------------------------------------------

var hangarNames = regexp.MustCompile(`(?i)hangar|glidepath|airframe|autopilot|skyport|apron|people-dex|riley-roooo|` +
	`gitops-|check-ride|\btower\b|\bflight\b`)

// file -> why it may still name Hangar. Each entry is a recorded exception, not a place to add more.
var hangarDataExceptions = map[string]string{
	"internal/product/product.go": "N-7: the one place the legacy product names (the clearance.hangar.io API group and " +
		"the hangarplatform.dev predicate type) are spelled, as the default until the owner's product domain is set and " +
		"as what verifiers keep accepting after; every other file derives them from this package",
}

func TestTheCoreContainsNoHangarNames(t *testing.T) {
	var found []string
	for _, rel := range coreFiles(t) {
		if _, ok := hangarDataExceptions[rel]; ok {
			continue
		}
		switch filepath.Ext(rel) {
		case ".go":
			for _, k := range tokens(t, rel) {
				if hangarNames.MatchString(k.text) {
					found = append(found, fmt.Sprintf("%s:%d: %.80q", rel, k.line, k.text))
				}
			}
		case ".json", ".yaml", ".yml", ".sql":
			for i, l := range lines(read(t, rel)) {
				if hangarNames.MatchString(l) {
					found = append(found, fmt.Sprintf("%s:%d: %.80s", rel, i+1, strings.TrimSpace(l)))
				}
			}
		}
	}
	for _, rel := range trackedUnder(t, "clients/python/src") {
		if filepath.Ext(rel) != ".py" {
			continue
		}
		for i, l := range lines(read(t, rel)) {
			if hangarNames.MatchString(l) {
				found = append(found, fmt.Sprintf("%s:%d: %.80s", rel, i+1, strings.TrimSpace(l)))
			}
		}
	}
	if len(found) > 0 {
		t.Errorf("the core names Hangar (make it configuration or a bundle):\n%s", strings.Join(found, "\n"))
	}
}

// A check that matches nothing proves nothing: it finds a Hangar name in a literal, not in a comment, and it sees
// the whole core.
func TestTheHangarNamesCheckSeesWhatItShould(t *testing.T) {
	ts, err := goTokens("x.go", []byte("// glidepath in a comment\n/* airframe */ x := \"a glidepath.runs.list call\" + `airframe`\n"))
	if err != nil {
		t.Fatal(err)
	}
	var hit []string
	for _, k := range ts {
		if hangarNames.MatchString(k.text) {
			hit = append(hit, k.text)
		}
	}
	if strings.Join(hit, "|") != "a glidepath.runs.list call|airframe" {
		t.Errorf("hits %q", hit)
	}
	n, sdk := 0, 0
	for _, rel := range coreFiles(t) {
		if strings.HasSuffix(rel, ".go") {
			n++
			if strings.HasPrefix(rel, "sdk/") {
				sdk++
			}
		}
	}
	if n <= 100 {
		t.Errorf("only %d core Go files", n)
	}
	if sdk < 5 { // the gate SDK is core too (SDK-3)
		t.Errorf("only %d Go files under sdk/", sdk)
	}
	for f := range hangarDataExceptions {
		if _, err := os.Stat(filepath.Join(root, f)); err != nil {
			t.Errorf("%s is gone: drop its exception", f)
		}
	}
}

// ---- no Hangar name in a chart's defaults or the embedded default rules (OS-10) ----------------------------------------

// A deployment's values are the deployment's. What a chart ships as its default (values.yaml, comments included: a comment
// that names a cluster is a name in the chart) and the rule set the pipeline embeds as its default are the product's, so
// neither names Hangar. Two names are allowed: the product's own legacy API group (N-7, product.go) and OpenShift GitOps'
// own service accounts, whose names contain "gitops-".
var chartDefaultAllowed = regexp.MustCompile(`(?i)clearance\.hangar\.io|openshift-gitops`)

// defaultFiles is every chart's values.yaml and the embedded default rule set, by path relative to the module root.
func defaultFiles(t *testing.T) []string {
	t.Helper()
	vals, err := filepath.Glob(filepath.Join(root, "charts", "*", "values.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, v := range vals {
		rel, _ := filepath.Rel(root, v)
		out = append(out, filepath.ToSlash(rel))
	}
	return append(out, "internal/observe/pipeline/default.yaml")
}

// hangarDefaultLines is the lines of src that name Hangar once the allowed names are taken out.
func hangarDefaultLines(src []byte) []string {
	var out []string
	for i, l := range lines(src) {
		if hangarNames.MatchString(chartDefaultAllowed.ReplaceAllString(l, "")) {
			out = append(out, fmt.Sprintf("%d: %.80s", i+1, strings.TrimSpace(l)))
		}
	}
	return out
}

func TestChartDefaultsAndEmbeddedRulesNameNoHangar(t *testing.T) {
	var found []string
	for _, rel := range defaultFiles(t) {
		for _, l := range hangarDefaultLines(read(t, rel)) {
			found = append(found, rel+":"+l)
		}
	}
	if len(found) > 0 {
		t.Errorf("a chart default or the embedded default rules name Hangar (a deployment sets its own in its values):\n%s", strings.Join(found, "\n"))
	}
}

// The negative proof: adding hangar to a default fails the check, in a chart's values and in the embedded rules, in a value
// and in a comment; and the check reads every chart and the rule set.
func TestTheDefaultsCheckSeesWhatItShould(t *testing.T) {
	files := defaultFiles(t)
	if len(files) < 6 {
		t.Fatalf("only %d default files: %v", len(files), files)
	}
	for _, rel := range files {
		src := read(t, rel)
		if len(src) == 0 {
			t.Errorf("%s is empty", rel)
		}
		if got := hangarDefaultLines(src); len(got) != 0 {
			t.Errorf("%s names Hangar before the change: %q", rel, got)
		}
		for _, add := range []string{"\n# the hangar cluster\n", "\nx: hangar\n", "\nsubject: system:serviceaccount:hangar-system:x\n"} {
			if got := hangarDefaultLines(append(append([]byte{}, src...), add...)); len(got) != 1 {
				t.Errorf("%s with %q added: hits %q, want exactly 1", rel, add, got)
			}
		}
	}
	// the allowed names stay allowed, and only they
	if got := hangarDefaultLines([]byte("g: clearance.hangar.io/v1\nsa: openshift-gitops/openshift-gitops-argocd-application-controller\n")); len(got) != 0 {
		t.Errorf("allowed names flagged: %q", got)
	}
	if got := hangarDefaultLines([]byte("g: hangar.io/v1\nh: gitops-eks-dev\n")); len(got) != 2 {
		t.Errorf("hits %q", got)
	}
}

// ---- no session store, MCP server or tool dispatch (R-3) ----------------------------------------------------------

// An MCP SDK or a model provider's SDK in the core's dependencies means it serves agents or proxies models: the
// gateway's work.
var gatewayModules = regexp.MustCompile(`(?i)modelcontextprotocol|mcp-go|mark3labs|metoro-io/mcp|` +
	`(^|/)mcp($|[/-])|anthropic|openai|langchain|bedrockruntime|generativelanguage`)

// A package of the core named for one of the gateway's parts (the modules R-3 moved to Autopilot).
var gatewayPackages = map[string]bool{"session": true, "sessions": true, "dispatch": true, "dispatcher": true,
	"mcp": true, "mcpserver": true, "modelproxy": true, "inbox": true, "runtimes": true, "limits": true,
	"control": true, "results": true, "artifacts": true, "toolregistry": true, "registry": true, "backends": true,
	"trigger": true, "triggers": true, "scheduler": true}

// An identifier the core declares or uses for one of them. SessionState (a session as the gateway reports it in a
// decision request) and the action names session.open and session.spawn are decision vocabulary and stay.
var gatewayIdents = regexp.MustCompile(`(?i)sessionstore|dispatch|mcp|toolregistry|modelproxy|runtree|inbox|` +
	`humanrequest|toolhandler|backendregistry`)

// Literals that would put the core on the agents' side of the line: the MCP endpoint, an MCP method, the model
// proxy's routes.
var gatewayLiterals = regexp.MustCompile(`^/mcp(/|$)|^(tools/(list|call)|initialize|notifications/[a-z_]+)$|` +
	`^/v1/messages(/|$)|^/v1/chat/completions$`)

// The MCP literals the core holds: the action names a foreign gateway sends, which the core reads as names in an AuthZEN
// request (GW-2, ADR 0009 decision 3, "action.name including the MCP form tools/call"; GW-7, the closed list of
// protocol methods it allows at tier 0 and records, decision A-111 a). It serves no MCP endpoint and handles no MCP
// message.
var gatewayLiteralAllowed = map[string][]string{"internal/decide/foreign.go": {"tools/call", "initialize", "tools/list"}}

func goList(t *testing.T, args ...string) []string {
	t.Helper()
	cmd := exec.Command("go", append([]string{"list"}, args...)...)
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "GOFLAGS=-mod=readonly")
	out, err := cmd.Output()
	if err != nil {
		var stderr string
		if e, ok := err.(*exec.ExitError); ok {
			stderr = string(e.Stderr)
		}
		t.Fatalf("go list %v: %v %s", args, err, stderr)
	}
	return strings.Fields(string(out))
}

func TestTheCoreImportsNoMCPOrModelSDK(t *testing.T) {
	deps := goList(t, "-deps", "-f", "{{.ImportPath}}", "./cmd/...", "./internal/...", "./client/...", "./sdk/...")
	if len(deps) < 50 {
		t.Fatalf("go list -deps saw %d packages", len(deps))
	}
	var bad []string
	for _, d := range deps {
		if gatewayModules.MatchString(d) {
			bad = append(bad, d)
		}
	}
	for _, l := range lines(read(t, "go.mod")) {
		if f := strings.Fields(strings.TrimPrefix(strings.TrimSpace(l), "require ")); len(f) >= 2 &&
			strings.Contains(f[0], ".") && gatewayModules.MatchString(f[0]) {
			bad = append(bad, "go.mod: "+f[0])
		}
	}
	if len(bad) > 0 {
		t.Errorf("the core depends on an MCP or model SDK (the gateway's, not the core's):\n%s", strings.Join(bad, "\n"))
	}
}

func TestTheCoreHasNoGatewayPackages(t *testing.T) {
	pkgs := goList(t, "-f", "{{.ImportPath}}", "./...")
	if len(pkgs) < 20 {
		t.Fatalf("go list saw %d packages", len(pkgs))
	}
	for _, p := range pkgs {
		if gatewayPackages[p[strings.LastIndex(p, "/")+1:]] {
			t.Errorf("%s: a package named for a gateway part (sessions, MCP, dispatch, model proxy, inbox, runtimes, triggers)", p)
		}
	}
}

func TestTheCoreHasNoSessionStoreMCPOrDispatchCode(t *testing.T) {
	var found []string
	for _, rel := range coreFiles(t) {
		if filepath.Ext(rel) != ".go" {
			continue
		}
		for _, k := range tokens(t, rel) {
			if (k.kind == token.IDENT && gatewayIdents.MatchString(k.text)) ||
				(k.kind == token.STRING && gatewayLiterals.MatchString(k.text) && !slices.Contains(gatewayLiteralAllowed[rel], k.text)) {
				found = append(found, fmt.Sprintf("%s:%d: %.80q", rel, k.line, k.text))
			}
		}
	}
	if len(found) > 0 {
		t.Errorf("the core holds gateway code (a session store, an MCP surface, tool dispatch, a model proxy):\n%s",
			strings.Join(found, "\n"))
	}
}

// The gateway checks match what they should and not the decision vocabulary that stays.
func TestTheGatewayChecksSeeWhatTheyShould(t *testing.T) {
	src := "// a SessionStore in a comment\ntype SessionStore struct{}\nfunc Dispatch() {}\nvar mcpServer = 1\n" +
		"var r = \"/mcp\"\nvar m = `tools/call`\ntype SessionState struct{}\nconst a = \"session.open\"\nvar s = \"/v1/messages\"\n"
	ts, err := goTokens("x.go", []byte(src))
	if err != nil {
		t.Fatal(err)
	}
	var hit []string
	for _, k := range ts {
		if (k.kind == token.IDENT && gatewayIdents.MatchString(k.text)) ||
			(k.kind == token.STRING && gatewayLiterals.MatchString(k.text)) {
			hit = append(hit, k.text)
		}
	}
	if want := "SessionStore|Dispatch|mcpServer|/mcp|tools/call|/v1/messages"; strings.Join(hit, "|") != want {
		t.Errorf("hits %q, want %s", hit, want)
	}
	for _, m := range []string{"github.com/modelcontextprotocol/go-sdk/mcp", "github.com/mark3labs/mcp-go/server",
		"github.com/anthropics/anthropic-sdk-go", "github.com/openai/openai-go"} {
		if !gatewayModules.MatchString(m) {
			t.Errorf("%s not matched", m)
		}
	}
	for _, m := range []string{"github.com/google/cel-go/cel", "github.com/jackc/pgx/v5", "net/http"} {
		if gatewayModules.MatchString(m) {
			t.Errorf("%s matched", m)
		}
	}
}

// ---- no Hangar domain in the Argo CD provider's code (OS-12) ------------------------------------------------------

// The Argo CD provider names an Application's app and environment and a chart's release id through three settings
// (labels.app, labels.env, annotations.releaseId; CLEARANCE_APP_LABEL, CLEARANCE_ENV_LABEL,
// CLEARANCE_RELEASE_ANNOTATION), so no other platform's label or annotation domain is spelled in its code. The product's
// own legacy group (clearance.hangar.io, N-7) is the one name it still spells, until the product domain is set.
var providerDirs = []string{"providers/argocd", "internal/providers/argocd"}

var hangarDomain = regexp.MustCompile(`(?i)hangar\.io`)

const legacyGroup = "clearance.hangar.io"

func domainChar(c byte) bool {
	return c == '-' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

// exempt is whether the hangar.io at l[at:] ends the complete legacy group name, standing alone as a domain: not the
// tail of a longer name (x.clearance.hangar.io), nor the head of one (clearance.hangar.io.example).
func exempt(l string, at int) bool {
	start := at - len("clearance.")
	if start < 0 || !strings.EqualFold(l[start:at+len("hangar.io")], legacyGroup) {
		return false
	}
	if start > 0 && (domainChar(l[start-1]) || l[start-1] == '.') {
		return false
	}
	end := at + len("hangar.io")
	if end < len(l) && (domainChar(l[end]) || (l[end] == '.' && end+1 < len(l) && domainChar(l[end+1]))) {
		return false
	}
	return true
}

func providerSources(t *testing.T) []string {
	t.Helper()
	var out []string
	for _, providerDir := range providerDirs {
		for _, rel := range trackedUnder(t, providerDir) {
			p := filepath.Join(root, rel)
			n := filepath.Base(rel)
			switch filepath.Ext(n) {
			case ".go", ".py", ".yaml", ".yml", ".sh", ".tpl":
			default:
				continue
			}
			if strings.HasSuffix(n, "_test.go") || strings.HasPrefix(n, "test_") || strings.Contains(filepath.ToSlash(p), "/testdata/") {
				continue
			}
			if strings.Contains(filepath.ToSlash(p), "/crd/") { // the product's own CRDs: <plural>.<legacy group> names
				continue
			}
			out = append(out, rel)
		}
	}
	return out
}

// hangarDomainLines is the lines of src that spell a hangar.io name other than the product's own legacy group.
func hangarDomainLines(src []byte) []string {
	var out []string
	for i, l := range lines(src) {
		for _, m := range hangarDomain.FindAllStringIndex(l, -1) {
			if !exempt(l, m[0]) {
				out = append(out, fmt.Sprintf("%d: %.80s", i+1, strings.TrimSpace(l)))
				break
			}
		}
	}
	return out
}

func TestTheArgoProviderNamesNoHangarDomain(t *testing.T) {
	var found []string
	for _, rel := range providerSources(t) {
		for _, l := range hangarDomainLines(read(t, rel)) {
			found = append(found, rel+":"+l)
		}
	}
	if len(found) > 0 {
		t.Errorf("the Argo CD provider spells a hangar.io name (make it a setting: labels.app, labels.env, annotations.releaseId):\n%s", strings.Join(found, "\n"))
	}
}

// A check that matches nothing proves nothing: it sees a hangar.io name, lets the product's own group through, and
// reads the provider's code.
func TestTheArgoProviderCheckSeesWhatItShould(t *testing.T) {
	got := hangarDomainLines([]byte("a = \"hangar.io/app\"\nb = \"clearance.hangar.io/grant\"\nc = \"x.clearance.hangar.io/y hangar.io/env\"\n"))
	if len(got) != 2 || !strings.HasPrefix(got[0], "1:") || !strings.HasPrefix(got[1], "3:") {
		t.Errorf("hits %q", got)
	}
	// Isolated: only a name that merely ends in the legacy group, or continues it, is not exempt.
	for _, l := range []string{"x.clearance.hangar.io/release-id", "clearance.hangar.io.example/k", "xclearance.hangar.io/k"} {
		if got := hangarDomainLines([]byte(l + "\n")); len(got) != 1 {
			t.Errorf("%q is exempt: %q", l, got)
		}
	}
	if got := hangarDomainLines([]byte("\"clearance.hangar.io/release\" and (clearance.hangar.io.)\n")); len(got) != 0 {
		t.Errorf("the complete legacy group is flagged: %q", got)
	}
	n := 0
	for _, rel := range providerSources(t) {
		if strings.HasSuffix(rel, ".go") {
			n++
		}
	}
	if n < 30 {
		t.Errorf("only %d provider Go files", n)
	}
}
