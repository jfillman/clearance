package main

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/observe/pipeline"
	agent "github.com/jfillman/clearance/internal/providers/argocd/agent"
	"github.com/jfillman/clearance/internal/providers/observe-k8s/collector"
	"github.com/jfillman/clearance/internal/providers/observe-k8s/queue"
	"github.com/jfillman/clearance/internal/providers/observe-k8s/readers"
)

const eksFixture = "../../../../internal/providers/observe-k8s/readers/testdata/eks.jsonl"

func TestEnvAndList(t *testing.T) {
	t.Setenv("OBSERVE_TEST_SET", "from-env")
	t.Setenv("OBSERVE_TEST_EMPTY", "")
	if env("OBSERVE_TEST_SET", "d") != "from-env" {
		t.Error("a set variable is ignored")
	}
	if env("OBSERVE_TEST_EMPTY", "d") != "d" || env("OBSERVE_TEST_UNSET_XYZ", "d") != "d" {
		t.Error("an empty or unset variable does not fall back to the default")
	}
	for in, want := range map[string]string{
		"":              "",
		" , ,":          "",
		"a":             "a",
		" a , b,,c ":    "a,b,c",
		"ns-1,ns-2,ns3": "ns-1,ns-2,ns3",
	} {
		if got := strings.Join(list(in), ","); got != want {
			t.Errorf("list(%q) = %q, want %q", in, got, want)
		}
	}
	if list("") != nil {
		t.Error("an empty list is non-nil")
	}
}

func TestParseWatchesRefusalsAndScope(t *testing.T) {
	if ws, err := parseWatches(""); err != nil || len(ws) != 0 {
		t.Errorf("empty: %v %v", ws, err)
	}
	if ws, err := parseWatches(" ; ;"); err != nil || len(ws) != 0 {
		t.Errorf("blank items: %v %v", ws, err)
	}
	ws, err := parseWatches("apps/v1/deployments=Deployment; v1/configmaps=ConfigMap")
	if err != nil || len(ws) != 2 || ws[0].Group != "apps" || ws[0].Resource != "deployments" || !ws[0].Namespaced ||
		ws[1].Group != "" || ws[1].Version != "v1" || ws[1].Kind != "ConfigMap" {
		t.Fatalf("%+v %v", ws, err)
	}
	// every bad item is refused, and one bad item refuses the whole flag (no partial watch set)
	for _, bad := range []string{"v1/configmaps", "=ConfigMap", "configmaps=ConfigMap", "a/b/c/d=X", "v1/configmaps=ConfigMap,namespace",
		"v1/Secrets=Thing", "v1/things=secret", "apps/v1/deployments=Deployment;v1/secrets=Secret"} {
		if ws, err := parseWatches(bad); err == nil || ws != nil {
			t.Errorf("%q was accepted: %+v %v", bad, ws, err)
		}
	}
}

// ---- policy / normalize error paths ---------------------------------------------------------------------------------

func TestPolicyUsageAndErrors(t *testing.T) {
	dir := t.TempDir()
	var out bytes.Buffer
	for name, args := range map[string][]string{
		"no args":            nil,
		"unknown subcommand": {"apply"},
		"check no file":      {"check"},
		"check two files":    {"check", "a", "b"},
		"check missing file": {"check", filepath.Join(dir, "absent.yaml")},
		"render bad flag":    {"render", "--nope"},
	} {
		out.Reset()
		if err := policy(args, &out); err == nil {
			t.Errorf("%s: no error (output %q)", name, out.String())
		}
	}
	garbage := filepath.Join(dir, "garbage.yaml")
	if err := os.WriteFile(garbage, []byte("rules: [unterminated"), 0o600); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	if err := policy([]string{"check", garbage}, &out); err == nil || strings.Contains(out.String(), "ok:") {
		t.Errorf("an unparseable policy passed: %v %q", err, out.String())
	}
}

func TestPolicyRenderHonoursNamespacesAndStatusGroups(t *testing.T) {
	var plain, scoped bytes.Buffer
	if err := policy([]string{"render"}, &plain); err != nil {
		t.Fatal(err)
	}
	if err := policy([]string{"render", "--namespaces", " shop , payments ", "--status-groups", "example.org"}, &scoped); err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(plain.Bytes(), scoped.Bytes()) {
		t.Error("the flags changed nothing")
	}
	for _, want := range []string{"shop", "payments", "example.org"} {
		if !strings.Contains(scoped.String(), want) {
			t.Errorf("rendered policy does not mention %q", want)
		}
	}
	// whatever the flags, the rendered policy passes its own check
	f := filepath.Join(t.TempDir(), "p.yaml")
	if err := os.WriteFile(f, scoped.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	var res bytes.Buffer
	if err := policy([]string{"check", f}, &res); err != nil {
		t.Errorf("%v %s", err, res.String())
	}
}

func TestNormalizeRefusals(t *testing.T) {
	dir := t.TempDir()
	var out bytes.Buffer
	garbage := filepath.Join(dir, "garbage.jsonl")
	os.WriteFile(garbage, []byte("{not json\n"), 0o600)
	for name, args := range map[string][]string{
		"no source":     {eksFixture},
		"no file":       {"--source", "eks"},
		"two files":     {"--source", "eks", eksFixture, eksFixture},
		"missing file":  {"--source", "eks", filepath.Join(dir, "absent")},
		"bad flag":      {"--nope"},
		"garbage entry": {"--source", "eks", garbage},
	} {
		out.Reset()
		if err := normalize(args, &out); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestNormalizeSourcesAreCaseInsensitiveAndScoped(t *testing.T) {
	// a blank line is skipped; the scope flag lands on every emitted event; sources are named in any case
	in := filepath.Join(t.TempDir(), "in.jsonl")
	b, err := os.ReadFile(eksFixture)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(in, append([]byte("\n   \n"), b...), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := normalize([]string{"--source", "EKS", "--scope", "cluster-x", in}, &out); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) == 0 || lines[0] == "" {
		t.Fatal("no events")
	}
	for _, l := range lines {
		if !strings.Contains(l, `"cluster-x"`) {
			t.Errorf("event not scoped: %.120s", l)
		}
	}
	var def bytes.Buffer
	if err := normalize([]string{"--source", "eks", eksFixture}, &def); err != nil || !strings.Contains(def.String(), `"managed-1"`) {
		t.Errorf("default scope: %v", err)
	}
	if len(strings.Split(strings.TrimSpace(def.String()), "\n")) != len(lines) {
		t.Error("the blank lines changed the event count")
	}
}

// ---- run: configuration and refusal --------------------------------------------------------------------------

// runEnv gives run a clean slate: none of its flags comes from the test machine's environment, and the process is
// never in a cluster.
func runEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{"CLEARANCE_CLUSTER", "CLEARANCE_CORE_URL", "CLEARANCE_TOKEN_FILE", "OBSERVE_RULES", "OBSERVE_DATA_DIR",
		"OBSERVE_LISTEN", "OBSERVE_HEALTH_LISTEN", "OBSERVE_TLS_CERT", "OBSERVE_TLS_KEY", "OBSERVE_CLIENT_CA", "OBSERVE_ALLOWED_CLIENT",
		"OBSERVE_SOURCE", "OBSERVE_RECEIVER_FORMAT", "OBSERVE_READER", "OBSERVE_READER_FILE", "POD_NAMESPACE", "POD_SERVICE_ACCOUNT",
		"OBSERVE_HEARTBEAT_CONFIGMAP", "OBSERVE_CANARY_SECRET", "OBSERVE_POLICY_CONFIGMAP", "OBSERVE_WATCH", "OBSERVE_WATCH_NAMESPACES",
		"CLEARANCE_GRANT_API", "CLEARANCE_CA_FILE", "CLEARANCE_OBSERVE_METRICS_LISTEN", "CLEARANCE_OBSERVE_DETAIL_NAMESPACES", "KUBERNETES_SERVICE_PORT"} {
		t.Setenv(k, "")
	}
	t.Setenv("KUBERNETES_SERVICE_HOST", "")
	t.Setenv("CLEARANCE_PRODUCT_DOMAIN", "clearance.hangar.io") // named: what no domain meant before SEP-5
}

func rulesFile(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "rules.yaml")
	if err := os.WriteFile(p, pipeline.DefaultRules(), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestRunRefusesAMissingRequiredSetting(t *testing.T) {
	runEnv(t)
	rules := rulesFile(t)
	base := map[string]string{"--cluster": "c1", "--core-url": "http://core.invalid", "--rules": rules, "--namespace": "obs", "--allowed-client": "kube-apiserver"}
	args := func(skip string) []string {
		var a []string
		for k, v := range base {
			if k != skip {
				a = append(a, k, v)
			}
		}
		return a
	}
	for k := range base {
		err := run(args(k))
		if err == nil || err.Error() != k+" is required" {
			t.Errorf("without %s: %v", k, err)
		}
	}
	// a reader replaces --allowed-client by --reader-file
	err := run(append(args("--allowed-client"), "--reader", "eks"))
	if err == nil || err.Error() != "--reader-file is required" {
		t.Errorf("reader without a file: %v", err)
	}
	// flags come from the environment too: the same refusal with the cluster set only by CLEARANCE_CLUSTER
	t.Setenv("CLEARANCE_CLUSTER", "c1")
	if err := run(args("--cluster")); err == nil || strings.Contains(err.Error(), "--cluster") {
		t.Errorf("CLEARANCE_CLUSTER was not read: %v", err)
	}
}

func TestRunFlagAndConfigRefusals(t *testing.T) {
	runEnv(t)
	rules := rulesFile(t)
	good := func(extra ...string) []string {
		return append([]string{"--cluster", "c1", "--core-url", "http://core.invalid", "--rules", rules, "--namespace", "obs",
			"--allowed-client", "kube-apiserver", "--data-dir", t.TempDir()}, extra...)
	}
	badRules := filepath.Join(t.TempDir(), "bad.yaml")
	os.WriteFile(badRules, []byte("not: [a rule set"), 0o600)

	for name, c := range map[string]struct {
		args []string
		want string
	}{
		"unknown flag":           {good("--nope"), "flag provided but not defined"},
		"bad duration":           {good("--gap-grace", "soon"), "invalid value"},
		"rules file missing":     {append(good(), "--rules", filepath.Join(t.TempDir(), "absent")), "no such file"},
		"rules do not parse":     {append(good(), "--rules", badRules), "the rule set"},
		"grant api has no slash": {good("--grant-api", "clearance"), "--grant-api is <group>/<version>"},
		"metrics listen no port": {good("--metrics-listen", "nonsense"), "is not host:port"},
		"label limit zero":       {good("--metrics-label-limit", "0"), "is not from 1 to 100"},
		"label limit too high":   {good("--metrics-label-limit", "101"), "is not from 1 to 100"},
		// every earlier check passed: the first thing run needs from the cluster is its in-cluster identity
		"not in a cluster": {good(), "not in a cluster"},
	} {
		err := run(c.args)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
}

// The metrics listener opens only when asked, on its own port, and closes with the collector.
func TestServeMetricsOnlyWhenAsked(t *testing.T) {
	h := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "ok") })
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	errc := make(chan error, 1)
	if addr, err := serveMetrics(ctx, "", h, errc); addr != nil || err != nil {
		t.Fatalf("unset: listening on %v (%v)", addr, err)
	}
	addr, err := serveMetrics(ctx, "127.0.0.1:0", h, errc)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.Get("http://" + addr.String() + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(b) != "ok" {
		t.Fatalf("%q", b)
	}
	if _, err := serveMetrics(ctx, addr.String(), h, errc); err == nil {
		t.Fatal("a port in use was accepted")
	}
	stop()
	if err := <-errc; !errors.Is(err, http.ErrServerClosed) {
		t.Fatal(err)
	}
}

func TestRunVersionFlagNeedsNoConfiguration(t *testing.T) {
	runEnv(t)
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	runErr := run([]string{"--version"})
	os.Stdout = old
	w.Close()
	b, _ := io.ReadAll(r)
	if runErr != nil || !strings.HasPrefix(string(b), "observe-k8s/") {
		t.Errorf("%v %q", runErr, b)
	}
}

// ---- main, through the test binary itself ---------------------------------------------------------------------------

// TestMainHelper is not a test: it is the entry the tests below re-run the test binary through, so main's own
// dispatch and exit codes are exercised for real. It does nothing unless asked.
func TestMainHelper(t *testing.T) {
	if os.Getenv("OBSERVE_K8S_RUN_MAIN") != "1" {
		t.Skip("helper for the main tests")
	}
	for i, a := range os.Args {
		if a == "--" {
			os.Args = append([]string{"observe-k8s"}, os.Args[i+1:]...)
			break
		}
	}
	main()
	// exit here so the test runner never prints its own PASS line to stdout: the parent asserts on main's output only
	os.Exit(0)
}

func runMain(t *testing.T, args ...string) (stdout, stderr string, code int) {
	t.Helper()
	cmd := exec.Command(os.Args[0], append([]string{"-test.run=^TestMainHelper$", "--"}, args...)...)
	cmd.Env = []string{"OBSERVE_K8S_RUN_MAIN=1"} // nothing inherited: no cluster, no flag from the environment
	var o, e bytes.Buffer
	cmd.Stdout, cmd.Stderr = &o, &e
	err := cmd.Run()
	var ee *exec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &ee):
		code = ee.ExitCode()
	default:
		t.Fatal(err)
	}
	return o.String(), e.String(), code
}

func TestMainDispatchAndExitCodes(t *testing.T) {
	out, errOut, code := runMain(t, "version")
	if code != 0 || !strings.HasPrefix(out, "observe-k8s/") {
		t.Errorf("version: %d %q %q", code, out, errOut)
	}
	out, errOut, code = runMain(t, "frobnicate")
	if code != 1 || !strings.Contains(errOut, `unknown command "frobnicate"`) || out != "" {
		t.Errorf("unknown: %d %q %q", code, out, errOut)
	}
	out, errOut, code = runMain(t, "policy", "render", "--namespaces", "shop")
	if code != 0 || !strings.Contains(out, "shop") || errOut != "" {
		t.Errorf("policy render: %d %q", code, errOut)
	}
	_, errOut, code = runMain(t, "policy")
	if code != 1 || !strings.HasPrefix(errOut, "observe-k8s: ") {
		t.Errorf("policy usage: %d %q", code, errOut)
	}
	out, errOut, code = runMain(t, "normalize", "--source", "eks", eksFixture)
	if code != 0 || strings.Count(out, "\n") == 0 || !strings.Contains(out, `"managed-1"`) || strings.Contains(out, "PASS") {
		t.Errorf("normalize: %d %q", code, errOut)
	}
	// no command and no flag is `run`, which with nothing configured refuses (it never starts a listener)
	_, errOut, code = runMain(t)
	if code != 1 || !strings.Contains(errOut, "is required") {
		t.Errorf("bare run: %d %q", code, errOut)
	}
	// a leading flag is a flag of `run`, not a command
	_, errOut, code = runMain(t, "--cluster", "c1")
	if code != 1 || !strings.Contains(errOut, "is required") {
		t.Errorf("run with a flag: %d %q", code, errOut)
	}
	_, errOut, code = runMain(t, "run", "--version")
	if code != 0 || errOut != "" {
		t.Errorf("run --version: %d %q", code, errOut)
	}
}

// SEP-5: with no product domain named and --grant-api in the legacy group, the collector stops at start with the two lines
// to add. With a domain named (the legacy one included), or a ClearanceGrant group of the install's own, it goes on (and
// stops at its in-cluster identity here).
func TestRunStopsWhenNoProductDomainIsNamed(t *testing.T) {
	runEnv(t)
	t.Setenv("CLEARANCE_GRANT_API", "")
	rules := rulesFile(t)
	runWith := func(domain string, extra ...string) (error, string) {
		t.Setenv("CLEARANCE_PRODUCT_DOMAIN", domain)
		old := os.Stderr
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		os.Stderr = w
		runErr := run(append([]string{"--cluster", "c1", "--core-url", "http://core.invalid", "--rules", rules, "--namespace", "obs",
			"--allowed-client", "kube-apiserver", "--data-dir", t.TempDir()}, extra...))
		os.Stderr = old
		w.Close()
		b, _ := io.ReadAll(r)
		return runErr, string(b)
	}
	for _, extra := range [][]string{nil, {"--grant-api", "clearance.hangar.io/v1"}} {
		err, _ := runWith("", extra...)
		if err == nil || strings.Contains(err.Error(), "not in a cluster") {
			t.Fatalf("%v: unnamed, the collector went on: %v", extra, err)
		}
		for _, want := range []string{"no product domain is named", "A new install sets CLEARANCE_PRODUCT_DOMAIN=clearancehq.dev;",
			"an existing install keeps its names with CLEARANCE_PRODUCT_DOMAIN=clearance.hangar.io", "--grant-api"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("%v: the error lacks %q: %v", extra, want, err)
			}
		}
	}
	for domain, extra := range map[string][]string{"clearance.hangar.io": nil, "clearancehq.dev": {"--grant-api", "clearancehq.dev/v1"},
		"": {"--grant-api", "grants.example/v1"}} {
		if err, out := runWith(domain, extra...); err == nil || !strings.Contains(err.Error(), "not in a cluster") {
			t.Errorf("domain %q %v: stopped with %v, want \"not in a cluster\"\n%s", domain, extra, err, out)
		}
	}
}

// ---- run: started --------------------------------------------------------------------------------------------

// startRun starts run itself against a fake core and a fake API server, which answers get for the path of the policy mirror
// and an empty object for the rest. It returns a scrape of /metrics and the log; the collector stops with the test.
func startRun(t *testing.T, mirror func(log string) string, extra ...string) (scrape, log func() string) {
	t.Helper()
	runEnv(t)
	dir := t.TempDir()
	file := func(name string, b []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	tok := file("token", []byte("t"))
	stderr, err := os.Create(filepath.Join(dir, "stderr"))
	if err != nil {
		t.Fatal(err)
	}
	log = func() string { b, _ := os.ReadFile(stderr.Name()); return string(b) }

	var seq atomic.Int64
	core := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"seq":%d,"hash":"h"}`, seq.Add(1))
	}))
	t.Cleanup(core.Close)
	kube := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path != "/api/v1/namespaces/kube-system/configmaps/audit-policy" {
			_, _ = io.WriteString(w, "{}")
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"audit-policy.yaml": mirror(log())}})
	}))
	t.Cleanup(kube.Close)
	pair := kube.TLS.Certificates[0]
	key, err := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	crt := file("tls.crt", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pair.Certificate[0]}))
	old, oldErr := inCluster, os.Stderr
	inCluster = func(g agent.GrantAPI, argoNS string) (*agent.API, *collector.API, error) {
		return &agent.API{Base: kube.URL, TokenFile: tok, Client: kube.Client(), Grants: g, ArgoNS: argoNS},
			&collector.API{Base: kube.URL, TokenFile: tok, Client: kube.Client()}, nil
	}
	os.Stderr = stderr

	ctx, stop := context.WithCancel(context.Background())
	done := make(chan error, 1)
	args := append([]string{"--cluster", "prod-1", "--core-url", core.URL, "--token-file", tok, "--rules", rulesFile(t), "--namespace", "obs",
		"--allowed-client", "kube-apiserver", "--data-dir", filepath.Join(dir, "data"), "--tls-cert", crt, "--client-ca", crt,
		"--tls-key", file("tls.key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})),
		"--listen", "127.0.0.1:0", "--health-listen", "127.0.0.1:0", "--metrics-listen", "127.0.0.1:0"}, extra...)
	go func() { done <- runUntil(ctx, args) }()
	t.Cleanup(func() {
		stop()
		if err := <-done; err != nil {
			t.Errorf("run: %v", err)
		}
		inCluster, os.Stderr = old, oldErr
		stderr.Close()
	})

	addr := regexp.MustCompile(`"msg":"metrics serving[^}]*"addr":"([^"]+)"`)
	var at []string
	eventually(t, "the metrics listener", func() bool { at = addr.FindStringSubmatch(log()); return at != nil })
	return func() string {
		resp, err := http.Get("http://" + at[1] + "/metrics")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return string(b)
	}, log
}

func policyText(nss string) string {
	var b bytes.Buffer
	if err := policy([]string{"render", "--namespaces", nss}, &b); err != nil {
		panic(err)
	}
	return b.String()
}

// --detail-namespaces reaches the collector, and the policy mirror is judged before the metrics are served. Without the flag
// (an empty one is what an unset variable gives) there is no such series.
func TestRunJudgesTheDetailNamespaces(t *testing.T) {
	var firstRead atomic.Pointer[string] // the log when the mirror was first asked for
	scrape, _ := startRun(t, func(log string) string { firstRead.CompareAndSwap(nil, &log); return policyText("shop") },
		"--detail-namespaces", "shop,payments", "--policy-configmap", "kube-system/audit-policy")
	m := scrape()
	for _, want := range []string{`clearance_observe_audit_detail_missing{object_namespace="shop"} 0`,
		`clearance_observe_audit_detail_missing{object_namespace="payments"} 1`, `clearance_observe_undetailed_writes_total{object_namespace="shop"} 0`} {
		if !strings.Contains(m, want+"\n") {
			t.Errorf("no %s in\n%s", want, m)
		}
	}
	if l := firstRead.Load(); l == nil || strings.Contains(*l, "metrics serving") {
		t.Error("the mirror was first read after the metrics were served")
	}
}

func TestRunWithoutDetailNamespacesHasNoSuchSeries(t *testing.T) {
	scrape, _ := startRun(t, func(string) string { return policyText("shop") }, "--policy-configmap", "kube-system/audit-policy")
	if m := scrape(); !strings.Contains(m, "clearance_observe_events_received_total") || strings.Contains(m, "object_namespace") {
		t.Errorf("want the other metrics and no detail series:\n%s", m)
	}
}

// With the GKE reader the level is made up from the bodies: a patch with none counts, and a delete with none does not.
func TestRunTellsTheCollectorThatGKEHasNoLevel(t *testing.T) {
	var lines string
	for i, verb := range []string{"delete", "patch"} {
		lines += fmt.Sprintf(`{"insertId":"g-%d","timestamp":"2026-11-09T10:00:00Z","protoPayload":{"serviceName":"k8s.io","methodName":"io.k8s.apps.v1.deployments.%s",`+
			`"resourceName":"apps/v1/namespaces/shop/deployments/web","authenticationInfo":{"principalEmail":"dana@example.com"},"status":{}}}`+"\n", i, verb)
	}
	export := filepath.Join(t.TempDir(), "gke.jsonl")
	if err := os.WriteFile(export, []byte(lines), 0o600); err != nil {
		t.Fatal(err)
	}
	scrape, _ := startRun(t, func(string) string { return "" }, "--detail-namespaces", "shop", "--reader", "gke", "--reader-file", export, "--poll-interval", "20ms")
	var m string
	eventually(t, "the two events", func() bool {
		m = scrape()
		return strings.Contains(m, "clearance_observe_events_received_total 2\n") && !strings.Contains(m, `undetailed_writes_total{object_namespace="shop"} 0`)
	})
	if !strings.Contains(m, `clearance_observe_undetailed_writes_total{object_namespace="shop"} 1`+"\n") {
		t.Errorf("want the patch only:\n%s", m)
	}
}

// ---- pollLoop --------------------------------------------------------------------------------------------------

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

type failingFetcher struct{ calls int }

func (f *failingFetcher) Fetch(context.Context, string) ([][]byte, string, error) {
	f.calls++
	return nil, "", errors.New("bucket unreachable")
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for i := 0; i < 500; i++ {
		if ok() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func TestPollLoopQueuesTheExportOnceAndStopsOnCancel(t *testing.T) {
	dir := t.TempDir()
	q, err := queue.Open(dir, queue.Options{MaxBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	defer q.Close()
	logs := &syncBuf{}
	log := slog.New(slog.NewJSONHandler(logs, nil))
	cur := readers.FileCursor{Path: filepath.Join(dir, "reader.cursor")}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		pollLoop(ctx, log, readers.EKS, readers.FileFetcher{Path: eksFixture}, q, cur, 5*time.Millisecond)
		close(done)
	}()
	eventually(t, "the export to be queued", func() bool { return q.Stats().Pending > 0 })
	// several more ticks pass; the cursor has moved, so nothing is queued twice
	time.Sleep(60 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("pollLoop ignored the cancelled context")
	}
	want, _ := os.ReadFile(eksFixture)
	if c, _ := cur.Load(); c == "" || c != strconv.Itoa(strings.Count(string(want), "\n")) {
		t.Errorf("cursor %q, want the line count of the export", c)
	}
	ents, err := q.Next(1000)
	if err != nil {
		t.Fatal(err)
	}
	if len(ents) != 3 {
		t.Errorf("%d events queued, want 3 (once each)", len(ents))
	}
	if !strings.Contains(logs.String(), `"read audit events"`) || !strings.Contains(logs.String(), `"events":3`) {
		t.Errorf("log: %s", logs.String())
	}
}

func TestPollLoopKeepsGoingAfterAFetchError(t *testing.T) {
	q, err := queue.Open(t.TempDir(), queue.Options{MaxBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	defer q.Close()
	logs := &syncBuf{}
	f := &failingFetcher{}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		pollLoop(ctx, slog.New(slog.NewJSONHandler(logs, nil)), readers.GKE, f, q, readers.FileCursor{Path: filepath.Join(t.TempDir(), "c")}, 5*time.Millisecond)
		close(done)
	}()
	eventually(t, "a retry after the error", func() bool {
		return strings.Count(logs.String(), "reading the export") >= 2
	})
	cancel()
	<-done
	if !strings.Contains(logs.String(), "bucket unreachable") || !strings.Contains(logs.String(), `"source":"k8s-audit-gke"`) {
		t.Errorf("log: %s", logs.String())
	}
	if q.Stats().Pending != 0 {
		t.Error("a failed fetch queued something")
	}
}

func TestPollLoopReturnsAtOnceWhenAlreadyCancelled(t *testing.T) {
	q, err := queue.Open(t.TempDir(), queue.Options{MaxBytes: 1 << 20})
	if err != nil {
		t.Fatal(err)
	}
	defer q.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	done := make(chan struct{})
	go func() {
		pollLoop(ctx, slog.New(slog.NewJSONHandler(io.Discard, nil)), readers.AKS, &failingFetcher{}, q, readers.FileCursor{Path: filepath.Join(t.TempDir(), "c")}, time.Hour)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("pollLoop waited for its interval with a cancelled context")
	}
}
