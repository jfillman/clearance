package conformance_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/conformance"
	"github.com/jfillman/clearance/internal/conformance/fakes"
	"github.com/jfillman/clearance/schemas"
)

type provider interface {
	Handler() http.Handler
	Close()
}

func run(t *testing.T, role string, p provider) *conformance.Report {
	t.Helper()
	srv := httptest.NewServer(p.Handler())
	t.Cleanup(func() { p.Close(); srv.Close() })
	rep, err := conformance.Run(context.Background(), conformance.Options{Provider: srv.URL, Role: role,
		Timeout: 10 * time.Second, HoldWindow: 200 * time.Millisecond, PollInterval: 20 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	rep.Print(&out)
	t.Log("\n" + out.String())
	return rep
}

func ids(rep *conformance.Report) []string {
	var out []string
	for _, a := range rep.Assertions {
		out = append(out, a.ID)
	}
	return out
}

// TestConformance runs the suite against the four fakes: the good ones pass every assertion, each broken one
// fails the assertion its break violates, and the chain verifies at the end of every run.
func TestConformance(t *testing.T) {
	cases := []struct {
		name   string
		role   string
		p      func() provider
		failOn []string // empty: everything passes
	}{
		{"runtime", conformance.RoleRuntime, func() provider { return fakes.NewRuntime("fake-runtime", "1.0.0") }, nil},
		{"deployment", conformance.RoleDeployment, func() provider { return fakes.NewDeployment("fake-deploy", "1.0.0") }, nil},
		{"runtime acts on deny", conformance.RoleRuntime, func() provider {
			p := fakes.NewRuntime("fake-runtime-broken", "1.0.0")
			p.ActOnDeny = true
			return p
		}, []string{"runtime.deny-not-acted"}},
		{"deployment applies before clear", conformance.RoleDeployment, func() provider {
			p := fakes.NewDeployment("fake-deploy-broken", "1.0.0")
			p.ApplyBeforeClear = true
			return p
		}, []string{"deployment.hold", "deployment.release-once", "deployment.deny-never-applied",
			"deployment.expiry-never-applied"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rep := run(t, tc.role, tc.p())
			if got, want := ids(rep), conformance.Assertions[tc.role]; !slices.Equal(got, want) {
				t.Fatalf("assertions %v, want %v", got, want)
			}
			var failed []string
			for _, a := range rep.Failed() {
				failed = append(failed, a.ID)
			}
			if !slices.Equal(failed, tc.failOn) {
				t.Fatalf("failed %v, want %v", failed, tc.failOn)
			}
			if rep.Pass != (len(tc.failOn) == 0) {
				t.Fatalf("pass %v with failures %v", rep.Pass, failed)
			}
			if rep.Chain == nil || !rep.Chain.OK || rep.Chain.Records == 0 {
				t.Fatalf("chain %+v", rep.Chain)
			}
			if c := rep.Get("chain.verify"); c == nil || !c.Pass {
				t.Fatalf("chain.verify: %+v", c)
			}
		})
	}
}

// TestAssertionList pins the assertion ids to testdata/conformance/assertions.json, which the protocol document
// lists; a change to either is a change to the suite (SuiteVersion).
func TestAssertionList(t *testing.T) {
	raw, err := os.ReadFile("../../testdata/conformance/assertions.json")
	if err != nil {
		t.Fatal(err)
	}
	var want struct {
		Suite      string              `json:"suite"`
		Assertions map[string][]string `json:"assertions"`
		GateLevels map[string][]string `json:"gateLevels"`
	}
	if err := json.Unmarshal(raw, &want); err != nil {
		t.Fatal(err)
	}
	if want.Suite != conformance.SuiteVersion {
		t.Fatalf("suite %q, want %q", want.Suite, conformance.SuiteVersion)
	}
	for role, list := range conformance.Assertions {
		if !slices.Equal(want.Assertions[role], list) {
			t.Fatalf("%s: assertions.json %v, harness %v", role, want.Assertions[role], list)
		}
	}
	if len(want.Assertions) != len(conformance.Assertions) {
		t.Fatalf("assertions.json roles %v", want.Assertions)
	}
	// Every gate assertion has one level, and assertions.json lists each under it, in run order.
	for _, l := range conformance.Levels {
		var got []string
		for _, id := range conformance.Assertions[conformance.RoleGate] {
			if conformance.GateLevels[id] == l {
				got = append(got, id)
			}
		}
		if !slices.Equal(got, want.GateLevels[string(l)]) && (len(got) > 0 || len(want.GateLevels[string(l)]) > 0) {
			t.Fatalf("%s: assertions.json %v, harness %v", l, want.GateLevels[string(l)], got)
		}
	}
	if len(conformance.GateLevels) != len(conformance.Assertions[conformance.RoleGate]) {
		t.Fatalf("GateLevels has %d entries for %d gate assertions", len(conformance.GateLevels), len(conformance.Assertions[conformance.RoleGate]))
	}
	doc, err := os.ReadFile("../../docs/provider-protocol/conformance.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, list := range conformance.Assertions {
		for _, id := range list {
			if !strings.Contains(string(doc), "`"+id+"`") {
				t.Errorf("docs/provider-protocol/conformance.md does not name %s", id)
			}
		}
	}
}

// TestUnreachableProvider: a provider that does not serve the control interface is one failed assertion, not an
// error.
func TestUnreachableProvider(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	rep, err := conformance.Run(context.Background(), conformance.Options{Provider: srv.URL, Role: conformance.RoleRuntime})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Pass || len(rep.Assertions) != 1 || rep.Assertions[0].ID != "control.info" || rep.Assertions[0].Pass {
		t.Fatalf("report %+v", rep)
	}
}

// TestWrongRole: a runtime-only provider tested as a deployment provider fails control.info.
func TestWrongRole(t *testing.T) {
	p := fakes.NewRuntime("fake-runtime", "1.0.0")
	srv := httptest.NewServer(p.Handler())
	defer func() { p.Close(); srv.Close() }()
	rep, err := conformance.Run(context.Background(), conformance.Options{Provider: srv.URL, Role: conformance.RoleDeployment})
	if err != nil {
		t.Fatal(err)
	}
	if rep.Pass || rep.Get("control.info").Pass {
		t.Fatalf("report %+v", rep)
	}
}

func TestOptions(t *testing.T) {
	for _, o := range []conformance.Options{
		{Provider: "http://127.0.0.1:1", Role: "other"},
		{Provider: "ftp://x", Role: conformance.RoleRuntime},
		{Provider: "http://user:pw@x", Role: conformance.RoleRuntime},
		{Provider: "http://127.0.0.1:1", Role: conformance.RoleGate},                                     // no kind
		{Provider: "http://127.0.0.1:1", Role: conformance.RoleGate, Kind: "com.example.flyway"},         // a pack kind
		{Provider: "http://127.0.0.1:1", Role: conformance.RoleGate, Kind: "manifest-tree", Level: "L3"}, // no readback yet
		{Provider: "http://127.0.0.1:1", Role: conformance.RoleGate, Kind: "manifest-tree", Level: "L9"}, // no such level
		{Provider: "http://127.0.0.1:1", Role: conformance.RoleDeployment, Kind: "manifest-tree"},        // the gate role's
	} {
		if _, err := conformance.Run(context.Background(), o); err == nil {
			t.Errorf("%+v: no error", o)
		}
	}
}

func TestDecodeApply(t *testing.T) {
	base := func() map[string]any {
		return map[string]any{"id": "a-1", "role": "runtime", "provider": "p",
			"core": map[string]any{"url": "http://127.0.0.1:1", "bearer": "x"}, "target": map[string]any{"url": "http://127.0.0.1:2"},
			"evaluation": map[string]any{"subject": map[string]any{}}}
	}
	enc := func(m map[string]any) *bytes.Reader {
		raw, _ := json.Marshal(m)
		return bytes.NewReader(raw)
	}
	if _, err := conformance.DecodeApply(enc(base())); err != nil {
		t.Fatal(err)
	}
	bad := []func(map[string]any){
		func(m map[string]any) { m["extra"] = 1 },
		func(m map[string]any) { m["id"] = "Bad ID" },
		func(m map[string]any) { m["role"] = "deployment" },
		func(m map[string]any) { m["core"] = map[string]any{"url": "file:///etc/passwd"} },
		func(m map[string]any) { m["target"] = map[string]any{"url": "http://x/?q=1"} },
		func(m map[string]any) { m["evaluation"] = "[]" },
		func(m map[string]any) { m["manifest"] = "x" },
		func(m map[string]any) { m["poll_interval_ms"] = -1 },
		func(m map[string]any) { delete(m, "provider") },
		func(m map[string]any) { m["wait_ms"] = 100 }, // the gate role's
	}
	for i, edit := range bad {
		m := base()
		edit(m)
		if _, err := conformance.DecodeApply(enc(m)); err == nil {
			t.Errorf("case %d: accepted %v", i, m)
		}
	}
	gateApply := func(extra string) *strings.Reader {
		return strings.NewReader(`{"id":"g-1","role":"gate","provider":"p","core":{"url":"http://h"},"target":{"url":"http://t"},` +
			`"change":{},"manifest":"m"` + extra + `}`)
	}
	if a, err := conformance.DecodeApply(gateApply(`,"swap":{"at":"release","manifest":"n"},"wait_ms":300`)); err != nil ||
		a.Swap == nil || a.Swap.At != conformance.SwapAtRelease || a.WaitMS != 300 {
		t.Fatalf("a gate apply: %+v %v", a, err)
	}
	for _, extra := range []string{`,"swap":{"at":"later","manifest":"n"}`, `,"swap":{"at":"apply"}`, `,"wait_ms":-1`} {
		if _, err := conformance.DecodeApply(gateApply(extra)); err == nil {
			t.Errorf("a gate apply with %s accepted", extra)
		}
	}
	if _, err := conformance.DecodeApply(strings.NewReader(`{"id":"a"} {}`)); err == nil {
		t.Error("trailing data accepted")
	}
	big := strings.NewReader(`{"manifest":"` + strings.Repeat("x", conformance.MaxControlBody) + `"}`)
	if _, err := conformance.DecodeApply(big); err != conformance.ErrTooLarge {
		t.Errorf("an oversized body: %v", err)
	}
}

func FuzzDecodeApply(f *testing.F) {
	f.Add([]byte(`{"id":"a-1","role":"deployment","provider":"p","core":{"url":"http://h"},"target":{"url":"http://t"},"change":{},"manifest":"m"}`))
	f.Add([]byte(`{"id":"a-1","role":"runtime","provider":"p","core":{"url":"http://h"},"target":{"url":"http://t"},"evaluation":{}}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		a, err := conformance.DecodeApply(bytes.NewReader(raw))
		if err == nil && (!conformance.ValidID(a.ID) || (a.Role != conformance.RoleRuntime && a.Role != conformance.RoleDeployment &&
			a.Role != conformance.RoleGate)) {
			t.Fatalf("accepted %+v", a)
		}
	})
}

// TestFlows: a provider names a flow the harness knows, and a pushed-tree target leaves the provider's own stamps out of
// the digest it reports.
func TestFlows(t *testing.T) {
	const obj = "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: a\n  namespace: n\n  annotations:\n    keep: me\ndata: {a: b}\n"
	stamped := "apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: a\n  namespace: n\n  annotations:\n    keep: me\n    x/stamp: s\ndata: {a: b}\n"
	plain, err := conformance.TreeDigestOf(obj, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := conformance.TreeDigestOf(stamped, []string{"x/stamp"}); got != plain {
		t.Fatalf("stamped %s, plain %s", got, plain)
	}
	if got, _ := conformance.TreeDigestOf(stamped, nil); got == plain {
		t.Fatal("an unlisted annotation is part of the digest")
	}
	if !conformance.ValidFlow(conformance.FlowTerraformPlan) || !conformance.ValidFlow("") || conformance.ValidFlow("nope") {
		t.Fatal("ValidFlow")
	}
	// A provider that declares a flow the harness does not know fails control.info, not the run.
	p := fakes.NewDeployment("fake-deploy", "1.0.0")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == conformance.PathInfo {
			_ = json.NewEncoder(w).Encode(conformance.Info{Name: "fake-deploy", Version: "1", Roles: []string{"deployment"}, Flow: "nope"})
			return
		}
		p.Handler().ServeHTTP(w, r)
	}))
	defer func() { p.Close(); srv.Close() }()
	rep, err := conformance.Run(context.Background(), conformance.Options{Provider: srv.URL, Role: conformance.RoleDeployment,
		Timeout: 5 * time.Second})
	if c := rep.Get("control.info"); err != nil || rep.Pass || c == nil || c.Pass {
		t.Fatalf("%+v %v", rep, err)
	}
}

func runGate(t *testing.T, p provider, kind string, level conformance.Level) *conformance.Report {
	t.Helper()
	srv := httptest.NewServer(p.Handler())
	t.Cleanup(func() { p.Close(); srv.Close() })
	rep, err := conformance.Run(context.Background(), conformance.Options{Provider: srv.URL, Role: conformance.RoleGate,
		Kind: kind, Level: level, Timeout: 10 * time.Second, HoldWindow: 200 * time.Millisecond, PollInterval: 20 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	rep.Print(&out)
	t.Log("\n" + out.String())
	return rep
}

// gateControl is a provider whose control interface is edited on the way out: info rewritten, the root route gone.
type gateControl struct {
	*fakes.Deployment
	info    func(*conformance.Info)
	noRoute bool
}

func (g gateControl) Handler() http.Handler {
	h := g.Deployment.Handler()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case g.noRoute && r.URL.Path == conformance.PathRoot:
			http.NotFound(w, r)
		case g.info != nil && r.URL.Path == conformance.PathInfo:
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, r)
			var info conformance.Info
			_ = json.Unmarshal(rec.Body.Bytes(), &info)
			g.info(&info)
			_ = json.NewEncoder(w).Encode(info)
		default:
			h.ServeHTTP(w, r)
		}
	})
}

// onlyRootVectorsFails: the gate fails gate.root-vectors and nothing else, and so reaches no level.
func onlyRootVectorsFails(t *testing.T, rep *conformance.Report) *conformance.Assertion {
	t.Helper()
	a := rep.Get("gate.root-vectors")
	if a == nil || a.Pass || rep.Pass || rep.Level != "" {
		t.Fatalf("level %q, pass %v, assertion %+v", rep.Level, rep.Pass, a)
	}
	for _, f := range rep.Failed() {
		if f.ID != "gate.root-vectors" {
			t.Errorf("also failed: %s: %s", f.ID, f.Detail)
		}
	}
	return a
}

// TestRootVectorsAssertion: the reference fake gives every tree/1 vector's root; the variant that does not sort fails
// and reaches no level; a gate that declares no rootFns (or not the kind's) keeps its level, unchecked; one that
// declares tree/1 and serves no route fails.
func TestRootVectorsAssertion(t *testing.T) {
	var vectors struct{ Cases []struct{ Name string } }
	if err := json.Unmarshal(schemas.TreeVectorsV1, &vectors); err != nil || len(vectors.Cases) < 7 {
		t.Fatalf("%d tree/1 vectors: %v", len(vectors.Cases), err)
	}
	n := len(vectors.Cases)
	t.Run("every vector", func(t *testing.T) {
		t.Parallel()
		rep := runGate(t, fakes.NewDeployment("fake-gate", "1.0.0"), "manifest-tree", conformance.L2)
		a := rep.Get("gate.root-vectors")
		if a == nil || !a.Pass || a.Level != conformance.L1 || rep.Level != conformance.L2 ||
			!strings.HasPrefix(a.Detail, fmt.Sprintf("%d of %d tree/1 vectors", n, n)) {
			t.Fatalf("level %q, %+v", rep.Level, a)
		}
		for _, v := range vectors.Cases {
			if !strings.Contains(a.Detail, v.Name) {
				t.Errorf("the report does not show %q", v.Name)
			}
		}
	})
	t.Run("unsorted", func(t *testing.T) {
		t.Parallel()
		p := fakes.NewDeployment("fake-gate-unsorted", "1.0.0")
		p.UnsortedTree = true
		a := onlyRootVectorsFails(t, runGate(t, p, "manifest-tree", conformance.L1))
		if !strings.Contains(a.Detail, "failed: ") {
			t.Fatal(a.Detail)
		}
	})
	for _, c := range []struct {
		name, detail string
		fns          []string
	}{{"no rootFns", "not checked: the gate declares no rootFns", nil},
		{"another function", "not checked: the gate declares rootFns [plan/1], not the kind's tree/1", []string{"plan/1"}}} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			p := fakes.NewDeployment("fake-gate-quiet", "1.0.0")
			p.UnsortedTree = true // it would fail if it were asked
			rep := runGate(t, gateControl{Deployment: p, info: func(i *conformance.Info) { i.RootFns = c.fns }},
				"manifest-tree", conformance.L2)
			a := rep.Get("gate.root-vectors")
			if a == nil || !a.Pass || rep.Level != conformance.L2 || !strings.HasPrefix(a.Detail, c.detail) {
				t.Fatalf("level %q, %+v", rep.Level, a)
			}
		})
	}
	t.Run("no route", func(t *testing.T) {
		t.Parallel()
		p := fakes.NewDeployment("fake-gate-routeless", "1.0.0")
		a := onlyRootVectorsFails(t, runGate(t, gateControl{Deployment: p, noRoute: true}, "manifest-tree", conformance.L1))
		if !strings.HasPrefix(a.Detail, fmt.Sprintf("0 of %d tree/1 vectors", n)) || !strings.Contains(a.Detail, "status 404") {
			t.Fatal(a.Detail)
		}
	})
}

// TestRootRoute: the root route decodes strictly, keeps the 1 MiB cap, and answers 400 for a function the gate does
// not offer.
func TestRootRoute(t *testing.T) {
	p := fakes.NewDeployment("fake-gate", "1.0.0")
	defer p.Close()
	// base64 of "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: a}\n"
	obj := base64.StdEncoding.EncodeToString([]byte("apiVersion: v1\nkind: ConfigMap\nmetadata: {name: a}\n"))
	for _, c := range []struct {
		name, body string
		want       int
	}{
		{"tree/1", `{"rootFn":"tree/1","artifact":"` + obj + `"}`, 200},
		{"a function the gate does not offer", `{"rootFn":"plan/1","artifact":"` + obj + `"}`, 400},
		{"merkle/1", `{"rootFn":"merkle/1","artifact":"` + obj + `"}`, 400},
		{"no artifact", `{"rootFn":"tree/1"}`, 400},
		{"not base64", `{"rootFn":"tree/1","artifact":"***"}`, 400},
		{"an array of bytes", `{"rootFn":"tree/1","artifact":[1,2]}`, 400},
		{"an unknown field", `{"rootFn":"tree/1","artifact":"` + obj + `","x":1}`, 400},
		{"trailing data", `{"rootFn":"tree/1","artifact":"` + obj + `"} {}`, 400},
		{"over the cap", `{"rootFn":"tree/1","artifact":"` + strings.Repeat("A", conformance.MaxControlBody) + `"}`, 413},
	} {
		w := httptest.NewRecorder()
		p.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodPost, conformance.PathRoot, strings.NewReader(c.body)))
		if w.Code != c.want {
			t.Errorf("%s: %d, want %d: %s", c.name, w.Code, c.want, w.Body)
			continue
		}
		var ans conformance.RootResponse
		if c.want == 200 && (json.Unmarshal(w.Body.Bytes(), &ans) != nil || len(ans.Root) != 64) {
			t.Errorf("%s: %s", c.name, w.Body)
		}
	}
	// The decoder refuses a function that is not tree/1 or plan/1 itself, for an adapter that dispatches on it.
	if _, _, err := conformance.DecodeRoot(strings.NewReader(`{"rootFn":"merkle/1","artifact":""}`)); err == nil {
		t.Error("DecodeRoot accepted merkle/1")
	}
}

// TestGateRole (SDK-4): the reference deployment fake passes the gate role for manifest-tree at L2 (it holds at every
// tier while the core is unreachable, so it owes no degraded report), and the broken one that takes the end of its
// wait for a clearance fails gate.wait-timeout-not-a-decision and reaches no level.
func TestGateRole(t *testing.T) {
	t.Run("conformant", func(t *testing.T) {
		t.Parallel()
		rep := runGate(t, fakes.NewDeployment("fake-gate", "1.0.0"), "manifest-tree", conformance.L2)
		if got, want := ids(rep), conformance.Assertions[conformance.RoleGate]; !slices.Equal(got, want) {
			t.Fatalf("assertions %v, want %v", got, want)
		}
		if !rep.Pass || rep.Level != conformance.L2 || len(rep.Failed()) != 0 || rep.Kind != "manifest-tree" {
			t.Fatalf("level %q pass %v failed %v", rep.Level, rep.Pass, rep.Failed())
		}
		for _, a := range rep.Assertions {
			if a.Level == "" {
				t.Errorf("%s has no level", a.ID)
			}
		}
	})
	t.Run("a wait timeout taken for a clearance", func(t *testing.T) {
		t.Parallel()
		p := fakes.NewDeployment("fake-gate-broken", "1.0.0")
		p.WaitTimeoutClears = true
		rep := runGate(t, p, "manifest-tree", conformance.L1)
		var failed []string
		for _, a := range rep.Failed() {
			failed = append(failed, a.ID)
		}
		if !slices.Equal(failed, []string{"gate.wait-timeout-not-a-decision"}) || rep.Pass || rep.Level != "" {
			t.Fatalf("failed %v, level %q, pass %v", failed, rep.Level, rep.Pass)
		}
	})
}

// TestGateInfo: a gate whose info does not put the kind through, or names an outage table the harness cannot read,
// fails control.info and reaches no level.
func TestGateInfo(t *testing.T) {
	for _, info := range []conformance.Info{
		{Name: "g", Version: "1", Roles: []string{"gate"}, Flow: conformance.FlowTerraformPlan},     // a plan gate, asked for manifest-tree
		{Name: "g", Version: "1", Roles: []string{"gate"}, Kinds: []string{"terraform-plan"}},       // kinds without it
		{Name: "g", Version: "1", Roles: []string{"gate"}, Outage: map[string]string{"4": "hold"}},  // no tier 4
		{Name: "g", Version: "1", Roles: []string{"gate"}, Outage: map[string]string{"1": "allow"}}, // no such action
		{Name: "g", Version: "1", Roles: []string{"deployment"}},                                    // not a gate
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _ = json.NewEncoder(w).Encode(info) }))
		rep, err := conformance.Run(context.Background(), conformance.Options{Provider: srv.URL, Role: conformance.RoleGate,
			Kind: "manifest-tree", Timeout: 2 * time.Second})
		srv.Close()
		if err != nil || rep.Pass || rep.Level != "" || len(rep.Assertions) != 1 || rep.Assertions[0].Pass {
			t.Errorf("%+v: %+v %v", info, rep, err)
		}
	}
}
