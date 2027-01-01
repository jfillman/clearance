package gate_test

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/authn"
	"github.com/jfillman/clearance/internal/canon"
	"github.com/jfillman/clearance/internal/gate"
)

// repoServer is the principal the Argo CD plugin registers every gated app as: no app-<app>-cicd name, so bound to none.
var repoServer = authn.Principal{ID: "argocd-apps/argocd-apps-repo-server", Kind: authn.KindServiceAccount}

// removed is a definition release that removes the agent x, of the same app, commit and target as change(nil): tier 1,
// which policy clears without any check.
func removed(over map[string]any) map[string]any {
	b := map[string]any{"objects": []any{}, "paths": []any{}, "checks": map[string]any{},
		"definition": map[string]any{"name": "x", "old": map[string]any{}, "new": nil}}
	for k, v := range over {
		b[k] = v
	}
	return change(b)
}

// refusedWhole registers body and wants it refused with rule and status, the stored change id as it was and no record.
func (f *fixture) refusedWhole(t *testing.T, p authn.Principal, body any, rule string, status int, id string) {
	t.Helper()
	before, n := f.get(t, id), len(f.changeRecords(t))
	_, err := f.svc.Register(f.ctx, p, body)
	if r, s := ruleOf(err); r != rule || s != status {
		t.Fatalf("%s %d (%v), want %s %d", r, s, err, rule, status)
	}
	if after := f.get(t, id); !reflect.DeepEqual(after, before) {
		t.Fatalf("a refused registration moved the stored change:\n%+v\n%+v", before, after)
	}
	if got := len(f.changeRecords(t)); got != n {
		t.Fatalf("a refused registration wrote %d records", got-n)
	}
}

// A definition release and a manifest tree of one commit and target have one id. Each is answered only by a stored
// change of its own kind, whichever came first, whoever registers and whatever the tree digest is.
func TestARegistrationOfAnotherKindDoesNotAnswerAStoredChange(t *testing.T) {
	zeros := strings.Repeat("0", 64)
	for _, who := range []authn.Principal{principals["ci"], repoServer} {
		for _, pr := range []string{"7", "0"} {
			t.Run(who.ID+" pr "+pr, func(t *testing.T) {
				f, _ := withTokens(t)
				f.svc.Config.Verifiers = append(f.svc.Config.Verifiers, repoServer.ID)
				n := json.Number(pr)
				held := f.registerBy(t, principals["ci"], change(map[string]any{"objects": secret, "pr": n}))
				if held.State != gate.StateHolding || held.Tier != 3 {
					t.Fatal(held.State, held.Tier)
				}
				for _, over := range []map[string]any{{"pr": n}, {"pr": n, "treeDigest": zeros}, {"pr": n, "objects": secret}} {
					f.refusedWhole(t, who, removed(over), "DG-CHANGE-MISMATCH", 409, held.ID)
				}
				if f.tokenLive(t, held.ID) {
					t.Fatal("a held change has a token")
				}

				f, _ = withTokens(t)
				f.svc.Config.Verifiers = append(f.svc.Config.Verifiers, repoServer.ID)
				def := f.registerBy(t, principals["ci"], removed(map[string]any{"pr": n}))
				if def.State != gate.StateCleared || def.Subject.Kind != gate.KindDefinition {
					t.Fatal(def.State, def.Subject)
				}
				f.refusedWhole(t, who, change(map[string]any{"objects": secret, "pr": n}), "DG-CHANGE-MISMATCH", 409, def.ID)
				// The same release again is answered with its change.
				if again := f.registerBy(t, who, removed(map[string]any{"pr": n})); again.ID != def.ID || again.State != gate.StateCleared {
					t.Fatal(again.ID, again.State)
				}
			})
		}
	}
}

// The rule is for every kind, and a change stored without a subject is a manifest tree's.
func TestTheStoredKindIsComparedForEveryKind(t *testing.T) {
	requests := map[string]map[string]any{
		gate.KindManifestTree:  change(map[string]any{"objects": replicas}),
		gate.KindDefinition:    removed(nil),
		gate.KindTerraformPlan: tfChange(plan(nil, res("aws_instance.a", "aws_instance", update, "/ami")), nil),
	}
	stored := map[string]*gate.Subject{
		"no subject":           nil,
		gate.KindManifestTree:  {Kind: gate.KindManifestTree},
		gate.KindDefinition:    {Kind: gate.KindDefinition, Name: "x"},
		gate.KindTerraformPlan: {Kind: gate.KindTerraformPlan},
		"com.example.dns-zone": {Kind: "com.example.dns-zone"},
	}
	for kind, body := range requests {
		for name, subject := range stored {
			if kind == name {
				continue
			}
			t.Run(kind+" over "+name, func(t *testing.T) {
				f := newGate(t)
				was := f.register(t, "ci", body)
				c := f.get(t, was.ID)
				c.Subject, c.State = subject, gate.StateHolding
				f.seed(t, c)
				if kind == gate.KindManifestTree && name == "no subject" {
					if got := f.register(t, "ci", body); got.ID != was.ID || got.State != gate.StateHolding {
						t.Fatal(got.ID, got.State)
					}
					return
				}
				f.refusedWhole(t, principals["ci"], body, "DG-CHANGE-MISMATCH", 409, was.ID)
			})
		}
	}
}

// A verifier bound to an app registers definition releases for that app only, as manifest trees; a registrar that is
// not named app-<app>-cicd, and every one with the binding off, registers them for any app.
func TestADefinitionReleaseIsBoundToTheVerifiersApp(t *testing.T) {
	for _, c := range []struct {
		name string
		who  authn.Principal
		off  bool
		want string
	}{
		{"its own app", principals["ci"], false, ""},
		{"another app", principals["billing"], false, "DG-VERIFIER-APP"},
		{"another app, a foreign cluster's workload", authn.Principal{ID: "c1/app-billing-cicd/pipeline-runner", Kind: authn.KindForeignWorkload}, false, "DG-VERIFIER-APP"},
		{"another app, the binding off", principals["billing"], true, ""},
		{"the Argo CD plugin", repoServer, false, ""},
		{"the Argo CD plugin of another cluster", authn.Principal{ID: "hangar-prod/" + repoServer.ID, Kind: authn.KindForeignWorkload}, false, ""},
	} {
		for _, mode := range []string{gate.EnforcementEnforce, gate.EnforcementRecordOnly} {
			t.Run(c.name+", "+mode, func(t *testing.T) {
				f := newGate(t)
				f.svc.Config.Verifiers = []string{"*"}
				f.svc.Config.VerifierAppBindingOff = c.off
				out, err := f.svc.Register(f.ctx, c.who, release(nil, defDoc(t), map[string]any{"enforcement": mode}))
				if rule(err) != c.want || (c.want == "" && err != nil) {
					t.Fatalf("%v, want %q", err, c.want)
				}
				if c.want != "" {
					nothingWritten(t, f)
				} else if out.App != "gate-api" {
					t.Fatal(out.App)
				}
			})
		}
	}
}

// A new head replaces the older changes of its pull request. Registered by a verifier bound to an app, it replaces that
// app's only; any other registrar's replaces them whatever their app, as the Argo CD plugin registers for every app.
func TestABoundVerifierSupersedesItsOwnAppOnly(t *testing.T) {
	for _, c := range []struct {
		name string
		who  authn.Principal
		off  bool
		body func(head string) map[string]any
		want string
	}{
		{"another app's pipeline", principals["billing"], false, func(h string) map[string]any {
			return change(map[string]any{"app": "billing", "head": h, "objects": replicas})
		}, gate.StateCleared},
		{"another app's pipeline, the binding off", principals["billing"], true, func(h string) map[string]any {
			return change(map[string]any{"app": "billing", "head": h, "objects": replicas})
		}, gate.StateSuperseded},
		// A plan may name any app: the verifier's own app is compared, not the one the plan names.
		{"another app's pipeline, a plan that names this app", principals["billing"], false, func(h string) map[string]any {
			return tfChange(plan(nil, res("aws_instance.a", "aws_instance", update, "/ami")),
				map[string]any{"app": "gate-api", "env": "prod", "cluster": "hangar-prod", "repo": "jfillman/gitops-gate-api", "pr": 7, "head": h})
		}, gate.StateCleared},
		{"its own pipeline", principals["ci"], false, func(h string) map[string]any {
			return change(map[string]any{"head": h, "objects": replicas})
		}, gate.StateSuperseded},
		{"the Argo CD plugin, for another app", repoServer, false, func(h string) map[string]any {
			return change(map[string]any{"app": "billing", "head": h, "objects": replicas})
		}, gate.StateSuperseded},
	} {
		t.Run(c.name, func(t *testing.T) {
			f, _ := withTokens(t)
			f.svc.Config.Verifiers = append(f.svc.Config.Verifiers, repoServer.ID)
			f.svc.Config.VerifierAppBindingOff = c.off
			old := f.register(t, "ci", change(map[string]any{"objects": imageBump}))
			if old.State != gate.StateCleared {
				t.Fatal(old.State)
			}
			if out := f.registerBy(t, c.who, c.body(strings.Repeat("c", 39)+"2")); out.ID == old.ID {
				t.Fatal("the same change")
			}
			if got := f.get(t, old.ID).State; got != c.want || f.tokenLive(t, old.ID) != (c.want == gate.StateCleared) {
				t.Fatalf("the older change is %s (token live: %v), want %s", got, f.tokenLive(t, old.ID), c.want)
			}
		})
	}
}

// A plan may name another app than its verifier's. A new head replaces the older plan of the pull request when it is of the
// verifier's own app or a verifier of that app registered it: any service account of the app's namespace, in this cluster or
// another.
func TestABoundVerifierSupersedesWhatItsAppRegistered(t *testing.T) {
	sa := func(id string) authn.Principal { return authn.Principal{ID: id, Kind: authn.KindServiceAccount} }
	here, there := sa("app-billing-cicd/pipeline-runner"), authn.Principal{ID: "c1/app-billing-cicd/pipeline-runner", Kind: authn.KindForeignWorkload}
	for _, c := range []struct {
		name         string
		first, again authn.Principal
		off          bool
		want         string
	}{
		{"the same verifier", here, here, false, gate.StateSuperseded},
		{"the same verifier of another cluster", there, there, false, gate.StateSuperseded},
		{"the plan's own app", here, sa("app-network-cicd/pipeline-runner"), false, gate.StateSuperseded},
		{"a third app", here, principals["ci"], false, gate.StateHolding},
		{"another account of the same namespace", here, sa("app-billing-cicd/other"), false, gate.StateSuperseded},
		{"the namesake in another cluster", here, there, false, gate.StateSuperseded},
		{"the namesake in this cluster", there, here, false, gate.StateSuperseded},
		{"over a registrar bound to no app", repoServer, here, false, gate.StateHolding},
		{"a third app, the binding off", here, principals["ci"], true, gate.StateSuperseded},
		{"the Argo CD plugin", here, repoServer, false, gate.StateSuperseded},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newGate(t)
			f.svc.Config.Verifiers = []string{"*"}
			f.svc.Config.VerifierAppBindingOff = c.off
			p := func(digest string) map[string]any {
				return plan(map[string]any{"planDigest": canon.SHA256Hex([]byte(digest))}, res("aws_vpc.b", "aws_vpc", destroy))
			}
			old := f.registerBy(t, c.first, tfChange(p("one"), nil))
			if old.State != gate.StateHolding || old.App != "network" {
				t.Fatal(old.State, old.App)
			}
			if out := f.registerBy(t, c.again, tfChange(p("two"), map[string]any{"head": strings.Repeat("b", 40)})); out.ID == old.ID {
				t.Fatal("the same change")
			}
			if got := f.get(t, old.ID).State; got != c.want {
				t.Fatalf("the older plan is %s, want %s", got, c.want)
			}
		})
	}
}

// The plugin registers a pushed commit of each app, over and over, at pull request 0: each app's newest commit replaces
// that app's older one, and the same commit again is answered with its change and writes nothing.
func TestThePluginRegistersAndSupersedesForEveryApp(t *testing.T) {
	f := newGate(t)
	f.svc.Config.Verifiers = []string{repoServer.ID}
	unknown := map[string]any{"ci": "unknown", "provenance": "unknown", "render": "ok", "admission": "unknown"}
	sync := func(app, commit, content string) *gate.Change {
		t.Helper()
		return f.registerBy(t, repoServer, change(map[string]any{"app": app, "pr": json.Number("0"), "head": strings.Repeat(commit, 40), "base": nil,
			"proposer": "system:argocd-cmp", "proposerKind": "system", "linesChanged": json.Number("0"), "checks": unknown, "objects": replicas,
			"treeDigest": canon.SHA256Hex([]byte(app + content))}))
	}
	first := map[string]string{}
	for _, app := range []string{"backstage", "flight-api", "gate-api"} {
		c := sync(app, "1", "one")
		if c.State != gate.StateHolding {
			t.Fatal(app, c.State)
		}
		first[app] = c.ID
	}
	n := len(f.changeRecords(t))
	for app, id := range first {
		if c := sync(app, "1", "one"); c.ID != id || c.State != gate.StateHolding {
			t.Fatal(app, c.ID, c.State)
		}
		// The same commit rendered to another tree (a chart on a branch) is the same change, which takes that tree.
		if c := sync(app, "1", "two"); c.ID != id || c.State != gate.StateHolding || c.TreeDigest != canon.SHA256Hex([]byte(app+"two")) {
			t.Fatal(app, c.ID, c.State, c.TreeDigest)
		}
	}
	if got := len(f.changeRecords(t)); got != n {
		t.Fatalf("registering a held change again wrote %d records", got-n)
	}
	sync("gate-api", "2", "three")
	for app, id := range first {
		want := gate.StateHolding
		if app == "gate-api" {
			want = gate.StateSuperseded
		}
		if got := f.get(t, id).State; got != want {
			t.Fatalf("%s is %s, want %s", app, got, want)
		}
	}
}

// A registration that changes the decision on a held change is recorded with the principal that sent it: its state, its
// tier or who must clear it. One that changes none of them writes no record.
func TestTheRecordNamesWhoChangedADecision(t *testing.T) {
	pending := map[string]any{"ci": "pending", "provenance": "not-agent", "render": "ok"}
	for _, c := range []struct {
		name   string
		over   map[string]any
		state  string
		result string
	}{
		{"cleared", map[string]any{"objects": imageBump}, gate.StateCleared, "registered again: tier 1: cleared by policy"},
		{"another tier", map[string]any{"objects": imageBump, "checks": pending, "paths": strs([]string{"clearance.yaml"})}, gate.StateHolding, "registered again: tier 3: holding for 1 from " + owner},
		{"another owner group", map[string]any{"objects": imageBump, "checks": pending, "owner": "group:default/team-two"}, gate.StateHolding, "registered again: tier 2: holding for 1 from group:default/team-two"},
		{"denied", map[string]any{"objects": imageBump, "proposerKind": "unknown"}, gate.StateDenied, "registered again: the PR looks like an agent's"},
		{"denied for its clearance.yaml", map[string]any{"objects": imageBump, "policy": map[string]any{"ttlDays": 99}}, gate.StateDenied, "registered again: tier 2: denied (DG-POLICY)"},
		{"the same", map[string]any{"objects": imageBump, "checks": pending}, gate.StateHolding, ""},
		{"another check that changes nothing", map[string]any{"objects": imageBump, "checks": map[string]any{"ci": "failed", "provenance": "not-agent", "render": "ok"}}, gate.StateHolding, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newGate(t)
			f.svc.Config.Verifiers = append(f.svc.Config.Verifiers, repoServer.ID)
			held := f.register(t, "ci", held(nil))
			if held.State != gate.StateHolding || held.Tier != 2 {
				t.Fatal(held.State, held.Tier)
			}
			out := f.registerBy(t, repoServer, change(c.over))
			if out.ID != held.ID || out.State != c.state || out.RegisteredBy != principals["ci"].ID {
				t.Fatal(out.ID, out.State, out.RegisteredBy)
			}
			recs := f.records(t, "deploy.request")
			if c.result == "" {
				if len(recs) != 1 {
					t.Fatalf("%d deploy.request records", len(recs))
				}
				return
			}
			if len(recs) != 2 || recs[0]["principal"] != principals["ci"].ID || recs[1]["principal"] != repoServer.ID {
				t.Fatal(recs)
			}
			ch := recs[1]["change"].(map[string]any)
			if res, _ := recs[1]["result"].(string); !strings.HasPrefix(res, c.result) || ch["id"] != held.ID || ch["state"] != c.state {
				t.Fatal(recs[1]["result"], ch)
			}
		})
	}
}
