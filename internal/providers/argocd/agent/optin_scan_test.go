package agent_test

import (
	"strings"
	"testing"

	agent "github.com/jfillman/clearance/internal/providers/argocd/agent"
)

// CF-44: with the opt-in on, a namespace an Application opts into is watched for out-of-band writes from the opt-in, not
// from its first clear. The label (and so admission) still waits for the merged grant.

func byHand(ns, name string) agent.ObjectDetail {
	return agent.ObjectDetail{Object: agent.Object{APIVersion: "v1", Kind: "ConfigMap", Namespace: ns, Name: name,
		UID: "uid-" + ns + "-" + name, Manager: "kubectl-client-side-apply"}}
}

// optedInStage is an opted-in Application web-stage in app-a, whose environment (stage, from the namespace and the
// Application) is not the agent's default (prod): the record shows which one it was attributed to.
func optedInStage(w *optWorld) {
	a := w.addApp("web-stage", "app-a", protect())
	a.Labels = map[string]string{agent.LabelAppName: "web", agent.LabelAppEnv: "stage"}
	w.kube.ns["app-a"] = map[string]string{agent.LabelEnvironment: "stage", agent.LabelApp: "not-this-one"}
}

func scan(t *testing.T, w *optWorld) {
	t.Helper()
	if err := w.a.ScanExceptions(bg); err != nil {
		t.Fatal(err)
	}
}

func TestAnOptedInNamespaceIsScannedBeforeItsFirstClear(t *testing.T) {
	w := newOptWorld(t)
	optedInStage(w)
	w.mustReconcile()
	if w.labelled("app-a") {
		t.Fatal("app-a is labelled with no clear")
	}
	w.kube.objs["app-a"] = []agent.ObjectDetail{byHand("app-a", "by-hand")}
	for i := 0; i < 3; i++ {
		scan(t, w)
	}
	ex := w.core.of("deploy.exception")
	if len(ex) != 1 {
		t.Fatalf("%d exceptions, want 1: %+v", len(ex), ex)
	}
	x := ex[0].Record
	objs := x.Exception["objects"].([]map[string]any)
	if *x.Result != agent.ReasonNoStamp || x.Exception["kind"] != "out-of-band" || len(objs) != 1 || objs[0]["name"] != "by-hand" ||
		*x.App != "web" || x.Destination["environment"] != "stage" || x.Destination["namespace"] != "app-a" {
		t.Errorf("exception: %+v", x)
	}
	if d, _ := x.Exception["detail"].(string); !strings.Contains(d, "opted in and has no clear yet") {
		t.Errorf("detail %q does not say the namespace is opted in with no clear", d)
	}
}

func TestAnOptedInNamespaceIsNotLabelledBeforeItsGrant(t *testing.T) {
	w := newOptWorld(t)
	w.addApp("web-prod", "app-a", protect())
	w.kube.ns["app-a"] = map[string]string{agent.LabelEnvironment: "prod"}
	w.mustReconcile()
	w.publishSync() // a feed with no clear
	w.kube.objs["app-a"] = []agent.ObjectDetail{byHand("app-a", "by-hand")}
	scan(t, w)
	if len(w.core.of("deploy.exception")) != 1 {
		t.Fatalf("exceptions: %+v", w.core.of("deploy.exception"))
	}
	w.mustReconcile()
	w.publishSync()
	if w.labelled("app-a") {
		t.Fatal("scanning the namespace labelled it before its merged grant")
	}
	// The first clear: the merged grant, then the label (the label rule CF-44 leaves as it is).
	feedClaims(w, "web", "app-a", ch1, hex("a"))
	if err := w.sync(); err != nil {
		t.Fatal(err)
	}
	if g, ok := w.merged("app-a"); !ok || !g.Active() || !w.labelled("app-a") {
		t.Fatalf("after the first clear: merged %v, labelled %v", ok, w.labelled("app-a"))
	}
	// Now labelled, the same finding is not reported again.
	scan(t, w)
	if n := len(w.core.of("deploy.exception")); n != 1 {
		t.Errorf("%d exceptions after the label, want the one", n)
	}
}

func TestANamespaceNoApplicationOptsIntoIsNotScanned(t *testing.T) {
	w := newOptWorld(t)
	w.addApp("plain-prod", "app-plain", nil)                   // not opted in
	w.addApp("denied-prod", "app-denied", protect())           // opted in, denied
	w.addApp("outside-prod", "team-outside", protect())        // opted in, a namespace the agent is not configured for
	remote := w.addApp("remote-prod", "app-remote", protect()) // opted in, another cluster
	remote.DestServer = "https://other.example.test:6443"
	w.a = mustAgent(t, w, func(c *agent.Config) {
		c.OptIn.Namespaces = []string{"app-*"}
		c.OptIn.DenyApps = append(append([]string(nil), agent.DefaultDenyApps...), "denied-prod")
	})
	for _, ns := range []string{"app-plain", "app-denied", "team-outside", "app-remote", "app-nobody"} {
		w.kube.objs[ns] = []agent.ObjectDetail{byHand(ns, "by-hand")}
	}
	scan(t, w)
	if ex := w.core.of("deploy.exception"); len(ex) != 0 {
		t.Fatalf("namespaces no Application (that may have it) opts into were scanned: %+v", ex)
	}
}

func TestAFailedOptInReadScansTheLabelledNamespacesOnly(t *testing.T) {
	w := newOptWorld(t)
	optedInStage(w)
	w.kube.ns["app-ops"] = map[string]string{agent.LabelProtected: "true"} // labelled by an operator
	w.kube.objs["app-a"] = []agent.ObjectDetail{byHand("app-a", "by-hand")}
	w.kube.objs["app-ops"] = []agent.ObjectDetail{byHand("app-ops", "by-hand")}
	scan(t, w)
	if n := len(w.core.of("deploy.exception")); n != 2 {
		t.Fatalf("%d exceptions, want one per namespace", n)
	}
	// The Applications cannot be read: the labelled namespace is still scanned, the opted-in one is not, and nothing found
	// there is forgotten (it is not reported again once the read is back).
	w.kube.listAppErr = errBoom
	w.kube.objs["app-ops"] = append(w.kube.objs["app-ops"], byHand("app-ops", "by-hand-2"))
	w.kube.objs["app-a"] = append(w.kube.objs["app-a"], byHand("app-a", "by-hand-2"))
	scan(t, w)
	ex := w.core.of("deploy.exception")
	if len(ex) != 3 || ex[2].Record.Destination["namespace"] != "app-ops" {
		t.Fatalf("with the read failing: %d exceptions, want the labelled namespace's new one: %+v", len(ex), ex)
	}
	w.kube.listAppErr = nil
	scan(t, w)
	ex = w.core.of("deploy.exception")
	if len(ex) != 4 {
		t.Fatalf("%d exceptions after the read is back, want 4", len(ex))
	}
	if objs := ex[3].Record.Exception["objects"].([]map[string]any); ex[3].Record.Destination["namespace"] != "app-a" || len(objs) != 1 || objs[0]["name"] != "by-hand-2" {
		t.Errorf("the finding kept through the failed read was reported again, or the new one missed: %+v", ex[3].Record)
	}
}

// An opted-in namespace whose environment is unknown (its labels cannot be read, or the Application's label disputes them)
// is not reported under the agent's default; what was already found there is kept, and not reported again.
func TestAnOptedInNamespaceWithAnUnknownEnvironmentWaits(t *testing.T) {
	w := newOptWorld(t)
	optedInStage(w)
	w.kube.objs["app-a"] = []agent.ObjectDetail{byHand("app-a", "by-hand")}
	scan(t, w)
	if n := len(w.core.of("deploy.exception")); n != 1 {
		t.Fatalf("%d exceptions, want 1", n)
	}
	// The labels cannot be read: no report under prod, and the finding is not forgotten.
	w.kube.nsReadErr = map[string]error{"app-a": errBoom}
	w.kube.objs["app-a"] = append(w.kube.objs["app-a"], byHand("app-a", "by-hand-2"))
	scan(t, w)
	if n := len(w.core.of("deploy.exception")); n != 1 {
		t.Fatalf("with the environment unknown: %d exceptions, want still 1", n)
	}
	// The Application's label disputes the namespace's: the same.
	w.kube.nsReadErr = nil
	for i := range w.kube.apps {
		w.kube.apps[i].Labels[agent.LabelAppEnv] = "prod"
	}
	scan(t, w)
	if n := len(w.core.of("deploy.exception")); n != 1 {
		t.Fatalf("with the environment disputed: %d exceptions, want still 1", n)
	}
	// Resolved again: only the new object is reported, under stage.
	for i := range w.kube.apps {
		w.kube.apps[i].Labels[agent.LabelAppEnv] = "stage"
	}
	scan(t, w)
	ex := w.core.of("deploy.exception")
	if len(ex) != 2 || ex[1].Record.Destination["environment"] != "stage" {
		t.Fatalf("after the environment resolves: %+v", ex)
	}
	if objs := ex[1].Record.Exception["objects"].([]map[string]any); len(objs) != 1 || objs[0]["name"] != "by-hand-2" {
		t.Errorf("the kept finding was reported again: %v", objs)
	}
}
