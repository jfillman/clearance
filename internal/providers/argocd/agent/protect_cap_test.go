package agent

import "testing"

// At the cap, a spare report slot goes to the target of an Application the agent can rewrite before one it leaves alone.
func TestSpareSlotsGoToRewritableApplicationsFirst(t *testing.T) {
	old := maxReportPairs
	maxReportPairs = 2
	defer func() { maxReportPairs = old }()
	mk := func(name, app, env string) appClass {
		return appClass{app: Application{Namespace: "argocd", Name: name}, optedIn: true, gateApp: app, env: env, carried: []Pair{{"a", "prod"}}}
	}
	// "aa-foreign" sorts first and targets b/prod; "zz-managed" is rewritable and targets c/prod. a/prod is carried by both.
	classes := []appClass{mk("aa-foreign", "b", "prod"), mk("zz-managed", "c", "prod")}
	can := func(c appClass) bool { return c.app.Name == "zz-managed" }
	pairs, _, waiting, _, _ := pairsOfCapped(classes, can)
	if len(pairs) != 2 || pairs[1].App != "c" || waiting != 1 {
		t.Fatalf("pairs %v, waiting %d: the spare slot should go to the rewritable Application's target c/prod", pairs, waiting)
	}
	// With no canRewrite nothing counts as rewritable: the names' order alone decides, and the cap holds.
	pairs, _, waiting, _, _ = pairsOfCapped(classes, nil)
	if len(pairs) != 2 || pairs[1].App != "b" || waiting != 1 {
		t.Fatalf("nil canRewrite: pairs %v, waiting %d", pairs, waiting)
	}
}
