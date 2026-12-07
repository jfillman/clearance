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

// At the cap, the digest the agent compares against what the core took (reportedMatches, which gates the namespace cleanup
// in unlabelStale) is the digest of the pairs that were reported: both use the same rewritable-first selection.
func TestReportedMatchesUsesTheReportSelectionUnderCap(t *testing.T) {
	old := maxReportPairs
	maxReportPairs = 2
	defer func() { maxReportPairs = old }()
	a := &Agent{}
	a.cfg.OptIn.Namespaces = []string{"*"}
	mk := func(name, app, env string, foreign bool) appClass {
		return appClass{
			app:     Application{Namespace: "argocd", Name: name, DestName: "in-cluster", DestNS: "prod", Source: []byte(`{"repoURL":"x"}`)},
			optedIn: true, foreign: foreign, gateApp: app, env: env, carried: []Pair{{"a", "prod"}},
		}
	}
	// "aa-foreign" sorts first and targets b/prod but is not rewritable; "zz-managed" targets c/prod and is.
	classes := []appClass{mk("aa-foreign", "b", "prod", true), mk("zz-managed", "c", "prod", false)}
	if a.rewritable(classes[0]) || !a.rewritable(classes[1]) {
		t.Fatal("test setup: only zz-managed should be rewritable")
	}
	_, reported, _, _, _ := pairsOfCapped(classes, a.rewritable)
	a.rep = report{digest: reported}
	if !a.reportedMatches(classes) {
		t.Fatal("the core holds the set that was reported, but reportedMatches says it does not: the namespace cleanup would be skipped")
	}
}
