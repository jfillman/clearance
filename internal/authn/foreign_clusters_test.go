package authn

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

const (
	issA = "https://a.example.com/oidc"
	issB = "https://b.example.com/oidc"
)

const twoClusters = `[
 {"cluster":"eks-a","issuer":"https://a.example.com/oidc/","serviceAccounts":["clearance-system/clearance-argocd-agent"]},
 {"cluster":"eks-b","issuer":"https://b.example.com/oidc","serviceAccounts":["argocd-apps/argocd-apps-repo-server"],"jwksURL":"https://b.example.com/keys"}]`

// Several foreign clusters: each authenticates only its own service accounts, as <cluster>/<namespace>/<sa>.
func TestSeveralForeignClustersEachAuthenticateTheirOwn(t *testing.T) {
	ka, kb := keys(t)
	a, err := FromEnv(env(map[string]string{
		"CLEARANCE_FOREIGN_CLUSTERS": twoClusters,
		// the single form keeps working beside the list
		"CLEARANCE_FOREIGN_ISSUER": "https://tower.example.com/oidc", "CLEARANCE_FOREIGN_CLUSTER": "eks-man",
		"CLEARANCE_FOREIGN_SERVICE_ACCOUNTS": "backstage/backstage",
	}))
	if err != nil {
		t.Fatal(err)
	}
	r := a.(*CachingAuthenticator).Inner.(*RoutingAuthenticator)
	if len(r.ByIssuer) != 3 {
		t.Fatalf("issuers %d", len(r.ByIssuer))
	}
	fa, fb := r.ByIssuer[issA].(*ForeignWorkloadAuthenticator), r.ByIssuer[issB].(*ForeignWorkloadAuthenticator)
	if fa.Name != "eks-a" || fa.Keys.URL != issA+"/jwks.json" || fb.Name != "eks-b" || fb.Keys.URL != "https://b.example.com/keys" {
		t.Fatalf("a %+v b %+v", fa, fb)
	}
	fa.Keys = staticJWKS(nil, jwksDoc(jwkOf(&ka.PublicKey, "k1")))
	fb.Keys = staticJWKS(nil, jwksDoc(jwkOf(&kb.PublicKey, "k1")))
	tok := func(iss, sub string, signer any) string {
		return idToken(t, signer, "k1", map[string]any{"iss": iss, "sub": sub, "email": nil, "email_verified": nil})
	}
	p, err := r.Authenticate(bg, tok(issA, "system:serviceaccount:clearance-system:clearance-argocd-agent", ka))
	if err != nil || p.ID != "eks-a/clearance-system/clearance-argocd-agent" || p.Kind != KindForeignWorkload {
		t.Fatalf("a: %+v %v", p, err)
	}
	p, err = r.Authenticate(bg, tok(issB, "system:serviceaccount:argocd-apps:argocd-apps-repo-server", kb))
	if err != nil || p.ID != "eks-b/argocd-apps/argocd-apps-repo-server" {
		t.Fatalf("b: %+v %v", p, err)
	}
	// An SA that cluster A allows, presented with cluster B's issuer (and B's key): refused.
	_, err = r.Authenticate(bg, tok(issB, "system:serviceaccount:clearance-system:clearance-argocd-agent", kb))
	mustRefuse(t, err, "may not call")
	// ...and the reverse.
	_, err = r.Authenticate(bg, tok(issA, "system:serviceaccount:argocd-apps:argocd-apps-repo-server", ka))
	mustRefuse(t, err, "may not call")
	// B's SA signed by A's key under B's issuer: the signature is refused.
	_, err = r.Authenticate(bg, tok(issB, "system:serviceaccount:argocd-apps:argocd-apps-repo-server", ka))
	if err == nil {
		t.Fatal("a token signed by another cluster's key was accepted")
	}
	// An unlisted issuer falls to the workload verifier (TokenReview), which refuses it here.
	_, err = r.Authenticate(bg, tok("https://c.example.com/oidc", "system:serviceaccount:clearance-system:clearance-argocd-agent", ka))
	if err == nil {
		t.Fatal("a token from an unlisted issuer was accepted")
	}
}

func TestForeignClustersRefusedAtStart(t *testing.T) {
	one := func(c, i, sa string) string {
		return `{"cluster":"` + c + `","issuer":"` + i + `","serviceAccounts":[` + sa + `]}`
	}
	ok := `"ns/sa"`
	for name, tc := range map[string]struct {
		env  map[string]string
		want string
	}{
		"same issuer twice":   {map[string]string{"CLEARANCE_FOREIGN_CLUSTERS": "[" + one("a", issA, ok) + "," + one("b", issA+"/", ok) + "]"}, "already named"},
		"same cluster twice":  {map[string]string{"CLEARANCE_FOREIGN_CLUSTERS": "[" + one("a", issA, ok) + "," + one("a", issB, ok) + "]"}, "cluster name"},
		"missing cluster":     {map[string]string{"CLEARANCE_FOREIGN_CLUSTERS": "[" + one("", issA, ok) + "]"}, "needs cluster, issuer and serviceAccounts"},
		"missing issuer":      {map[string]string{"CLEARANCE_FOREIGN_CLUSTERS": "[" + one("a", "", ok) + "]"}, "needs cluster, issuer and serviceAccounts"},
		"missing accounts":    {map[string]string{"CLEARANCE_FOREIGN_CLUSTERS": "[" + one("a", issA, "") + "]"}, "needs cluster, issuer and serviceAccounts"},
		"blank accounts":      {map[string]string{"CLEARANCE_FOREIGN_CLUSTERS": "[" + one("a", issA, `" "`) + "]"}, "needs cluster, issuer and serviceAccounts"},
		"http issuer":         {map[string]string{"CLEARANCE_FOREIGN_CLUSTERS": "[" + one("a", "http://a.example.com", ok) + "]"}, "not an https URL"},
		"http jwksURL":        {map[string]string{"CLEARANCE_FOREIGN_CLUSTERS": `[{"cluster":"a","issuer":"` + issA + `","serviceAccounts":["x/y"],"jwksURL":"http://a.example.com/keys"}]`}, "jwksURL"},
		"text after the list": {map[string]string{"CLEARANCE_FOREIGN_CLUSTERS": "[] [" + one("a", issA, ok) + "]"}, "text after the list"},
		"the OIDC issuer": {map[string]string{"CLEARANCE_FOREIGN_CLUSTERS": "[" + one("a", issA, ok) + "]",
			"CLEARANCE_OIDC_ISSUER": issA + "/", "CLEARANCE_OIDC_AUDIENCE": "x", "CLEARANCE_OIDC_ALLOWED_USERS": "*"}, "CLEARANCE_OIDC_ISSUER"},
		"the GitHub Actions issuer": {map[string]string{"CLEARANCE_FOREIGN_CLUSTERS": "[" + one("a", GitHubActionsIssuer, ok) + "]"}, "GitHub Actions"},
		"not a list":                {map[string]string{"CLEARANCE_FOREIGN_CLUSTERS": `{"cluster":"a"}`}, "not a JSON list"},
		"unknown field":             {map[string]string{"CLEARANCE_FOREIGN_CLUSTERS": `[{"cluster":"a","issuer":"https://a","serviceAccounts":["x/y"],"jwks":"z"}]`}, "not a JSON list"},
		"list repeats the single issuer": {map[string]string{
			"CLEARANCE_FOREIGN_CLUSTERS": "[" + one("b", issA, ok) + "]",
			"CLEARANCE_FOREIGN_ISSUER":   issA + "/", "CLEARANCE_FOREIGN_CLUSTER": "a", "CLEARANCE_FOREIGN_SERVICE_ACCOUNTS": "x/y"}, "already named"},
		"list repeats the single cluster": {map[string]string{
			"CLEARANCE_FOREIGN_CLUSTERS": "[" + one("a", issB, ok) + "]",
			"CLEARANCE_FOREIGN_ISSUER":   issA, "CLEARANCE_FOREIGN_CLUSTER": "a", "CLEARANCE_FOREIGN_SERVICE_ACCOUNTS": "x/y"}, "cluster name"},
	} {
		_, err := FromEnv(env(tc.env))
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: got %v, want %q", name, err, tc.want)
		}
	}
}

// Moving the single form into the list changes no answer: the same issuer, key set address, key policy, audience, cluster
// name and service accounts, so the same principal or refusal for the same token.
func TestTheSingleFormAndAnEntryOfTheListAnswerTheSame(t *testing.T) {
	k, other := keys(t)
	for name, c := range map[string][2]map[string]string{
		"defaults": {
			{"CLEARANCE_FOREIGN_ISSUER": issA + "/", "CLEARANCE_FOREIGN_CLUSTER": "eks-a", "CLEARANCE_FOREIGN_SERVICE_ACCOUNTS": "tower/*,ns/sa"},
			{"CLEARANCE_FOREIGN_CLUSTERS": `[{"cluster":"eks-a","issuer":"` + issA + `/","serviceAccounts":["tower/*","ns/sa"]}]`},
		},
		"everything set": {
			{"CLEARANCE_AUDIENCE": "aud", "CLEARANCE_FOREIGN_ISSUER": issA, "CLEARANCE_FOREIGN_CLUSTER": "eks-a", "CLEARANCE_FOREIGN_SERVICE_ACCOUNTS": "tower/*,ns/sa",
				"CLEARANCE_FOREIGN_JWKS_URL": issB + "/keys", "CLEARANCE_FOREIGN_KEY_REFRESH": "2m", "CLEARANCE_FOREIGN_KEY_MAX_STALE": "20m"},
			{"CLEARANCE_AUDIENCE": "aud", "CLEARANCE_FOREIGN_CLUSTERS": `[{"cluster":"eks-a","issuer":"` + issA + `","serviceAccounts":["tower/*","ns/sa"],"jwksURL":"` +
				issB + `/keys","keyRefresh":"2m","keyMaxStale":"20m"}]`},
		},
	} {
		t.Run(name, func(t *testing.T) {
			var forms [2]*ForeignWorkloadAuthenticator
			for i, e := range c {
				a, err := FromEnv(env(e))
				if err != nil {
					t.Fatal(err)
				}
				f, ok := a.(*CachingAuthenticator).Inner.(*RoutingAuthenticator).ByIssuer[issA].(*ForeignWorkloadAuthenticator)
				if !ok {
					t.Fatalf("form %d has no authenticator for %s", i, issA)
				}
				forms[i] = f
			}
			one, list := forms[0], forms[1]
			if one.Name != list.Name || one.Issuer != list.Issuer || one.Audience != list.Audience || one.Leeway != list.Leeway || !slices.Equal(one.Allowed, list.Allowed) {
				t.Errorf("the single form is %+v, the entry %+v", one, list)
			}
			if one.Keys.URL != list.Keys.URL || one.Keys.RefreshEvery != list.Keys.RefreshEvery || one.Keys.MaxStale != list.Keys.MaxStale || one.Keys.MinRefresh != list.Keys.MinRefresh {
				t.Errorf("key sets: %s %s %s, and %s %s %s", one.Keys.URL, one.Keys.RefreshEvery, one.Keys.MaxStale, list.Keys.URL, list.Keys.RefreshEvery, list.Keys.MaxStale)
			}
			accepted := 0
			for what, tok := range map[string]string{
				"allowed by a glob": idToken(t, k, "k1", map[string]any{"iss": issA, "aud": one.Audience, "sub": "system:serviceaccount:tower:x"}),
				"allowed by name":   idToken(t, k, "k1", map[string]any{"iss": issA, "aud": one.Audience, "sub": "system:serviceaccount:ns:sa"}),
				"another account":   idToken(t, k, "k1", map[string]any{"iss": issA, "aud": one.Audience, "sub": "system:serviceaccount:ns:other"}),
				"another audience":  idToken(t, k, "k1", map[string]any{"iss": issA, "aud": "else", "sub": "system:serviceaccount:ns:sa"}),
				"another key":       idToken(t, other, "k1", map[string]any{"iss": issA, "aud": one.Audience, "sub": "system:serviceaccount:ns:sa"}),
			} {
				var got [2]string
				for i, f := range forms {
					f.Keys = staticJWKS(nil, jwksDoc(jwkOf(&k.PublicKey, "k1")))
					p, err := f.Authenticate(bg, tok)
					got[i] = fmt.Sprintf("%s %s %v", p.ID, p.Kind, err)
					if err == nil {
						accepted++
					}
				}
				if got[0] != got[1] {
					t.Errorf("%s: the single form answers %q, the entry %q", what, got[0], got[1])
				}
			}
			if accepted != 4 {
				t.Errorf("%d answers accepted a token, want 4 (two tokens, both forms)", accepted)
			}
		})
	}
}
