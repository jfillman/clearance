package githubapp_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/jfillman/clearance/internal/applypath"
)

// rulesGitHub answers the three calls ProtectionRules makes: the repository's installation, a token, the rules.
type rulesGitHub struct {
	mu     sync.Mutex
	rules  []map[string]any
	envs   map[string]bool // environments that exist
	tokens []map[string]any
	paths  []string
}

func (g *rulesGitHub) serve(w http.ResponseWriter, r *http.Request) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.paths = append(g.paths, r.Method+" "+r.URL.EscapedPath())
	reply := func(status int, v any) {
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
	p := r.URL.EscapedPath()
	switch {
	case p == "/repos/example-org/deploy/installation" && strings.HasPrefix(r.Header.Get("Authorization"), "Bearer "):
		reply(200, map[string]any{"id": 42})
	case p == "/app/installations/42/access_tokens":
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		g.tokens = append(g.tokens, body)
		reply(201, map[string]any{"token": "inst-token"})
	case strings.HasPrefix(p, "/repos/example-org/deploy/environments/") && strings.HasSuffix(p, "/deployment_protection_rules"):
		env := strings.TrimSuffix(strings.TrimPrefix(p, "/repos/example-org/deploy/environments/"), "/deployment_protection_rules")
		if !g.envs[env] || r.Header.Get("Authorization") != "token inst-token" {
			reply(404, map[string]any{"message": "Not Found"})
			return
		}
		reply(200, map[string]any{"total_count": len(g.rules), "custom_deployment_protection_rules": g.rules})
	default:
		reply(404, map[string]any{"message": "Not Found"})
	}
}

func TestApplyPathProtectionRules(t *testing.T) {
	e := newEnv(t)
	g := &rulesGitHub{envs: map[string]bool{"prod": true, "pre%20prod": true},
		rules: []map[string]any{
			{"id": 1, "enabled": true, "app": map[string]any{"id": 7, "slug": "someone-else"}},
			{"id": 2, "enabled": true, "app": map[string]any{"id": 123, "slug": "clearance"}},
		}}
	srv := httptest.NewServer(http.HandlerFunc(g.serve))
	t.Cleanup(srv.Close)
	a := e.app(t, &fakeGitHub{srv: srv}, "off")
	ctx := context.Background()

	rules, found, err := a.ProtectionRules(ctx, "example-org/deploy", "prod")
	if err != nil || !found || len(rules) != 2 || rules[1].AppID != "123" || !rules[1].Enabled {
		t.Fatalf("rules %+v found %v err %v", rules, found, err)
	}
	if r := applypath.EnvironmentRule(ctx, a, a.AppID(), "example-org/deploy", "prod"); r.Status != applypath.Verified {
		t.Fatalf("the App's rule on the environment: %+v", r)
	}
	// The token asks for nothing but reading Actions settings and metadata, for this one repository.
	tok := g.tokens[0]
	if perms, _ := json.Marshal(tok["permissions"]); string(perms) != `{"actions":"read","metadata":"read"}` {
		t.Fatalf("token permissions %s", perms)
	}
	if repos, _ := json.Marshal(tok["repositories"]); string(repos) != `["deploy"]` {
		t.Fatalf("token repositories %s", repos)
	}
	// An environment name is one path segment.
	if _, found, err := a.ProtectionRules(ctx, "example-org/deploy", "pre prod"); err != nil || !found {
		t.Fatalf("an environment with a space: found %v err %v", found, err)
	}
	// No such environment: found false, and the path fails.
	if _, found, err := a.ProtectionRules(ctx, "example-org/deploy", "staging"); err != nil || found {
		t.Fatalf("a missing environment: found %v err %v", found, err)
	}
	if r := applypath.EnvironmentRule(ctx, a, a.AppID(), "example-org/deploy", "staging"); r.Status != applypath.Failed {
		t.Fatalf("a missing environment: %+v", r)
	}
	// The App is not installed on the repository.
	if _, found, err := a.ProtectionRules(ctx, "example-org/other", "prod"); err != nil || found {
		t.Fatalf("no installation: found %v err %v", found, err)
	}
	if _, _, err := a.ProtectionRules(ctx, "not a repo", "prod"); err == nil {
		t.Fatal("a malformed repository is refused before any call")
	}
	// Only another App's rule: failed.
	g.rules = g.rules[:1]
	if r := applypath.EnvironmentRule(ctx, a, a.AppID(), "example-org/deploy", "prod"); r.Status != applypath.Failed {
		t.Fatalf("another App's rule only: %+v", r)
	}
}
