package githubapp

import (
	"context"
	"fmt"
	"net/url"
	"regexp"

	"github.com/jfillman/clearance/internal/applypath"
)

// ownerRepoRx is a GitHub repository, owner/name.
var ownerRepoRx = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+\z`)

// AppID is the App's id as configured (CLEARANCE_GITHUB_APP_ID): what a protection rule of this App names.
func (a *App) AppID() string { return a.cfg.AppID }

// ProtectionRules lists the custom deployment protection rules of environment in repo (SDK-10, the
// github-environment apply path): the App finds its installation on the repository, takes a token for that one
// repository that may only read Actions settings and metadata, and reads
// GET /repos/{repo}/environments/{environment}/deployment_protection_rules. found is false when GitHub answers 404
// (no such repository or environment, or the App is not installed on it).
func (a *App) ProtectionRules(ctx context.Context, repo, environment string) ([]applypath.Rule, bool, error) {
	if !ownerRepoRx.MatchString(repo) {
		return nil, false, gherr("%q is not owner/name", repo)
	}
	jwt, err := a.AppJWT()
	if err != nil {
		return nil, false, err
	}
	status, doc, err := a.gh.call(ctx, "GET", "/repos/"+repo+"/installation", "Bearer", jwt, nil)
	if err != nil {
		return nil, false, err
	}
	if status == 404 {
		return nil, false, nil
	}
	m, _ := doc.(map[string]any)
	inst, ok := asInt(m["id"])
	if status != 200 || !ok {
		return nil, false, gherr("installation of %s: %d %s", repo, status, truncate(message(doc), 200))
	}
	tok, err := a.token(ctx, inst, repo, map[string]string{"actions": "read", "metadata": "read"})
	if err != nil {
		return nil, false, err
	}
	status, doc, err = a.gh.call(ctx, "GET", fmt.Sprintf("/repos/%s/environments/%s/deployment_protection_rules", repo,
		url.PathEscape(environment)), "token", tok, nil)
	if err != nil {
		return nil, false, err
	}
	if status == 404 {
		return nil, false, nil
	}
	if status != 200 {
		return nil, false, gherr("protection rules of %s environment %s: %d %s", repo, environment, status, truncate(message(doc), 200))
	}
	m, _ = doc.(map[string]any)
	list, _ := m["custom_deployment_protection_rules"].([]any)
	out := make([]applypath.Rule, 0, len(list))
	for _, x := range list {
		r, _ := x.(map[string]any)
		app, _ := r["app"].(map[string]any)
		id, ok := asInt(app["id"])
		if !ok {
			continue
		}
		en, _ := r["enabled"].(bool)
		slug, _ := app["slug"].(string)
		out = append(out, applypath.Rule{AppID: fmt.Sprint(id), AppSlug: slug, Enabled: en})
	}
	return out, true, nil
}
