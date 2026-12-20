package gate

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/jfillman/clearance/client"
)

// Workload sign-in: how a gate proves who it is to the core. Each is a TokenSource for ClientOptions.Token; the core
// trusts the issuer by its own configuration (CLEARANCE_AUDIENCE for service accounts, CLEARANCE_GITHUB_OIDC_* and
// CLEARANCE_CI_ISSUERS for CI identities). Cloud workload identities are not here yet.

// DefaultServiceAccountTokenPath is where a projected, audience-bound service-account token is mounted by convention.
const DefaultServiceAccountTokenPath = "/var/run/secrets/tokens/clearance"

// ServiceAccountToken is a projected Kubernetes service-account token, re-read on every request (the kubelet rotates
// it in place). path "" is DefaultServiceAccountTokenPath.
func ServiceAccountToken(path string) TokenSource {
	if path == "" {
		path = DefaultServiceAccountTokenPath
	}
	return client.FileToken(path)
}

// DefaultGitLabTokenVariable is the CI variable a GitLab job's id_tokens entry names by convention.
const DefaultGitLabTokenVariable = "CLEARANCE_ID_TOKEN"

// GitLabCIToken is a GitLab CI job's OIDC ID token, read from the variable its `id_tokens:` entry declares (with the
// audience the core expects). variable "" is DefaultGitLabTokenVariable. An unset or empty variable is an error.
func GitLabCIToken(variable string) TokenSource {
	if variable == "" {
		variable = DefaultGitLabTokenVariable
	}
	return client.TokenFunc(func(context.Context) (string, error) {
		t := strings.TrimSpace(os.Getenv(variable))
		if t == "" {
			return "", fmt.Errorf("gate: no GitLab CI ID token in %s (declare id_tokens: %s: {aud: <audience>} in the job)", variable, variable)
		}
		return t, nil
	})
}

// GitHubActionsToken is a GitHub Actions job's OIDC ID token for audience, fetched from the runner's token endpoint
// (ACTIONS_ID_TOKEN_REQUEST_URL and _TOKEN; the job needs `permissions: id-token: write`). A token is kept until a
// minute before its exp and fetched again after.
func GitHubActionsToken(audience string) TokenSource {
	return &actionsToken{audience: audience, getenv: os.Getenv, http: &http.Client{Timeout: 20 * time.Second}, now: time.Now}
}

type actionsToken struct {
	audience string
	getenv   func(string) string
	http     *http.Client
	now      func() time.Time

	mu  sync.Mutex
	tok string
	exp time.Time
}

func (a *actionsToken) Token(ctx context.Context) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.tok != "" && a.now().Before(a.exp.Add(-time.Minute)) {
		return a.tok, nil
	}
	u, bearer := a.getenv("ACTIONS_ID_TOKEN_REQUEST_URL"), a.getenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN")
	if u == "" || bearer == "" {
		return "", errors.New("gate: no GitHub Actions OIDC endpoint (give the job `permissions: id-token: write`)")
	}
	ru, err := url.Parse(u)
	if err != nil {
		return "", fmt.Errorf("gate: ACTIONS_ID_TOKEN_REQUEST_URL: %w", err)
	}
	q := ru.Query()
	q.Set("audience", a.audience)
	ru.RawQuery = strings.ReplaceAll(q.Encode(), "+", "%20")
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ru.String(), nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+bearer)
	req.Header.Set("Accept", "application/json")
	res, err := a.http.Do(req)
	if err != nil {
		return "", fmt.Errorf("gate: GitHub Actions OIDC: %w", err)
	}
	defer res.Body.Close()
	var doc struct {
		Value string `json:"value"`
	}
	if res.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&doc) != nil || doc.Value == "" {
		return "", fmt.Errorf("gate: GitHub Actions OIDC answered %d with no token", res.StatusCode)
	}
	a.tok, a.exp = doc.Value, jwtExpiry(doc.Value)
	return a.tok, nil
}

// jwtExpiry is a JWT's exp, read without verifying (the core verifies it); the zero time when there is none, so the
// token is fetched again on the next request.
func jwtExpiry(jwt string) time.Time {
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		return time.Time{}
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return time.Time{}
	}
	var c struct {
		Exp int64 `json:"exp"`
	}
	if json.Unmarshal(raw, &c) != nil || c.Exp <= 0 {
		return time.Time{}
	}
	return time.Unix(c.Exp, 0)
}
