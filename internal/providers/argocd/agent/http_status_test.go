package agent_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/jfillman/clearance/client"
	"github.com/jfillman/clearance/internal/providers/argocd/agent"
)

type staticToken string

func (s staticToken) Token(context.Context) (string, error) { return string(s), nil }

// CF-4: the read paths keep the HTTP status, so the agent can tell a core that answered (a 4xx, a 429 included) from
// one that did not (a 5xx).
func TestCoreReadPathsKeepTheHTTPStatus(t *testing.T) {
	for _, status := range []int{204, 302, 400, 429, 500, 503} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "no", status) }))
		c := &agent.HTTPCore{Feeds: agent.HTTPFeeds{Base: srv.URL, Token: staticToken("t")}}
		_, _, perr := c.ProtectionSeq(context.Background(), "hangar-prod")
		_, berr := c.Breakglass(context.Background(), "hangar-prod")
		srv.Close()
		for name, err := range map[string]error{"ProtectionSeq": perr, "Breakglass": berr} {
			var ae *client.APIError
			if !errors.As(err, &ae) || ae.Status != status {
				t.Errorf("%s with HTTP %d: %v", name, status, err)
			}
		}
	}
}
