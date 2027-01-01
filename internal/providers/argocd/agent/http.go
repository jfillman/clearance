package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/jfillman/clearance/client"
	"github.com/jfillman/clearance/internal/recordretry"
)

// maxBody caps what the agent reads from clearance-api (a feed lists at most 2000 tokens).
const maxBody = 32 << 20

// HTTPFeeds reads clearance-api as the agent's own identity: a bearer token read fresh for every request (the
// projected service-account token, audience clearance), nothing cached or written.
type HTTPFeeds struct {
	Base  string // clearance-api's URL
	Token client.TokenSource
	HTTP  *http.Client
}

func (f *HTTPFeeds) get(ctx context.Context, base, path string) ([]byte, error) {
	tok, err := f.Token.Token(ctx)
	if err != nil {
		return nil, fmt.Errorf("reading the service-account token: %w", err)
	}
	req, err := http.NewRequestWithContext(ctx, "GET", strings.TrimRight(base, "/")+path, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "clearance-argocd-agent")
	hc := f.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxBody {
		return nil, fmt.Errorf("GET %s: the answer is over %d bytes", path, maxBody)
	}
	if resp.StatusCode != http.StatusOK {
		// A typed status, so a caller can tell a core that answered (a 4xx, a 429 included) from one that did not (a 5xx).
		return nil, &client.APIError{Op: "GET " + path, Status: resp.StatusCode, Message: truncate(string(b), 200)}
	}
	return b, nil
}

// Keys is GET /v1/keys.
func (f *HTTPFeeds) Keys(ctx context.Context) ([]byte, error) { return f.get(ctx, f.Base, "/v1/keys") }

// Feed is GET /v1/grant-feeds/{cluster}.
func (f *HTTPFeeds) Feed(ctx context.Context, cluster string) ([]byte, error) {
	return f.get(ctx, f.Base, "/v1/grant-feeds/"+url.PathEscape(cluster))
}

func clearancePath(change string) string { return "/v1/clearances/" + url.PathEscape(change) }

// Clearance is GET /v1/clearances/{id}: the change as the core stored it.
func (f *HTTPFeeds) Clearance(ctx context.Context, change string) ([]byte, error) {
	return f.get(ctx, f.Base, clearancePath(change))
}

// HTTPCore is the core: records through the Go client (POST /v1/records, retried only when nothing was sent), and
// the open break-glass windows (GET /v1/breakglass).
type HTTPCore struct {
	*client.Client
	Feeds HTTPFeeds // Base is the core's URL here
}

// Record posts a record, and while the core answers 429 (this sender is over its records rate; nothing was written) waits
// the Retry-After and posts it again, until it is written or ctx ends (recordretry). The Argo CD agent and the Kubernetes
// collector both post through here.
func (c *HTTPCore) Record(ctx context.Context, req *client.RecordRequest) (*client.RecordRef, error) {
	return recordretry.Record(ctx, c.Client, req)
}

// Breakglass is GET /v1/breakglass?cluster=.
func (c *HTTPCore) Breakglass(ctx context.Context, cluster string) ([]Window, error) {
	b, err := c.Feeds.get(ctx, c.Feeds.Base, "/v1/breakglass?cluster="+url.QueryEscape(cluster))
	if err != nil {
		return nil, err
	}
	var l struct {
		Items []Window `json:"items"`
	}
	if err := json.Unmarshal(b, &l); err != nil {
		return nil, err
	}
	return l.Items, nil
}

// ProtectionSeq is GET /v1/protection: the sequence number of the last report the core took for cluster, and its pairs.
func (c *HTTPCore) ProtectionSeq(ctx context.Context, cluster string) (int64, []client.ProtectedPair, error) {
	b, err := c.Feeds.get(ctx, c.Feeds.Base, "/v1/protection")
	if err != nil {
		return 0, nil, err
	}
	var l struct {
		Clusters []struct {
			Cluster string                 `json:"cluster"`
			Seq     int64                  `json:"seq"`
			Pairs   []client.ProtectedPair `json:"pairs"`
		} `json:"clusters"`
	}
	if err := json.Unmarshal(b, &l); err != nil {
		return 0, nil, err
	}
	for _, x := range l.Clusters {
		if x.Cluster == cluster {
			return x.Seq, x.Pairs, nil
		}
	}
	return 0, nil, nil
}
