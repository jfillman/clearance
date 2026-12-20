// Package retrytest is a fake core's POST /v1/records for the senders' tests (SC-5, SC-9): it refuses the first posts
// with 429 and Retry-After, as a core does to a sender over its records rate, or with 503 and Retry-After, as a busy
// core does (writing nothing either way), then takes each record.
package retrytest

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/jfillman/clearance/client"
)

// Core is the fake. Refuse is how many posts are answered Status (429, or 503 for a busy core) first; Take, when set,
// answers a taken record (a sender's own fake core behind the HTTP one), else the seq counts up from 0.
type Core struct {
	Refuse int
	Status int
	Take   func(*client.RecordRequest) (*client.RecordRef, error)
	URL    string

	mu      sync.Mutex
	posts   int
	written []client.RecordRequest
}

// New serves a Core that refuses the first refuse posts with 429, until the test ends.
func New(t testing.TB, refuse int, take func(*client.RecordRequest) (*client.RecordRef, error)) *Core {
	t.Helper()
	return NewStatus(t, http.StatusTooManyRequests, refuse, take)
}

// Statuses are the two refusals that write nothing and carry Retry-After: the sender's rate (429) and a busy core
// (503).
var Statuses = []int{http.StatusTooManyRequests, http.StatusServiceUnavailable}

// NewStatus serves a Core that refuses the first refuse posts with status and Retry-After: 1, until the test ends.
func NewStatus(t testing.TB, status, refuse int, take func(*client.RecordRequest) (*client.RecordRef, error)) *Core {
	t.Helper()
	c := &Core{Refuse: refuse, Status: status, Take: take}
	srv := httptest.NewServer(http.HandlerFunc(c.serve))
	t.Cleanup(srv.Close)
	c.URL = srv.URL
	return c
}

func (c *Core) serve(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || r.URL.Path != "/v1/records" {
		http.NotFound(w, r)
		return
	}
	var req client.RecordRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, `{"error": "bad body"}`, http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	c.mu.Lock()
	c.posts++
	if c.posts <= c.Refuse {
		c.mu.Unlock()
		w.Header().Set("Retry-After", "1")
		w.WriteHeader(c.Status)
		if c.Status == http.StatusServiceUnavailable {
			_, _ = w.Write([]byte(`{"error": "the core is busy: no write slot came free within 2s; nothing was written: retry after 1 s"}`))
			return
		}
		_, _ = w.Write([]byte(`{"error": "over this sender's records rate limit (1 records a second, burst 1): retry after 1 s"}`))
		return
	}
	c.written = append(c.written, req)
	seq := int64(len(c.written) - 1)
	c.mu.Unlock()
	ref := &client.RecordRef{Seq: seq, Hash: "h"}
	if c.Take != nil {
		var err error
		if ref, err = c.Take(&req); err != nil {
			http.Error(w, `{"error": "`+err.Error()+`"}`, http.StatusBadRequest)
			return
		}
	}
	_ = json.NewEncoder(w).Encode(ref)
}

// Posts is how many posts arrived, refused ones included.
func (c *Core) Posts() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.posts
}

// Written is the records taken, in order.
func (c *Core) Written() []client.RecordRequest {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]client.RecordRequest(nil), c.written...)
}

// Client is a Go client to the fake as provider, with the default retries and a timeout long enough for the waits.
func (c *Core) Client(t testing.TB, provider string) *client.Client {
	t.Helper()
	cl, err := client.New(client.Options{BaseURL: c.URL, Token: client.StaticToken("t"), Provider: provider, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	return cl
}
