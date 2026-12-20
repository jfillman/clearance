package grc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// Reader reads the gate's changes from clearance-api as this service's own principal (the notifier role): its
// projected service-account token, read from the file on every call and never held.
type Reader struct {
	API       string
	TokenFile string
	HTTP      *http.Client
}

func bearer(file string) (string, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return "", errors.New("cannot read the service-account token file")
	}
	t := strings.TrimSpace(string(b))
	if t == "" {
		return "", errors.New("the service-account token file is empty")
	}
	return t, nil
}

// maxPage caps a list answer; a page is at most pageSize changes.
const (
	maxPage  = 32 << 20
	pageSize = 100
)

// ReadStats is what a read saw besides the changes: records it could not read, and whether it stopped with more
// pages available (the cap was reached). Either means the set is incomplete.
type ReadStats struct {
	Pages, Unreadable int
	Truncated         bool
}

// ErrBadPage is an answer that is not a change page ({"items": [...]}): never read as an empty page.
var ErrBadPage = errors.New("clearance-api answered something that is not a change page")

// Changes lists the changes in state (and env) updated since, newest first, up to max. A record that does not parse
// is counted in Unreadable, never silently skipped; an answer that is not a page is an error.
func (r *Reader) Changes(ctx context.Context, state, env string, since time.Time, max int) ([]Change, ReadStats, error) {
	var out []Change
	var st ReadStats
	q := url.Values{"state": {state}, "limit": {strconv.Itoa(pageSize)}, "since": {since.UTC().Format("2006-01-02T15:04:05Z")}}
	if env != "" {
		q.Set("env", env)
	}
	for {
		tok, err := bearer(r.TokenFile)
		if err != nil {
			return out, st, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, r.API+"/v1/clearances?"+q.Encode(), nil)
		if err != nil {
			return out, st, err
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", "clearance-grc")
		resp, err := r.HTTP.Do(req)
		if err != nil {
			var ue *url.Error
			if errors.As(err, &ue) {
				err = ue.Err
			}
			return out, st, fmt.Errorf("cannot reach clearance-api: %w", err)
		}
		raw, rerr := io.ReadAll(io.LimitReader(resp.Body, maxPage+1))
		resp.Body.Close()
		if rerr != nil {
			return out, st, rerr
		}
		if resp.StatusCode != http.StatusOK {
			return out, st, fmt.Errorf("clearance-api answered HTTP %d", resp.StatusCode)
		}
		if len(raw) > maxPage {
			return out, st, errors.New("clearance-api answered a page over the size cap")
		}
		var page struct {
			Items *[]json.RawMessage `json:"items"`
			Next  *string            `json:"next"`
		}
		if json.Unmarshal(raw, &page) != nil || page.Items == nil {
			return out, st, ErrBadPage
		}
		st.Pages++
		for _, it := range *page.Items {
			var c Change
			if json.Unmarshal(it, &c) != nil || c.ID == "" {
				st.Unreadable++
				continue
			}
			out = append(out, c)
		}
		if page.Next == nil || len(*page.Items) == 0 {
			return out, st, nil
		}
		if len(out)+st.Unreadable >= max {
			st.Truncated = true // more pages exist and the cap says stop: the set is incomplete
			return out, st, nil
		}
		q.Set("after", *page.Next)
	}
}

// Ledger writes the push's records to the core (POST /v1/records) as the registered provider.
type Ledger struct {
	Core      string
	TokenFile string
	Provider  string
	HTTP      *http.Client
}

// Record is a grc.push or grc.report record's claimed fields.
type Record struct {
	Kind   string
	Target string // the hub
	Result string // pushed or failed
	// Change is the change id (grc.push of one change); empty for a report or a failed batch.
	Change string
	// Digest is the SHA-256 of what was sent (the item, or the set a failed push was carrying).
	Digest string
	// EventID makes the record idempotent at the core: the same hub and event id is recorded once.
	EventID string
	// Reason is a failure class (never a hub's text).
	Reason string
	Link   string
	// Count is the items the record is about; Left is how many items left the set since the last push.
	Count, Left int
}

// Write records r. It returns whether the core already held it (a repeat).
func (l *Ledger) Write(ctx context.Context, r Record) (duplicate bool, err error) {
	tok, err := bearer(l.TokenFile)
	if err != nil {
		return false, err
	}
	rec := map[string]any{"target": r.Target, "result": r.Result}
	if r.Digest != "" {
		rec["args_sha256"] = r.Digest
	}
	if r.Reason != "" {
		rec["reason"] = r.Reason
	}
	if r.Change != "" {
		rec["change"] = map[string]any{"id": r.Change}
	}
	if r.EventID != "" {
		rec["source"] = map[string]any{"name": r.Target, "event_id": r.EventID}
	}
	dest := map[string]any{"hub": r.Target}
	if r.Link != "" {
		dest["link"] = r.Link
	}
	if r.Count > 0 {
		dest["items"] = r.Count
	}
	if r.Left > 0 {
		dest["left"] = r.Left
	}
	rec["destination"] = dest
	body, _ := json.Marshal(map[string]any{"provider": l.Provider, "kind": r.Kind, "record": rec})
	// A 429 (this sender is over the core's records rate) or a 503 with Retry-After (the core is busy) wrote nothing:
	// wait its Retry-After and send the record again, until it is written or ctx ends (SC-5, SC-9).
	for {
		dup, wait, err := l.send(ctx, tok, body, r.Kind)
		if wait == 0 {
			return dup, err
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return false, errors.Join(err, ctx.Err())
		case <-t.C:
		}
	}
}

// send is one POST of a record. wait is set on a 429 or a 503 with Retry-After only: how long the core asked the sender
// to wait (its Retry-After, at least a second and at most a minute).
func (l *Ledger) send(ctx context.Context, tok string, body []byte, kind string) (duplicate bool, wait time.Duration, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, l.Core+"/v1/records", bytes.NewReader(body))
	if err != nil {
		return false, 0, err
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "clearance-grc")
	resp, err := l.HTTP.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return false, 0, fmt.Errorf("cannot reach the core: %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	// A 429, or a 503 with Retry-After (the core is busy, SC-9): nothing was written.
	if ra := strings.TrimSpace(resp.Header.Get("Retry-After")); resp.StatusCode == http.StatusTooManyRequests ||
		(resp.StatusCode == http.StatusServiceUnavailable && ra != "") {
		// Whole seconds only: an HTTP-date Retry-After (the core never sends one) falls back to 1 s, unlike the Go client.
		secs, perr := strconv.Atoi(ra)
		if perr != nil || secs < 1 {
			secs = 1
		}
		return false, min(time.Duration(secs)*time.Second, time.Minute), &CoreError{Status: resp.StatusCode, Kind: kind}
	}
	if resp.StatusCode != http.StatusOK {
		return false, 0, &CoreError{Status: resp.StatusCode, Kind: kind}
	}
	var ans struct {
		Duplicate bool `json:"duplicate"`
	}
	_ = json.Unmarshal(raw, &ans)
	return ans.Duplicate, 0, nil
}

// CoreError is the core refusing or failing a record. A 4xx is that record's own problem (skip it); a 5xx is the core's.
type CoreError struct {
	Status int
	Kind   string
}

func (e *CoreError) Error() string {
	return fmt.Sprintf("the core answered HTTP %d recording a %s", e.Status, e.Kind)
}

// Rejected is a 4xx: the core will not take this record however often it is sent.
func (e *CoreError) Rejected() bool { return e.Status >= 400 && e.Status < 500 && e.Status != 429 }
