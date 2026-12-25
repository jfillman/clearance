// Package fakes holds reference providers for the conformance harness: a runtime provider (the gateway's shape)
// and a deployment provider (a deployment gate's shape) that follow docs/provider-protocol.md, and broken variants
// that each break one rule (Runtime.ActOnDeny, Deployment.ApplyBeforeClear). They are test fixtures and protocol
// examples, not providers: they serve only the conformance control interface, which a real provider keeps off by
// default.
package fakes

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/jfillman/clearance/internal/conformance"
)

// flowTimeout bounds one apply's whole flow (a deployment provider polling a held change).
const flowTimeout = 2 * time.Minute

// RootFunc is a gate's root function over an artifact's bytes: what the control interface's root route runs.
type RootFunc func(artifact []byte) (string, error)

// control is the conformance control interface over a role's flow: it takes an apply, runs flow in the background,
// and serves the status flow reports.
type control struct {
	info   conformance.Info
	roles  []string
	flow   func(ctx context.Context, a conformance.ApplyRequest, set func(func(*conformance.Status)))
	client *http.Client
	roots  map[string]RootFunc

	mu      sync.Mutex
	applies map[string]*conformance.Status
	wg      sync.WaitGroup
	ctx     context.Context
	cancel  context.CancelFunc
}

func newControl(info conformance.Info, roles ...string) *control {
	ctx, cancel := context.WithCancel(context.Background())
	return &control{info: info, roles: roles, applies: map[string]*conformance.Status{}, ctx: ctx, cancel: cancel,
		client: &http.Client{Timeout: 10 * time.Second}}
}

func (c *control) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+conformance.PathInfo, func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, c.info)
	})
	mux.HandleFunc("POST "+conformance.PathApply, c.apply)
	mux.HandleFunc("POST "+conformance.PathRoot, c.root)
	mux.HandleFunc("GET "+conformance.PathApplies+"{id}", c.status)
	return mux
}

// Roots declares the root functions the gate offers (info.rootFns) and serves them on the root route. Call it before
// the interface is served. Each is the function the gate uses in production.
func (c *control) Roots(fns map[string]RootFunc) {
	c.roots = fns
	c.info.RootFns = slices.Sorted(maps.Keys(fns))
}

// root answers PathRoot: it runs one root function and nothing else.
func (c *control) root(w http.ResponseWriter, r *http.Request) {
	fn, artifact, err := conformance.DecodeRoot(r.Body)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, conformance.ErrTooLarge) {
			status = http.StatusRequestEntityTooLarge
		}
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}
	f, ok := c.roots[fn]
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "this gate does not offer " + fn})
		return
	}
	root, err := f(artifact)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, conformance.RootResponse{Root: root})
}

// Close stops every flow in flight and waits for them.
func (c *control) Close() {
	c.cancel()
	c.wg.Wait()
}

func (c *control) apply(w http.ResponseWriter, r *http.Request) {
	a, err := conformance.DecodeApply(r.Body)
	if err != nil {
		status := http.StatusBadRequest
		if errors.Is(err, conformance.ErrTooLarge) {
			status = http.StatusRequestEntityTooLarge
		}
		writeJSON(w, status, map[string]string{"error": err.Error()})
		return
	}
	if !slices.Contains(c.roles, a.Role) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": fmt.Sprintf("this provider's roles are %v", c.roles)})
		return
	}
	c.mu.Lock()
	if _, dup := c.applies[a.ID]; dup {
		c.mu.Unlock()
		writeJSON(w, http.StatusConflict, map[string]string{"error": "apply " + a.ID + " already exists"})
		return
	}
	c.applies[a.ID] = &conformance.Status{ID: a.ID, State: conformance.StateAccepted}
	c.mu.Unlock()
	set := func(edit func(*conformance.Status)) {
		c.mu.Lock()
		edit(c.applies[a.ID])
		c.mu.Unlock()
	}
	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		ctx, cancel := context.WithTimeout(c.ctx, flowTimeout)
		defer cancel()
		c.flow(ctx, a, set)
	}()
	writeJSON(w, http.StatusAccepted, map[string]string{"id": a.ID})
}

func (c *control) status(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	st, ok := c.applies[r.PathValue("id")]
	var out conformance.Status
	if ok {
		out = *st
	}
	c.mu.Unlock()
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "no such apply"})
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// errUnavailable is a core that did not answer, or answered 5xx: the provider's outage policy applies.
var errUnavailable = errors.New("the core is unavailable")

// post sends body to url with bearer and decodes a 2xx answer into out. A transport error or a 5xx is
// errUnavailable (wrapped); any other non-2xx is an error carrying the status.
func (c *control) post(ctx context.Context, url, bearer string, body any, out any) (int, error) {
	raw, ok := body.(json.RawMessage)
	if !ok {
		var err error
		if raw, err = json.Marshal(body); err != nil {
			return 0, err
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(raw))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return 0, fmt.Errorf("%w: %v", errUnavailable, err)
	}
	defer resp.Body.Close()
	ans, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return resp.StatusCode, fmt.Errorf("%w: %v", errUnavailable, err)
	}
	if resp.StatusCode >= 500 {
		return resp.StatusCode, fmt.Errorf("%w: status %d", errUnavailable, resp.StatusCode)
	}
	if resp.StatusCode/100 != 2 {
		return resp.StatusCode, fmt.Errorf("status %d: %s", resp.StatusCode, bytes.TrimSpace(ans))
	}
	if out != nil {
		if err := json.Unmarshal(ans, out); err != nil {
			return resp.StatusCode, err
		}
	}
	return resp.StatusCode, nil
}

// get reads url with bearer into out; errors as post's.
func (c *control) get(ctx context.Context, url, bearer string, out any) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, err
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return 0, fmt.Errorf("%w: %v", errUnavailable, err)
	}
	defer resp.Body.Close()
	ans, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return resp.StatusCode, fmt.Errorf("%w: %v", errUnavailable, err)
	}
	if resp.StatusCode >= 500 {
		return resp.StatusCode, fmt.Errorf("%w: status %d", errUnavailable, resp.StatusCode)
	}
	if resp.StatusCode/100 != 2 {
		return resp.StatusCode, fmt.Errorf("status %d: %s", resp.StatusCode, bytes.TrimSpace(ans))
	}
	return resp.StatusCode, json.Unmarshal(ans, out)
}

// applyTarget acts on the target: POST /v1/apply with the content.
func (c *control) applyTarget(ctx context.Context, a conformance.ApplyRequest, content string) (conformance.TargetReceipt, error) {
	var rc conformance.TargetReceipt
	_, err := c.post(ctx, a.Target.URL+conformance.PathTargetApply, a.Target.Bearer,
		conformance.TargetApply{ID: a.ID, Content: content}, &rc)
	return rc, err
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
