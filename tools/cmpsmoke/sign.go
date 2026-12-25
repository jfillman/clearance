package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jfillman/clearance/internal/token"
)

// signing is the -sign part of the double: a core that signs clearance tokens, and what somebody who answers in its place can do.
// It has two keys, made when it starts, and serves both at GET /v1/keys; GET /pin is the thumbprint of the one a test pins. A
// cleared change's token is signed with the pinned key, except:
//   - -unsigned APPS: the answer has no token;
//   - -other-key APPS: the other key signs it;
//   - -other-tree APPS: the pinned key signs it, for another tree.
//
// A change of a -hold app is held until POST /release/{app}, and then read back cleared (the wait Job's reads). It is never answered
// as cleared before that. An app can be in -hold and in one of the lists above.
type signing struct {
	pinned, other                          *token.KeySigner
	unsigned, otherKey, otherTree, holding map[string]bool

	mu   sync.Mutex
	held map[string]map[string]any // change id -> the answer
}

func newSigning(unsigned, otherKey, otherTree, holding string) (*signing, error) {
	s := &signing{unsigned: set(unsigned), otherKey: set(otherKey), otherTree: set(otherTree), holding: set(holding), held: map[string]map[string]any{}}
	for _, k := range []**token.KeySigner{&s.pinned, &s.other} {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		if *k, err = token.NewKeySigner(key); err != nil {
			return nil, err
		}
	}
	return s, nil
}

func heldID(app string) string { return "chg-held-" + app }

// answer puts the token of a cleared change into ch, the double's answer, or holds the change of a -hold app.
func (s *signing) answer(ctx context.Context, ch map[string]any) error {
	app, _ := ch["app"].(string)
	if ch["state"] == "cleared" && s.holding[app] {
		s.mu.Lock()
		defer s.mu.Unlock()
		ch["id"] = heldID(app)
		if was := s.held[heldID(app)]; was != nil && was["state"] == "cleared" {
			return s.sign(ctx, ch)
		}
		ch["state"], ch["tier"] = "holding", 2
		s.held[heldID(app)] = ch
		return nil
	}
	return s.sign(ctx, ch)
}

func (s *signing) sign(ctx context.Context, ch map[string]any) error {
	app, _ := ch["app"].(string)
	if ch["state"] != "cleared" || s.unsigned[app] {
		return nil
	}
	str := func(k string) string { v, _ := ch[k].(string); return v }
	key, tree := s.pinned, str("tree_digest")
	if s.otherKey[app] {
		key = s.other
	}
	if s.otherTree[app] {
		tree = "sha256:" + strings.Repeat("0123456789abcdef", 4)
	}
	now := time.Now()
	tok, err := token.Issue(ctx, key, token.Claims{Type: token.Type, Issuer: "clearance", Subject: str("id"), IssuedAt: now.Unix(),
		Expires: now.Add(15 * time.Minute).Unix(), Nonce: "smoke", Clearance: token.Clearance{ID: str("id"), ClearedBy: "policy"},
		Subjects: token.Subjects{Kind: "manifest-tree", Repo: str("repo"), Commit: str("head"), TreeRoot: tree},
		Target:   token.Target{Cluster: str("cluster"), Env: str("env"), App: app}, Tier: ch["tier"].(int)})
	if err != nil {
		return err
	}
	ch["token"] = map[string]any{"nonce": "smoke", "key_id": tok.KeyID, "jwt": tok.JWT, "dsse": tok.Envelope,
		"issued_at": now.UTC().Format(time.RFC3339), "expires_at": now.Add(15 * time.Minute).UTC().Format(time.RFC3339)}
	return nil
}

// read is a held change as it is now, or nil.
func (s *signing) read(id string) map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.held[id] == nil {
		return nil
	}
	out := map[string]any{}
	for k, v := range s.held[id] {
		out[k] = v
	}
	return out
}

func (s *signing) release(ctx context.Context, app string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	was := s.held[heldID(app)]
	if was == nil {
		return fmt.Errorf("no held change of app %q", app)
	}
	ch := map[string]any{}
	for k, v := range was {
		ch[k] = v
	}
	ch["state"], ch["cleared_by"] = "cleared", "person:double"
	if err := s.sign(ctx, ch); err != nil {
		return err
	}
	s.held[heldID(app)] = ch
	return nil
}

func (s *signing) routes(mux *http.ServeMux, authorized func(*http.Request) bool) {
	write := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(v)
	}
	mux.HandleFunc("GET /v1/keys", func(w http.ResponseWriter, r *http.Request) {
		var out token.JWKS
		for _, k := range []*token.KeySigner{s.other, s.pinned} {
			j, err := token.PublicJWK(k.Public())
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			out.Keys = append(out.Keys, j)
		}
		write(w, out)
	})
	mux.HandleFunc("GET /pin", func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, s.pinned.KeyID()) })
	mux.HandleFunc("POST /release/{app}", func(w http.ResponseWriter, r *http.Request) {
		if err := s.release(r.Context(), r.PathValue("app")); err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		fmt.Fprintln(w, "released")
	})
	// The long poll: the change once its state is not the one the caller knows, or as it is when the time is up.
	mux.HandleFunc("GET /v1/clearances/{id}/wait", func(w http.ResponseWriter, r *http.Request) {
		if !authorized(r) {
			http.Error(w, `{"error":"a bearer token is required"}`, http.StatusUnauthorized)
			return
		}
		secs, _ := strconv.Atoi(r.URL.Query().Get("timeout"))
		end := time.Now().Add(time.Duration(min(max(secs, 1), 60)) * time.Second)
		for {
			ch := s.read(r.PathValue("id"))
			if ch == nil {
				http.Error(w, `{"error":"no such change"}`, http.StatusNotFound)
				return
			}
			changed := ch["state"] != r.URL.Query().Get("state")
			if changed || !time.Now().Before(end) {
				ch["changed"] = changed
				write(w, ch)
				return
			}
			select {
			case <-r.Context().Done():
				return
			case <-time.After(200 * time.Millisecond):
			}
		}
	})
}
