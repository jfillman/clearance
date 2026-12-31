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
// as cleared before that, but POST /clear-renders/{app} opens the gap that a real clear has: a render (POST /v1/clearances) is
// answered as cleared, while the wait Job still reads the change as held, until the release. POST /deny/{app} denies the held change, for
// both. POST /hold/{app} forgets the change, so the app's next one is held again. POST /supersede/{app} ends the change, and the next
// render gets a new one. POST /fail/{app} answers the wait Job's reads of the change with "denied", while a render still reads it as
// held. POST /elsewhere/{app}/on answers every render as cleared by another commit's change and leaves the app's own one held, until
// /elsewhere/{app}/off. An app can be in -hold and in one of the lists above.
type signing struct {
	pinned, other                          *token.KeySigner
	unsigned, otherKey, otherTree, holding map[string]bool

	mu           sync.Mutex
	held         map[string]map[string]any // change id -> the answer
	clearRenders map[string]time.Time      // apps whose renders are answered as cleared before the release, and since when
	superseded   map[string]int            // app -> how many of its changes were superseded
	failing      map[string]bool           // changes whose wait Job reads "denied"
	elsewhere    map[string]bool           // apps whose renders another commit's change clears
}

func newSigning(unsigned, otherKey, otherTree, holding string) (*signing, error) {
	s := &signing{unsigned: set(unsigned), otherKey: set(otherKey), otherTree: set(otherTree), holding: set(holding), held: map[string]map[string]any{},
		clearRenders: map[string]time.Time{}, superseded: map[string]int{}, failing: map[string]bool{}, elsewhere: map[string]bool{}}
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

// id is the app's change now: a new one after each /supersede. The caller holds mu.
func (s *signing) id(app string) string {
	if n := s.superseded[app]; n > 0 {
		return heldID(app) + "-" + strconv.Itoa(n)
	}
	return heldID(app)
}

// answer puts the token of a cleared change into ch, the double's answer, or holds the change of a -hold app.
func (s *signing) answer(ctx context.Context, ch map[string]any) error {
	app, _ := ch["app"].(string)
	if ch["state"] == "cleared" && s.holding[app] {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.elsewhere[app] {
			at := time.Now().Add(-time.Hour).UTC()
			ch["id"], ch["pr"], ch["head"], ch["cleared_by"] = "chg-elsewhere-"+app, 7, strings.Repeat("9", 40), "people"
			ch["created_at"], ch["decided_at"] = at.Format(time.RFC3339Nano), at.Add(time.Minute).Format(time.RFC3339Nano)
			return s.sign(ctx, ch)
		}
		ch["id"] = s.id(app)
		was := s.held[s.id(app)]
		if was != nil {
			ch["created_at"] = was["created_at"]
		}
		if was != nil && was["state"] == "denied" {
			ch["state"], ch["deny_reason"] = "denied", was["deny_reason"]
			return nil
		}
		if was != nil && (was["state"] == "cleared" || !s.clearRenders[app].IsZero()) {
			// As the core says it: cleared by people, at a time after the change was registered.
			ch["cleared_by"], ch["decided_at"] = "people", was["decided_at"]
			if at := s.clearRenders[app]; !at.IsZero() {
				ch["decided_at"] = at.Format(time.RFC3339Nano)
			}
			return s.sign(ctx, ch)
		}
		ch["state"], ch["tier"] = "holding", 2
		if was == nil {
			ch["created_at"] = time.Now().UTC().Format(time.RFC3339Nano)
		}
		s.held[s.id(app)] = ch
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
	if s.failing[id] {
		out["state"] = "denied"
	}
	return out
}

// supersede ends the app's held change; its next render is another change.
func (s *signing) supersede(app string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	was := s.held[s.id(app)]
	if was == nil || was["state"] != "holding" {
		return fmt.Errorf("no held change of app %q", app)
	}
	ch := map[string]any{} // a copy: a render may still be writing the old answer
	for k, v := range was {
		ch[k] = v
	}
	ch["state"] = "superseded"
	s.held[s.id(app)] = ch
	s.superseded[app]++
	delete(s.clearRenders, app) // it was for the change that ended
	return nil
}

// fail lets the wait Job of the app's held change read "denied".
func (s *signing) fail(app string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.held[s.id(app)] == nil {
		return fmt.Errorf("no held change of app %q", app)
	}
	s.failing[s.id(app)] = true
	return nil
}

func (s *signing) setElsewhere(app string, on bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.elsewhere[app] = on
}

func (s *signing) release(ctx context.Context, app string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	was := s.held[s.id(app)]
	if was == nil {
		return fmt.Errorf("no held change of app %q", app)
	}
	ch := map[string]any{}
	for k, v := range was {
		ch[k] = v
	}
	ch["state"], ch["cleared_by"] = "cleared", "people"
	ch["decided_at"] = time.Now().UTC().Format(time.RFC3339Nano)
	if at := s.clearRenders[app]; !at.IsZero() {
		ch["decided_at"] = at.Format(time.RFC3339Nano)
	}
	if err := s.sign(ctx, ch); err != nil {
		return err
	}
	s.held[s.id(app)] = ch
	return nil
}

// deny denies the app's held change.
func (s *signing) deny(app string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	was := s.held[s.id(app)]
	if was == nil {
		return fmt.Errorf("no held change of app %q", app)
	}
	ch := map[string]any{}
	for k, v := range was {
		ch[k] = v
	}
	ch["state"], ch["deny_reason"] = "denied", "denied by the test double"
	ch["decided_at"] = time.Now().UTC().Format(time.RFC3339Nano)
	s.held[s.id(app)] = ch
	return nil
}

// openGap answers the app's renders as cleared from now on, while its wait Job still reads the change as held.
func (s *signing) openGap(app string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.held[s.id(app)] == nil {
		return fmt.Errorf("no held change of app %q", app)
	}
	s.clearRenders[app] = time.Now().UTC()
	return nil
}

// hold forgets the app's change: the next one is held.
func (s *signing) hold(app string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.held, s.id(app))
	delete(s.failing, s.id(app))
	delete(s.clearRenders, app)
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
	mux.HandleFunc("POST /clear-renders/{app}", func(w http.ResponseWriter, r *http.Request) {
		if err := s.openGap(r.PathValue("app")); err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		fmt.Fprintln(w, "renders are answered as cleared")
	})
	mux.HandleFunc("POST /deny/{app}", func(w http.ResponseWriter, r *http.Request) {
		if err := s.deny(r.PathValue("app")); err != nil {
			http.Error(w, err.Error(), http.StatusNotFound)
			return
		}
		fmt.Fprintln(w, "denied")
	})
	for path, do := range map[string]func(string) error{"supersede": s.supersede, "fail": s.fail} {
		mux.HandleFunc("POST /"+path+"/{app}", func(w http.ResponseWriter, r *http.Request) {
			if err := do(r.PathValue("app")); err != nil {
				http.Error(w, err.Error(), http.StatusNotFound)
				return
			}
			fmt.Fprintln(w, path)
		})
	}
	mux.HandleFunc("POST /elsewhere/{app}/{to}", func(w http.ResponseWriter, r *http.Request) {
		to := r.PathValue("to")
		if to != "on" && to != "off" {
			http.Error(w, "on or off", http.StatusBadRequest)
			return
		}
		s.setElsewhere(r.PathValue("app"), to == "on")
		fmt.Fprintln(w, "another commit's change answers:", to)
	})
	mux.HandleFunc("POST /hold/{app}", func(w http.ResponseWriter, r *http.Request) {
		s.hold(r.PathValue("app"))
		fmt.Fprintln(w, "the next change is held")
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
