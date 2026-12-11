package backstage

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

// catalogStub answers by-name user lookups from users (user name -> memberOf group refs) and by-query lookups with
// query (status, body); it records every by-query request's filters.
type catalogStub struct {
	mu      sync.Mutex
	users   map[string][]string
	status  int
	body    string
	filters [][]string
	queries int
}

func (s *catalogStub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if n, ok := strings.CutPrefix(r.URL.Path, "/api/catalog/entities/by-name/user/default/"); ok {
		g, ok := s.users[n]
		if !ok {
			w.WriteHeader(404)
			return
		}
		rels := ""
		for _, ref := range g {
			if rels != "" {
				rels += ","
			}
			rels += `{"type":"memberOf","targetRef":"` + ref + `"}`
		}
		_, _ = w.Write([]byte(`{"relations":[` + rels + `]}`))
		return
	}
	if r.URL.Path == "/api/catalog/entities/by-query" {
		s.queries++
		s.filters = append(s.filters, r.URL.Query()["filter"])
		if s.status != 0 {
			w.WriteHeader(s.status)
		}
		_, _ = w.Write([]byte(s.body))
		return
	}
	w.WriteHeader(404)
}

func (s *catalogStub) nQueries() int { s.mu.Lock(); defer s.mu.Unlock(); return s.queries }

func newOwnership(t *testing.T, s *catalogStub, withDir bool, c *clock) *Ownership {
	t.Helper()
	srv := httptest.NewServer(s)
	t.Cleanup(srv.Close)
	cat := NewCatalog(srv.URL, tokenFile(t, "tok"), 200*time.Millisecond, quiet)
	var d *Directory
	if withDir {
		d = NewDirectory(cat, 0, c.now)
	}
	return NewOwnership(cat, d, time.Minute, c.now)
}

// A person's apps are the Components owned by the person or any of their groups: the query carries one filter per
// owner, sorted, and the answer is lower-cased, de-duplicated and sorted.
func TestOwnershipAppsQueriesPersonAndGroupsAndSortsAnswer(t *testing.T) {
	s := &catalogStub{
		users: map[string][]string{"dana": {"group:default/zeta", "group:default/alpha"}},
		body:  `{"items":[{"metadata":{"name":"Web"}},{"metadata":{"name":"api"}},{"metadata":{"name":"WEB"}},{"metadata":{}},{"metadata":{"name":""}},{}]}`,
	}
	o := newOwnership(t, s, true, &clock{t: time.Unix(0, 0)})
	got := o.Apps(context.Background(), "user:dana")
	if want := []string{"api", "web"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("apps %v, want %v", got, want)
	}
	want := []string{
		"kind=component,spec.owner=group:default/alpha",
		"kind=component,spec.owner=group:default/zeta",
		"kind=component,spec.owner=user:default/dana",
	}
	if len(s.filters) != 1 || !reflect.DeepEqual(s.filters[0], want) {
		t.Fatalf("filters %v, want %v", s.filters, want)
	}
}

// With no directory the person alone is the owner: a group's apps are never claimed.
func TestOwnershipWithoutDirectoryQueriesOnlyThePerson(t *testing.T) {
	s := &catalogStub{body: `{"items":[{"metadata":{"name":"mine"}}]}`}
	o := newOwnership(t, s, false, &clock{t: time.Unix(0, 0)})
	if got := o.Apps(context.Background(), "user:dana"); !reflect.DeepEqual(got, []string{"mine"}) {
		t.Fatal(got)
	}
	if want := [][]string{{"kind=component,spec.owner=user:default/dana"}}; !reflect.DeepEqual(s.filters, want) {
		t.Fatalf("filters %v", s.filters)
	}
}

// Anything that is not a person, or whose name is not an entity name, is no apps and asks nothing.
func TestOwnershipRejectsNonPeopleWithoutAskingTheCatalog(t *testing.T) {
	s := &catalogStub{body: `{"items":[{"metadata":{"name":"everything"}}]}`}
	o := newOwnership(t, s, true, &clock{t: time.Unix(0, 0)})
	for _, p := range []string{"", "dana", "user:", "group:default/x", "user:../x", "user:a b", "user:İ", "ns/sa", "USER:dana"} {
		if got := o.Apps(context.Background(), p); len(got) != 0 {
			t.Errorf("%q: %v", p, got)
		}
	}
	if s.nQueries() != 0 {
		t.Fatalf("%d queries for non-people", s.nQueries())
	}
}

// Every failure is no apps (fail closed: nothing is claimed for the person), and it is cached for the TTL.
func TestOwnershipFailuresAreNoApps(t *testing.T) {
	good := `{"items":[{"metadata":{"name":"secret"}}]}`
	for name, c := range map[string]struct {
		status int
		body   string
	}{
		"500":          {500, good},
		"403":          {403, good},
		"404":          {404, good},
		"not json":     {0, `<html>`},
		"empty":        {0, ``},
		"a list":       {0, `[1]`},
		"items wrong":  {0, `{"items":"x"}`},
		"no items":     {0, `{}`},
		"items null":   {0, `{"items":null}`},
		"truncated":    {0, `{"items":[{"metadata":{"name":"secret"}}`},
		"too large":    {0, `{"items":[],"pad":"` + strings.Repeat("x", MaxBody) + `"}`},
		"redirect-ish": {302, good},
	} {
		t.Run(name, func(t *testing.T) {
			s := &catalogStub{status: c.status, body: c.body}
			o := newOwnership(t, s, false, &clock{t: time.Unix(0, 0)})
			for range 2 {
				if got := o.Apps(context.Background(), "user:dana"); len(got) != 0 {
					t.Fatalf("got %v", got)
				}
			}
			if s.nQueries() != 1 {
				t.Fatalf("%d queries, want 1 (failure cached)", s.nQueries())
			}
		})
	}
}

func TestOwnershipUnreachableAndHungCatalogAreNoApps(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	u := srv.URL
	srv.Close()
	cat := NewCatalog(u, tokenFile(t, "x"), 0, quiet)
	if got := NewOwnership(cat, nil, 0, nil).Apps(context.Background(), "user:dana"); len(got) != 0 {
		t.Fatal(got)
	}
	hang := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
	defer hang.Close()
	start := time.Now()
	cat = NewCatalog(hang.URL, tokenFile(t, "x"), 100*time.Millisecond, quiet)
	if got := NewOwnership(cat, nil, 0, nil).Apps(context.Background(), "user:dana"); len(got) != 0 {
		t.Fatal(got)
	}
	if time.Since(start) > 3*time.Second {
		t.Fatal("the deadline did not cut the call off")
	}
}

// The cache keeps an answer until exactly the TTL, then asks again and picks up the catalog's new answer; the caller
// cannot corrupt the cache through the returned slice.
func TestOwnershipCacheExpiryRefreshesAndIsolatesCallers(t *testing.T) {
	s := &catalogStub{body: `{"items":[{"metadata":{"name":"one"}}]}`}
	c := &clock{t: time.Unix(1000, 0)}
	o := newOwnership(t, s, false, c)
	ctx := context.Background()
	a := o.Apps(ctx, "user:dana")
	a[0] = "tampered"
	if got := o.Apps(ctx, "user:dana"); !reflect.DeepEqual(got, []string{"one"}) || s.nQueries() != 1 {
		t.Fatalf("got %v after %d queries", got, s.nQueries())
	}
	s.mu.Lock()
	s.body = `{"items":[{"metadata":{"name":"two"}}]}`
	s.mu.Unlock()
	c.add(time.Minute - time.Nanosecond)
	if got := o.Apps(ctx, "user:dana"); !reflect.DeepEqual(got, []string{"one"}) {
		t.Fatalf("one ns before the TTL: %v", got)
	}
	c.add(time.Nanosecond)
	if got := o.Apps(ctx, "user:dana"); !reflect.DeepEqual(got, []string{"two"}) || s.nQueries() != 2 {
		t.Fatalf("at the TTL: %v after %d queries", got, s.nQueries())
	}
}

// A failed answer expires like any other, so a recovered catalog is picked up.
func TestOwnershipRecoversAfterTTL(t *testing.T) {
	s := &catalogStub{status: 500, body: `{"items":[{"metadata":{"name":"back"}}]}`}
	c := &clock{t: time.Unix(0, 0)}
	o := newOwnership(t, s, false, c)
	if got := o.Apps(context.Background(), "user:dana"); len(got) != 0 {
		t.Fatal(got)
	}
	s.mu.Lock()
	s.status = 0
	s.mu.Unlock()
	c.add(time.Minute)
	if got := o.Apps(context.Background(), "user:dana"); !reflect.DeepEqual(got, []string{"back"}) {
		t.Fatal(got)
	}
}

func TestOwnershipDefaultTTLWhenNonPositive(t *testing.T) {
	c := &clock{t: time.Unix(0, 0)}
	o := NewOwnership(NewCatalog("http://x", "", 0, quiet), nil, -1, c.now)
	if o.cache.ttl != OwnershipTTL {
		t.Fatal(o.cache.ttl)
	}
	if NewOwners(NewCatalog("http://x", "", 0, quiet), 0, nil).cache.ttl != OwnersTTL {
		t.Fatal("owners ttl")
	}
	if NewDirectory(NewCatalog("http://x", "", 0, quiet), 0, nil).cache.ttl != DirectoryTTL {
		t.Fatal("directory ttl")
	}
}

// The filter values reach the catalog escaped: a group ref cannot add a filter of its own.
func TestOwnershipFilterIsEscaped(t *testing.T) {
	var raw string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/catalog/entities/by-query" {
			raw = r.URL.RawQuery
			_, _ = w.Write([]byte(`{"items":[]}`))
			return
		}
		_, _ = w.Write([]byte(`{"relations":[{"type":"memberOf","targetRef":"group:default/a&filter=kind=component,spec.owner=x"}]}`))
	}))
	defer srv.Close()
	cat := NewCatalog(srv.URL, tokenFile(t, "x"), 0, quiet)
	NewOwnership(cat, NewDirectory(cat, 0, nil), 0, nil).Apps(context.Background(), "user:dana")
	q, err := url.ParseQuery(raw)
	if err != nil {
		t.Fatal(err)
	}
	if len(q["filter"]) != 2 {
		t.Fatalf("filters %q: an injected ref made a third", q["filter"])
	}
}

func TestTruthy(t *testing.T) {
	for _, c := range []struct {
		v    any
		want bool
	}{
		{nil, false}, {false, false}, {true, true}, {"", false}, {"x", true},
		{[]any{}, false}, {[]any{1}, true}, {map[string]any{}, false}, {map[string]any{"a": 1}, true},
		{3.5, true}, {0.0, true}, // a float64 (not json.Number) falls to the default: true
	} {
		if got := truthy(c.v); got != c.want {
			t.Errorf("%#v: %v", c.v, got)
		}
	}
}

func TestTruthyJSONNumbers(t *testing.T) {
	for s, want := range map[string]bool{"0": false, "0.0": false, "5": true, "-1": true, "1e999": true} {
		if got := truthy(jsonNumber(s)); got != want {
			t.Errorf("%s: %v", s, got)
		}
	}
}

func jsonNumber(s string) json.Number { return json.Number(s) }
