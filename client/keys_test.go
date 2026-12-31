package client_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jfillman/clearance/client"
)

// A key of a kind the client does not know may have anything in its members: the set still reads, and what was sent is told
// apart from what was not.
func TestKeysOfAnotherKind(t *testing.T) {
	const ours = `{"kty":"EC","crv":"P-256","x":"a","y":"b","kid":"k","alg":"ES256","use":"sig"}`
	read := func(t *testing.T, set string, strict bool) ([]client.JWK, error) {
		t.Helper()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(set))
		}))
		defer srv.Close()
		out, err := newClient(t, srv.URL, "", func(o *client.Options) { o.StrictResponses = strict }).Keys(context.Background())
		if err != nil {
			return nil, err
		}
		return out.Keys, nil
	}
	want := client.JWK{Kty: "EC", Crv: "P-256", X: "a", Y: "b", Kid: "k", Alg: "ES256", Use: "sig"}
	for _, strict := range []bool{false, true} {
		got, err := read(t, `{"keys":[{"kty":"NEW","x":7,"pub":[1],"alg":"","use":null},`+ours+`]}`, strict)
		if err != nil || len(got) != 2 || got[1] != want {
			t.Fatalf("strict %v: %+v %v", strict, got, err)
		}
		if k := got[0]; k != (client.JWK{Kty: "NEW", X: "7", Alg: `""`, Use: "null"}) {
			t.Errorf("strict %v: %+v", strict, k)
		}
		if got, err := read(t, `{"keys":[]}`, strict); err != nil || len(got) != 0 {
			t.Errorf("strict %v: an empty set: %v %v", strict, got, err)
		}
		for name, set := range map[string]string{
			"a kty that is a number":  `{"keys":[{"kty":5}]}`,
			"a kty that is null":      `{"keys":[{"kty":null}]}`,
			"an entry that is text":   `{"keys":["x"]}`,
			"keys that are no list":   `{"keys":{}}`,
			"a set that is no object": `[1]`,
		} {
			if got, err := read(t, set, strict); !errors.Is(err, client.ErrBadResponse) {
				t.Errorf("strict %v: %s: %v %v", strict, name, got, err)
			}
		}
	}
	// alg and use make an EC P-256 key another kind too, and then it may have other members, also when decoding is strict.
	for _, other := range []string{`"alg":"ES384"`, `"alg":""`, `"use":"enc"`, `"use":null`} {
		got, err := read(t, `{"keys":[{"kty":"EC","crv":"P-256",`+other+`,"extra":true},`+ours+`]}`, true)
		if err != nil || len(got) != 2 || got[1] != want {
			t.Errorf("strict: %s: %+v %v", other, got, err)
		}
	}
	for _, none := range []string{`,"alg":"ES256"`, `,"use":"sig"`} {
		set := `{"keys":[` + strings.Replace(strings.Replace(ours, none, "", 1), `"kid"`, `"extra":1,"kid"`, 1) + `]}`
		if _, err := read(t, set, true); !errors.Is(err, client.ErrBadResponse) {
			t.Errorf("strict: a key of ours without %s: %v", none, err)
		}
	}
	// In a key of ours x, y and kid must be text, strict or not.
	for _, bad := range []string{`"x":7`, `"y":null`, `"kid":["k"]`} {
		for _, strict := range []bool{false, true} {
			set := `{"keys":[{"kty":"EC","crv":"P-256",` + bad + `},` + ours + `]}`
			if got, err := read(t, set, strict); !errors.Is(err, client.ErrBadResponse) {
				t.Errorf("strict %v: a key of ours with %s: %+v %v", strict, bad, got, err)
			}
		}
	}
	// Strict decoding still refuses a field that a key of ours does not have.
	extra := `{"keys":[` + strings.Replace(ours, `"kid"`, `"extra":1,"kid"`, 1) + `]}`
	if _, err := read(t, extra, true); !errors.Is(err, client.ErrBadResponse) {
		t.Errorf("strict: %v", err)
	}
	if got, err := read(t, extra, false); err != nil || got[0] != want {
		t.Errorf("not strict: %v %v", got, err)
	}
}
