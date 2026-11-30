package issuerkeys

import (
	"context"
	"errors"
	"strings"
	"testing"
)

const eks = "https://oidc.eks.region-a.amazonaws.com/id/ABCDEF0123456789"

func TestKeySetURL(t *testing.T) {
	for _, c := range []struct {
		name string
		in   Issuer
		want string
	}{
		{"eks by type", Issuer{URL: "https://x.example/a/", Type: TypeEKS}, "https://x.example/a/keys"},
		{"eks by shape", Issuer{URL: eks}, eks + "/keys"},
		{"keys (Dex)", Issuer{URL: "https://dex.example/dex/", Type: TypeKeys}, "https://dex.example/dex/keys"},
		{"kubeadm", Issuer{URL: "https://10.0.0.1:6443", Type: TypeKubeadm}, "https://10.0.0.1:6443/openid/v1/jwks"},
		{"in-cluster issuer", Issuer{URL: "https://kubernetes.default.svc", Type: TypeKubeadm}, "https://kubernetes.default.svc/openid/v1/jwks"},
		{"published", Issuer{URL: "https://pub.example/oidc/a/", Type: TypePublished}, "https://pub.example/oidc/a/jwks.json"},
		{"explicit", Issuer{URL: "https://i.example", Type: TypeExplicit, ExplicitURL: "https://i.example/custom/keys"}, "https://i.example/custom/keys"},
		{"explicit beats the type", Issuer{URL: eks, Type: TypeEKS, ExplicitURL: "https://k.example/jwks"}, "https://k.example/jwks"},
		{"explicit beats an unknown type", Issuer{URL: "https://i", Type: "weird", ExplicitURL: "https://k.example/jwks"}, "https://k.example/jwks"},
		{"explicit with no issuer", Issuer{ExplicitURL: "http://k.example/jwks"}, "http://k.example/jwks"},
		{"surrounding blanks", Issuer{URL: " https://x.example/a/ ", Type: " eks ", ExplicitURL: " "}, "https://x.example/a/keys"},
		{"no issuer", Issuer{}, ""},
		{"no issuer, a type but no demand for a URL", Issuer{Type: TypeEKS}, ""},
		{"a valid override with a port, a path and a query", Issuer{ExplicitURL: "http://10.0.0.1:8080/jwks?x=1"}, "http://10.0.0.1:8080/jwks?x=1"},
		{"an IPv6 override", Issuer{ExplicitURL: "https://[::1]:8443/keys"}, "https://[::1]:8443/keys"},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, err := c.in.KeySetURL()
			if err != nil || got != c.want {
				t.Fatalf("%+v: %q, %v; want %q", c.in, got, err, c.want)
			}
		})
	}
}

func TestKeySetURLRefusals(t *testing.T) {
	for _, c := range []struct {
		name string
		in   Issuer
		want error
	}{
		{"an unknown type with no explicit URL", Issuer{URL: "https://idp.example/x", Type: "weird"}, ErrUnknownType},
		{"no type on a non-EKS issuer", Issuer{URL: "https://idp.example/x"}, ErrUnknownIssuer},
		{"explicit without a URL", Issuer{URL: "https://idp.example/x", Type: TypeExplicit}, ErrNoExplicitURL},
		{"an explicit URL that is not a URL", Issuer{URL: "https://idp.example/x", ExplicitURL: "ftp:/nope"}, ErrBadURL},
		{"an explicit URL with a space", Issuer{URL: "https://idp.example/x", ExplicitURL: "https://a.example/a b"}, ErrBadURL},
		{"a near-EKS issuer is not EKS", Issuer{URL: "https://oidc.eks.region-a.amazonaws.com.example/id/AB"}, ErrUnknownIssuer},
		{"an EKS issuer with a path after the id", Issuer{URL: eks + "/x"}, ErrUnknownIssuer},
		{"an explicit URL with a bad authority", Issuer{URL: "https://idp.example/x", ExplicitURL: "https://["}, ErrBadURL},
		{"an explicit URL with no host", Issuer{URL: "https://idp.example/x", ExplicitURL: "https:///keys"}, ErrBadURL},
		{"an explicit URL with a bad port", Issuer{ExplicitURL: "https://a.example:port/k"}, ErrBadURL},
		{"explicit type with nothing at all", Issuer{Type: TypeExplicit}, ErrNoExplicitURL},
		{"explicit type, blank URLs", Issuer{URL: " ", Type: " explicit ", ExplicitURL: " "}, ErrNoExplicitURL},
		{"an oidc issuer needs discovery", Issuer{URL: "https://dex.example/dex", Type: TypeOIDC}, ErrDiscoveryRequired},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, err := c.in.KeySetURL()
			if got != "" || !errors.Is(err, c.want) {
				t.Fatalf("%+v: %q, %v; want %v", c.in, got, err, c.want)
			}
		})
	}
	// the message lists the types by name
	_, err := Issuer{URL: "https://idp.example/x"}.KeySetURL()
	if !strings.Contains(err.Error(), "eks, oidc, keys, kubeadm, published, explicit") {
		t.Fatal(err)
	}
}

func TestTypesIsACopy(t *testing.T) {
	a := Types()
	a[0] = "tampered"
	if Types()[0] != TypeEKS || len(Types()) != 6 {
		t.Fatal("Types shares its slice")
	}
}

func TestOIDCNeedsDiscovery(t *testing.T) {
	// an explicit URL still wins over discovery
	if got, err := (Issuer{URL: "https://dex.example/dex", Type: TypeOIDC, ExplicitURL: "https://dex.example/k"}).KeySetURL(); err != nil || got != "https://dex.example/k" {
		t.Fatalf("explicit: %q, %v", got, err)
	}
	if got := DiscoveryURL("https://dex.example/dex/"); got != "https://dex.example/dex/.well-known/openid-configuration" {
		t.Fatalf("DiscoveryURL = %q", got)
	}
}

func TestResolve(t *testing.T) {
	serve := func(doc string, err error) (Fetcher, *[]string) {
		var asked []string
		return func(_ context.Context, u string) ([]byte, error) { asked = append(asked, u); return []byte(doc), err }, &asked
	}
	ctx := context.Background()
	dex := Issuer{URL: "https://dex.example/dex", Type: TypeOIDC}
	fetch, asked := serve(`{"issuer":"https://dex.example/dex","jwks_uri":"https://dex.example/dex/keys"}`, nil)
	if got, err := dex.Resolve(ctx, fetch); err != nil || got != "https://dex.example/dex/keys" {
		t.Fatalf("oidc: %q, %v", got, err)
	}
	if len(*asked) != 1 || (*asked)[0] != "https://dex.example/dex/.well-known/openid-configuration" {
		t.Fatalf("asked %v", *asked)
	}
	// the other types and an explicit URL never fetch
	fetch, asked = serve("", errors.New("must not be called"))
	for _, in := range []Issuer{{URL: eks}, {URL: "https://k", Type: TypeKubeadm}, {URL: "https://p", Type: TypePublished}, {URL: "https://d", Type: TypeKeys},
		{URL: "https://d", Type: TypeOIDC, ExplicitURL: "https://d/k"}} {
		if _, err := in.Resolve(ctx, fetch); err != nil {
			t.Errorf("%+v: %v", in, err)
		}
	}
	if len(*asked) != 0 {
		t.Fatalf("fetched %v", *asked)
	}
	// a refusal of KeySetURL passes through unchanged
	if _, err := (Issuer{URL: "https://x"}).Resolve(ctx, nil); !errors.Is(err, ErrUnknownIssuer) {
		t.Errorf("err = %v", err)
	}
	for name, c := range map[string]struct {
		doc string
		err error
		f   bool
	}{
		"fetch fails":             {"", errors.New("down"), true},
		"not JSON":                {"<html>", nil, true},
		"another issuer":          {`{"issuer":"https://evil.example","jwks_uri":"https://evil.example/k"}`, nil, true},
		"no jwks_uri":             {`{"issuer":"https://dex.example/dex"}`, nil, true},
		"jwks_uri not a URL":      {`{"issuer":"https://dex.example/dex","jwks_uri":"file:///etc"}`, nil, true},
		"issuer not a string":     {`{"issuer":1,"jwks_uri":"https://dex.example/k"}`, nil, true},
		"no fetch function given": {"", nil, false},
	} {
		f, _ := serve(c.doc, c.err)
		if !c.f {
			f = nil
		}
		if got, err := dex.Resolve(ctx, f); !errors.Is(err, ErrDiscovery) || got != "" {
			t.Errorf("%s: %q, %v", name, got, err)
		}
	}
}

// OpenID Connect Discovery: the document's issuer is identical to the issuer used to find it. A trailing "/" is not ignored.
func TestResolveMatchesTheDocumentsIssuerExactly(t *testing.T) {
	ctx := context.Background()
	serve := func(doc string) Fetcher {
		return func(context.Context, string) ([]byte, error) { return []byte(doc), nil }
	}
	for _, c := range []struct {
		name, configured, advertised string
		ok                           bool
	}{
		{"identical", "https://idp.example/tenant", "https://idp.example/tenant", true},
		{"identical with a slash", "https://idp.example/tenant/", "https://idp.example/tenant/", true},
		{"advertised has a slash", "https://idp.example/tenant", "https://idp.example/tenant/", false},
		{"configured has a slash", "https://idp.example/tenant/", "https://idp.example/tenant", false},
		{"another case", "https://idp.example/tenant", "https://idp.example/Tenant", false},
	} {
		doc := `{"issuer":"` + c.advertised + `","jwks_uri":"https://idp.example/keys"}`
		got, err := Issuer{URL: c.configured, Type: TypeOIDC}.Resolve(ctx, serve(doc))
		if c.ok && (err != nil || got != "https://idp.example/keys") {
			t.Errorf("%s: %q, %v", c.name, got, err)
		}
		if !c.ok && (!errors.Is(err, ErrDiscovery) || got != "") {
			t.Errorf("%s: %q, %v", c.name, got, err)
		}
	}
	// the request URL still drops the slash
	var asked string
	_, _ = Issuer{URL: "https://idp.example/tenant/", Type: TypeOIDC}.Resolve(ctx, func(_ context.Context, u string) ([]byte, error) { asked = u; return nil, errors.New("x") })
	if asked != "https://idp.example/tenant/.well-known/openid-configuration" {
		t.Errorf("asked %q", asked)
	}
}

func TestParseDiscovery(t *testing.T) {
	if d, err := ParseDiscovery([]byte(`{"issuer":"https://a","jwks_uri":"https://a/k","extra":[1]}`)); err != nil || d.Issuer != "https://a" || d.JWKSURI != "https://a/k" {
		t.Fatalf("%+v, %v", d, err)
	}
	for _, bad := range []string{``, `null`, `[]`, `{}`, `{"issuer":""}`, `{"issuer":"a"} x`, `{"issuer":"a","jwks_uri":"x"}`, `{"issuer":"a","jwks_uri":"https://["}`, `{"issuer":"a","jwks_uri":"https:///k"}`, `{"issuer":["a"]}`,
		`{"issuer":"` + strings.Repeat("a", MaxDiscoveryBytes) + `"}`} {
		if _, err := ParseDiscovery([]byte(bad)); !errors.Is(err, ErrDiscovery) {
			t.Errorf("%.40q: %v", bad, err)
		}
	}
}

func FuzzParseDiscovery(f *testing.F) {
	for _, s := range []string{`{"issuer":"https://a","jwks_uri":"https://a/k"}`, `{}`, `null`, `{"issuer":1}`, `{"issuer":"a","jwks_uri":"ftp://x"}`, ``} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		d, err := ParseDiscovery(raw)
		if err != nil {
			if !errors.Is(err, ErrDiscovery) {
				t.Fatalf("an error outside the contract: %v", err)
			}
			return
		}
		if d.Issuer == "" || (d.JWKSURI != "" && !isHTTPURL(d.JWKSURI)) {
			t.Fatalf("accepted %+v from %q", d, raw)
		}
	})
}

func FuzzKeySetURL(f *testing.F) {
	f.Add(eks, "", "")
	f.Add("https://a", "kubeadm", "")
	f.Add("https://a", "weird", "")
	f.Add("", "", "ftp://x")
	f.Add("", "", "https://[")
	f.Add("", "explicit", "")
	f.Fuzz(func(t *testing.T, issuer, typ, explicit string) {
		in := Issuer{URL: issuer, Type: Type(typ), ExplicitURL: explicit}
		u, err := in.KeySetURL()
		if err != nil {
			if u != "" {
				t.Fatalf("a refusal with URL %q", u)
			}
			ok := false
			for _, e := range []error{ErrDiscoveryRequired, ErrUnknownType, ErrUnknownIssuer, ErrNoExplicitURL, ErrBadURL} {
				ok = ok || errors.Is(err, e)
			}
			if !ok {
				t.Fatalf("an error outside the contract: %v", err)
			}
			return
		}
		if strings.TrimSpace(explicit) != "" && !isHTTPURL(u) {
			t.Fatalf("explicit %q answered with %q", explicit, u)
		}
		// an unknown type is never answered with a guess, unless an explicit URL was given
		tt := Type(strings.TrimSpace(typ))
		if strings.TrimSpace(explicit) == "" && strings.TrimSpace(issuer) != "" && tt != "" && !known(tt) {
			t.Fatalf("an unknown type %q answered %q", typ, u)
		}
	})
}
