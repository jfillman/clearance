package issuerkeys

import (
	"context"
	"errors"
	"strings"
	"testing"
)

const eks = "https://oidc.eks.region-a.amazonaws.com/id/ABCDEF0123456789"

func TestJWKSURL(t *testing.T) {
	for _, c := range []struct {
		name, issuer, typ, explicit, want string
	}{
		{"eks by type", "https://x.example/a/", "eks", "", "https://x.example/a/keys"},
		{"eks by shape", eks, "", "", eks + "/keys"},
		{"keys (Dex)", "https://dex.example/dex/", "keys", "", "https://dex.example/dex/keys"},
		{"kubeadm", "https://10.0.0.1:6443", "kubeadm", "", "https://10.0.0.1:6443/openid/v1/jwks"},
		{"in-cluster issuer", "https://kubernetes.default.svc", "kubeadm", "", "https://kubernetes.default.svc/openid/v1/jwks"},
		{"published", "https://pub.example/oidc/a/", "published", "", "https://pub.example/oidc/a/jwks.json"},
		{"explicit", "https://i.example", "explicit", "https://i.example/custom/keys", "https://i.example/custom/keys"},
		{"explicit beats the type", eks, "eks", "https://k.example/jwks", "https://k.example/jwks"},
		{"explicit with no issuer", "", "", "http://k.example/jwks", "http://k.example/jwks"},
		{"surrounding blanks", " https://x.example/a/ ", " eks ", " ", "https://x.example/a/keys"},
		{"no issuer", "", "", "", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, err := JWKSURL(c.issuer, c.typ, c.explicit)
			if err != nil || got != c.want {
				t.Fatalf("JWKSURL(%q, %q, %q) = %q, %v; want %q", c.issuer, c.typ, c.explicit, got, err, c.want)
			}
		})
	}
}

func TestJWKSURLRefusals(t *testing.T) {
	for _, c := range []struct {
		name, issuer, typ, explicit, want string
	}{
		{"an unknown type with no explicit URL", "https://idp.example/x", "weird", "", "not one of"},
		{"no type on a non-EKS issuer", "https://idp.example/x", "", "", "not an EKS issuer"},
		{"explicit without a URL", "https://idp.example/x", "explicit", "", "needs a JWKS URL"},
		{"an explicit URL that is not a URL", "https://idp.example/x", "", "ftp:/nope", "http(s) URL"},
		{"an explicit URL with a space", "https://idp.example/x", "", "https://a.example/a b", "http(s) URL"},
		{"a near-EKS issuer is not EKS", "https://oidc.eks.region-a.amazonaws.com.example/id/AB", "", "", "not an EKS issuer"},
		{"an EKS issuer with a path after the id", eks + "/x", "", "", "not an EKS issuer"},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, err := JWKSURL(c.issuer, c.typ, c.explicit)
			if err == nil || got != "" || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("JWKSURL = %q, %v; want a refusal mentioning %q", got, err, c.want)
			}
		})
	}
}

func TestOIDCNeedsDiscovery(t *testing.T) {
	if _, err := JWKSURL("https://dex.example/dex", "oidc", ""); !errors.Is(err, ErrDiscoveryRequired) {
		t.Fatalf("err = %v", err)
	}
	// an explicit URL still wins over discovery
	if got, err := JWKSURL("https://dex.example/dex", "oidc", "https://dex.example/k"); err != nil || got != "https://dex.example/k" {
		t.Fatalf("explicit: %q, %v", got, err)
	}
	if got := DiscoveryURL("https://dex.example/dex/"); got != "https://dex.example/dex/.well-known/openid-configuration" {
		t.Fatalf("DiscoveryURL = %q", got)
	}
}

func TestResolve(t *testing.T) {
	serve := func(doc string, err error) (func(context.Context, string) ([]byte, error), *[]string) {
		var asked []string
		return func(_ context.Context, u string) ([]byte, error) { asked = append(asked, u); return []byte(doc), err }, &asked
	}
	ctx := context.Background()
	fetch, asked := serve(`{"issuer":"https://dex.example/dex","jwks_uri":"https://dex.example/dex/keys"}`, nil)
	if got, err := Resolve(ctx, "https://dex.example/dex", "oidc", "", fetch); err != nil || got != "https://dex.example/dex/keys" {
		t.Fatalf("oidc: %q, %v", got, err)
	}
	if len(*asked) != 1 || (*asked)[0] != "https://dex.example/dex/.well-known/openid-configuration" {
		t.Fatalf("asked %v", *asked)
	}
	// the other types and an explicit URL never fetch
	fetch, asked = serve("", errors.New("must not be called"))
	for _, c := range [][3]string{{eks, "", ""}, {"https://k", "kubeadm", ""}, {"https://p", "published", ""}, {"https://d", "oidc", "https://d/k"}} {
		if _, err := Resolve(ctx, c[0], c[1], c[2], fetch); err != nil {
			t.Errorf("%v: %v", c, err)
		}
	}
	if len(*asked) != 0 {
		t.Fatalf("fetched %v", *asked)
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
		if got, err := Resolve(ctx, "https://dex.example/dex", "oidc", "", f); err == nil || got != "" {
			t.Errorf("%s: %q, %v", name, got, err)
		}
	}
}

func TestParseDiscovery(t *testing.T) {
	if d, err := ParseDiscovery([]byte(`{"issuer":"https://a","jwks_uri":"https://a/k","extra":[1]}`)); err != nil || d.Issuer != "https://a" || d.JWKSURI != "https://a/k" {
		t.Fatalf("%+v, %v", d, err)
	}
	for _, bad := range []string{``, `null`, `[]`, `{}`, `{"issuer":""}`, `{"issuer":"a"} x`, `{"issuer":"a","jwks_uri":"x"}`, `{"issuer":["a"]}`,
		`{"issuer":"` + strings.Repeat("a", MaxDiscoveryBytes) + `"}`} {
		if _, err := ParseDiscovery([]byte(bad)); err == nil {
			t.Errorf("accepted %.40q", bad)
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
			return
		}
		if d.Issuer == "" || (d.JWKSURI != "" && !httpURL.MatchString(d.JWKSURI)) {
			t.Fatalf("accepted %+v from %q", d, raw)
		}
	})
}

func FuzzJWKSURL(f *testing.F) {
	f.Add(eks, "", "")
	f.Add("https://a", "kubeadm", "")
	f.Add("https://a", "weird", "")
	f.Add("", "", "ftp://x")
	f.Fuzz(func(t *testing.T, issuer, typ, explicit string) {
		u, err := JWKSURL(issuer, typ, explicit)
		if err != nil {
			if u != "" {
				t.Fatalf("a refusal with URL %q", u)
			}
			return
		}
		// no explicit URL and no usable type is never answered with a guess
		if strings.TrimSpace(explicit) == "" && strings.TrimSpace(issuer) != "" && !known(strings.TrimSpace(typ)) && strings.TrimSpace(typ) != "" {
			t.Fatalf("an unknown type %q answered %q", typ, u)
		}
	})
}
