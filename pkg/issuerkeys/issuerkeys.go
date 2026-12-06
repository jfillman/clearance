// Package issuerkeys is the one place an OIDC or service-account issuer becomes the URL of its key set (its JWKS).
// Every consumer that needs a key set for an issuer goes through Issuer (KeySetURL, or Resolve for an issuer that must be
// asked) and none builds "<issuer>/..." itself, so a path guessed in one place cannot disagree with another.
//
// New consumers use four of the issuer types: TypeEKS, TypeOIDC, TypeKubeadm, and an explicit URL (Issuer.ExplicitURL).
// TypeKeys and TypePublished exist only so the Clearance core keeps the offline default key-set URLs it has always had.
//
// An explicit URL always wins. With no type, an EKS issuer is recognised by its shape and any other issuer is refused: a
// guessed path is how a key set gets asked for at an address that answers 403.
//
// The API is small on purpose: an Issuer value and its two methods carry every input, so a new input is a new field, not a
// new signature, and every refusal is an error that errors.Is matches against one of the Err values below.
//
// Stability: Stable (docs/consumers.md): the exported API changes only under the version policy and the deprecation rule.
package issuerkeys

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

// Type says what serves an issuer's keys.
type Type string

// The issuer types.
const (
	// TypeEKS is an EKS cluster's OIDC issuer: <issuer>/keys. An issuer of the EKS shape needs no type.
	TypeEKS Type = "eks"
	// TypeOIDC is an OIDC provider with a discovery document: the jwks_uri of <issuer>/.well-known/openid-configuration.
	// Only Resolve can answer it, because it fetches the document; KeySetURL says so (ErrDiscoveryRequired).
	TypeOIDC Type = "oidc"
	// TypeKubeadm is an API server's own issuer, in-cluster or not: <issuer>/openid/v1/jwks.
	TypeKubeadm Type = "kubeadm"
	// TypeKeys is a provider known to serve its key set at <issuer>/keys (Dex), asked without discovery. It exists to keep
	// the core's offline default for a people's OIDC issuer. New consumers use TypeOIDC, TypeEKS, TypeKubeadm or an explicit
	// URL instead.
	TypeKeys Type = "keys"
	// TypePublished is a public issuer whose key set is published by hand: <issuer>/jwks.json. It exists to keep the core's
	// offline default for another cluster's issuer. New consumers use TypeOIDC, TypeEKS, TypeKubeadm or an explicit URL
	// instead.
	TypePublished Type = "published"
	// TypeExplicit says the key set URL is given (Issuer.ExplicitURL); with no URL it is refused.
	TypeExplicit Type = "explicit"
)

// Types lists every issuer type, in the order messages name them. The slice is a copy.
func Types() []Type {
	return []Type{TypeEKS, TypeOIDC, TypeKeys, TypeKubeadm, TypePublished, TypeExplicit}
}

// MaxDiscoveryBytes caps a discovery document.
const MaxDiscoveryBytes = 1 << 20

// The refusals. Every error this package returns wraps exactly one of them (errors.Is).
var (
	// ErrDiscoveryRequired: the issuer's type is oidc, whose key set URL only its discovery document names. Use Resolve.
	ErrDiscoveryRequired = errors.New("issuerkeys: an oidc issuer's key set URL comes from its discovery document (use Resolve)")
	// ErrUnknownType: the issuer type is not one of Types.
	ErrUnknownType = errors.New("issuerkeys: unknown issuer type")
	// ErrUnknownIssuer: no type, and the issuer is not an EKS issuer, so where it serves its keys cannot be known.
	ErrUnknownIssuer = errors.New("issuerkeys: where the issuer serves its keys is unknown")
	// ErrNoExplicitURL: the type is explicit and no URL was given.
	ErrNoExplicitURL = errors.New("issuerkeys: issuer type explicit needs an explicit URL")
	// ErrBadURL: a URL is not an http(s) URL.
	ErrBadURL = errors.New("issuerkeys: not an http(s) URL")
	// ErrDiscovery: the discovery document could not be fetched, does not parse, names another issuer or has no jwks_uri.
	ErrDiscovery = errors.New("issuerkeys: discovery failed")
)

var (
	eksIssuer = regexp.MustCompile(`^https://oidc\.eks\.[a-z0-9-]+\.amazonaws\.com/id/[0-9A-Fa-f]+$`)
	httpURL   = regexp.MustCompile(`^https?://[^\s]+$`)

	paths = map[Type]string{TypeEKS: "/keys", TypeKeys: "/keys", TypeKubeadm: "/openid/v1/jwks", TypePublished: "/jwks.json"}
)

// Fetcher returns the body of a GET of url, or an error for anything but a successful answer. Resolve calls it, and only
// for an issuer whose type needs discovery.
type Fetcher func(ctx context.Context, url string) ([]byte, error)

// Issuer is what is known of an issuer: its URL (the iss its tokens carry), its type and, when given, the URL of its key
// set. The zero Type means "recognise it by its shape". Blanks around every field are ignored.
type Issuer struct {
	URL         string
	Type        Type
	ExplicitURL string
}

// DiscoveryURL is where an issuer's OIDC discovery document is: <issuer>/.well-known/openid-configuration.
func DiscoveryURL(issuer string) string {
	return strings.TrimRight(strings.TrimSpace(issuer), "/") + "/.well-known/openid-configuration"
}

// KeySetURL is the URL of the issuer's key set, without fetching anything. An explicit URL always wins (it must be http or
// https with a host: ErrBadURL). Otherwise the type picks the path; with no type an EKS issuer is recognised by its shape and anything
// else is refused (ErrUnknownIssuer). An empty issuer and no explicit URL has no key set: "" and no error. An oidc issuer
// needs its discovery document: ErrDiscoveryRequired.
func (i Issuer) KeySetURL() (string, error) {
	issuer, t, explicit := strings.TrimSpace(i.URL), Type(strings.TrimSpace(string(i.Type))), strings.TrimSpace(i.ExplicitURL)
	if issuer == "" && explicit == "" {
		if t == TypeExplicit {
			return "", ErrNoExplicitURL
		}
		return "", nil
	}
	if explicit != "" {
		if !isHTTPURL(explicit) {
			return "", fmt.Errorf("%w: the explicit key set URL is %q", ErrBadURL, explicit)
		}
		return explicit, nil
	}
	if t != "" && !known(t) {
		return "", fmt.Errorf("%w: %q is not one of %s", ErrUnknownType, t, typeList())
	}
	if t == "" && eksIssuer.MatchString(issuer) {
		t = TypeEKS
	}
	switch t {
	case TypeExplicit:
		return "", ErrNoExplicitURL
	case "":
		return "", fmt.Errorf("%w: %s is not an EKS issuer: set the issuer type (%s) or the key set URL", ErrUnknownIssuer, issuer, typeList())
	case TypeOIDC:
		return "", ErrDiscoveryRequired
	}
	return strings.TrimRight(issuer, "/") + paths[t], nil
}

// Resolve is KeySetURL, asking the issuer's discovery document through fetch when the type is oidc: the document's issuer
// must equal the issuer exactly (so a provider cannot name another's keys; "https://a/t" and "https://a/t/" differ) and it must carry a jwks_uri; anything else is
// ErrDiscovery. Every other case is KeySetURL's and calls nothing, and a nil fetch is only an error for an oidc issuer.
func (i Issuer) Resolve(ctx context.Context, fetch Fetcher) (string, error) {
	u, err := i.KeySetURL()
	if !errors.Is(err, ErrDiscoveryRequired) {
		return u, err
	}
	if fetch == nil {
		return "", fmt.Errorf("%w: no way to fetch the document", ErrDiscovery)
	}
	issuer := strings.TrimSpace(i.URL)
	raw, err := fetch(ctx, DiscoveryURL(issuer))
	if err != nil {
		return "", fmt.Errorf("%w: %s: %v", ErrDiscovery, issuer, err)
	}
	d, err := ParseDiscovery(raw)
	if err != nil {
		return "", err
	}
	// OpenID Connect Discovery: the document's issuer must be identical to the issuer used to find it. Only the request URL
	// drops a trailing "/"; a caller that trimmed its issuer passes the form its provider advertises.
	if d.Issuer != issuer {
		return "", fmt.Errorf("%w: the document of %s names another issuer", ErrDiscovery, issuer)
	}
	if d.JWKSURI == "" {
		return "", fmt.Errorf("%w: the document of %s has no jwks_uri", ErrDiscovery, issuer)
	}
	return d.JWKSURI, nil
}

// isHTTPURL is a URL that parses, has the scheme http or https, no blank, and a host: "https://[" and "https:///x" are not.
func isHTTPURL(s string) bool {
	if !httpURL.MatchString(s) {
		return false
	}
	u, err := url.Parse(s)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Hostname() != ""
}

func known(t Type) bool {
	for _, k := range Types() {
		if k == t {
			return true
		}
	}
	return false
}

func typeList() string {
	var s []string
	for _, t := range Types() {
		s = append(s, string(t))
	}
	return strings.Join(s, ", ")
}

// Discovery is the part of an OIDC discovery document the key set derivation reads.
type Discovery struct {
	Issuer  string `json:"issuer"`
	JWKSURI string `json:"jwks_uri"`
}

// ParseDiscovery reads a discovery document: one JSON object (nothing after it, at most MaxDiscoveryBytes) with a
// non-empty string issuer. jwks_uri is optional here; when present it must be an http(s) URL. Anything else, a wrong type
// included, is an ErrDiscovery: a document that does not parse is never read partly.
func ParseDiscovery(raw []byte) (Discovery, error) {
	if len(raw) > MaxDiscoveryBytes {
		return Discovery{}, fmt.Errorf("%w: document too large", ErrDiscovery)
	}
	var d Discovery
	if err := json.Unmarshal(raw, &d); err != nil {
		return Discovery{}, fmt.Errorf("%w: %v", ErrDiscovery, err)
	}
	if d.Issuer == "" {
		return Discovery{}, fmt.Errorf("%w: document has no issuer", ErrDiscovery)
	}
	if d.JWKSURI != "" && !isHTTPURL(d.JWKSURI) {
		return Discovery{}, fmt.Errorf("%w: jwks_uri %q is not an http(s) URL", ErrDiscovery, d.JWKSURI)
	}
	return d, nil
}
