// Package issuerkeys is the one place an OIDC or service-account issuer becomes the URL of its key set (its JWKS).
// Every consumer that needs a key set for an issuer calls JWKSURL (or Resolve, for an issuer that must be asked) and none
// builds "<issuer>/..." itself, so a path guessed in one place cannot disagree with another.
//
// The issuer type says what serves the keys:
//
//	eks        an EKS cluster's OIDC issuer: <issuer>/keys
//	oidc       an OIDC provider with a discovery document: the jwks_uri of <issuer>/.well-known/openid-configuration
//	           (Resolve fetches it; JWKSURL alone cannot and says so)
//	keys       a provider known to serve its key set at <issuer>/keys (Dex), asked without discovery: the default of a
//	           people's OIDC issuer
//	kubeadm    an API server's own issuer, also an in-cluster one: <issuer>/openid/v1/jwks
//	published  a public issuer whose key set is published by hand: <issuer>/jwks.json
//	explicit   anything else: the URL must be given
//
// An explicit URL always wins. With no type, an EKS issuer is recognised by its shape and any other issuer is refused:
// a guessed path is how a key set gets asked for at an address that answers 403.
package issuerkeys

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// The issuer types.
const (
	TypeEKS       = "eks"
	TypeOIDC      = "oidc"
	TypeKeys      = "keys"
	TypeKubeadm   = "kubeadm"
	TypePublished = "published"
	TypeExplicit  = "explicit"
)

// Types lists every issuer type, in the order messages name them.
var Types = []string{TypeEKS, TypeOIDC, TypeKeys, TypeKubeadm, TypePublished, TypeExplicit}

// MaxDiscoveryBytes caps a discovery document.
const MaxDiscoveryBytes = 1 << 20

var (
	// ErrDiscoveryRequired: the issuer's type is oidc, whose key set URL only its discovery document names. Use Resolve.
	ErrDiscoveryRequired = errors.New("issuerkeys: an oidc issuer's key set URL comes from its discovery document (use Resolve)")

	eksIssuer = regexp.MustCompile(`^https://oidc\.eks\.[a-z0-9-]+\.amazonaws\.com/id/[0-9A-Fa-f]+$`)
	httpURL   = regexp.MustCompile(`^https?://[^\s]+$`)

	paths = map[string]string{TypeEKS: "/keys", TypeKeys: "/keys", TypeKubeadm: "/openid/v1/jwks", TypePublished: "/jwks.json"}
)

// DiscoveryURL is where an issuer's OIDC discovery document is: <issuer>/.well-known/openid-configuration.
func DiscoveryURL(issuer string) string {
	return strings.TrimRight(strings.TrimSpace(issuer), "/") + "/.well-known/openid-configuration"
}

// JWKSURL is the URL of an issuer's key set, without fetching anything. An explicit URL always wins (it must be http or
// https). Otherwise the type picks the path; with no type an EKS issuer is recognised by its shape and anything else is
// refused. An empty issuer and no explicit URL has no key set: "" and no error. An oidc issuer needs its discovery document:
// ErrDiscoveryRequired.
func JWKSURL(issuer, issuerType, explicit string) (string, error) {
	issuer, issuerType, explicit = strings.TrimSpace(issuer), strings.TrimSpace(issuerType), strings.TrimSpace(explicit)
	if issuer == "" && explicit == "" {
		return "", nil
	}
	if explicit != "" {
		if !httpURL.MatchString(explicit) {
			return "", fmt.Errorf("issuerkeys: the explicit JWKS URL must be an http(s) URL (got %q)", explicit)
		}
		return explicit, nil
	}
	if issuerType != "" && !known(issuerType) {
		return "", fmt.Errorf("issuerkeys: issuer type %q is not one of %s", issuerType, strings.Join(Types, ", "))
	}
	if issuerType == "" && eksIssuer.MatchString(issuer) {
		issuerType = TypeEKS
	}
	switch issuerType {
	case TypeExplicit:
		return "", errors.New("issuerkeys: issuer type explicit needs a JWKS URL")
	case "":
		return "", fmt.Errorf("issuerkeys: issuer %s is not an EKS issuer, so where it serves its keys is unknown: set the issuer type (%s) or the JWKS URL",
			issuer, strings.Join(Types, ", "))
	case TypeOIDC:
		return "", ErrDiscoveryRequired
	}
	return strings.TrimRight(issuer, "/") + paths[issuerType], nil
}

func known(t string) bool {
	for _, k := range Types {
		if k == t {
			return true
		}
	}
	return false
}

// Discovery is the part of an OIDC discovery document the key set derivation reads.
type Discovery struct {
	Issuer  string `json:"issuer"`
	JWKSURI string `json:"jwks_uri"`
}

// ParseDiscovery reads a discovery document: one JSON object (nothing after it, at most MaxDiscoveryBytes) with a
// non-empty string issuer. jwks_uri is optional here; when present it must be an http(s) URL. Anything else, a wrong type
// included, is an error: a document that does not parse is never read partly.
func ParseDiscovery(raw []byte) (Discovery, error) {
	if len(raw) > MaxDiscoveryBytes {
		return Discovery{}, errors.New("issuerkeys: discovery document too large")
	}
	var d Discovery
	if err := json.Unmarshal(raw, &d); err != nil {
		return Discovery{}, fmt.Errorf("issuerkeys: discovery document: %w", err)
	}
	if d.Issuer == "" {
		return Discovery{}, errors.New("issuerkeys: discovery document has no issuer")
	}
	if d.JWKSURI != "" && !httpURL.MatchString(d.JWKSURI) {
		return Discovery{}, fmt.Errorf("issuerkeys: discovery document jwks_uri %q is not an http(s) URL", d.JWKSURI)
	}
	return d, nil
}

// Resolve is JWKSURL, asking the issuer's discovery document through fetch when the type is oidc: the document's
// issuer must equal issuer (so a provider cannot name another's keys) and it must carry a jwks_uri. Every other case
// is JWKSURL's and calls nothing.
func Resolve(ctx context.Context, issuer, issuerType, explicit string, fetch func(ctx context.Context, url string) ([]byte, error)) (string, error) {
	u, err := JWKSURL(issuer, issuerType, explicit)
	if !errors.Is(err, ErrDiscoveryRequired) {
		return u, err
	}
	if fetch == nil {
		return "", errors.New("issuerkeys: an oidc issuer needs a way to fetch its discovery document")
	}
	raw, err := fetch(ctx, DiscoveryURL(issuer))
	if err != nil {
		return "", fmt.Errorf("issuerkeys: discovery of %s: %w", issuer, err)
	}
	d, err := ParseDiscovery(raw)
	if err != nil {
		return "", err
	}
	if strings.TrimRight(d.Issuer, "/") != strings.TrimRight(strings.TrimSpace(issuer), "/") {
		return "", fmt.Errorf("issuerkeys: the discovery document of %s names another issuer", issuer)
	}
	if d.JWKSURI == "" {
		return "", fmt.Errorf("issuerkeys: the discovery document of %s has no jwks_uri", issuer)
	}
	return d.JWKSURI, nil
}
