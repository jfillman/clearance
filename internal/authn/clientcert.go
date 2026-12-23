package authn

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
)

// ClientCertificate is the caller a verified TLS client certificate names (ADR 0009 decision 2, GW-5): the certificate's
// one URI SAN, as a Principal of KindClientCertificate. ok is false when the request carries no client certificate
// (plain http, or https from a caller that sent none), and the bearer token is the credential as before.
//
// The identity comes from the TLS connection state only, never from a header, and only from a chain the listener built
// to its own client CA (tls.Config.ClientCAs; a certificate that fails that never reaches a handler). A certificate that
// is present but has no verified chain is an error, as is one with no URI SAN, more than one, or one that is not an
// absolute spiffe:// URI with an authority ("spiffe://trust-domain/path"): the last keeps a certificate from naming the
// "user:..", "github:.." or "<ns>/<sa>" principals of the other kinds of caller. A URI with a query or a fragment is
// refused too, so one principal cannot be spelled several ways.
func ClientCertificate(r *http.Request) (p Principal, ok bool, err error) {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return Principal{}, false, nil
	}
	if len(r.TLS.VerifiedChains) == 0 || len(r.TLS.VerifiedChains[0]) == 0 {
		return Principal{}, true, errors.New("the client certificate has no verified chain")
	}
	leaf := r.TLS.VerifiedChains[0][0]
	if len(leaf.URIs) != 1 {
		return Principal{}, true, errors.New("a client certificate must carry exactly one URI SAN")
	}
	u := leaf.URIs[0]
	if u.Scheme == "" || u.Host == "" || u.Opaque != "" || u.User != nil || hasEmbeddedControl(u) {
		return Principal{}, true, errors.New("the URI SAN of a client certificate must be an absolute URI with an authority (spiffe://trust-domain/path)")
	}
	if !strings.EqualFold(u.Scheme, "spiffe") {
		// Only a SPIFFE ID: any other scheme could match a principals glob meant for another kind of caller ("user://alice"
		// a user:* glob, "gitlab://x/y" a CI identity's gitlab:* glob).
		return Principal{}, true, errors.New("the URI SAN of a client certificate must be a SPIFFE ID (spiffe://trust-domain/path)")
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawFragment != "" || strings.ContainsAny(u.String(), "?#") {
		return Principal{}, true, errors.New("the URI SAN of a client certificate must have no query or fragment")
	}
	return Principal{ID: u.String(), Kind: KindClientCertificate}, true, nil
}

func hasEmbeddedControl(u *url.URL) bool {
	for _, c := range u.String() {
		if c <= ' ' || c == 0x7f {
			return true
		}
	}
	return false
}
