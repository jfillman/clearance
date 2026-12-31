package token_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/token"
)

// stubSigner wraps a KeySigner so a test can make the signing step fail or return a signature the token package must
// refuse.
type stubSigner struct {
	*token.KeySigner
	sign  func(call int, digest []byte) ([]byte, error)
	calls int
}

func (s *stubSigner) Sign(ctx context.Context, d []byte) ([]byte, error) {
	s.calls++
	if s.sign != nil {
		return s.sign(s.calls, d)
	}
	return s.KeySigner.Sign(ctx, d)
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// forgeJWT signs header.payload with s's key, so a test can present a correctly signed JWT whose header or claims are
// the thing under test.
func forgeJWT(t testing.TB, s *token.KeySigner, header, payload string) string {
	t.Helper()
	input := b64([]byte(header)) + "." + b64([]byte(payload))
	d := sha256.Sum256([]byte(input))
	der, err := s.Sign(bg, d[:])
	if err != nil {
		t.Fatal(err)
	}
	var sig struct{ R, S *big.Int }
	if _, err := asn1.Unmarshal(der, &sig); err != nil {
		t.Fatal(err)
	}
	raw := make([]byte, 64)
	sig.R.FillBytes(raw[:32])
	sig.S.FillBytes(raw[32:])
	return input + "." + b64(raw)
}

func hdrFor(s *token.KeySigner, typ string) string {
	return `{"alg":"ES256","kid":"` + s.KeyID() + `","typ":"` + typ + `"}`
}

// withExtra adds one unknown field to a JSON object, so a signed payload built from it is otherwise valid and is
// refused only for the unknown field.
func withExtra(t testing.TB, payload []byte) string {
	t.Helper()
	if len(payload) < 2 || payload[0] != '{' {
		t.Fatalf("not a JSON object: %q", payload)
	}
	return `{"extra":1,` + string(payload[1:])
}

func forgeEnv(t testing.TB, s *token.KeySigner, ptype string, payload []byte) []byte {
	t.Helper()
	env, err := token.SignDSSE(bg, s, ptype, payload)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(env)
	return raw
}

func mustJSON(t testing.TB, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestClaimsCheckRefusals(t *testing.T) {
	for name, mut := range map[string]func(c *token.Claims){
		"type":           func(c *token.Claims) { c.Type = "other/v1" },
		"no issuer":      func(c *token.Claims) { c.Issuer = "" },
		"no subject":     func(c *token.Claims) { c.Subject = "" },
		"no nonce":       func(c *token.Claims) { c.Nonce = "" },
		"no iat":         func(c *token.Claims) { c.IssuedAt = 0 },
		"exp before iat": func(c *token.Claims) { c.Expires = c.IssuedAt },
		"too long":       func(c *token.Claims) { c.Expires = c.IssuedAt + int64(token.MaxLifetime/time.Second) + 1 },
		"unbound":        func(c *token.Claims) { c.Subjects.TreeRoot, c.Subjects.PlanDigest = "", "" },
		"id is not sub":  func(c *token.Claims) { c.Clearance.ID = "ch-other" },
	} {
		c := claims()
		mut(&c)
		if err := c.Check(); !errors.Is(err, token.ErrMalformed) {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := token.Issue(bg, newSigner(t), c); !errors.Is(err, token.ErrMalformed) {
			t.Errorf("%s: Issue: %v", name, err)
		}
	}
	// A plan digest alone binds a token; the bound maximum lifetime is accepted.
	c := claims()
	c.Subjects.TreeRoot, c.Subjects.PlanDigest = "", strings.Repeat("b", 64)
	c.Expires = c.IssuedAt + int64(token.MaxLifetime/time.Second)
	if err := c.Check(); err != nil {
		t.Errorf("plan-digest token at the maximum life: %v", err)
	}
}

func TestIssueDefaultsNilSlices(t *testing.T) {
	c := claims()
	c.Objects, c.Approvals, c.Subjects.Images = nil, nil, nil
	tok, err := token.Issue(bg, newSigner(t), c)
	if err != nil {
		t.Fatal(err)
	}
	if tok.Claims.Objects == nil || tok.Claims.Approvals == nil || tok.Claims.Subjects.Images == nil {
		t.Fatalf("nil slices were not made empty: %+v", tok.Claims)
	}
	payload, err := base64.StdEncoding.DecodeString(tok.Envelope.Payload)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{`"objects":[]`, `"approvals":[]`, `"images":[]`} {
		if !strings.Contains(string(payload), f) {
			t.Errorf("payload lacks %s", f)
		}
	}
}

func derOf(t testing.TB, r, s *big.Int) []byte {
	t.Helper()
	b, err := asn1.Marshal(struct{ R, S *big.Int }{r, s})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestSigningFailuresFailClosed(t *testing.T) {
	good := newSigner(t)
	one := big.NewInt(1)
	over := new(big.Int).Lsh(one, 256) // 257 bits
	withTrailing := append(derOf(t, one, one), 0)
	errSign := errors.New("kms down")
	cases := map[string]func(call int, d []byte) ([]byte, error){
		"first sign fails":  func(int, []byte) ([]byte, error) { return nil, errSign },
		"second sign fails": func(n int, d []byte) ([]byte, error) { return nil, errSign },
		"not DER":           func(int, []byte) ([]byte, error) { return []byte{1, 2, 3}, nil },
		"zero r":            func(int, []byte) ([]byte, error) { return derOf(t, big.NewInt(0), one), nil },
		"zero s":            func(int, []byte) ([]byte, error) { return derOf(t, one, big.NewInt(0)), nil },
		"negative r":        func(int, []byte) ([]byte, error) { return derOf(t, big.NewInt(-5), one), nil },
		"r over 256 bits":   func(int, []byte) ([]byte, error) { return derOf(t, over, one), nil },
		"s over 256 bits":   func(int, []byte) ([]byte, error) { return derOf(t, one, over), nil },
		"trailing bytes":    func(int, []byte) ([]byte, error) { return withTrailing, nil },
	}
	for name, fn := range cases {
		s := &stubSigner{KeySigner: good, sign: fn}
		if name == "second sign fails" {
			s.sign = func(n int, d []byte) ([]byte, error) {
				if n == 2 {
					return nil, errSign
				}
				return good.Sign(bg, d)
			}
		}
		if _, err := token.Issue(bg, s, claims()); err == nil {
			t.Errorf("Issue %s: accepted", name)
		}
		a := token.AccessClaims{Type: token.AccessType, Issuer: "clearance", Audience: token.AccessAudience, Subject: "dl-1",
			Packet: "pk-1", Digest: strings.Repeat("a", 64), Recipient: "firm", Scope: []string{"summary"},
			IssuedAt: t0.Unix(), NotBefore: t0.Unix(), Expires: t0.Unix() + 60}
		s = &stubSigner{KeySigner: good, sign: cases[name]}
		if name == "second sign fails" {
			// IssueAccess signs once: a failing second call is never reached, so it must succeed.
			s.sign = func(n int, d []byte) ([]byte, error) { return good.Sign(bg, d) }
			if _, err := token.IssueAccess(bg, s, a); err != nil {
				t.Errorf("IssueAccess %s: %v", name, err)
			}
			continue
		}
		if _, err := token.IssueAccess(bg, s, a); err == nil {
			t.Errorf("IssueAccess %s: accepted", name)
		}
	}
	if _, err := token.SignDSSE(bg, &stubSigner{KeySigner: good, sign: cases["first sign fails"]}, "t", []byte("x")); err == nil {
		t.Error("SignDSSE: a failing signer was accepted")
	}
}

func TestVerifyWrongIssuer(t *testing.T) {
	s := newSigner(t)
	ks := keys(t, s)
	tok, _ := token.Issue(bg, s, claims())
	o := opts(t0)
	for name, iss := range map[string]string{"other": "someone-else", "empty (not configured)": "", "case": "Clearance"} {
		o.Issuer = iss
		if _, err := token.Verify(bg, envJSON(t, tok), ks, o); !errors.Is(err, token.ErrIssuer) {
			t.Errorf("Verify %s: %v", name, err)
		}
		if _, err := token.VerifyJWT(bg, tok.JWT, ks, o); !errors.Is(err, token.ErrIssuer) {
			t.Errorf("VerifyJWT %s: %v", name, err)
		}
	}
}

func TestClockSkewLimits(t *testing.T) {
	s := newSigner(t)
	ks := keys(t, s)
	tok, _ := token.Issue(bg, s, claims())
	iat, exp := time.Unix(claims().IssuedAt, 0), time.Unix(claims().Expires, 0)
	custom := func(now time.Time, l time.Duration) token.Options {
		o := opts(now)
		o.Leeway = l
		return o
	}
	cases := []struct {
		name string
		now  time.Time
		lee  time.Duration
		want error
	}{
		{"default leeway: iat-leeway is the edge", iat.Add(-token.DefaultLeeway), 0, nil},
		{"default leeway: one second before the edge", iat.Add(-token.DefaultLeeway - time.Second), 0, token.ErrNotYetValid},
		{"default leeway: last second before exp+leeway", exp.Add(token.DefaultLeeway - time.Second), 0, nil},
		{"default leeway: exp+leeway is expired", exp.Add(token.DefaultLeeway), 0, token.ErrExpired},
		{"no leeway: iat exactly", iat, -1, nil},
		{"no leeway: one second early", iat.Add(-time.Second), -1, token.ErrNotYetValid},
		{"no leeway: last second of life", exp.Add(-time.Second), -1, nil},
		{"no leeway: exp exactly is expired", exp, -1, token.ErrExpired},
		{"wide leeway: late by 4m59s", exp.Add(5*time.Minute - time.Second), 5 * time.Minute, nil},
		{"wide leeway: late by 5m", exp.Add(5 * time.Minute), 5 * time.Minute, token.ErrExpired},
		{"wide leeway: early by 5m", iat.Add(-5 * time.Minute), 5 * time.Minute, nil},
		{"wide leeway: early by 5m1s", iat.Add(-5*time.Minute - time.Second), 5 * time.Minute, token.ErrNotYetValid},
	}
	for _, c := range cases {
		_, err := token.Verify(bg, envJSON(t, tok), ks, custom(c.now, c.lee))
		_, errJ := token.VerifyJWT(bg, tok.JWT, ks, custom(c.now, c.lee))
		if !errors.Is(err, c.want) && !(c.want == nil && err == nil) {
			t.Errorf("Verify %s: %v", c.name, err)
		}
		if !errors.Is(errJ, c.want) && !(c.want == nil && errJ == nil) {
			t.Errorf("VerifyJWT %s: %v", c.name, errJ)
		}
	}
}

func TestVerifyDefaultsToWallClock(t *testing.T) {
	s := newSigner(t)
	ks := keys(t, s)
	// A token of 2026-11-03 is long expired against the real clock: Now nil must read the clock, not skip the check.
	tok, _ := token.Issue(bg, s, claims())
	if _, err := token.Verify(bg, envJSON(t, tok), ks, token.Options{Issuer: "clearance"}); !errors.Is(err, token.ErrExpired) {
		t.Errorf("wall clock: %v", err)
	}
	// And a token valid now is accepted.
	c := claims()
	c.IssuedAt = time.Now().Unix()
	c.Expires = c.IssuedAt + 60
	live, err := token.Issue(bg, s, c)
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	if _, err := token.VerifyJWT(bg, live.JWT, ks, token.Options{Issuer: "clearance"}); err != nil {
		t.Errorf("live token: %v", err)
	}
}

func TestExpectBindings(t *testing.T) {
	s := newSigner(t)
	ks := keys(t, s)
	c := claims()
	tok, _ := token.Issue(bg, s, c)
	good := token.Expect{ClearanceID: c.Subject, TreeRoot: c.Subjects.TreeRoot, Commit: c.Subjects.Commit, Cluster: c.Target.Cluster}
	o := opts(t0)
	o.Expect = good
	if _, err := token.Verify(bg, envJSON(t, tok), ks, o); err != nil {
		t.Fatalf("all bindings match: %v", err)
	}
	for name, mut := range map[string]func(e *token.Expect){
		"clearance":   func(e *token.Expect) { e.ClearanceID = "ch-other" },
		"tree root":   func(e *token.Expect) { e.TreeRoot = strings.Repeat("0", 64) },
		"plan digest": func(e *token.Expect) { e.PlanDigest = strings.Repeat("0", 64) }, // the token has none
		"commit":      func(e *token.Expect) { e.Commit = strings.Repeat("0", 40) },
		"cluster":     func(e *token.Expect) { e.Cluster = "prod-2" },
	} {
		o := opts(t0)
		o.Expect = good
		mut(&o.Expect)
		if _, err := token.Verify(bg, envJSON(t, tok), ks, o); !errors.Is(err, token.ErrDigestMismatch) {
			t.Errorf("Verify %s: %v", name, err)
		}
		if _, err := token.VerifyJWT(bg, tok.JWT, ks, o); !errors.Is(err, token.ErrDigestMismatch) {
			t.Errorf("VerifyJWT %s: %v", name, err)
		}
	}
}

func TestNonceCheckerErrorIsReturned(t *testing.T) {
	s := newSigner(t)
	tok, _ := token.Issue(bg, s, claims())
	o := opts(t0)
	o.Nonces = liveNonce{claims().Subject: "other-nonce"}
	if _, err := token.Verify(bg, envJSON(t, tok), keys(t, s), o); !errors.Is(err, token.ErrReplay) {
		t.Errorf("revoked nonce: %v", err)
	}
	if _, err := token.VerifyJWT(bg, tok.JWT, keys(t, s), o); !errors.Is(err, token.ErrReplay) {
		t.Errorf("jwt revoked nonce: %v", err)
	}
}

func TestVerifyEnvelopeRefusals(t *testing.T) {
	s, other := newSigner(t), newSigner(t)
	ks := keys(t, s)
	tok, _ := token.Issue(bg, s, claims())
	payload, _ := base64.StdEncoding.DecodeString(tok.Envelope.Payload)
	good := tok.Envelope
	enc := func(e token.Envelope) []byte { b, _ := json.Marshal(e); return b }

	badPayload := good
	badPayload.Payload = "!!not base64!!"
	badSigB64 := good
	badSigB64.Signatures = []token.Signature{{KeyID: s.KeyID(), Sig: "!!"}}
	unknown := good
	unknown.Signatures = []token.Signature{{KeyID: "nobody", Sig: good.Signatures[0].Sig}}
	// Signed by a key the verifier does not trust, under its own id.
	foreign, _ := token.Issue(bg, other, claims())
	// Signed by the other key but claiming the trusted key's id.
	liar := foreign.Envelope
	liar.Signatures = []token.Signature{{KeyID: s.KeyID(), Sig: foreign.Envelope.Signatures[0].Sig}}
	// The payload changed after signing.
	tampered := good
	tampered.Payload = base64.StdEncoding.EncodeToString([]byte(strings.Replace(string(payload), `"tier":2`, `"tier":0`, 1)))
	wrongType := good
	wrongType.PayloadType = "application/json"
	none := good
	none.Signatures = nil
	many := good
	many.Signatures = make([]token.Signature, token.MaxSignatures+1)
	for i := range many.Signatures {
		many.Signatures[i] = good.Signatures[0]
	}
	// A valid signature over claims that fail Check.
	bad := claims()
	bad.Nonce = ""
	badClaims, _ := json.Marshal(bad)

	cases := map[string]struct {
		raw  []byte
		want error
	}{
		"payload not base64":     {enc(badPayload), token.ErrMalformed},
		"signature not base64":   {enc(badSigB64), token.ErrSignature}, // a known key whose signature cannot be read
		"unknown key id":         {enc(unknown), token.ErrUnknownKey},
		"foreign key":            {enc(foreign.Envelope), token.ErrUnknownKey},
		"foreign sig, our kid":   {enc(liar), token.ErrSignature},
		"tampered payload":       {enc(tampered), token.ErrSignature},
		"wrong payload type":     {enc(wrongType), token.ErrMalformed},
		"no signatures":          {enc(none), token.ErrMalformed},
		"too many signatures":    {enc(many), token.ErrMalformed},
		"not json":               {[]byte("nope"), token.ErrMalformed},
		"empty":                  {nil, token.ErrMalformed},
		"unknown field":          {[]byte(`{"payloadType":"` + token.PayloadType + `","payload":"e30=","signatures":[],"x":1}`), token.ErrMalformed},
		"trailing data":          {append(enc(good), []byte(` {}`)...), token.ErrMalformed},
		"oversized":              {make([]byte, token.MaxEnvelopeBytes+1), token.ErrMalformed},
		"signed non-token claim": {forgeEnv(t, s, token.PayloadType, badClaims), token.ErrMalformed},
		"signed unknown claim":   {forgeEnv(t, s, token.PayloadType, []byte(withExtra(t, payload))), token.ErrMalformed},
		"signed trailing claim":  {forgeEnv(t, s, token.PayloadType, append(payload, ' ', '{', '}')), token.ErrMalformed},
		"signed non-json claim":  {forgeEnv(t, s, token.PayloadType, []byte("not json")), token.ErrMalformed},
	}
	for name, c := range cases {
		if _, err := token.Verify(bg, c.raw, ks, opts(t0)); !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", name, err, c.want)
		}
	}
	// The control: the same payload, re-signed without the unknown field, verifies.
	if _, err := token.Verify(bg, forgeEnv(t, s, token.PayloadType, payload), ks, opts(t0)); err != nil {
		t.Fatalf("re-signed control payload: %v", err)
	}
	// A grant feed's envelope is not a token.
	feedRaw := forgeEnv(t, s, token.FeedPayloadType, payload)
	if _, err := token.Verify(bg, feedRaw, ks, opts(t0)); !errors.Is(err, token.ErrMalformed) {
		t.Errorf("feed envelope as token: %v", err)
	}
	// An empty key set trusts nothing.
	if _, err := token.Verify(bg, enc(good), token.KeySet{}, opts(t0)); !errors.Is(err, token.ErrUnknownKey) {
		t.Errorf("empty key set: %v", err)
	}
	if _, err := token.Verify(bg, enc(good), nil, opts(t0)); !errors.Is(err, token.ErrUnknownKey) {
		t.Errorf("nil key set: %v", err)
	}
}

func TestVerifyEnvelopeAcceptsAnyBase64Alphabet(t *testing.T) {
	s := newSigner(t)
	ks := keys(t, s)
	tok, _ := token.Issue(bg, s, claims())
	payload, _ := base64.StdEncoding.DecodeString(tok.Envelope.Payload)
	for name, e := range map[string]*base64.Encoding{"std": base64.StdEncoding, "raw std": base64.RawStdEncoding,
		"url": base64.URLEncoding, "raw url": base64.RawURLEncoding} {
		env := tok.Envelope
		env.Payload = e.EncodeToString(payload)
		raw, _ := json.Marshal(env)
		if _, err := token.Verify(bg, raw, ks, opts(t0)); err != nil {
			t.Errorf("%s payload: %v", name, err)
		}
		d, err := token.PayloadDigest(env)
		if err != nil || len(d) != 64 {
			t.Errorf("%s digest: %q %v", name, d, err)
		}
	}
}

func TestVerifyEnvelopeSecondSignatureWins(t *testing.T) {
	s := newSigner(t)
	ks := keys(t, s)
	tok, _ := token.Issue(bg, s, claims())
	env := tok.Envelope
	// A bad signature under a known key, an unknown key, then the good one: one valid signature is enough.
	env.Signatures = []token.Signature{{KeyID: s.KeyID(), Sig: "AAAA"}, {KeyID: "nobody", Sig: "AAAA"}, tok.Envelope.Signatures[0]}
	raw, _ := json.Marshal(env)
	if _, err := token.Verify(bg, raw, ks, opts(t0)); err != nil {
		t.Errorf("good signature after bad ones: %v", err)
	}
	// Only bad ones, one of them known: bad signature, not unknown key.
	env.Signatures = env.Signatures[:2]
	raw, _ = json.Marshal(env)
	if _, err := token.Verify(bg, raw, ks, opts(t0)); !errors.Is(err, token.ErrSignature) {
		t.Errorf("only bad signatures: %v", err)
	}
}

func TestKeyRotation(t *testing.T) {
	oldK, newK := newSigner(t), newSigner(t)
	oldTok, _ := token.Issue(bg, oldK, claims())
	newTok, _ := token.Issue(bg, newK, claims())
	both := keys(t, oldK, newK)
	for name, tk := range map[string]token.Token{"old": oldTok, "new": newTok} {
		if _, err := token.Verify(bg, envJSON(t, tk), both, opts(t0)); err != nil {
			t.Errorf("both keys published, %s token: %v", name, err)
		}
		if _, err := token.VerifyJWT(bg, tk.JWT, both, opts(t0)); err != nil {
			t.Errorf("both keys published, %s jwt: %v", name, err)
		}
	}
	// The old key is retired from the key set: its tokens are refused as signed by no known key.
	onlyNew := keys(t, newK)
	if _, err := token.Verify(bg, envJSON(t, oldTok), onlyNew, opts(t0)); !errors.Is(err, token.ErrUnknownKey) {
		t.Errorf("retired key: %v", err)
	}
	if _, err := token.VerifyJWT(bg, oldTok.JWT, onlyNew, opts(t0)); !errors.Is(err, token.ErrUnknownKey) {
		t.Errorf("retired key jwt: %v", err)
	}
	if oldK.KeyID() == newK.KeyID() {
		t.Fatal("two keys, one id")
	}
}

func TestVerifyJWTRefusals(t *testing.T) {
	s, other := newSigner(t), newSigner(t)
	ks := keys(t, s)
	tok, _ := token.Issue(bg, s, claims())
	parts := strings.Split(tok.JWT, ".")
	payload, _ := base64.RawURLEncoding.DecodeString(parts[1])
	hdr := func(alg, typ, kid string) string {
		return b64([]byte(`{"alg":"` + alg + `","kid":"` + kid + `","typ":"` + typ + `"}`))
	}
	bad := claims()
	bad.Nonce = ""
	badClaims, _ := json.Marshal(bad)

	forgedTamper := parts[0] + "." + b64([]byte(strings.Replace(string(payload), `"tier":2`, `"tier":0`, 1))) + "." + parts[2]
	sigOther := strings.Split(forgeJWT(t, other, hdrFor(s, token.JWTType), string(payload)), ".")[2]

	cases := map[string]struct {
		jwt  string
		want error
	}{
		"alg none, no signature":   {hdr("none", token.JWTType, s.KeyID()) + "." + parts[1] + ".", token.ErrMalformed},
		"alg none, signature kept": {hdr("none", token.JWTType, s.KeyID()) + "." + parts[1] + "." + parts[2], token.ErrMalformed},
		"alg None capitalised":     {hdr("None", token.JWTType, s.KeyID()) + "." + parts[1] + "." + parts[2], token.ErrMalformed},
		"alg HS256":                {hdr("HS256", token.JWTType, s.KeyID()) + "." + parts[1] + "." + parts[2], token.ErrMalformed},
		"alg RS256":                {hdr("RS256", token.JWTType, s.KeyID()) + "." + parts[1] + "." + parts[2], token.ErrMalformed},
		"alg ES384":                {hdr("ES384", token.JWTType, s.KeyID()) + "." + parts[1] + "." + parts[2], token.ErrMalformed},
		"alg empty":                {hdr("", token.JWTType, s.KeyID()) + "." + parts[1] + "." + parts[2], token.ErrMalformed},
		"typ JWT":                  {hdr("ES256", "JWT", s.KeyID()) + "." + parts[1] + "." + parts[2], token.ErrMalformed},
		"typ of the access token":  {hdr("ES256", token.AccessJWTType, s.KeyID()) + "." + parts[1] + "." + parts[2], token.ErrMalformed},
		"header not base64":        {"!!." + parts[1] + "." + parts[2], token.ErrMalformed},
		"header not json":          {b64([]byte("nope")) + "." + parts[1] + "." + parts[2], token.ErrMalformed},
		"header unknown field":     {b64([]byte(`{"alg":"ES256","typ":"`+token.JWTType+`","x":1}`)) + "." + parts[1] + "." + parts[2], token.ErrMalformed},
		"header trailing data":     {b64([]byte(hdrFor(s, token.JWTType)+" {}")) + "." + parts[1] + "." + parts[2], token.ErrMalformed},
		"payload not base64":       {parts[0] + ".!!." + parts[2], token.ErrMalformed},
		"signature not base64":     {parts[0] + "." + parts[1] + ".!!", token.ErrMalformed},
		"signature too short":      {parts[0] + "." + parts[1] + "." + b64(make([]byte, 63)), token.ErrMalformed},
		"signature too long":       {parts[0] + "." + parts[1] + "." + b64(make([]byte, 65)), token.ErrMalformed},
		"signature empty":          {parts[0] + "." + parts[1] + ".", token.ErrMalformed},
		"two parts":                {parts[0] + "." + parts[1], token.ErrMalformed},
		"four parts":               {tok.JWT + ".x", token.ErrMalformed},
		"empty":                    {"", token.ErrMalformed},
		"oversized":                {tok.JWT + strings.Repeat("A", token.MaxJWTBytes), token.ErrMalformed},
		"unknown kid":              {hdr("ES256", token.JWTType, "nobody") + "." + parts[1] + "." + parts[2], token.ErrUnknownKey},
		"no kid":                   {b64([]byte(`{"alg":"ES256","typ":"`+token.JWTType+`"}`)) + "." + parts[1] + "." + parts[2], token.ErrUnknownKey},
		"zero signature":           {parts[0] + "." + parts[1] + "." + b64(make([]byte, 64)), token.ErrSignature},
		"tampered payload":         {forgedTamper, token.ErrSignature},
		"other key, our kid":       {parts[0] + "." + parts[1] + "." + sigOther, token.ErrSignature},
		"signed claim fails check": {forgeJWT(t, s, hdrFor(s, token.JWTType), string(badClaims)), token.ErrMalformed},
		"signed unknown claim":     {forgeJWT(t, s, hdrFor(s, token.JWTType), withExtra(t, payload)), token.ErrMalformed},
		"signed non-json claim":    {forgeJWT(t, s, hdrFor(s, token.JWTType), `nope`), token.ErrMalformed},
	}
	for name, c := range cases {
		if _, err := token.VerifyJWT(bg, c.jwt, ks, opts(t0)); !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", name, err, c.want)
		}
	}
	if _, err := token.VerifyJWT(bg, tok.JWT, ks, opts(t0)); err != nil {
		t.Fatalf("the control token: %v", err)
	}
	if _, err := token.VerifyJWT(bg, forgeJWT(t, s, hdrFor(s, token.JWTType), string(payload)), ks, opts(t0)); err != nil {
		t.Fatalf("re-signed control payload: %v", err)
	}
}

func TestCovers(t *testing.T) {
	c := claims()
	o := c.Objects[0]
	for name, tc := range map[string]struct {
		api, kind, ns, n, rendered string
		want                       error
	}{
		"listed":           {o.APIVersion, o.Kind, o.Namespace, o.Name, o.Rendered, nil},
		"other hash":       {o.APIVersion, o.Kind, o.Namespace, o.Name, strings.Repeat("0", 64), token.ErrDigestMismatch},
		"empty hash":       {o.APIVersion, o.Kind, o.Namespace, o.Name, "", token.ErrDigestMismatch},
		"other name":       {o.APIVersion, o.Kind, o.Namespace, "api", o.Rendered, token.ErrNotCovered},
		"other namespace":  {o.APIVersion, o.Kind, "kube-system", o.Name, o.Rendered, token.ErrNotCovered},
		"other kind":       {o.APIVersion, "StatefulSet", o.Namespace, o.Name, o.Rendered, token.ErrNotCovered},
		"other apiVersion": {"apps/v2", o.Kind, o.Namespace, o.Name, o.Rendered, token.ErrNotCovered},
	} {
		err := c.Covers(tc.api, tc.kind, tc.ns, tc.n, tc.rendered)
		if tc.want == nil && err != nil || tc.want != nil && !errors.Is(err, tc.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A listed object with an empty rendered hash never covers anything, even an empty one (fail closed).
	c.Objects[0].Rendered = ""
	if err := c.Covers(o.APIVersion, o.Kind, o.Namespace, o.Name, ""); !errors.Is(err, token.ErrDigestMismatch) {
		t.Errorf("empty listed hash: %v", err)
	}
	c.Objects = nil
	if err := c.Covers(o.APIVersion, o.Kind, o.Namespace, o.Name, o.Rendered); !errors.Is(err, token.ErrNotCovered) {
		t.Errorf("no objects: %v", err)
	}
}

func TestApproversStatementEdges(t *testing.T) {
	p := func(iss, sub string) token.Approval { return token.Approval{Iss: iss, Sub: sub, Kind: "person"} }
	for name, tc := range map[string]struct {
		in   []token.Approval
		want bool
	}{
		"none":                    {nil, false},
		"one person":              {[]token.Approval{p("i", "a")}, true},
		"two distinct":            {[]token.Approval{p("i", "a"), p("i", "b")}, true},
		"same sub, same issuer":   {[]token.Approval{p("i", "a"), p("i", "a")}, false},
		"same sub, other issuer":  {[]token.Approval{p("i", "a"), p("j", "a")}, true},
		"one without a kind":      {[]token.Approval{p("i", "a"), {Iss: "i", Sub: "b"}}, false},
		"one automation":          {[]token.Approval{p("i", "a"), {Iss: "i", Sub: "b", Kind: "automation"}}, false},
		"separator is not joined": {[]token.Approval{p("a", "bc"), p("ab", "c")}, true},
	} {
		if got := token.ApproversStatement(tc.in) != ""; got != tc.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

func TestNewKeySignerRefusals(t *testing.T) {
	if _, err := token.NewKeySigner(nil); err == nil {
		t.Error("nil key accepted")
	}
	k384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("generate P-384 key: %v", err)
	}
	if _, err := token.NewKeySigner(k384); err == nil {
		t.Error("P-384 key accepted")
	}
	// A P-256 key whose point is not on the curve has no key id.
	bad := &ecdsa.PrivateKey{PublicKey: ecdsa.PublicKey{Curve: elliptic.P256(), X: big.NewInt(1), Y: big.NewInt(1)}, D: big.NewInt(1)}
	if _, err := token.NewKeySigner(bad); err == nil {
		t.Error("off-curve key accepted")
	}
}

func TestKeySignerSignDigestLength(t *testing.T) {
	s := newSigner(t)
	for _, n := range []int{0, 1, 31, 33, 64} {
		if _, err := s.Sign(bg, make([]byte, n)); err == nil {
			t.Errorf("a %d-byte digest was signed", n)
		}
	}
	der, err := s.Sign(bg, make([]byte, 32))
	if err != nil || !ecdsa.VerifyASN1(s.Public(), make([]byte, 32), der) {
		t.Errorf("a 32-byte digest: %v", err)
	}
}

func pemOf(typ string, der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der})
}

func TestParseKeyPEMForms(t *testing.T) {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate P-256 key: %v", err)
	}
	sec1, _ := x509.MarshalECPrivateKey(k)
	pkcs8, _ := x509.MarshalPKCS8PrivateKey(k)
	k384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatalf("generate P-384 key: %v", err)
	}
	pkcs8384, _ := x509.MarshalPKCS8PrivateKey(k384)
	sec1384, _ := x509.MarshalECPrivateKey(k384)
	_, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	pkcs8ed, _ := x509.MarshalPKCS8PrivateKey(edPriv)
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	pkcs8rsa, _ := x509.MarshalPKCS8PrivateKey(rk)
	pub, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)

	want, _ := token.NewKeySigner(k)
	for name, raw := range map[string][]byte{"sec1": pemOf("EC PRIVATE KEY", sec1), "pkcs8": pemOf("PRIVATE KEY", pkcs8)} {
		s, err := token.ParseKeyPEM(raw)
		if err != nil || s.KeyID() != want.KeyID() {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, raw := range map[string][]byte{
		"not pem":           []byte("hello"),
		"empty":             nil,
		"sec1 garbage":      pemOf("EC PRIVATE KEY", []byte("garbage")),
		"pkcs8 garbage":     pemOf("PRIVATE KEY", []byte("garbage")),
		"pkcs8 ed25519":     pemOf("PRIVATE KEY", pkcs8ed),
		"pkcs8 rsa":         pemOf("PRIVATE KEY", pkcs8rsa),
		"pkcs8 P-384":       pemOf("PRIVATE KEY", pkcs8384),
		"sec1 P-384":        pemOf("EC PRIVATE KEY", sec1384),
		"public key block":  pemOf("PUBLIC KEY", pub),
		"rsa private block": pemOf("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(rk)),
	} {
		if _, err := token.ParseKeyPEM(raw); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// An error never quotes the key material.
	_, err = token.ParseKeyPEM(pemOf("EC PRIVATE KEY", []byte("SECRETBYTES")))
	if err == nil || strings.Contains(err.Error(), "SECRETBYTES") {
		t.Errorf("error quotes the file: %v", err)
	}
}

func TestLoadKeyFile(t *testing.T) {
	dir := t.TempDir()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalECPrivateKey(k)
	write := func(name string, b []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	if _, err := token.LoadKeyFile(write("ok.pem", pemOf("EC PRIVATE KEY", der))); err != nil {
		t.Errorf("a valid key file: %v", err)
	}
	if _, err := token.LoadKeyFile(filepath.Join(dir, "missing.pem")); err == nil {
		t.Error("a missing file was accepted")
	}
	if _, err := token.LoadKeyFile(dir); err == nil {
		t.Error("a directory was accepted")
	}
	if _, err := token.LoadKeyFile(write("junk.pem", []byte("junk"))); err == nil {
		t.Error("junk was accepted")
	}
	big := append(pemOf("EC PRIVATE KEY", der), make([]byte, token.MaxKeyFileBytes)...)
	if _, err := token.LoadKeyFile(write("big.pem", big)); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Errorf("an oversized file: %v", err)
	}
	// Exactly at the cap is read (and then refused only as junk, not as too large).
	atCap := make([]byte, token.MaxKeyFileBytes)
	if _, err := token.LoadKeyFile(write("cap.pem", atCap)); err == nil || strings.Contains(err.Error(), "too large") {
		t.Errorf("a file at the cap: %v", err)
	}
}

func TestNonceCache(t *testing.T) {
	now := t0
	c := func(sub, nonce string, exp time.Time) *token.Claims {
		return &token.Claims{Subject: sub, Nonce: nonce, Expires: exp.Unix()}
	}
	n := &token.NonceCache{Max: 2, Now: func() time.Time { return now }}
	exp := t0.Add(time.Minute)
	if err := n.CheckNonce(bg, c("a", "1", exp)); err != nil {
		t.Fatal(err)
	}
	if err := n.CheckNonce(bg, c("a", "1", exp)); !errors.Is(err, token.ErrReplay) {
		t.Errorf("second use: %v", err)
	}
	// The same nonce under another change is another nonce.
	if err := n.CheckNonce(bg, c("b", "1", exp)); err != nil {
		t.Errorf("same nonce, other change: %v", err)
	}
	// Full of live nonces: refuse (fail closed), and say it is a replay refusal.
	err := n.CheckNonce(bg, c("c", "1", exp))
	if !errors.Is(err, token.ErrCacheFull) || !errors.Is(err, token.ErrReplay) {
		t.Errorf("full cache: %v", err)
	}
	// A used nonce stays refused until its expiry plus the leeway has passed.
	now = exp.Add(token.DefaultLeeway)
	if err := n.CheckNonce(bg, c("a", "1", exp)); !errors.Is(err, token.ErrReplay) {
		t.Errorf("at expiry+leeway: %v", err)
	}
	// Past that, the expired entries are forgotten to make room and the newcomer is taken.
	now = exp.Add(token.DefaultLeeway + 2*time.Second)
	if err := n.CheckNonce(bg, c("c", "1", now.Add(time.Minute))); err != nil {
		t.Errorf("after the old ones expired: %v", err)
	}
	// Default capacity and the default clock.
	d := &token.NonceCache{}
	if err := d.CheckNonce(bg, c("a", "1", time.Now().Add(time.Minute))); err != nil {
		t.Error(err)
	}
	if err := d.CheckNonce(bg, c("a", "1", time.Now().Add(time.Minute))); !errors.Is(err, token.ErrReplay) {
		t.Errorf("default clock replay: %v", err)
	}
}

func TestKeyIDAndJWKRefusals(t *testing.T) {
	k384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	offCurve := &ecdsa.PublicKey{Curve: elliptic.P256(), X: big.NewInt(1), Y: big.NewInt(1)}
	for name, pub := range map[string]*ecdsa.PublicKey{"nil": nil, "P-384": &k384.PublicKey, "off curve": offCurve} {
		if _, err := token.KeyID(pub); err == nil {
			t.Errorf("KeyID %s: accepted", name)
		}
		if _, err := token.PublicJWK(pub); err == nil {
			t.Errorf("PublicJWK %s: accepted", name)
		}
	}
	// The thumbprint is stable: the same key, the same id; another key, another id.
	a, b := newSigner(t), newSigner(t)
	id1, _ := token.KeyID(a.Public())
	id2, _ := token.KeyID(a.Public())
	if id1 != id2 || id1 != a.KeyID() || id1 == b.KeyID() {
		t.Errorf("thumbprints: %q %q %q", id1, id2, b.KeyID())
	}
}

func TestJWKPublicRefusals(t *testing.T) {
	s := newSigner(t)
	good, _ := token.PublicJWK(s.Public())
	if _, err := good.Public(); err != nil {
		t.Fatal(err)
	}
	other, _ := token.PublicJWK(newSigner(t).Public())
	for name, mut := range map[string]func(j *token.JWK){
		"kty":             func(j *token.JWK) { j.Kty = "RSA" },
		"crv":             func(j *token.JWK) { j.Crv = "P-384" },
		"alg":             func(j *token.JWK) { j.Alg = "RS256" },
		"use":             func(j *token.JWK) { j.Use = "enc" },
		"x not base64":    func(j *token.JWK) { j.X = "!!" },
		"y not base64":    func(j *token.JWK) { j.Y = "!!" },
		"x short":         func(j *token.JWK) { j.X = b64(make([]byte, 31)) },
		"y long":          func(j *token.JWK) { j.Y = b64(make([]byte, 33)) },
		"point off curve": func(j *token.JWK) { j.X, j.Y = b64(make([]byte, 32)), b64(make([]byte, 32)) },
		"kid aliased":     func(j *token.JWK) { j.Kid = other.Kid },
		"kid empty":       func(j *token.JWK) { j.Kid = "" },
	} {
		j := good
		mut(&j)
		if _, err := j.Public(); !errors.Is(err, token.ErrMalformed) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// alg and use may be omitted.
	j := good
	j.Alg, j.Use = "", ""
	if _, err := j.Public(); err != nil {
		t.Errorf("omitted alg and use: %v", err)
	}
}

func TestParseJWKSRefusals(t *testing.T) {
	s := newSigner(t)
	j, _ := token.PublicJWK(s.Public())
	alias := j
	alias.Kid = "an-other-name"
	for name, raw := range map[string][]byte{
		"oversized":   []byte(strings.Repeat(" ", token.MaxJWKSBytes+1)),
		"not json":    []byte("nope"),
		"wrong shape": []byte(`{"keys":"x"}`),
		"alias":       []byte(mustJSON(t, token.JWKS{Keys: []token.JWK{alias}})),
		"one bad key": []byte(mustJSON(t, token.JWKS{Keys: []token.JWK{j, {Kty: "EC", Crv: "P-256", Alg: token.Algorithm, Use: "sig"}}})),
	} {
		if _, err := token.ParseJWKS(raw); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	ks, err := token.ParseJWKS([]byte(`{"keys":[]}`))
	if err != nil || len(ks) != 0 {
		t.Errorf("an empty key set: %v %v", ks, err)
	}
	// An empty key set verifies nothing.
	tok, _ := token.Issue(bg, s, claims())
	if _, err := token.VerifyJWT(bg, tok.JWT, ks, opts(t0)); !errors.Is(err, token.ErrUnknownKey) {
		t.Errorf("verify against an empty set: %v", err)
	}
}

func TestParsePublicKeys(t *testing.T) {
	a, b := newSigner(t), newSigner(t)
	pubPEM := func(s *token.KeySigner) []byte {
		der, _ := x509.MarshalPKIXPublicKey(s.Public())
		return pemOf("PUBLIC KEY", der)
	}
	ks, err := token.ParsePublicKeys(append(pubPEM(a), pubPEM(b)...))
	if err != nil || len(ks) != 2 || ks[a.KeyID()] == nil || ks[b.KeyID()] == nil {
		t.Fatalf("two PEM blocks: %v %v", ks, err)
	}
	ja, _ := token.PublicJWK(a.Public())
	ks, err = token.ParsePublicKeys([]byte(mustJSON(t, token.JWKS{Keys: []token.JWK{ja}})))
	if err != nil || len(ks) != 1 || ks[a.KeyID()] == nil {
		t.Fatalf("a JWKS: %v %v", ks, err)
	}
	k384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	der384, _ := x509.MarshalPKIXPublicKey(&k384.PublicKey)
	edPub, _, _ := ed25519.GenerateKey(rand.Reader)
	derEd, _ := x509.MarshalPKIXPublicKey(edPub)
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	sec1, _ := x509.MarshalECPrivateKey(k)
	for name, raw := range map[string][]byte{
		"oversized":            make([]byte, token.MaxPublicKeyBytes+1),
		"private key block":    pemOf("EC PRIVATE KEY", sec1),
		"pem not pkix":         pemOf("PUBLIC KEY", []byte("garbage")),
		"pem ed25519":          pemOf("PUBLIC KEY", derEd),
		"pem P-384":            pemOf("PUBLIC KEY", der384),
		"good then bad":        append(pubPEM(a), pemOf("PUBLIC KEY", []byte("garbage"))...),
		"garbage":              []byte("hello"),
		"empty":                nil,
		"json that is no JWKS": []byte(`[1,2]`),
		"empty JWKS":           []byte(`{"keys":[]}`),
		"JWKS with bad key":    []byte(`{"keys":[{"kty":"EC"}]}`),
	} {
		if got, err := token.ParsePublicKeys(raw); err == nil {
			t.Errorf("%s: accepted %v", name, got)
		}
	}
	if _, err := token.ParsePublicKeys(make([]byte, token.MaxPublicKeyBytes+1)); !errors.Is(err, token.ErrMalformed) {
		t.Errorf("oversized: %v", err)
	}
}

func TestDSSERoundTripAndRefusals(t *testing.T) {
	s, other := newSigner(t), newSigner(t)
	ks := keys(t, s)
	const pt = "application/vnd.example.v1+json"
	payload := []byte(`{"hello":"world"}`)
	raw := forgeEnv(t, s, pt, payload)
	got, kid, err := token.VerifyDSSE(raw, pt, ks)
	if err != nil || string(got) != string(payload) || kid != s.KeyID() {
		t.Fatalf("round trip: %q %q %v", got, kid, err)
	}
	var env token.Envelope
	_ = json.Unmarshal(raw, &env)
	enc := func(e token.Envelope) []byte { b, _ := json.Marshal(e); return b }

	badPayload := env
	badPayload.Payload = "!!"
	badSig := env
	badSig.Signatures = []token.Signature{{KeyID: s.KeyID(), Sig: "!!"}}
	tampered := env
	tampered.Payload = base64.StdEncoding.EncodeToString([]byte(`{"hello":"mallory"}`))
	unknown := env
	unknown.Signatures = []token.Signature{{KeyID: "nobody", Sig: env.Signatures[0].Sig}}
	// The signature is over the payload type too: the same payload and signature under another type is refused.
	retyped := env
	retyped.PayloadType = "application/vnd.example.v2+json"

	for name, c := range map[string]struct {
		raw  []byte
		pt   string
		keys token.KeySet
		want error
	}{
		"asked for another type":   {raw, "application/other", ks, token.ErrMalformed},
		"envelope of another type": {enc(retyped), pt, ks, token.ErrMalformed},
		"payload not base64":       {enc(badPayload), pt, ks, token.ErrMalformed},
		"signature not base64":     {enc(badSig), pt, ks, token.ErrSignature},
		"tampered":                 {enc(tampered), pt, ks, token.ErrSignature},
		"unknown key":              {enc(unknown), pt, ks, token.ErrUnknownKey},
		"untrusted signer":         {forgeEnv(t, other, pt, payload), pt, ks, token.ErrUnknownKey},
		"empty key set":            {raw, pt, token.KeySet{}, token.ErrUnknownKey},
		"not json":                 {[]byte("x"), pt, ks, token.ErrMalformed},
	} {
		if _, _, err := token.VerifyDSSE(c.raw, c.pt, c.keys); !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", name, err, c.want)
		}
	}
	// Rotation: either of two trusted keys verifies, and the id returned is the signer's.
	both := keys(t, s, other)
	if _, kid, err := token.VerifyDSSE(forgeEnv(t, other, pt, payload), pt, both); err != nil || kid != other.KeyID() {
		t.Errorf("rotated key: %q %v", kid, err)
	}
	// A bad signature first and a good one second still verifies.
	two := env
	two.Signatures = []token.Signature{{KeyID: s.KeyID(), Sig: "AAAA"}, env.Signatures[0]}
	if _, _, err := token.VerifyDSSE(enc(two), pt, ks); err != nil {
		t.Errorf("good second signature: %v", err)
	}
}

func accessClaims(now time.Time) token.AccessClaims {
	return token.AccessClaims{Type: token.AccessType, Issuer: "clearance", Audience: token.AccessAudience, Subject: "dl-1",
		Packet: "pk-" + strings.Repeat("a", 32), Digest: strings.Repeat("a", 64), Recipient: "firm", Scope: []string{"summary"},
		IssuedAt: now.Unix(), NotBefore: now.Unix(), Expires: now.Add(time.Minute).Unix()}
}

func TestAccessClaimsCheckRefusals(t *testing.T) {
	nine := []string{"1", "2", "3", "4", "5", "6", "7", "8", "9"}
	for name, mut := range map[string]func(c *token.AccessClaims){
		"type":              func(c *token.AccessClaims) { c.Type = "x" },
		"wrong audience":    func(c *token.AccessClaims) { c.Audience = "someone-else" },
		"no audience":       func(c *token.AccessClaims) { c.Audience = "" },
		"no issuer":         func(c *token.AccessClaims) { c.Issuer = "" },
		"no subject":        func(c *token.AccessClaims) { c.Subject = "" },
		"no packet":         func(c *token.AccessClaims) { c.Packet = "" },
		"no recipient":      func(c *token.AccessClaims) { c.Recipient = "" },
		"short digest":      func(c *token.AccessClaims) { c.Digest = "abc" },
		"long digest":       func(c *token.AccessClaims) { c.Digest = strings.Repeat("a", 65) },
		"empty scope":       func(c *token.AccessClaims) { c.Scope = nil },
		"nine scope parts":  func(c *token.AccessClaims) { c.Scope = nine },
		"no iat":            func(c *token.AccessClaims) { c.IssuedAt = 0 },
		"no nbf":            func(c *token.AccessClaims) { c.NotBefore = 0 },
		"exp equals nbf":    func(c *token.AccessClaims) { c.Expires = c.NotBefore },
		"exp before nbf":    func(c *token.AccessClaims) { c.Expires = c.NotBefore - 1 },
		"lifetime too long": func(c *token.AccessClaims) { c.Expires = c.NotBefore + int64(token.MaxAccessLifetime/time.Second) + 1 },
	} {
		c := accessClaims(t0)
		mut(&c)
		if err := c.Check(); !errors.Is(err, token.ErrMalformed) {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := token.IssueAccess(bg, newSigner(t), c); !errors.Is(err, token.ErrMalformed) {
			t.Errorf("IssueAccess %s: %v", name, err)
		}
	}
	c := accessClaims(t0)
	c.Scope = nine[:8]
	c.Expires = c.NotBefore + int64(token.MaxAccessLifetime/time.Second)
	if err := c.Check(); err != nil {
		t.Errorf("eight parts at the maximum life: %v", err)
	}
}

func TestParseAccessMoreRefusals(t *testing.T) {
	s, other := newSigner(t), newSigner(t)
	ks := keys(t, s)
	good, err := token.IssueAccess(bg, s, accessClaims(t0))
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(good, ".")
	payload, _ := base64.RawURLEncoding.DecodeString(parts[1])
	badC := accessClaims(t0)
	badC.Audience = "someone-else"
	badClaims, _ := json.Marshal(badC)
	tampered := strings.Replace(string(payload), `"recipient":"firm"`, `"recipient":"evil"`, 1)

	for name, tc := range map[string]struct {
		jwt  string
		want error
	}{
		"header not base64":        {"!!." + parts[1] + "." + parts[2], token.ErrMalformed},
		"header not json":          {b64([]byte("x")) + "." + parts[1] + "." + parts[2], token.ErrMalformed},
		"header unknown field":     {b64([]byte(`{"alg":"ES256","typ":"`+token.AccessJWTType+`","x":1}`)) + "." + parts[1] + "." + parts[2], token.ErrMalformed},
		"payload not base64":       {parts[0] + ".!!." + parts[2], token.ErrMalformed},
		"signature not base64":     {parts[0] + "." + parts[1] + ".!!", token.ErrMalformed},
		"signature short":          {parts[0] + "." + parts[1] + "." + b64(make([]byte, 63)), token.ErrMalformed},
		"empty":                    {"", token.ErrMalformed},
		"unknown kid":              {b64([]byte(`{"alg":"ES256","kid":"nobody","typ":"`+token.AccessJWTType+`"}`)) + "." + parts[1] + "." + parts[2], token.ErrUnknownKey},
		"tampered payload":         {parts[0] + "." + b64([]byte(tampered)) + "." + parts[2], token.ErrSignature},
		"zero signature":           {parts[0] + "." + parts[1] + "." + b64(make([]byte, 64)), token.ErrSignature},
		"signed, wrong audience":   {forgeJWT(t, s, hdrFor(s, token.AccessJWTType), string(badClaims)), token.ErrMalformed},
		"signed, unknown claim":    {forgeJWT(t, s, hdrFor(s, token.AccessJWTType), withExtra(t, payload)), token.ErrMalformed},
		"signed, not json":         {forgeJWT(t, s, hdrFor(s, token.AccessJWTType), `nope`), token.ErrMalformed},
		"signed by a key not ours": {forgeJWT(t, other, hdrFor(other, token.AccessJWTType), string(payload)), token.ErrUnknownKey},
		"other key under our kid":  {forgeJWT(t, other, hdrFor(s, token.AccessJWTType), string(payload)), token.ErrSignature},
	} {
		if _, err := token.ParseAccess(tc.jwt, ks); !errors.Is(err, tc.want) {
			t.Errorf("%s: got %v, want %v", name, err, tc.want)
		}
	}
	// The control: the same claims, re-signed without the unknown field, parse.
	if _, err := token.ParseAccess(forgeJWT(t, s, hdrFor(s, token.AccessJWTType), string(payload)), ks); err != nil {
		t.Fatalf("re-signed control payload: %v", err)
	}
	// Key rotation: the retired key's credential is refused, the published key's accepted.
	if _, err := token.ParseAccess(good, keys(t, other)); !errors.Is(err, token.ErrUnknownKey) {
		t.Errorf("retired key: %v", err)
	}
	if c, err := token.ParseAccess(good, keys(t, other, s)); err != nil || c.Recipient != "firm" {
		t.Errorf("rotated set: %v", err)
	}
}

func TestFeedCheckRefusals(t *testing.T) {
	e := func(id string) token.FeedEntry {
		return token.FeedEntry{ChangeID: id, Nonce: "n", PayloadSHA256: strings.Repeat("a", 64)}
	}
	many := make([]token.FeedEntry, token.MaxFeedEntries+1)
	for i := range many {
		many[i] = e(string(rune('a'+i%26)) + strings.Repeat("x", i/26) + "-" + string(rune('0'+i%10)))
	}
	for name, mut := range map[string]func(f *token.Feed){
		"issuer":        func(f *token.Feed) { f.Issuer = "" },
		"epoch":         func(f *token.Feed) { f.Epoch = strings.Repeat("e", 129) },
		"no iat":        func(f *token.Feed) { f.IssuedAt = 0 },
		"exp not after": func(f *token.Feed) { f.Expires = f.IssuedAt },
		"too many":      func(f *token.Feed) { f.Entries = many },
		"no change id":  func(f *token.Feed) { x := e(""); f.Entries = []token.FeedEntry{x} },
		"no nonce":      func(f *token.Feed) { x := e("a"); x.Nonce = ""; f.Entries = []token.FeedEntry{x} },
		"unsorted":      func(f *token.Feed) { f.Entries = []token.FeedEntry{e("b"), e("a")} },
		"duplicate":     func(f *token.Feed) { f.Entries = []token.FeedEntry{e("a"), e("b"), e("a")} },
	} {
		f := token.Feed{Type: token.FeedType, Issuer: "clearance", Cluster: "c", Seq: 1, IssuedAt: t0.Unix(), Expires: t0.Unix() + 60}
		mut(&f)
		if err := f.Check(); !errors.Is(err, token.ErrMalformed) {
			t.Errorf("%s: %v", name, err)
		}
	}
	f := token.Feed{Type: token.FeedType, Issuer: "clearance", Cluster: "c", Seq: 1, IssuedAt: t0.Unix(),
		Expires: t0.Unix() + int64(token.MaxFeedLifetime/time.Second), Epoch: strings.Repeat("e", 128)}
	if err := f.Check(); err != nil {
		t.Errorf("a feed at its limits: %v", err)
	}
}

func TestSignFeedSortsEntries(t *testing.T) {
	s := newSigner(t)
	f := token.Feed{Type: token.FeedType, Issuer: "clearance", Cluster: "prod-1", Seq: 1, IssuedAt: t0.Unix(), Expires: t0.Unix() + 60,
		Entries: []token.FeedEntry{{ChangeID: "b", Nonce: "n", PayloadSHA256: strings.Repeat("b", 64)},
			{ChangeID: "a", Nonce: "n", PayloadSHA256: strings.Repeat("a", 64)}}}
	env, err := token.SignFeed(bg, s, f)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(env)
	got, err := token.VerifyFeed(raw, keys(t, s), feedOpts(t0, 0))
	if err != nil || len(got.Entries) != 2 || got.Entries[0].ChangeID != "a" {
		t.Fatalf("%v %+v", err, got)
	}
	// A nil entry list is signed as an empty one.
	f.Entries = nil
	env, err = token.SignFeed(bg, s, f)
	if err != nil || !strings.Contains(mustPayload(t, env), `"entries":[]`) {
		t.Errorf("nil entries: %v", err)
	}
	if _, err := token.SignFeed(bg, &stubSigner{KeySigner: s, sign: func(int, []byte) ([]byte, error) { return nil, errors.New("down") }}, f); err == nil {
		t.Error("a failing signer produced a feed")
	}
}

func mustPayload(t testing.TB, env token.Envelope) string {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestVerifyFeedRefusals(t *testing.T) {
	s, other := newSigner(t), newSigner(t)
	ks := keys(t, s)
	_, good := feedOf(t, s, 5)
	exp := t0.Add(5 * time.Minute)
	with := func(mut func(o *token.FeedOptions)) token.FeedOptions {
		o := feedOpts(t0, 0)
		mut(&o)
		return o
	}
	var env token.Envelope
	_ = json.Unmarshal(good, &env)
	enc := func(e token.Envelope) []byte { b, _ := json.Marshal(e); return b }
	badPayload := env
	badPayload.Payload = "!!"
	tampered := env
	tampered.Payload = base64.StdEncoding.EncodeToString([]byte(strings.Replace(mustPayload(t, env), `"seq":5`, `"seq":99`, 1)))
	_, foreign := feedOf(t, other, 5)
	// A token's envelope is not a feed.
	tok := issued(t, s, "ch-1", "n")
	tokRaw, _ := json.Marshal(tok.Envelope)
	badFeed, _ := json.Marshal(token.Feed{Type: "x"})

	for name, c := range map[string]struct {
		raw  []byte
		opts token.FeedOptions
		want error
	}{
		"wrong issuer":          {good, with(func(o *token.FeedOptions) { o.Issuer = "other" }), token.ErrIssuer},
		"no issuer configured":  {good, with(func(o *token.FeedOptions) { o.Issuer = "" }), token.ErrIssuer},
		"wrong cluster":         {good, with(func(o *token.FeedOptions) { o.Cluster = "prod-2" }), token.ErrFeedCluster},
		"no cluster configured": {good, with(func(o *token.FeedOptions) { o.Cluster = "" }), token.ErrFeedCluster},
		"seq went back":         {good, with(func(o *token.FeedOptions) { o.MinSeq = 6 }), token.ErrFeedReplay},
		"expired at exp+leeway": {good, with(func(o *token.FeedOptions) { o.Now = func() time.Time { return exp.Add(token.DefaultLeeway) } }), token.ErrExpired},
		"expired, no leeway":    {good, with(func(o *token.FeedOptions) { o.Now = func() time.Time { return exp }; o.Leeway = -1 }), token.ErrExpired},
		"not yet valid": {good, with(func(o *token.FeedOptions) {
			o.Now = func() time.Time { return t0.Add(-token.DefaultLeeway - time.Second) }
		}), token.ErrNotYetValid},
		"payload not base64":  {enc(badPayload), feedOpts(t0, 0), token.ErrMalformed},
		"tampered":            {enc(tampered), feedOpts(t0, 0), token.ErrSignature},
		"untrusted signer":    {foreign, feedOpts(t0, 0), token.ErrUnknownKey},
		"a token envelope":    {tokRaw, feedOpts(t0, 0), token.ErrMalformed},
		"not json":            {[]byte("x"), feedOpts(t0, 0), token.ErrMalformed},
		"signed non-feed":     {forgeEnv(t, s, token.FeedPayloadType, []byte(`{"x":1}`)), feedOpts(t0, 0), token.ErrMalformed},
		"signed invalid feed": {forgeEnv(t, s, token.FeedPayloadType, badFeed), feedOpts(t0, 0), token.ErrMalformed},
	} {
		if _, err := token.VerifyFeed(c.raw, ks, c.opts); !errors.Is(err, c.want) {
			t.Errorf("%s: got %v, want %v", name, err, c.want)
		}
	}
	// Edges that are accepted: the same seq again, the last second before the leeway ends, a wall-clock Now of nil.
	if _, err := token.VerifyFeed(good, ks, with(func(o *token.FeedOptions) { o.MinSeq = 5 })); err != nil {
		t.Errorf("same seq: %v", err)
	}
	if _, err := token.VerifyFeed(good, ks, with(func(o *token.FeedOptions) {
		o.Now = func() time.Time { return exp.Add(token.DefaultLeeway - time.Second) }
	})); err != nil {
		t.Errorf("inside the leeway: %v", err)
	}
	if _, err := token.VerifyFeed(good, ks, token.FeedOptions{Issuer: "clearance", Cluster: "prod-1"}); !errors.Is(err, token.ErrExpired) {
		t.Errorf("wall clock: %v", err)
	}
	// Key rotation: a feed signed by a retired key is refused once it is gone from the set.
	if _, err := token.VerifyFeed(good, keys(t, other), feedOpts(t0, 0)); !errors.Is(err, token.ErrUnknownKey) {
		t.Errorf("retired key: %v", err)
	}
	// A seq below MinSeq of another epoch is a rebuilt core's, but the same epoch still counts as a replay.
	f := token.Feed{Type: token.FeedType, Issuer: "clearance", Cluster: "prod-1", Epoch: "e1", Seq: 1, IssuedAt: t0.Unix(), Expires: exp.Unix()}
	fe, _ := token.SignFeed(bg, s, f)
	fraw, _ := json.Marshal(fe)
	o := feedOpts(t0, 4)
	if _, err := token.VerifyFeed(fraw, ks, o); !errors.Is(err, token.ErrFeedReplay) {
		t.Errorf("no epoch known: %v", err)
	}
}

func TestFeedMatchAndDigest(t *testing.T) {
	s := newSigner(t)
	a, b := issued(t, s, "ch-a", "na"), issued(t, s, "ch-b", "nb")
	f, _ := feedOf(t, s, 1, a, b)
	set := map[string]token.Envelope{"ch-a": a.Envelope, "ch-b": b.Envelope}
	if err := f.Match(set); err != nil {
		t.Fatalf("exact set: %v", err)
	}
	reissued := issued(t, s, "ch-a", "other-nonce") // another issuance of the same change
	badEnv := a.Envelope
	badEnv.Payload = "!!"
	extra := map[string]token.Envelope{"ch-a": a.Envelope, "ch-b": b.Envelope, "ch-c": b.Envelope}
	for name, tokens := range map[string]map[string]token.Envelope{
		"withheld":           {"ch-a": a.Envelope},
		"nothing":            nil,
		"added":              extra,
		"wrong id":           {"ch-a": a.Envelope, "ch-z": b.Envelope},
		"other issuance":     {"ch-a": reissued.Envelope, "ch-b": b.Envelope},
		"swapped payloads":   {"ch-a": b.Envelope, "ch-b": a.Envelope},
		"payload unreadable": {"ch-a": badEnv, "ch-b": b.Envelope},
	} {
		err := f.Match(tokens)
		if !errors.Is(err, token.ErrFeedIncomplete) && !errors.Is(err, token.ErrMalformed) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := f.Match(map[string]token.Envelope{"ch-a": badEnv, "ch-b": b.Envelope}); !errors.Is(err, token.ErrMalformed) {
		t.Errorf("unreadable payload: %v", err)
	}
	// An empty feed matches an empty set only.
	empty, _ := feedOf(t, s, 1)
	if err := empty.Match(nil); err != nil {
		t.Errorf("empty: %v", err)
	}
	if err := empty.Match(set); !errors.Is(err, token.ErrFeedIncomplete) {
		t.Errorf("empty feed, tokens served: %v", err)
	}
	if _, err := token.PayloadDigest(badEnv); !errors.Is(err, token.ErrMalformed) {
		t.Errorf("digest of an unreadable payload: %v", err)
	}
}

func TestParseEnvelopeLimits(t *testing.T) {
	sig := token.Signature{KeyID: "k", Sig: "AAAA"}
	mk := func(n int) []byte {
		e := token.Envelope{PayloadType: token.PayloadType, Payload: "e30="}
		for i := 0; i < n; i++ {
			e.Signatures = append(e.Signatures, sig)
		}
		b, _ := json.Marshal(e)
		return b
	}
	for n, ok := range map[int]bool{0: false, 1: true, token.MaxSignatures: true, token.MaxSignatures + 1: false} {
		_, err := token.ParseEnvelope(mk(n))
		if ok != (err == nil) {
			t.Errorf("%d signatures: %v", n, err)
		}
	}
}

func TestAccessTimeWindowIsTheCallers(t *testing.T) {
	// ParseAccess does not read the clock: an expired or not-yet-valid credential parses, and the caller compares.
	s := newSigner(t)
	ks := keys(t, s)
	past := accessClaims(t0.Add(-48 * time.Hour))
	future := accessClaims(t0.Add(48 * time.Hour))
	for name, c := range map[string]token.AccessClaims{"expired": past, "not yet valid": future} {
		jwt, err := token.IssueAccess(bg, s, c)
		if err != nil {
			t.Fatal(err)
		}
		got, err := token.ParseAccess(jwt, ks)
		if err != nil || got.Expires != c.Expires || got.NotBefore != c.NotBefore {
			t.Errorf("%s: %v", name, err)
		}
	}
}
