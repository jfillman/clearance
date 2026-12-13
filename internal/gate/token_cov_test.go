package gate_test

// Coverage of token.go beyond token_test.go: what a verifier refuses (tampered, expired, wrong issuer, wrong
// binding, unknown key, replayed), the replay check's cases, and the views the core answers. Throwaway keys, the
// fixture's fake clock, no network.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/gate"
	"github.com/jfillman/clearance/internal/store"
	"github.com/jfillman/clearance/internal/token"
)

func clearedWithToken(t *testing.T) (*fixture, token.KeySet, *gate.Change, store.Token) {
	t.Helper()
	f, ks := withTokens(t)
	c := f.register(t, "ci", change(map[string]any{"objects": imageBump}))
	if c.State != gate.StateCleared {
		t.Fatal(c.State)
	}
	return f, ks, c, f.token(t, c.ID)
}

func TestAVerifierRefusesATokenThatIsTamperedWrongKeyedOrWrongIssuer(t *testing.T) {
	f, ks, c, tk := clearedWithToken(t)
	opts := token.Options{Issuer: "clearance-test", Now: f.clock.now}
	if _, err := token.Verify(f.ctx, tk.Envelope, ks, opts); err != nil {
		t.Fatalf("the untouched token is refused: %v", err)
	}
	// Tamper: change the tier in the signed payload.
	var env token.Envelope
	if err := json.Unmarshal(tk.Envelope, &env); err != nil {
		t.Fatal(err)
	}
	payload, err := tamperPayload(env.Payload)
	if err != nil {
		t.Fatal(err)
	}
	env.Payload = payload
	raw, _ := json.Marshal(env)
	if _, err := token.Verify(f.ctx, raw, ks, opts); !errors.Is(err, token.ErrSignature) {
		t.Fatalf("a tampered payload: %v", err)
	}
	// The JWT with its payload segment swapped for another token's.
	parts := strings.Split(tk.JWT, ".")
	if len(parts) != 3 {
		t.Fatal(tk.JWT)
	}
	other := f.register(t, "ci", change(map[string]any{"objects": imageBump, "pr": json.Number("77"), "head": strings.Repeat("7", 40)}))
	op := strings.Split(f.token(t, other.ID).JWT, ".")
	if _, err := token.VerifyJWT(f.ctx, parts[0]+"."+op[1]+"."+parts[2], ks, opts); err == nil {
		t.Fatal("a JWT with another token's payload verified")
	}
	// A key set that does not hold the signer.
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	s2, _ := token.NewKeySigner(k)
	if _, err := token.Verify(f.ctx, tk.Envelope, token.KeySet{s2.KeyID(): s2.Public()}, opts); err == nil {
		t.Fatal("a token verified against a key set that does not hold its signer")
	}
	// Another issuer.
	bad := opts
	bad.Issuer = "someone-else"
	if _, err := token.Verify(f.ctx, tk.Envelope, ks, bad); !errors.Is(err, token.ErrIssuer) {
		t.Fatalf("wrong issuer: %v", err)
	}
	// Bound to another clearance, cluster or commit.
	for name, ex := range map[string]token.Expect{
		"another clearance": {ClearanceID: "ch-0000000000000000"},
		"another cluster":   {Cluster: "elsewhere"},
		"another commit":    {Commit: strings.Repeat("e", 40)},
		"another tree":      {TreeRoot: strings.Repeat("9", 64)},
	} {
		o := opts
		o.Expect = ex
		if _, err := token.Verify(f.ctx, tk.Envelope, ks, o); err == nil {
			t.Errorf("a token for %s verified for %s", c.ID, name)
		}
	}
	// What it is bound to, it accepts.
	good := opts
	good.Expect = token.Expect{ClearanceID: c.ID, Cluster: c.Cluster, Commit: c.Head, TreeRoot: c.TreeDigest}
	if _, err := token.Verify(f.ctx, tk.Envelope, ks, good); err != nil {
		t.Fatalf("the right binding is refused: %v", err)
	}
	// Garbage is malformed, not a panic.
	if _, err := token.Verify(f.ctx, []byte("{not json"), ks, opts); err == nil {
		t.Fatal("garbage verified")
	}
}

func tamperPayload(b64 string) (string, error) {
	// Decode (standard or URL base64 as the token does), flip tier, re-encode the same way.
	for _, enc := range []interface {
		DecodeString(string) ([]byte, error)
		EncodeToString([]byte) string
	}{base64.StdEncoding, base64.URLEncoding, base64.RawURLEncoding, base64.RawStdEncoding} {
		raw, err := enc.DecodeString(b64)
		if err != nil {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			return "", err
		}
		m["tier"] = json.Number("0")
		m["tamper"] = true
		out, _ := json.Marshal(m)
		return enc.EncodeToString(out), nil
	}
	return "", errors.New("payload is not base64")
}

func TestAnExpiredTokenIsRefusedAndAFutureOneToo(t *testing.T) {
	f, ks, _, tk := clearedWithToken(t)
	f.clock.advance(15*time.Minute + time.Second)
	o := token.Options{Issuer: "clearance-test", Now: f.clock.now, Leeway: -1}
	if _, err := token.Verify(f.ctx, tk.Envelope, ks, o); !errors.Is(err, token.ErrExpired) {
		t.Fatalf("expired: %v", err)
	}
	f.clock.t = T0.Add(-time.Hour)
	if _, err := token.Verify(f.ctx, tk.Envelope, ks, o); !errors.Is(err, token.ErrNotYetValid) {
		t.Fatalf("future: %v", err)
	}
}

func TestTheCoreDefaultsTheTokensLifeAndIssuerAndCapsTheTTL(t *testing.T) {
	f, ks := withTokens(t)
	s := f.svc.Tokens.Signer
	f.svc.Tokens = &gate.Tokens{Signer: s} // no TTL, no issuer
	c := f.register(t, "ci", change(map[string]any{"objects": imageBump}))
	tk := f.token(t, c.ID)
	if !tk.ExpiresAt.Equal(T0.Add(gate.DefaultTokenTTL)) {
		t.Fatalf("exp %s", tk.ExpiresAt)
	}
	claims, err := token.Verify(f.ctx, tk.Envelope, ks, token.Options{Issuer: gate.DefaultTokenIssuer, Now: f.clock.now})
	if err != nil || claims.Issuer != gate.DefaultTokenIssuer {
		t.Fatal(claims, err)
	}
	// A TTL past the maximum is capped, so no token the gate issues is one a verifier refuses for its length.
	g, ks2 := withTokens(t)
	g.svc.Tokens.TTL = 1000 * time.Hour
	c2 := g.register(t, "ci", change(map[string]any{"objects": imageBump}))
	tk2 := g.token(t, c2.ID)
	if tk2.ExpiresAt.Sub(T0) != gate.MaxTokenTTL {
		t.Fatalf("life %s", tk2.ExpiresAt.Sub(T0))
	}
	if _, err := g.verify(t, ks2, tk2, g.svc); err != nil {
		t.Fatal(err)
	}
}

func TestNewNonceIsRandomAndWellFormed(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 50; i++ {
		n, err := gate.NewNonce()
		if err != nil || len(n) != 22 || strings.ContainsAny(n, "+/=") {
			t.Fatal(n, err)
		}
		seen[n] = true
	}
	if len(seen) != 50 {
		t.Fatal("nonces repeat")
	}
}

func TestTheReplayCheckRefusesEveryTokenThatIsNotTheLiveOne(t *testing.T) {
	f, _, c, tk := clearedWithToken(t)
	live := &token.Claims{Subject: c.ID, Nonce: tk.Nonce}
	if err := f.svc.CheckNonce(f.ctx, live); err != nil {
		t.Fatalf("the live token is refused: %v", err)
	}
	for name, cl := range map[string]*token.Claims{
		"another nonce":         {Subject: c.ID, Nonce: "not-the-nonce"},
		"a clearance with none": {Subject: "ch-0000000000000000", Nonce: tk.Nonce},
	} {
		if err := f.svc.CheckNonce(f.ctx, cl); !errors.Is(err, token.ErrReplay) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Revoked: a new head.
	f.clock.advance(time.Minute)
	f.register(t, "ci", change(map[string]any{"objects": replicas, "head": strings.Repeat("f", 40)}))
	if err := f.svc.CheckNonce(f.ctx, live); !errors.Is(err, token.ErrReplay) {
		t.Fatalf("a revoked token: %v", err)
	}
}

func TestClearanceAnswersByStateAndAlwaysWithoutAStaleToken(t *testing.T) {
	f, _, c, _ := clearedWithToken(t)
	if _, _, err := f.svc.Clearance(f.ctx, "ch-0000000000000000"); err == nil {
		t.Fatal("an unknown change was answered")
	} else if rule, status := ruleOf(err); rule != "DG-UNKNOWN" || status != 404 {
		t.Fatal(err)
	}
	ch, tk, err := f.svc.Clearance(f.ctx, c.ID)
	if err != nil || tk == nil || ch.ID != c.ID {
		t.Fatal(ch, tk, err)
	}
	// A held change has no token to serve.
	hold := f.register(t, "ci", change(map[string]any{"objects": replicas, "pr": json.Number("88"), "head": strings.Repeat("8", 40)}))
	if _, tk, err := f.svc.Clearance(f.ctx, hold.ID); err != nil || tk != nil {
		t.Fatal(tk, err)
	}
	// A gate that issues no tokens answers the change alone.
	f.svc.Tokens = nil
	if _, tk, err := f.svc.Clearance(f.ctx, c.ID); err != nil || tk != nil {
		t.Fatal(tk, err)
	}
	f.svc.Config.Off = true
	if _, _, err := f.svc.Clearance(f.ctx, c.ID); err == nil {
		t.Fatal("answered with the gate off")
	}
}

func TestAnExpiredTokenIsNeverServedByClearance(t *testing.T) {
	f, _, c, _ := clearedWithToken(t)
	// Past the token's life, with Refresh never run: Clearance re-issues first, so what it serves is live.
	f.clock.advance(20 * time.Minute)
	_, tk, err := f.svc.Clearance(f.ctx, c.ID)
	if err != nil || tk == nil || !tk.ExpiresAt.After(f.clock.now()) {
		t.Fatal(tk, err)
	}
	// Past the horizon it cannot be re-issued, and nothing is served.
	f.clock.t = T0.Add(8 * 24 * time.Hour)
	if _, tk, err := f.svc.Clearance(f.ctx, c.ID); err != nil || tk != nil {
		t.Fatalf("a token past the horizon was served: %v %v", tk, err)
	}
}

func TestTheTokenViewAndTheClearanceAnswerCarryTheTokenOrNullAndRefuseACorruptEnvelope(t *testing.T) {
	f, _, c, tk := clearedWithToken(t)
	v, err := gate.ViewToken(tk)
	if err != nil {
		t.Fatal(err)
	}
	if v.Nonce != tk.Nonce || v.KeyID != tk.KeyID || v.JWT != tk.JWT || v.DSSE.Payload == "" ||
		v.ExpiresAt != tk.ExpiresAt.UTC().Format(time.RFC3339) || v.IssuedAt != tk.IssuedAt.UTC().Format(time.RFC3339) {
		t.Fatalf("%+v", v)
	}
	a, err := gate.Answer(f.get(t, c.ID), &tk)
	if err != nil || a.ID != c.ID || a.State != gate.StateCleared || a.Token == nil || a.Token.Nonce != tk.Nonce ||
		a.Head != c.Head || a.TreeDigest != c.TreeDigest {
		t.Fatalf("%+v %v", a, err)
	}
	a, err = gate.Answer(f.get(t, c.ID), nil)
	if err != nil || a.Token != nil {
		t.Fatalf("%+v %v", a, err)
	}
	bad := tk
	bad.Envelope = []byte("{not json")
	if _, err := gate.ViewToken(bad); err == nil {
		t.Fatal("a corrupt stored envelope was viewed")
	}
	if _, err := gate.Answer(f.get(t, c.ID), &bad); err == nil {
		t.Fatal("a corrupt stored envelope was answered")
	}
}
