package receipt_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/receipt"
	"github.com/jfillman/clearance/internal/token"
)

func signer(t *testing.T) token.Signer {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := token.NewKeySigner(k)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// Every rule Payload.Check states is refused, with ErrInvalid, and the one valid payload passes.
func TestPayloadCheckRefusesEachRule(t *testing.T) {
	if err := func() error { p := payload(); return p.Check() }(); err != nil {
		t.Fatalf("the base payload: %v", err)
	}
	long := strings.Repeat("x", receipt.MaxEngagement+1)
	notes := map[string]string{}
	for i := 0; i <= receipt.MaxNotes; i++ {
		notes["c"+strings.Repeat("0", 3)+string(rune('a'+i%26))+string(rune('a'+i/26%26))+string(rune('a'+i/676))] = "n"
	}
	cases := map[string]func(*receipt.Payload){
		"wrong type":           func(p *receipt.Payload) { p.Type = "other" },
		"packet id shape":      func(p *receipt.Payload) { p.PacketID = "pk-xyz" },
		"digest not hex":       func(p *receipt.Payload) { p.PacketDigest = strings.Repeat("G", 64) },
		"digest uppercase":     func(p *receipt.Payload) { p.PacketDigest = strings.Repeat("AB", 32) },
		"delivery shape":       func(p *receipt.Payload) { p.Delivery = "12" },
		"delivery too long":    func(p *receipt.Payload) { p.Delivery = "dl-" + strings.Repeat("1", 19) },
		"recipient uppercase":  func(p *receipt.Payload) { p.Recipient = "Firm" },
		"recipient empty":      func(p *receipt.Payload) { p.Recipient = "" },
		"engagement too long":  func(p *receipt.Payload) { p.Engagement = long },
		"engagement control":   func(p *receipt.Payload) { p.Engagement = "a\x00b" },
		"engagement DEL":       func(p *receipt.Payload) { p.Engagement = "a\x7fb" },
		"engagement bad utf8":  func(p *receipt.Payload) { p.Engagement = "a\xffb" },
		"too many mappings":    func(p *receipt.Payload) { p.Mappings = make([]string, receipt.MaxMappings+1) },
		"mapping shape":        func(p *receipt.Payload) { p.Mappings = []string{"soc2"} },
		"mapping uppercase fw": func(p *receipt.Payload) { p.Mappings = []string{"SOC2/2017"} },
		"too many notes":       func(p *receipt.Payload) { p.ControlNotes = notes },
		"checkpoint no origin": func(p *receipt.Payload) { p.Checkpoint = &receipt.Checkpoint{Size: 1, Root: strings.Repeat("a", 64)} },
		"checkpoint neg size": func(p *receipt.Payload) {
			p.Checkpoint = &receipt.Checkpoint{Origin: "o", Size: -1, Root: strings.Repeat("a", 64)}
		},
		"checkpoint bad root": func(p *receipt.Payload) { p.Checkpoint = &receipt.Checkpoint{Origin: "o", Size: 1, Root: "abc"} },
		"checkpoint long origin": func(p *receipt.Payload) {
			p.Checkpoint = &receipt.Checkpoint{Origin: strings.Repeat("o", 257), Size: 1, Root: strings.Repeat("a", 64)}
		},
		"empty note": func(p *receipt.Payload) { p.ControlNotes = map[string]string{"A-1": ""} },
		"oversize note": func(p *receipt.Payload) {
			p.ControlNotes = map[string]string{"A-1": strings.Repeat("n", receipt.MaxNoteBytes+1)}
		},
		"note not utf8":    func(p *receipt.Payload) { p.ControlNotes = map[string]string{"A-1": "\xff"} },
		"signed_at no tz":  func(p *receipt.Payload) { p.SignedAt = "2026-11-14T10:00:00" },
		"signed_at empty":  func(p *receipt.Payload) { p.SignedAt = "" },
		"notes verdict":    func(p *receipt.Payload) { p.Verdict = receipt.AcceptedWithNotes },
		"digest too short": func(p *receipt.Payload) { p.PacketDigest = strings.Repeat("a", 63) },
	}
	for name, mut := range cases {
		p := payload()
		mut(&p)
		if err := p.Check(); !errors.Is(err, receipt.ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Boundaries that must pass.
	okCases := map[string]func(*receipt.Payload){
		"engagement at the limit": func(p *receipt.Payload) { p.Engagement = strings.Repeat("é", receipt.MaxEngagement) },
		"mappings at the limit": func(p *receipt.Payload) {
			p.Mappings = nil
			for i := 0; i < receipt.MaxMappings; i++ {
				p.Mappings = append(p.Mappings, "soc2/2017")
			}
		},
		"note at the limit": func(p *receipt.Payload) {
			p.Verdict = receipt.AcceptedWithNotes
			p.ControlNotes = map[string]string{"CC6.1": strings.Repeat("n", receipt.MaxNoteBytes)}
		},
		"checkpoint": func(p *receipt.Payload) {
			p.Checkpoint = &receipt.Checkpoint{Origin: "o", Size: 0, Root: strings.Repeat("a", 64)}
		},
	}
	for name, mut := range okCases {
		p := payload()
		mut(&p)
		if err := p.Check(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Read, Verify and Sign refuse what is not a receipt; Read decodes without a signature check, Verify does not.
func TestReadAndVerifyRefuseMalformedEnvelopes(t *testing.T) {
	s := signer(t)
	keys := token.KeySet{s.KeyID(): s.Public()}
	env, err := receipt.Sign(context.Background(), s, payload())
	if err != nil {
		t.Fatal(err)
	}
	p, err := receipt.Read(env)
	if err != nil || p.Recipient != "firm" || p.ControlNotes == nil {
		t.Fatalf("%+v %v", p, err)
	}

	big := make([]byte, receipt.MaxEnvelopeBytes+1)
	if _, err := receipt.Read(big); !errors.Is(err, token.ErrMalformed) {
		t.Errorf("Read oversize: %v", err)
	}
	if _, err := receipt.Verify(big, keys); !errors.Is(err, token.ErrMalformed) {
		t.Errorf("Verify oversize: %v", err)
	}
	if _, err := receipt.Read([]byte("not json")); !errors.Is(err, token.ErrMalformed) {
		t.Errorf("Read junk: %v", err)
	}
	var e token.Envelope
	_ = json.Unmarshal(env, &e)

	re := func(e token.Envelope) []byte { b, _ := json.Marshal(e); return b }
	wrongType := e
	wrongType.PayloadType = "application/json"
	if _, err := receipt.Read(re(wrongType)); !errors.Is(err, token.ErrMalformed) {
		t.Errorf("wrong payloadType: %v", err)
	}
	notB64 := e
	notB64.Payload = "!!!not base64!!!"
	if _, err := receipt.Read(re(notB64)); !errors.Is(err, token.ErrMalformed) {
		t.Errorf("payload not base64: %v", err)
	}
	enc := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	for name, body := range map[string]string{
		"not json":        "nope",
		"unknown field":   `{"_type":"` + receipt.Type + `","extra":1}`,
		"trailing data":   string(mustPayload(t)) + `{}`,
		"empty object":    `{}`,
		"valid then junk": string(mustPayload(t)) + "x",
	} {
		x := e
		x.Payload = enc(body)
		if _, err := receipt.Read(re(x)); err == nil {
			t.Errorf("%s: Read accepted", name)
		}
	}
	// URL-safe and unpadded base64 are read.
	u := e
	u.Payload = base64.RawURLEncoding.EncodeToString(mustPayload(t))
	if _, err := receipt.Read(re(u)); err != nil {
		t.Errorf("raw URL base64: %v", err)
	}

	// A payload that decodes but breaks a rule is ErrInvalid from Read, and Verify refuses a validly signed one too.
	bad := payload()
	bad.Verdict = "maybe"
	badPayload, _ := json.Marshal(bad)
	signed, err := token.SignDSSE(context.Background(), s, receipt.PayloadType, badPayload)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(signed)
	if _, err := receipt.Read(raw); !errors.Is(err, receipt.ErrInvalid) {
		t.Errorf("Read of an invalid payload: %v", err)
	}
	if _, err := receipt.Verify(raw, keys); !errors.Is(err, receipt.ErrInvalid) {
		t.Errorf("Verify must check the payload as well as the signature: %v", err)
	}

	// Tampering with the payload after signing breaks the signature, and Verify reports it.
	tam := e
	tp := payload()
	tp.Verdict = receipt.Rejected
	tb, _ := json.Marshal(tp)
	tam.Payload = base64.StdEncoding.EncodeToString(tb)
	if _, err := receipt.Verify(re(tam), keys); !errors.Is(err, token.ErrSignature) {
		t.Errorf("tampered payload: %v", err)
	}
	// A receipt for a wrong payload type is not accepted by Verify even when signed.
	other, _ := token.SignDSSE(context.Background(), s, "application/other", mustPayload(t))
	rawOther, _ := json.Marshal(other)
	if _, err := receipt.Verify(rawOther, keys); err == nil {
		t.Error("Verify accepted another payloadType")
	}
}

func TestVerifyReturnsKeyIDAndContentAddress(t *testing.T) {
	s := signer(t)
	env, err := receipt.Sign(context.Background(), s, payload())
	if err != nil {
		t.Fatal(err)
	}
	v, err := receipt.Verify(env, token.KeySet{s.KeyID(): s.Public()})
	if err != nil {
		t.Fatal(err)
	}
	if len(v.PayloadSHA256) != 64 || v.KeyID != s.KeyID() {
		t.Fatalf("%+v", v)
	}
	var e token.Envelope
	_ = json.Unmarshal(env, &e)
	b, _ := base64.StdEncoding.DecodeString(e.Payload)
	if !strings.Contains(string(b), `"control_notes":{}`) {
		t.Errorf("Sign must emit an empty notes object, not null: %s", b)
	}
}

func mustPayload(t *testing.T) []byte {
	t.Helper()
	p := payload()
	p.ControlNotes = map[string]string{}
	b, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
