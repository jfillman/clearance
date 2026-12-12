package verify_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/statement"
	"github.com/jfillman/clearance/internal/token"
	"github.com/jfillman/clearance/internal/verify"
)

const stID = "st-11111111111111111111111111111111"

type issuer struct {
	signer *token.KeySigner
	keys   token.KeySet
}

func newIssuer(t *testing.T) issuer {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := token.NewKeySigner(k)
	if err != nil {
		t.Fatal(err)
	}
	return issuer{s, token.KeySet{s.KeyID(): s.Public()}}
}

func (i issuer) sign(t *testing.T, payloadType string, payload []byte) []byte {
	t.Helper()
	env, err := token.SignDSSE(context.Background(), i.signer, payloadType, payload)
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// statementFor cuts a statement from the lab's packet and signs it.
func statementFor(t *testing.T, l *lab, is issuer, mod func(*statement.Document)) []byte {
	t.Helper()
	digest := sha(l.files["MANIFEST.json"])
	d, err := statement.Build(statement.Input{ID: stID, Issuer: "clearance", IssuedAt: "2026-11-02T00:00:00Z", ScopeLabel: "Production", PolicyVersion: "gate-1",
		PacketID: "pk-" + digest[:32], PacketDigest: digest, PacketJSON: l.files["packet.json"], RecordsJSONL: l.files["evidence/records.jsonl"]})
	if err != nil {
		t.Fatalf("the lab packet does not build a statement: %v", err)
	}
	if mod != nil {
		mod(d)
	}
	cb, err := d.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	return is.sign(t, statement.PayloadType, cb)
}

func status(t *testing.T, is issuer, st statement.Status) []byte {
	t.Helper()
	st.Type = statement.StatusSchema
	cb, err := st.Canonical()
	if err != nil {
		t.Fatal(err)
	}
	return is.sign(t, statement.StatusPayloadType, cb)
}

func TestStatementVerifiesAgainstItsPacket(t *testing.T) {
	l := newLab(t, labOpts{cosign: true})
	is := newIssuer(t)
	env := statementFor(t, l, is, nil)
	now := time.Date(2026, 11, 2, 1, 0, 0, 0, time.UTC)
	so := verify.StatementOptions{Options: l.opts(), Keys: is.keys, KeysSrc: "keys.json", Issuer: "clearance", PacketDir: l.dir,
		Status: status(t, is, statement.Status{ID: stID, State: statement.StateValid, AsOf: now.Format(time.RFC3339)}), StatusSrc: "status.json"}
	so.Now = func() time.Time { return now }
	rep := verify.VerifyStatement(env, "st.json", so)
	if len(rep.Checks) != 7 {
		t.Fatalf("%d checks", len(rep.Checks))
	}
	for i, want := range []verify.Status{verify.Pass, verify.Pass, verify.Pass, verify.NotWitnessed, verify.Pass, verify.NotChecked, verify.Pass} {
		if rep.Checks[i].Status != want {
			t.Errorf("check %d is %s (%s; %v), want %s", i+1, rep.Checks[i].Status, rep.Checks[i].Detail, rep.Checks[i].Findings, want)
		}
	}
	// The lab's only witness is not one the issuer declares independent: not a pass, never exit 0.
	if rep.ExitCode() != 2 || !strings.HasPrefix(rep.StatementWord(), "INCOMPLETE") {
		t.Fatalf("exit %d %q", rep.ExitCode(), rep.StatementWord())
	}
	if rep.StateAsOf == "" {
		t.Fatal("no as-of time")
	}

	// A witness the verifier's user knows is independent, tied to the key the policy lists: check 4 passes and the whole statement verifies.
	wv := strings.SplitN(l.witV, "+", 2)[0]
	so2 := so
	so2.IndependentWitnesses = []string{wv + "=" + l.witV}
	rep = verify.VerifyStatement(env, "st.json", so2)
	if rep.Checks[3].Status != verify.Pass {
		t.Fatalf("check 4 %s %s %v", rep.Checks[3].Status, rep.Checks[3].Detail, rep.Checks[3].Findings)
	}
}

func TestStatementCheckFourWitnessIndependence(t *testing.T) {
	l := newLab(t, labOpts{cosign: true})
	is := newIssuer(t)
	cosigner := "lab-witness"
	base := verify.StatementOptions{Options: l.opts(), Keys: is.keys, Issuer: "clearance", PacketDir: l.dir}
	run := func(mod func(*verify.StatementOptions), doc func(*statement.Document)) verify.Check {
		so := base
		if mod != nil {
			mod(&so)
		}
		return verify.VerifyStatement(statementFor(t, l, is, doc), "st", so).Checks[3]
	}
	if c := run(func(so *verify.StatementOptions) { so.DeclaredIndependent = []string{cosigner} }, nil); c.Status != verify.PassDeclared {
		t.Errorf("declared: %s %s", c.Status, c.Detail)
	}
	if c := run(func(so *verify.StatementOptions) { so.DeclaredIndependent = []string{"someone-else"} }, nil); c.Status != verify.NotWitnessed {
		t.Errorf("declared, not the cosigner: %s", c.Status)
	}
	if c := run(nil, func(d *statement.Document) { d.Witness.Independent = []string{cosigner} }); c.Status != verify.SelfVouched {
		t.Errorf("the statement's own declaration: %s %s", c.Status, c.Detail)
	}
	// A bare name, a name with a key the policy does not list, and a key under another name vouch for nothing.
	for _, e := range []string{cosigner, cosigner + "=" + "wrong", "other=" + l.witV, "=" + l.witV} {
		if c := run(func(so *verify.StatementOptions) { so.IndependentWitnesses = []string{e} }, nil); c.Status != verify.NotWitnessed {
			t.Errorf("%q: %s %s", e, c.Status, c.Detail)
		}
	}
	// The packet's witness check failing carries through; with no checkpoint there is nothing to be countersigned.
	l2 := newLab(t, labOpts{noCP: true})
	so := verify.StatementOptions{Options: l2.opts(), Keys: is.keys, Issuer: "clearance", PacketDir: l2.dir}
	rep := verify.VerifyStatement(statementFor(t, l2, is, nil), "st", so)
	if rep.Checks[3].Status != verify.NotCheckpointed {
		t.Errorf("no checkpoint: %s %s", rep.Checks[3].Status, rep.Checks[3].Detail)
	}
}

func TestStatementSignatureAndIssuerRejections(t *testing.T) {
	l := newLab(t, labOpts{cosign: true})
	is, other := newIssuer(t), newIssuer(t)
	env := statementFor(t, l, is, nil)
	so := verify.StatementOptions{Options: l.opts(), Keys: is.keys, Issuer: "clearance", PacketDir: l.dir}

	t.Run("no keys: not checked", func(t *testing.T) {
		s := so
		s.Keys = nil
		rep := verify.VerifyStatement(env, "st", s)
		if rep.Checks[0].Status != verify.NotChecked || rep.Checks[1].Status != verify.NotChecked || rep.Checks[2].Status != verify.NotChecked || rep.ExitCode() != 2 {
			t.Fatalf("%+v", rep.Checks)
		}
		if rep.Checks[6].Status != verify.NotChecked {
			t.Fatalf("check 7 %+v", rep.Checks[6])
		}
	})
	t.Run("another issuer's key", func(t *testing.T) {
		s := so
		s.Keys = other.keys
		rep := verify.VerifyStatement(env, "st", s)
		if rep.Checks[0].Status != verify.Fail || rep.ExitCode() != 1 {
			t.Fatalf("%+v", rep.Checks[0])
		}
	})
	t.Run("another key under this key's id", func(t *testing.T) {
		s := so
		s.Keys = token.KeySet{is.signer.KeyID(): other.signer.Public()}
		rep := verify.VerifyStatement(env, "st", s)
		if rep.Checks[1].Status != verify.Fail || !strings.Contains(rep.Checks[1].Detail, "DOES NOT VERIFY") {
			t.Fatalf("%+v", rep.Checks[1])
		}
	})
	t.Run("a payload changed after signing", func(t *testing.T) {
		var e map[string]any
		_ = json.Unmarshal(env, &e)
		e["payload"] = "e30="
		b, _ := json.Marshal(e)
		rep := verify.VerifyStatement(b, "st", so)
		if rep.Checks[1].Status != verify.Fail {
			t.Fatalf("%+v", rep.Checks[1])
		}
	})
	t.Run("not an envelope, wrong payload type, signed non-statement", func(t *testing.T) {
		if rep := verify.VerifyStatement([]byte("nope"), "st", so); rep.Checks[1].Status != verify.Fail || rep.Checks[0].Status != verify.NotChecked {
			t.Fatalf("%+v", rep.Checks[:2])
		}
		wrong := is.sign(t, "text/plain", []byte("{}"))
		if rep := verify.VerifyStatement(wrong, "st", so); rep.Checks[1].Status != verify.Fail {
			t.Fatalf("%+v", rep.Checks[1])
		}
		junk := is.sign(t, statement.PayloadType, []byte(`{"_type":"x"}`))
		if rep := verify.VerifyStatement(junk, "st", so); rep.Checks[1].Status != verify.Fail || !strings.Contains(rep.Checks[1].Detail, "not a statement") {
			t.Fatalf("%+v", rep.Checks[1])
		}
	})
	t.Run("signed bytes that are not canonical", func(t *testing.T) {
		var e map[string]any
		_ = json.Unmarshal(env, &e)
		payload, _, err := token.VerifyDSSE(env, statement.PayloadType, is.keys)
		if err != nil {
			t.Fatal(err)
		}
		var v any
		_ = json.Unmarshal(payload, &v)
		pretty, _ := json.MarshalIndent(v, "", "  ")
		rep := verify.VerifyStatement(is.sign(t, statement.PayloadType, pretty), "st", so)
		if rep.Checks[1].Status != verify.Fail || !strings.Contains(rep.Checks[1].Detail, "canonical") {
			t.Fatalf("%+v", rep.Checks[1])
		}
	})
	t.Run("the issuer name", func(t *testing.T) {
		s := so
		s.Issuer = ""
		if rep := verify.VerifyStatement(env, "st", s); rep.Checks[0].Status != verify.SelfVouched {
			t.Fatalf("%+v", rep.Checks[0])
		}
		s.Issuer = "someone-else"
		rep := verify.VerifyStatement(env, "st", s)
		if rep.Checks[0].Status != verify.Fail || rep.Checks[2].Status != verify.NotChecked {
			t.Fatalf("%+v", rep.Checks)
		}
	})
}

func TestStatementPacketBindingFailures(t *testing.T) {
	l := newLab(t, labOpts{cosign: true})
	is := newIssuer(t)
	so := verify.StatementOptions{Options: l.opts(), Keys: is.keys, Issuer: "clearance", PacketDir: l.dir}

	t.Run("no packet", func(t *testing.T) {
		s := so
		s.PacketDir = ""
		rep := verify.VerifyStatement(statementFor(t, l, is, nil), "st", s)
		for i := 2; i < 6; i++ {
			if rep.Checks[i].Status != verify.NotChecked {
				t.Fatalf("check %d %s", i+1, rep.Checks[i].Status)
			}
		}
	})
	t.Run("a statement that names another packet", func(t *testing.T) {
		env := statementFor(t, l, is, func(d *statement.Document) {
			d.Packet.Digest = strings.Repeat("a", 64)
			d.Packet.ID = "pk-" + strings.Repeat("a", 32)
		})
		rep := verify.VerifyStatement(env, "st", so)
		if rep.Checks[2].Status != verify.Fail || !anyFinding(rep.Checks[2], "not the packet the statement names") {
			t.Fatalf("%+v", rep.Checks[2])
		}
	})
	t.Run("records the statement does not cite", func(t *testing.T) {
		env := statementFor(t, l, is, func(d *statement.Document) { d.Cited.SHA256 = strings.Repeat("b", 64) })
		rep := verify.VerifyStatement(env, "st", so)
		if rep.Checks[2].Status != verify.Fail || !anyFinding(rep.Checks[2], "not the records the statement cites") {
			t.Fatalf("%+v", rep.Checks[2])
		}
	})
	t.Run("a checkpoint that is not the packet's", func(t *testing.T) {
		env := statementFor(t, l, is, func(d *statement.Document) { d.Checkpoint.Root = strings.Repeat("c", 64) })
		rep := verify.VerifyStatement(env, "st", so)
		if rep.Checks[2].Status != verify.Fail || !anyFinding(rep.Checks[2], "not the one the packet carries") {
			t.Fatalf("%+v", rep.Checks[2])
		}
	})
	t.Run("counts that the packet does not give", func(t *testing.T) {
		env := statementFor(t, l, is, func(d *statement.Document) { d.Summary.TotalRecords += 5 })
		rep := verify.VerifyStatement(env, "st", so)
		if rep.Checks[4].Status != verify.Fail || !anyFinding(rep.Checks[4], "total records") {
			t.Fatalf("%+v", rep.Checks[4])
		}
	})
	t.Run("a section left out", func(t *testing.T) {
		env := statementFor(t, l, is, func(d *statement.Document) { d.Summary.Exceptions.ByClass = d.Summary.Exceptions.ByClass[1:] })
		rep := verify.VerifyStatement(env, "st", so)
		if rep.Checks[5].Status != verify.Fail {
			t.Fatalf("%+v", rep.Checks[5])
		}
	})
	t.Run("records after the checkpoint", func(t *testing.T) {
		l2 := newLab(t, labOpts{cosign: true, size: 3})
		s := verify.StatementOptions{Options: l2.opts(), Keys: is.keys, Issuer: "clearance", PacketDir: l2.dir}
		rep := verify.VerifyStatement(statementFor(t, l2, is, nil), "st", s)
		if rep.Checks[2].Status != verify.NotCheckpointed {
			t.Fatalf("%+v", rep.Checks[2])
		}
	})
	t.Run("a tampered packet", func(t *testing.T) {
		l3 := newLab(t, labOpts{cosign: true})
		env := statementFor(t, l3, is, nil)
		l3.files["packet.json"] = append(l3.files["packet.json"], ' ')
		l3.reManifest()
		s := verify.StatementOptions{Options: l3.opts(), Keys: is.keys, Issuer: "clearance", PacketDir: l3.dir}
		rep := verify.VerifyStatement(env, "st", s)
		if rep.Checks[2].Status != verify.Fail {
			t.Fatalf("%+v", rep.Checks[2])
		}
	})
	t.Run("the packet held in memory, and the core's own checks before it signs", func(t *testing.T) {
		s := verify.StatementOptions{Options: l.opts(), Keys: is.keys, Issuer: "clearance", PacketFiles: l.files}
		env := statementFor(t, l, is, nil)
		rep := verify.VerifyStatement(env, "st", s)
		if rep.Checks[2].Status != verify.Pass || rep.Checks[4].Status != verify.Pass {
			t.Fatalf("%+v", rep.Checks)
		}
		payload, _, _ := token.VerifyDSSE(env, statement.PayloadType, is.keys)
		doc, err := statement.Parse(payload)
		if err != nil {
			t.Fatal(err)
		}
		out := verify.StatementPacketChecks(doc, s)
		if out[0].Status != verify.Pass || out[2].Status != verify.Pass {
			t.Fatalf("%+v", out)
		}
		doc.Summary.TotalRecords++
		if out := verify.StatementPacketChecks(doc, s); out[2].Status != verify.Fail {
			t.Fatalf("%+v", out)
		}
	})
}

func TestStatementCurrentState(t *testing.T) {
	is, other := newIssuer(t), newIssuer(t)
	now := time.Date(2026, 11, 2, 12, 0, 0, 0, time.UTC)
	at := func(d time.Duration) string { return now.Add(d).Format(time.RFC3339) }
	so := func(st []byte) verify.StatementOptions {
		s := verify.StatementOptions{Keys: is.keys, Status: st}
		s.Now = func() time.Time { return now }
		return s
	}
	valid := func(mod func(*statement.Status), asOf string) []byte {
		st := statement.Status{ID: stID, State: statement.StateValid, AsOf: asOf}
		if mod != nil {
			mod(&st)
		}
		return status(t, is, st)
	}
	for _, tc := range []struct {
		name string
		so   verify.StatementOptions
		id   string
		want verify.Status
		in   string
	}{
		{"valid", so(valid(nil, at(-time.Minute))), stID, verify.Pass, "not superseded"},
		{"revoked", so(valid(func(s *statement.Status) { s.State = statement.StateRevoked }, at(-time.Minute))), stID, verify.Fail, "REVOKED"},
		{"superseded", so(valid(func(s *statement.Status) {
			s.State, s.SupersededBy = statement.StateSuperseded, "st-22222222222222222222222222222222"
		}, at(0))), stID, verify.Fail, "SUPERSEDED by st-2"},
		{"superseded by a revoked successor", so(valid(func(s *statement.Status) {
			s.State, s.SupersededBy, s.SuccessorRevoked = statement.StateSuperseded, "st-22222222222222222222222222222222", true
		}, at(0))), stID, verify.Fail, "no statement in this chain is current"},
		{"for another statement", so(valid(func(s *statement.Status) { s.ID = "st-33333333333333333333333333333333" }, at(0))), stID, verify.Fail, "another statement"},
		{"dated in the future", so(valid(nil, at(time.Hour))), stID, verify.Fail, "future"},
		{"too old", so(valid(nil, at(-2*time.Hour))), stID, verify.NotChecked, "older than"},
		{"as_of that is not a time", so(valid(nil, "yesterday")), stID, verify.Fail, "RFC 3339"},
		{"signed by another key", func() verify.StatementOptions { s := so(valid(nil, at(0))); s.Keys = other.keys; return s }(), stID, verify.Fail, "does not verify"},
		{"keys missing", func() verify.StatementOptions { s := so(valid(nil, at(0))); s.Keys = nil; return s }(), stID, verify.NotChecked, "no issuer keys"},
		{"not a status", so(is.sign(t, statement.StatusPayloadType, []byte(`{"_type":"x"}`))), stID, verify.Fail, "not a status"},
		{"nothing supplied", so(nil), stID, verify.NotChecked, "no current state"},
		{"the core's own answer", func() verify.StatementOptions {
			s := so(nil)
			s.Live = &verify.Live{State: statement.StateValid, AsOf: now}
			return s
		}(), stID, verify.Pass, "not superseded"},
		{"an unknown live state", func() verify.StatementOptions {
			s := so(nil)
			s.Live = &verify.Live{State: "odd", AsOf: now}
			return s
		}(), stID, verify.Fail, "not one this verifier knows"},
		{"a longer allowed age", func() verify.StatementOptions {
			s := so(valid(nil, at(-2*time.Hour)))
			s.StatusMaxAge = 3 * time.Hour
			return s
		}(), stID, verify.Pass, "not superseded"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := verify.CheckCurrent(tc.id, tc.so)
			if c.Status != tc.want || !strings.Contains(c.Detail, tc.in) {
				t.Fatalf("%s: %s", c.Status, c.Detail)
			}
		})
	}
}

func TestStatementReportWords(t *testing.T) {
	is := newIssuer(t)
	l := newLab(t, labOpts{cosign: true})
	env := statementFor(t, l, is, nil)
	now := time.Now()
	for _, tc := range []struct {
		state string
		by    string
		word  string
	}{{statement.StateRevoked, "", "REVOKED"}, {statement.StateSuperseded, "st-22222222222222222222222222222222", "SUPERSEDED"}} {
		so := verify.StatementOptions{Options: l.opts(), Keys: is.keys, Issuer: "clearance", PacketDir: l.dir, Live: &verify.Live{State: tc.state, SupersededBy: tc.by, AsOf: now}}
		rep := verify.VerifyStatement(env, "st", so)
		if !strings.HasPrefix(rep.StatementWord(), tc.word) || rep.ExitCode() != 1 {
			t.Fatalf("%q exit %d", rep.StatementWord(), rep.ExitCode())
		}
		var out strings.Builder
		rep.WriteStatement(&out)
		for _, want := range []string{"clearance verify --statement st", "CURRENT STATE AS OF", tc.word, "Note: What exit 0 proves"} {
			if !strings.Contains(out.String(), want) {
				t.Errorf("no %q in\n%s", want, out.String())
			}
		}
	}
	incomplete := verify.VerifyStatement(env, "st", verify.StatementOptions{})
	if !strings.HasPrefix(incomplete.StatementWord(), "INCOMPLETE") {
		t.Fatalf("%q", incomplete.StatementWord())
	}
}

func TestVerifyStatementFileRejectsUnreadableAndOversizeFiles(t *testing.T) {
	dir := t.TempDir()
	rep := verify.VerifyStatementFile(dir+"/missing.json", verify.StatementOptions{})
	if rep.ExitCode() != 1 || !strings.Contains(rep.Checks[0].Detail, "cannot be read") {
		t.Fatalf("%+v", rep.Checks)
	}
	big := dir + "/big.json"
	if err := writeFile(big, make([]byte, statement.MaxEnvelopeBytes+10)); err != nil {
		t.Fatal(err)
	}
	rep = verify.VerifyStatementFile(big, verify.StatementOptions{})
	if rep.ExitCode() != 1 || !strings.Contains(rep.Checks[0].Detail, "or is over") {
		t.Fatalf("%+v", rep.Checks)
	}
}
