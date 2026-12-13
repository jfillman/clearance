package verify_test

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/receipt"
	"github.com/jfillman/clearance/internal/token"
	"github.com/jfillman/clearance/internal/verify"
)

const accName = "acceptances: each receipt's signature and binding"

func runAcceptances(t *testing.T, dir string, opts verify.Options) verify.Check {
	t.Helper()
	return checkNamed(t, verify.Verify(dir, opts), "acceptances:")
}

func wantFail(t *testing.T, c verify.Check, sub string) {
	t.Helper()
	if c.Status != verify.Fail || !findingsHave(c, sub) {
		t.Fatalf("want FAIL naming %q, got %s %q %q", sub, c.Status, c.Detail, c.Findings)
	}
}

// A receipt row is a claim the packet makes about a signed envelope: each way the claim can come apart from the envelope fails the check.
func TestAcceptancesRefuseMismatchedAndForgedRows(t *testing.T) {
	s := newRcptSigner(t, "firm")
	other := newRcptSigner(t, "firm")
	env := s.sign(s.payload())

	flipSig := func(raw []byte) []byte {
		var e map[string]any
		if err := json.Unmarshal(raw, &e); err != nil {
			t.Fatal(err)
		}
		sig := e["signatures"].([]any)[0].(map[string]any)
		d, _ := base64.StdEncoding.DecodeString(sig["sig"].(string))
		d[len(d)-1] ^= 0xff
		sig["sig"] = base64.StdEncoding.EncodeToString(d)
		out, _ := json.Marshal(e)
		return out
	}
	rejected := s.payload()
	rejected.Verdict = receipt.Rejected
	rejectedEnv := s.sign(rejected)

	cases := []struct {
		name string
		edit func(row map[string]any)
		opts verify.Options
		want string
	}{
		{"not a receipt at all", func(r map[string]any) {
			r["envelope"] = json.RawMessage(`{"payloadType":"text/plain","payload":"","signatures":[]}`)
		}, verify.Options{}, "not an acceptance receipt"},
		{"envelope is not JSON object", func(r map[string]any) { r["envelope"] = json.RawMessage(`"x"`) }, verify.Options{}, "not an acceptance receipt"},
		{"table says accepted over a rejected receipt", func(r map[string]any) { r["envelope"] = json.RawMessage(rejectedEnv) }, verify.Options{}, `the section prints verdict "accepted", the signed receipt says "rejected"`},
		{"printed recipient differs", func(r map[string]any) { r["recipient"] = "someone-else" }, verify.Options{}, `prints recipient "someone-else"`},
		{"printed packet id differs", func(r map[string]any) { r["packet_id"] = "pk-" + strings.Repeat("c", 32) }, verify.Options{}, "packet_id"},
		{"printed delivery differs", func(r map[string]any) { r["delivery"] = "dl-99" }, verify.Options{}, "delivery"},
		{"printed signed_at differs", func(r map[string]any) { r["signed_at"] = "2020-01-01T00:00:00Z" }, verify.Options{}, "signed_at"},
		{"printed mappings differ", func(r map[string]any) { r["framework_mapping_versions"] = []string{"iso27001/2022"} }, verify.Options{}, "differ from the signed receipt"},
		{"printed notes differ", func(r map[string]any) { r["control_notes"] = map[string]string{"CC1.1": "extra"} }, verify.Options{}, "differ from the signed receipt"},
		{"printed checkpoint differs", func(r map[string]any) {
			r["checkpoint"] = &receipt.Checkpoint{Origin: "o", Size: 1, Root: strings.Repeat("0", 64)}
		}, verify.Options{}, "differ from the signed receipt"},
		{"signature flipped", func(r map[string]any) { r["envelope"] = json.RawMessage(flipSig(env)) }, verify.Options{}, "the signature does not verify"},
		{"carried key is another key under this key id", func(r map[string]any) {
			jwk, err := token.PublicJWK(other.signer.Public())
			if err != nil {
				t.Fatal(err)
			}
			jwk.Kid = s.signer.KeyID() // claims this signer's id for another key
			j, _ := json.Marshal(jwk)
			var m map[string]any
			_ = json.Unmarshal(j, &m)
			r["key"] = m
		}, verify.Options{}, "not a P-256 key with that id"},
		{"carried key id differs from the row's", func(r map[string]any) { r["key_id"] = other.signer.KeyID() }, verify.Options{}, "not a P-256 key with that id"},
		{"no carried key and none supplied", func(r map[string]any) { r["key"] = nil }, verify.Options{}, "no key to check it with"},
		{"keys supplied for the recipient are another key", func(r map[string]any) {}, verify.Options{RecipientKeys: map[string][]byte{"firm": other.pubPEM()}}, "not one you supplied for recipient firm"},
		{"recipient keys are not readable", func(r map[string]any) {}, verify.Options{RecipientKeys: map[string][]byte{"firm": []byte("not a key")}}, "is not readable"},
		{"payload digest in the section is wrong", func(r map[string]any) { r["payload_sha256"] = strings.Repeat("0", 64) }, verify.Options{}, "the section says"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			row := s.row(env, 7, "")
			tc.edit(row)
			dir := writeFixturePacket(t, acceptancesSection([]map[string]any{row}), []map[string]any{{"seq": 1, "ts": "2026-11-14T10:00:00Z", "tool": "x"}}, nil)
			c := runAcceptances(t, dir, tc.opts)
			if c.Name != accName {
				t.Fatalf("name %q", c.Name)
			}
			wantFail(t, c, tc.want)
		})
	}
}

// A key supplied for another recipient never vouches for a receipt that names this one.
func TestAcceptancesSuppliedKeyForAnotherRecipientDoesNotVouch(t *testing.T) {
	s := newRcptSigner(t, "firm")
	env := s.sign(s.payload())
	row := s.row(env, 7, "")
	dir := writeFixturePacket(t, acceptancesSection([]map[string]any{row}), []map[string]any{{"seq": 1, "ts": "2026-11-14T10:00:00Z", "tool": "x"}}, nil)
	// The supplied key is the right one, but for recipient "other": the receipt for "firm" falls back to the packet's own copy.
	c := runAcceptances(t, dir, verify.Options{RecipientKeys: map[string][]byte{"other": s.pubPEM()}})
	if c.Status == verify.Pass || c.Status == verify.Fail {
		t.Fatalf("a key supplied for another recipient must not give PASS: %s %q", c.Status, c.Detail)
	}
}

func TestAcceptancesChainRecordBinding(t *testing.T) {
	s := newRcptSigner(t, "firm")
	env := s.sign(s.payload())
	base := func() (map[string]any, map[string]any) {
		row := s.row(env, 7, "")
		rec := receiptRecord(7, "2026-11-14T10:00:05Z", row)
		row["record_hash"] = hashed(t, rec)
		return row, rec
	}
	cases := []struct {
		name string
		edit func(row, rec map[string]any)
		want string
	}{
		{"record is another tool", func(row, rec map[string]any) { rec["tool"] = "packet.deliver"; row["record_hash"] = hashed(t, rec) }, "not a packet.receipt"},
		{"section's record hash is wrong", func(row, rec map[string]any) { row["record_hash"] = strings.Repeat("1", 64) }, "the section says"},
		{"record is about another receipt", func(row, rec map[string]any) {
			rec["receipt"] = map[string]any{"payload_sha256": strings.Repeat("2", 64)}
			row["record_hash"] = hashed(t, rec)
		}, "another receipt or packet"},
		{"record is about another packet", func(row, rec map[string]any) {
			rec["packet"] = map[string]any{"id": "pk-" + strings.Repeat("d", 32)}
			row["record_hash"] = hashed(t, rec)
		}, "another receipt or packet"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			row, rec := base()
			tc.edit(row, rec)
			dir := writeFixturePacket(t, acceptancesSection([]map[string]any{row}), []map[string]any{rec}, nil)
			wantFail(t, runAcceptances(t, dir, verify.Options{RecipientKeys: map[string][]byte{"firm": s.pubPEM()}}), tc.want)
		})
	}
}

func checkpointNote(origin string, size int, root []byte) []byte {
	return []byte(fmt.Sprintf("%s\n%d\n%s\n\n— %s c2ln\n", origin, size, base64.StdEncoding.EncodeToString(root), origin))
}

// The receipted packet stood on a checkpoint: it must be the same log, never later, and never a different root at the same size.
func TestAcceptancesCheckpointConsistency(t *testing.T) {
	s := newRcptSigner(t, "firm")
	here := sha256.Sum256([]byte("here"))
	there := sha256.Sum256([]byte("there"))
	cases := []struct {
		name string
		cp   receipt.Checkpoint
		want string // "" means no finding
	}{
		{"another log", receipt.Checkpoint{Origin: "other.test/log", Size: 3, Root: hex.EncodeToString(here[:])}, "stood on log"},
		{"later than this packet's", receipt.Checkpoint{Origin: "log.test/x", Size: 9, Root: hex.EncodeToString(here[:])}, "is larger than this packet's"},
		{"fork: same size, different root", receipt.Checkpoint{Origin: "log.test/x", Size: 5, Root: hex.EncodeToString(there[:])}, "FORK"},
		{"same size, same root", receipt.Checkpoint{Origin: "log.test/x", Size: 5, Root: hex.EncodeToString(here[:])}, ""},
		{"earlier size", receipt.Checkpoint{Origin: "log.test/x", Size: 2, Root: hex.EncodeToString(there[:])}, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := s.payload()
			cp := tc.cp
			p.Checkpoint = &cp
			env := s.sign(p)
			row := s.row(env, 7, "")
			rec := receiptRecord(7, "2026-11-14T10:00:05Z", row)
			row["record_hash"] = hashed(t, rec)
			sections := acceptancesSection([]map[string]any{row})
			sections["verification"] = map[string]any{"ledger": map[string]any{"state": "checkpointed", "origin": "log.test/x", "size": 5}}
			dir := writeFixturePacket(t, sections, []map[string]any{rec}, map[string][]byte{"ledger/checkpoint.txt": checkpointNote("log.test/x", 5, here[:])})
			c := runAcceptances(t, dir, verify.Options{RecipientKeys: map[string][]byte{"firm": s.pubPEM()}})
			if tc.want == "" {
				if c.Status != verify.Pass {
					t.Fatalf("want PASS, got %s %q %q", c.Status, c.Detail, c.Findings)
				}
				return
			}
			wantFail(t, c, tc.want)
		})
	}
}

func TestAcceptancesRevokedKeys(t *testing.T) {
	s := newRcptSigner(t, "firm")
	env := s.sign(s.payload())
	kid := s.signer.KeyID()
	const asOf = "2026-11-14T12:00:00Z"
	revRow := func(seq int64, hash, at string) map[string]any {
		return map[string]any{"seq": seq, "record_hash": hash, "recipient": "firm", "key_id": kid, "as_of": asOf, "revoked_at": at}
	}
	build := func(receiptSeq int64, receiptTS string, revSeq int64, revTS string, listRev bool, edit func(rev map[string]any, row map[string]any)) (string, verify.Check) {
		row := s.row(env, receiptSeq, "")
		rcRec := receiptRecord(receiptSeq, receiptTS, row)
		row["record_hash"] = hashed(t, rcRec)
		rev := revokeRecord(revSeq, revTS, "firm", kid, asOf)
		rh := hashed(t, rev)
		var revs []map[string]any
		if listRev {
			revs = append(revs, revRow(revSeq, rh, revTS))
		}
		if edit != nil {
			edit(rev, row)
		}
		recs := []map[string]any{rcRec, rev}
		if receiptSeq > revSeq {
			recs = []map[string]any{rev, rcRec}
		}
		dir := writeFixturePacket(t, acceptancesSection([]map[string]any{row}, revs...), recs, nil)
		return dir, runAcceptances(t, dir, verify.Options{RecipientKeys: map[string][]byte{"firm": s.pubPEM()}})
	}

	t.Run("a revocation the packet carries but the section omits", func(t *testing.T) {
		_, c := build(10, "2026-11-14T10:00:05Z", 20, "2026-11-14T12:00:00Z", false, nil)
		wantFail(t, c, "acceptances section omits it")
	})
	t.Run("receipt recorded after the as-of time", func(t *testing.T) {
		_, c := build(10, "2026-11-14T12:30:00Z", 20, "2026-11-14T12:00:00Z", true, nil)
		wantFail(t, c, "a receipt recorded with a revoked key is not trusted")
	})
	t.Run("receipt recorded before the as-of time is valid with the revocation printed", func(t *testing.T) {
		_, c := build(10, "2026-11-14T10:00:05Z", 20, "2026-11-14T12:00:00Z", true, nil)
		if c.Status != verify.Pass || !findingsHave(c, "recorded before key") || !findingsHave(c, "valid as recorded") {
			t.Fatalf("%s %q %q", c.Status, c.Detail, c.Findings)
		}
	})
	t.Run("a back-dated revocation is flagged", func(t *testing.T) {
		_, c := build(10, "2026-11-14T10:00:05Z", 20, "2026-11-20T12:00:00Z", true, nil)
		if c.Status != verify.Pass || !findingsHave(c, "back-dated") {
			t.Fatalf("%s %q %q", c.Status, c.Detail, c.Findings)
		}
	})
	t.Run("section row names another record hash than the record", func(t *testing.T) {
		row := s.row(env, 10, "")
		rcRec := receiptRecord(10, "2026-11-14T10:00:05Z", row)
		row["record_hash"] = hashed(t, rcRec)
		rev := revokeRecord(20, "2026-11-14T12:00:00Z", "firm", kid, asOf)
		hashed(t, rev)
		dir := writeFixturePacket(t, acceptancesSection([]map[string]any{row}, revRow(20, strings.Repeat("3", 64), "2026-11-14T12:00:00Z")), []map[string]any{rcRec, rev}, nil)
		wantFail(t, runAcceptances(t, dir, verify.Options{RecipientKeys: map[string][]byte{"firm": s.pubPEM()}}), "the section says")
	})
	t.Run("section row's recorded time differs from the record's", func(t *testing.T) {
		row := s.row(env, 10, "")
		rcRec := receiptRecord(10, "2026-11-14T10:00:05Z", row)
		row["record_hash"] = hashed(t, rcRec)
		rev := revokeRecord(20, "2026-11-14T12:00:00Z", "firm", kid, asOf)
		rh := hashed(t, rev)
		dir := writeFixturePacket(t, acceptancesSection([]map[string]any{row}, revRow(20, rh, "2026-11-14T13:00:00Z")), []map[string]any{rcRec, rev}, nil)
		wantFail(t, runAcceptances(t, dir, verify.Options{RecipientKeys: map[string][]byte{"firm": s.pubPEM()}}), "the section says it was recorded at")
	})
	t.Run("section row's record is not a revocation", func(t *testing.T) {
		row := s.row(env, 10, "")
		rcRec := receiptRecord(10, "2026-11-14T10:00:05Z", row)
		row["record_hash"] = hashed(t, rcRec)
		dir := writeFixturePacket(t, acceptancesSection([]map[string]any{row}, revRow(10, row["record_hash"].(string), "2026-11-14T10:00:05Z")), []map[string]any{rcRec}, nil)
		wantFail(t, runAcceptances(t, dir, verify.Options{RecipientKeys: map[string][]byte{"firm": s.pubPEM()}}), "not an assurance.key.revoke")
	})
	t.Run("section row's revocation record is not the core's", func(t *testing.T) {
		row := s.row(env, 10, "")
		rcRec := receiptRecord(10, "2026-11-14T10:00:05Z", row)
		row["record_hash"] = hashed(t, rcRec)
		rev := revokeRecord(20, "2026-11-14T12:00:00Z", "firm", kid, asOf)
		rev["provider"] = map[string]any{"name": "someone-else"}
		rh := hashed(t, rev)
		dir := writeFixturePacket(t, acceptancesSection([]map[string]any{row}, revRow(20, rh, "2026-11-14T12:00:00Z")), []map[string]any{rcRec, rev}, nil)
		wantFail(t, runAcceptances(t, dir, verify.Options{RecipientKeys: map[string][]byte{"firm": s.pubPEM()}}), "did not write as a revocation")
	})
	t.Run("section row has no readable as_of", func(t *testing.T) {
		row := s.row(env, 10, "")
		rcRec := receiptRecord(10, "2026-11-14T10:00:05Z", row)
		row["record_hash"] = hashed(t, rcRec)
		rr := revRow(20, strings.Repeat("4", 64), "2026-11-14T12:00:00Z")
		rr["as_of"] = "noon"
		dir := writeFixturePacket(t, acceptancesSection([]map[string]any{row}, rr), []map[string]any{rcRec}, nil)
		wantFail(t, runAcceptances(t, dir, verify.Options{RecipientKeys: map[string][]byte{"firm": s.pubPEM()}}), "no readable as_of")
	})
	t.Run("revocation not carried: the packet's word, signed_at is the bound", func(t *testing.T) {
		row := s.row(env, 10, "")
		rr := revRow(20, strings.Repeat("4", 64), "2026-11-14T12:00:00Z")
		dir := writeFixturePacket(t, acceptancesSection([]map[string]any{row}, rr), []map[string]any{{"seq": 1, "ts": "2026-11-14T10:00:00Z", "tool": "x"}}, nil)
		c := runAcceptances(t, dir, verify.Options{RecipientKeys: map[string][]byte{"firm": s.pubPEM()}})
		// signed_at (10:00) is before the as-of time (12:00): valid, but neither the receipt nor the revocation is bound to the ledger here.
		if c.Status != verify.NotChecked || !findingsHave(c, "not bound to the ledger here") {
			t.Fatalf("%s %q %q", c.Status, c.Detail, c.Findings)
		}
	})
	t.Run("revocation not carried, signed after the as-of time", func(t *testing.T) {
		p := s.payload()
		p.SignedAt = "2026-11-14T13:00:00Z"
		env2 := s.sign(p)
		row := s.row(env2, 10, "")
		rr := revRow(20, strings.Repeat("4", 64), "2026-11-14T12:00:00Z")
		dir := writeFixturePacket(t, acceptancesSection([]map[string]any{row}, rr), []map[string]any{{"seq": 1, "ts": "2026-11-14T10:00:00Z", "tool": "x"}}, nil)
		wantFail(t, runAcceptances(t, dir, verify.Options{RecipientKeys: map[string][]byte{"firm": s.pubPEM()}}), "a receipt signed with a revoked key is not trusted")
	})
	t.Run("receipt recorded after the revocation record by seq, same time", func(t *testing.T) {
		_, c := build(30, "2026-11-14T11:00:00Z", 20, "2026-11-14T12:00:00Z", true, nil)
		wantFail(t, c, "the core refuses such a receipt")
	})
	t.Run("the receipt's carried record has no readable time", func(t *testing.T) {
		_, c := build(10, "yesterday", 20, "2026-11-14T12:00:00Z", true, nil)
		wantFail(t, c, "no readable time")
	})
}

// The three passing outcomes: keys the verifier's user supplied and every record carried (PASS); the packet's own copy of the key
// (SELF-VOUCHED, never PASS); and no chain record carried (NOT CHECKED: the signature holds, the ledger binding was not checked).
func TestAcceptancesSuccessPaths(t *testing.T) {
	s := newRcptSigner(t, "firm")
	env := s.sign(s.payload())
	row := s.row(env, 7, "")
	rec := receiptRecord(7, "2026-11-14T10:00:05Z", row)
	row["record_hash"] = hashed(t, rec)

	t.Run("supplied keys and carried record: PASS", func(t *testing.T) {
		dir := writeFixturePacket(t, acceptancesSection([]map[string]any{row}), []map[string]any{rec}, nil)
		rep := verify.Verify(dir, verify.Options{RecipientKeys: map[string][]byte{"firm": s.pubPEM()}, RecipientKeysSrc: map[string]string{"firm": "firm.pem"}})
		c := checkNamed(t, rep, "acceptances:")
		if c.Status != verify.Pass || c.Trust != "keys you supplied" || !strings.Contains(c.Detail, "1 receipt(s) verify under keys you supplied") {
			t.Fatalf("%s %q %q %q", c.Status, c.Detail, c.Trust, c.Findings)
		}
		var saw bool
		for _, in := range rep.Inputs {
			if in.Name == "recipient keys: firm" && strings.Contains(in.Source, "firm.pem") {
				saw = true
			}
		}
		if !saw || len(rep.Notes) == 0 {
			t.Fatalf("inputs %+v notes %v", rep.Inputs, rep.Notes)
		}
	})
	t.Run("the packet's own copy of the key: SELF-VOUCHED", func(t *testing.T) {
		dir := writeFixturePacket(t, acceptancesSection([]map[string]any{row}), []map[string]any{rec}, nil)
		c := runAcceptances(t, dir, verify.Options{})
		if c.Status != verify.SelfVouched || !strings.Contains(c.Trust, "TAKEN FROM THE PACKET") || !strings.Contains(c.Detail, "1 under the packet's own copy") {
			t.Fatalf("%s %q %q", c.Status, c.Detail, c.Trust)
		}
	})
	t.Run("no chain record carried: NOT CHECKED", func(t *testing.T) {
		dir := writeFixturePacket(t, acceptancesSection([]map[string]any{row}), []map[string]any{{"seq": 1, "ts": "2026-11-14T10:00:00Z", "tool": "x"}}, nil)
		c := runAcceptances(t, dir, verify.Options{RecipientKeys: map[string][]byte{"firm": s.pubPEM()}})
		if c.Status != verify.NotChecked || !strings.Contains(c.Detail, "not carried") {
			t.Fatalf("%s %q", c.Status, c.Detail)
		}
	})
	t.Run("a JWKS of recipient keys is read too", func(t *testing.T) {
		jwk := row["key"]
		set, _ := json.Marshal(map[string]any{"keys": []any{jwk}})
		dir := writeFixturePacket(t, acceptancesSection([]map[string]any{row}), []map[string]any{rec}, nil)
		c := runAcceptances(t, dir, verify.Options{RecipientKeys: map[string][]byte{"firm": set}})
		if c.Status != verify.Pass {
			t.Fatalf("%s %q %q", c.Status, c.Detail, c.Findings)
		}
	})
}

// No acceptances section: the check does not run and does not invent a pass.
func TestAcceptancesAbsentAddsNoCheck(t *testing.T) {
	dir := writeFixturePacket(t, map[string]any{}, []map[string]any{{"seq": 1, "ts": "2026-11-14T10:00:00Z", "tool": "x"}}, nil)
	for _, c := range verify.Verify(dir, verify.Options{}).Checks {
		if strings.HasPrefix(c.Name, "acceptances") {
			t.Fatalf("unexpected check %+v", c)
		}
	}
}
