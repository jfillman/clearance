package verify_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/verify"
)

func TestLabPacketVerifiesUnderSuppliedKeys(t *testing.T) {
	l := newLab(t, labOpts{cosign: true})
	rep := verify.Verify(l.dir, l.opts())
	if rep.Failed() {
		var b bytes.Buffer
		rep.Write(&b)
		t.Fatalf("a good packet failed:\n%s", b.String())
	}
	wantStatus(t, rep, "manifest", verify.Pass)
	wantStatus(t, rep, "records:", verify.Pass)
	wantStatus(t, rep, "ledger: checkpoint signed by the log", verify.Pass)
	wantStatus(t, rep, "ledger: witness countersignatures", verify.Pass)
	wantStatus(t, rep, "ledger: inclusion proofs", verify.Pass)
	wantStatus(t, rep, "packet.json: counted figures", verify.Pass)
	// The lab names no observation scope, so that check is honest about having nothing to rebuild: not a pass, exit 2.
	wantStatus(t, rep, "packet.json: each scope", verify.NotChecked)
	if rep.ExitCode() != 2 || rep.Complete() {
		t.Fatalf("exit %d complete %v", rep.ExitCode(), rep.Complete())
	}
	if !strings.HasPrefix(rep.Verdict(), "NOT FULLY VERIFIED") || !strings.Contains(rep.Verdict(), "each scope") {
		t.Fatalf("verdict %q", rep.Verdict())
	}
	var out bytes.Buffer
	rep.Write(&out)
	for _, want := range []string{"clearance verify ", "Trust inputs", "supplied by you (log-keys.txt)", "[PASS] manifest", "Note: MANIFEST.json is not signed", "NOT FULLY VERIFIED"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("report lacks %q:\n%s", want, out.String())
		}
	}
}

func TestPacketWithNoSuppliedKeysIsSelfVouchedNotAPass(t *testing.T) {
	l := newLab(t, labOpts{cosign: true})
	rep := verify.Verify(l.dir, verify.Options{})
	wantStatus(t, rep, "ledger: checkpoint signed by the log", verify.SelfVouched)
	wantStatus(t, rep, "ledger: witness countersignatures", verify.SelfVouched)
	wantStatus(t, rep, "ledger: inclusion proofs", verify.SelfVouched)
	if rep.ExitCode() != 2 {
		t.Fatalf("exit %d", rep.ExitCode())
	}
	var out bytes.Buffer
	rep.Write(&out)
	if !strings.Contains(out.String(), "TAKEN FROM THE PACKET") {
		t.Fatalf("the report does not say the keys came from the packet:\n%s", out.String())
	}
}

func TestPacketWithoutKeysAnywhereIsNotChecked(t *testing.T) {
	l := newLab(t, labOpts{cosign: true})
	delete(l.files, "ledger/log-keys.txt")
	delete(l.files, "ledger/witness-policy.txt")
	l.reManifest()
	rep := verify.Verify(l.dir, verify.Options{})
	wantStatus(t, rep, "ledger: checkpoint signed by the log", verify.NotChecked)
	wantStatus(t, rep, "ledger: witness countersignatures", verify.NotChecked)
	// The proofs are still checked against the root the checkpoint states, and say it was not authenticated.
	c := wantStatus(t, rep, "ledger: inclusion proofs", verify.NotChecked)
	if !strings.Contains(c.Detail, "not authenticated") {
		t.Fatalf("detail %q", c.Detail)
	}
}

func TestPacketWithoutALedgerIsNotCheckpointed(t *testing.T) {
	l := newLab(t, labOpts{noCP: true})
	rep := verify.Verify(l.dir, verify.Options{})
	wantStatus(t, rep, "ledger checkpoint and witnesses", verify.NotCheckpointed)
	if rep.Failed() || rep.ExitCode() != 2 {
		var b bytes.Buffer
		rep.Write(&b)
		t.Fatalf("exit %d\n%s", rep.ExitCode(), b.String())
	}
}

func TestPacketThatClaimsACheckpointButHasNoneFails(t *testing.T) {
	l := newLab(t, labOpts{cosign: true})
	delete(l.files, "ledger/checkpoint.txt")
	l.reManifest()
	rep := verify.Verify(l.dir, l.opts())
	c := wantStatus(t, rep, "ledger checkpoint", verify.Fail)
	if !strings.Contains(c.Detail, "missing") {
		t.Fatalf("detail %q", c.Detail)
	}
}

func TestPacketThatCarriesACheckpointButSaysItHasNone(t *testing.T) {
	l := newLab(t, labOpts{cosign: true, mutPacket: func(p map[string]any) {
		p["verification"].(map[string]any)["ledger"].(map[string]any)["state"] = "no-checkpoint"
	}})
	rep := verify.Verify(l.dir, l.opts())
	wantStatus(t, rep, "ledger checkpoint", verify.Fail)
}

func TestCheckpointSignedByTheLogAloneDoesNotSatisfyTheWitnessPolicy(t *testing.T) {
	l := newLab(t, labOpts{cosign: false})
	rep := verify.Verify(l.dir, l.opts())
	wantStatus(t, rep, "ledger: checkpoint signed by the log", verify.Pass)
	c := wantStatus(t, rep, "ledger: witness countersignatures", verify.Fail)
	if !strings.Contains(c.Detail, "WITNESS POLICY NOT SATISFIED") {
		t.Fatalf("detail %q", c.Detail)
	}
	if rep.ExitCode() != 1 {
		t.Fatalf("exit %d", rep.ExitCode())
	}
}

func TestPacketThatClaimsWitnessedWhenItIsNotSaysSo(t *testing.T) {
	l := newLab(t, labOpts{cosign: false, mutPacket: func(p map[string]any) {
		p["verification"].(map[string]any)["ledger"].(map[string]any)["witnessed"] = true
	}})
	rep := verify.Verify(l.dir, l.opts())
	c := wantStatus(t, rep, "ledger: witness countersignatures", verify.Fail)
	if !anyFinding(c, "the packet states the policy was satisfied") {
		t.Fatalf("%v", c.Findings)
	}
}

func TestCheckpointWithoutAPolicyOrCosignaturesCannotBeJudged(t *testing.T) {
	l := newLab(t, labOpts{cosign: true})
	o := l.opts()
	o.WitnessPolicy = nil
	delete(l.files, "ledger/witness-policy.txt")
	l.reManifest()
	rep := verify.Verify(l.dir, o)
	// With no policy the witness's countersignature is not a verifier the check holds, so the checkpoint carries none it can read.
	wantStatus(t, rep, "ledger: witness countersignatures", verify.NotChecked)
	l2 := newLab(t, labOpts{cosign: false})
	o2 := l2.opts()
	o2.WitnessPolicy = nil
	delete(l2.files, "ledger/witness-policy.txt")
	l2.reManifest()
	wantStatus(t, verify.Verify(l2.dir, o2), "ledger: witness countersignatures", verify.NotChecked)
}

func TestCheckpointWithAnotherLogKeyOrABadKeyFileFails(t *testing.T) {
	l := newLab(t, labOpts{cosign: true})
	other := newLab(t, labOpts{cosign: true})
	o := l.opts()
	o.LogKeys = other.vkeys
	c := wantStatus(t, verify.Verify(l.dir, o), "ledger: checkpoint signed by the log", verify.Fail)
	if !strings.Contains(c.Detail, "no signature by a log key you gave verifies") {
		t.Fatalf("detail %q", c.Detail)
	}
	o.LogKeys = []byte("this is not a vkey\n")
	c = wantStatus(t, verify.Verify(l.dir, o), "ledger checkpoint", verify.Fail)
	if !strings.Contains(c.Detail, "not a signed-note verifier key") {
		t.Fatalf("detail %q", c.Detail)
	}
	o = l.opts()
	o.WitnessPolicy = []byte("quorum nobody\n")
	wantStatus(t, verify.Verify(l.dir, o), "ledger: witness policy", verify.Fail)
}

func TestAlteredCheckpointFailsTheLogSignature(t *testing.T) {
	l := newLab(t, labOpts{cosign: true})
	l.setFile("ledger/checkpoint.txt", bytes.Replace(l.cpRaw, []byte(labOrigin), []byte("verify-test-lag"), 1))
	rep := verify.Verify(l.dir, l.opts())
	wantStatus(t, rep, "ledger: checkpoint signed by the log", verify.Fail)
	if rep.ExitCode() != 1 {
		t.Fatalf("exit %d", rep.ExitCode())
	}
}

func TestCheckpointThatIsNotANoteFails(t *testing.T) {
	l := newLab(t, labOpts{cosign: true})
	l.setFile("ledger/checkpoint.txt", []byte("garbage\n"))
	o := l.opts()
	wantStatus(t, verify.Verify(l.dir, o), "ledger: checkpoint signed by the log", verify.Fail)
	o.LogKeys = nil
	delete(l.files, "ledger/log-keys.txt")
	l.reManifest()
	wantStatus(t, verify.Verify(l.dir, o), "ledger checkpoint", verify.Fail)
}

func TestPacketJSONThatDescribesAnotherCheckpointFails(t *testing.T) {
	l := newLab(t, labOpts{cosign: true, mutPacket: func(p map[string]any) {
		lg := p["verification"].(map[string]any)["ledger"].(map[string]any)
		lg["origin"], lg["size"], lg["root"] = "other-log", 99, strings.Repeat("ab", 32)
	}})
	c := wantStatus(t, verify.Verify(l.dir, l.opts()), "ledger: packet.json agrees", verify.Fail)
	if len(c.Findings) != 3 {
		t.Fatalf("%v", c.Findings)
	}
}

func TestInclusionProofsRejectTamperingAndDefects(t *testing.T) {
	proofs := func(l *lab) map[string]any {
		var pd map[string]any
		if err := json.Unmarshal(l.files["evidence/proofs.json"], &pd); err != nil {
			t.Fatal(err)
		}
		return pd
	}
	entry := func(pd map[string]any, i int) map[string]any { return pd["proofs"].([]any)[i].(map[string]any) }
	for _, tc := range []struct {
		name string
		mut  func(pd map[string]any)
		want string
	}{
		{"another checkpoint", func(pd map[string]any) { pd["tree_size"] = 9 }, "describes a different checkpoint"},
		{"a proof for a record the packet does not carry", func(pd map[string]any) { entry(pd, 0)["seq"] = 40 }, "which the packet does not carry"},
		{"two proofs for one record", func(pd map[string]any) { entry(pd, 1)["seq"] = 0 }, "has two proofs"},
		{"a proof for another tree size", func(pd map[string]any) { entry(pd, 0)["tree_size"] = 3 }, "its proof is for a tree of 3"},
		{"a committed hash that is not the record's", func(pd map[string]any) { entry(pd, 0)["hash"] = strings.Repeat("0", 64) }, "was changed after it was logged"},
		{"a path hash that is not a SHA-256", func(pd map[string]any) { entry(pd, 0)["path"] = []any{"zz"} }, "is not a SHA-256"},
		{"a path that does not reach the root", func(pd map[string]any) {
			p := entry(pd, 0)["path"].([]any)
			p[0] = strings.Repeat("11", 32)
		}, "NOT under the checkpoint"},
		{"a record with no proof", func(pd map[string]any) { pd["proofs"] = pd["proofs"].([]any)[1:] }, "has no valid inclusion proof"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newLab(t, labOpts{cosign: true})
			pd := proofs(l)
			tc.mut(pd)
			b, _ := json.Marshal(pd)
			l.setFile("evidence/proofs.json", b)
			c := wantStatus(t, verify.Verify(l.dir, l.opts()), "ledger: inclusion proofs", verify.Fail)
			if !anyFinding(c, tc.want) {
				t.Fatalf("want %q in %v", tc.want, c.Findings)
			}
		})
	}
	t.Run("a proof for a record past the checkpoint", func(t *testing.T) {
		l := newLab(t, labOpts{cosign: true, size: 3})
		pd := proofs(l)
		pd["proofs"] = append(pd["proofs"].([]any), map[string]any{"seq": 3, "hash": l.hashes[3], "path": []any{}, "tree_size": 3})
		b, _ := json.Marshal(pd)
		l.setFile("evidence/proofs.json", b)
		c := wantStatus(t, verify.Verify(l.dir, l.opts()), "ledger: inclusion proofs", verify.Fail)
		if !anyFinding(c, "past the checkpoint") {
			t.Fatalf("%v", c.Findings)
		}
	})
	t.Run("proofs.json that is not JSON or is missing", func(t *testing.T) {
		l := newLab(t, labOpts{cosign: true})
		l.setFile("evidence/proofs.json", []byte("{"))
		wantStatus(t, verify.Verify(l.dir, l.opts()), "ledger: inclusion proofs", verify.Fail)
		delete(l.files, "evidence/proofs.json")
		l.reManifest()
		wantStatus(t, verify.Verify(l.dir, l.opts()), "ledger: inclusion proofs", verify.Fail)
	})
}

func TestRecordsAfterTheCheckpointAreRecordedNotCheckpointed(t *testing.T) {
	l := newLab(t, labOpts{cosign: true, size: 3})
	rep := verify.Verify(l.dir, l.opts())
	c := wantStatus(t, rep, "ledger: inclusion proofs", verify.Pass)
	if !anyFinding(c, "1 carried record(s) come after the checkpoint") {
		t.Fatalf("%v", c.Findings)
	}
	wantStatus(t, rep, "packet.json: counted figures", verify.Pass)
}

func TestManifestCatchesChangedExtraAndMissingFiles(t *testing.T) {
	t.Run("a changed file", func(t *testing.T) {
		l := newLab(t, labOpts{cosign: true})
		if err := os.WriteFile(filepath.Join(l.dir, "ledger/log-keys.txt"), []byte("x\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		c := wantStatus(t, verify.Verify(l.dir, l.opts()), "manifest", verify.Fail)
		if !anyFinding(c, "changed since the manifest was written") {
			t.Fatalf("%v", c.Findings)
		}
	})
	t.Run("a file the manifest does not list", func(t *testing.T) {
		l := newLab(t, labOpts{cosign: true})
		if err := os.WriteFile(filepath.Join(l.dir, "extra.txt"), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
		c := wantStatus(t, verify.Verify(l.dir, l.opts()), "manifest", verify.Fail)
		if !anyFinding(c, "extra.txt: in the packet and not in the manifest") {
			t.Fatalf("%v", c.Findings)
		}
	})
	t.Run("a listed file that is gone", func(t *testing.T) {
		l := newLab(t, labOpts{cosign: true})
		if err := os.Remove(filepath.Join(l.dir, "ledger/witness-policy.txt")); err != nil {
			t.Fatal(err)
		}
		c := wantStatus(t, verify.Verify(l.dir, l.opts()), "manifest", verify.Fail)
		if !anyFinding(c, "listed in the manifest and not readable") {
			t.Fatalf("%v", c.Findings)
		}
	})
	t.Run("a manifest that is missing, not JSON or lists no files", func(t *testing.T) {
		l := newLab(t, labOpts{cosign: true})
		for _, body := range []string{"", "{", `{"schema":"x"}`} {
			p := filepath.Join(l.dir, "MANIFEST.json")
			if body == "" {
				_ = os.Remove(p)
			} else if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
			wantStatus(t, verify.Verify(l.dir, l.opts()), "manifest", verify.Fail)
		}
	})
	t.Run("a directory that is not a packet", func(t *testing.T) {
		rep := verify.Verify(filepath.Join(t.TempDir(), "nothing"), verify.Options{})
		if rep == nil || rep.ExitCode() != 1 {
			t.Fatalf("%+v", rep)
		}
	})
}

func TestRecordsCheckRejectsAlteredReorderedAndMalformedRecords(t *testing.T) {
	rewrite := func(t *testing.T, mut func(lines [][]byte) [][]byte) (*lab, *verify.Report) {
		l := newLab(t, labOpts{cosign: true})
		lines := bytes.Split(bytes.TrimRight(l.files["evidence/records.jsonl"], "\n"), []byte("\n"))
		lines = mut(lines)
		l.setFile("evidence/records.jsonl", append(bytes.Join(lines, []byte("\n")), '\n'))
		return l, verify.Verify(l.dir, l.opts())
	}
	t.Run("a record changed after it was hashed", func(t *testing.T) {
		_, rep := rewrite(t, func(ls [][]byte) [][]byte {
			ls[1] = bytes.Replace(ls[1], []byte(`"allow"`), []byte(`"deny"`), 1)
			return ls
		})
		c := wantStatus(t, rep, "records:", verify.Fail)
		if !anyFinding(c, "ALTERED") {
			t.Fatalf("%v", c.Findings)
		}
		wantStatus(t, rep, "ledger: inclusion proofs", verify.Fail)
	})
	t.Run("a broken chain link", func(t *testing.T) {
		l := newLab(t, labOpts{cosign: true})
		lines := bytes.Split(bytes.TrimRight(l.files["evidence/records.jsonl"], "\n"), []byte("\n"))
		// Re-hash seq 2 with another prev_hash: its own hash is right and its link is not.
		var m map[string]any
		_ = json.Unmarshal(lines[2], &m)
		m["prev_hash"] = strings.Repeat("0", 64)
		delete(m, "hash")
		cb, _ := canonBytes(m)
		m["hash"] = sha(cb)
		lines[2], _ = json.Marshal(m)
		l.setFile("evidence/records.jsonl", append(bytes.Join(lines, []byte("\n")), '\n'))
		c := wantStatus(t, verify.Verify(l.dir, l.opts()), "records:", verify.Fail)
		if !anyFinding(c, "its prev_hash is not the hash of seq 1") {
			t.Fatalf("%v", c.Findings)
		}
	})
	t.Run("records out of order or repeated", func(t *testing.T) {
		_, rep := rewrite(t, func(ls [][]byte) [][]byte { ls[1], ls[2] = ls[2], ls[1]; return ls })
		c := wantStatus(t, rep, "records:", verify.Fail)
		if !anyFinding(c, "out of order or repeated") {
			t.Fatalf("%v", c.Findings)
		}
	})
	t.Run("a line that is not a record", func(t *testing.T) {
		for _, bad := range []string{"not json", `[1,2]`, `{"seq":1}`, `{"seq":1,"hash":"` + strings.Repeat("a", 64) + `","x":1.5}`} {
			_, rep := rewrite(t, func(ls [][]byte) [][]byte { return append(ls, []byte(bad)) })
			wantStatus(t, rep, "records:", verify.Fail)
		}
	})
	t.Run("a chain head that is not the last record", func(t *testing.T) {
		l := newLab(t, labOpts{cosign: true, mutPacket: func(p map[string]any) {
			p["header"].(map[string]any)["chain"].(map[string]any)["head"] = strings.Repeat("0", 64)
		}})
		c := wantStatus(t, verify.Verify(l.dir, l.opts()), "records:", verify.Fail)
		if !anyFinding(c, "does not hash to the head the packet states") {
			t.Fatalf("%v", c.Findings)
		}
	})
	t.Run("no records at all", func(t *testing.T) {
		l := newLab(t, labOpts{noCP: true})
		l.setFile("evidence/records.jsonl", nil)
		c := wantStatus(t, verify.Verify(l.dir, l.opts()), "records:", verify.Fail)
		if !anyFinding(c, "carries no records") {
			t.Fatalf("%v", c.Findings)
		}
		wantStatus(t, verify.Verify(l.dir, l.opts()), "packet.json: counted figures", verify.NotChecked)
		wantStatus(t, verify.Verify(l.dir, l.opts()), "packet.json: each scope", verify.NotChecked)
	})
	t.Run("a records file that is missing", func(t *testing.T) {
		l := newLab(t, labOpts{noCP: true})
		delete(l.files, "evidence/records.jsonl")
		l.reManifest()
		wantStatus(t, verify.Verify(l.dir, l.opts()), "records:", verify.Fail)
	})
}

func TestPacketJSONReadingFailures(t *testing.T) {
	l := newLab(t, labOpts{noCP: true})
	l.setFile("packet.json", []byte("{"))
	wantStatus(t, verify.Verify(l.dir, verify.Options{}), "packet.json", verify.Fail)
	l.setFile("packet.json", []byte(`{"schema":"clearance.packet/v9"}`))
	c := wantStatus(t, verify.Verify(l.dir, verify.Options{}), "packet.json", verify.Fail)
	if !strings.Contains(c.Detail, "this verifier reads clearance.packet/v1") {
		t.Fatalf("detail %q", c.Detail)
	}
	delete(l.files, "packet.json")
	l.reManifest()
	wantStatus(t, verify.Verify(l.dir, verify.Options{}), "packet.json", verify.NotChecked)
}

func TestFiguresThatDoNotRecountFail(t *testing.T) {
	for _, tc := range []struct {
		name string
		mut  func(p map[string]any)
		want string
	}{
		{"total", func(p map[string]any) { p["coverage_statement"].(map[string]any)["total_records"] = 40 }, "coverage: total records"},
		{"header window", func(p map[string]any) {
			p["header"].(map[string]any)["chain"].(map[string]any)["records_in_window"] = 9
		}, "header: records in the window"},
		{"by coverage", func(p map[string]any) {
			p["coverage_statement"].(map[string]any)["by_coverage"].([]any)[0].(map[string]any)["count"] = 1
		}, "coverage: records authorized-and-verified"},
		{"a state left out", func(p map[string]any) {
			cs := p["coverage_statement"].(map[string]any)
			cs["by_coverage"] = cs["by_coverage"].([]any)[1:]
		}, "is not listed"},
		{"by assurance", func(p map[string]any) {
			p["coverage_statement"].(map[string]any)["by_assurance"].([]any)[0].(map[string]any)["count"] = 1
		}, "coverage: records checkpointed"},
		{"matrix", func(p map[string]any) {
			p["coverage_statement"].(map[string]any)["coverage_by_assurance"] = []any{map[string]any{"coverage": "authorized-and-verified", "checkpointed": 1, "recorded_not_checkpointed": 0, "not_recorded": 2, "total": 7}}
		}, "coverage x assurance"},
		{"ledger counts", func(p map[string]any) {
			p["verification"].(map[string]any)["ledger"].(map[string]any)["proofs_carried"] = 1
		}, "verification: proofs carried"},
		{"attestation count", func(p map[string]any) { p["verification"].(map[string]any)["attestations_carried"] = 2 }, "verification: attestations carried"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			l := newLab(t, labOpts{cosign: true, mutPacket: tc.mut})
			c := wantStatus(t, verify.Verify(l.dir, l.opts()), "packet.json: counted figures", verify.Fail)
			if !anyFinding(c, tc.want) {
				t.Fatalf("want %q in %v", tc.want, c.Findings)
			}
		})
	}
}

// A packet made before a state was added does not list it. That is no failure while no record has the state, and the report says so.
func TestAStateThatThePacketDoesNotListFailsOnlyWhenARecordHasIt(t *testing.T) {
	const figures = "packet.json: counted figures"
	without := func(list, state string) func(p map[string]any) {
		return func(p map[string]any) {
			cs := p["coverage_statement"].(map[string]any)
			kept := []any{}
			for _, e := range cs[list].([]any) {
				if e.(map[string]any)["state"] != state {
					kept = append(kept, e)
				}
			}
			cs[list] = kept
		}
	}
	for _, tc := range []struct{ list, state string }{{"by_coverage", evidence.CoverageRecordedNotGated}, {"by_assurance", "not-recorded"}} {
		l := newLab(t, labOpts{cosign: true, mutPacket: without(tc.list, tc.state)})
		rep := verify.Verify(l.dir, l.opts())
		c := wantStatus(t, rep, figures, verify.Pass)
		if want := "the packet does not list " + tc.state + ", and no record has it"; !strings.Contains(c.Detail, want) {
			t.Errorf("no %q in %q", want, c.Detail)
		}
		if rep.Failed() {
			t.Errorf("the packet fails without %s: %s", tc.state, rep.Verdict())
		}
	}
	// The same packet with one record of that state. Its other figures are right, so this is all that fails.
	l := newLab(t, labOpts{cosign: true,
		mutRecords: func(rs []map[string]any) { rs[2]["coverage"] = evidence.CoverageRecordedNotGated },
		mutPacket: func(p map[string]any) {
			without("by_coverage", evidence.CoverageRecordedNotGated)(p)
			cs := p["coverage_statement"].(map[string]any)
			cs["by_coverage"].([]any)[0].(map[string]any)["count"] = 3
		}})
	c := wantStatus(t, verify.Verify(l.dir, l.opts()), figures, verify.Fail)
	if !anyFinding(c, "the state recorded-not-gated is not listed, and 1 record(s) have it") || strings.Contains(c.Detail, "no record has it") {
		t.Errorf("%s %v", c.Detail, c.Findings)
	}
	l = newLab(t, labOpts{cosign: true, mutPacket: without("by_assurance", "checkpointed")})
	if c := wantStatus(t, verify.Verify(l.dir, l.opts()), figures, verify.Fail); !anyFinding(c, "the assurance state checkpointed is not listed, and 4 record(s) have it") {
		t.Errorf("%v", c.Findings)
	}
}

func TestFiguresRespectTheViewFilterAndScopes(t *testing.T) {
	// A packet cut for one app counts only that app's gate records; the window and filter come from the header.
	l := newLab(t, labOpts{noCP: true, mutRecords: func(rs []map[string]any) {
		rs[2]["change"].(map[string]any)["app"] = "other"
		rs[3]["destination"] = map[string]any{"workspace": map[string]any{"backend": "s3", "key": "k", "name": "prod"}}
		rs[3]["change"].(map[string]any)["app"] = "web"
	}, mutPacket: func(p map[string]any) {
		p["header"].(map[string]any)["filter"] = map[string]any{"App": "web", "Env": "prod", "Cluster": "c1"}
		cs := p["coverage_statement"].(map[string]any)
		cs["total_records"] = 2
		for _, e := range cs["by_coverage"].([]any) {
			if e.(map[string]any)["state"] == "authorized-and-verified" {
				e.(map[string]any)["count"] = 2
			}
		}
		for _, e := range cs["by_assurance"].([]any) {
			e := e.(map[string]any)
			e["count"] = 0
			if e["state"] == "recorded-not-checkpointed" {
				e["count"] = 2
			}
		}
	}})
	c := mustCheck(t, verify.Verify(l.dir, verify.Options{}), "packet.json: counted figures")
	if c.Status != verify.Pass {
		t.Fatalf("%s %v", c.Detail, c.Findings)
	}
}

func TestReportWordsAndExitCodes(t *testing.T) {
	var r verify.Report
	if !r.Complete() || r.Failed() || r.ExitCode() != 0 || !strings.HasPrefix(r.Verdict(), "VERIFIED") {
		t.Fatalf("an empty report: %d %q", r.ExitCode(), r.Verdict())
	}
	r.Checks = []verify.Check{{Name: "a", Status: verify.Pass}, {Name: "b", Status: verify.SelfVouched}}
	if r.ExitCode() != 2 || !strings.Contains(r.Verdict(), "b (self-vouched)") {
		t.Fatalf("%d %q", r.ExitCode(), r.Verdict())
	}
	r.Checks = append(r.Checks, verify.Check{Name: "c", Status: verify.Fail})
	if r.ExitCode() != 1 || !strings.HasPrefix(r.Verdict(), "FAILED") {
		t.Fatalf("%d %q", r.ExitCode(), r.Verdict())
	}
	if !strings.HasPrefix(r.StatementWord(), "FAILED") {
		t.Fatalf("%q", r.StatementWord())
	}
}
