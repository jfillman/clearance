package statement_test

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/canon"
	"github.com/jfillman/clearance/internal/statement"
)

func input(mod func(map[string]any)) statement.Input {
	return statement.Input{ID: "st-" + strings.Repeat("1", 32), Issuer: "clearance", IssuedAt: "2026-11-14T00:00:00Z", Profile: statement.ProfileInsurer,
		ScopeLabel: "Production", PolicyVersion: "gate-1", PacketID: "pk-" + strings.Repeat("2", 32), PacketDigest: strings.Repeat("2", 64), PacketJSON: packetJSON(mod)}
}

// record is one records.jsonl line whose hash is the one the verifier recomputes.
func record(t *testing.T, seq int, tamper bool) string {
	t.Helper()
	m := map[string]any{"seq": seq, "kind": "clearance"}
	b, _ := json.Marshal(m)
	p, err := canon.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	cb, err := canon.Canonical(p)
	if err != nil {
		t.Fatal(err)
	}
	h := canon.SHA256Hex(cb)
	if tamper {
		h = strings.Repeat("0", 64)
	}
	m["hash"] = h
	out, _ := json.Marshal(m)
	return string(out)
}

func TestNewIDIsFreshAndValid(t *testing.T) {
	a, err := statement.NewID()
	if err != nil || !statement.ValidID(a) {
		t.Fatalf("%q %v", a, err)
	}
	if b, _ := statement.NewID(); a == b {
		t.Error("two ids are equal")
	}
}

func TestStatusCheckRefusals(t *testing.T) {
	id := "st-" + strings.Repeat("a", 32)
	ok := statement.Status{Type: statement.StatusSchema, ID: id, State: statement.StateValid, AsOf: "2026-11-14T00:00:00Z"}
	if err := ok.Check(); err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(*statement.Status){
		"wrong type":                     func(s *statement.Status) { s.Type = "x" },
		"bad id":                         func(s *statement.Status) { s.ID = "st-short" },
		"unknown state":                  func(s *statement.Status) { s.State = "gone" },
		"superseded without a successor": func(s *statement.Status) { s.State = statement.StateSuperseded },
		"superseded with a bad successor": func(s *statement.Status) {
			s.State, s.SupersededBy = statement.StateSuperseded, "nope"
		},
		"no as-of": func(s *statement.Status) { s.AsOf = "" },
	}
	for name, mod := range cases {
		s := ok
		mod(&s)
		if s.Check() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	s := ok
	s.State, s.SupersededBy = statement.StateSuperseded, "st-"+strings.Repeat("b", 32)
	if err := s.Check(); err != nil {
		t.Error(err)
	}
	s.State, s.RevokedAt = statement.StateRevoked, "2026-11-15T00:00:00Z"
	if err := s.Check(); err != nil {
		t.Error(err)
	}
}

func TestParseStatus(t *testing.T) {
	id := "st-" + strings.Repeat("a", 32)
	good := fmt.Sprintf(`{"_type":%q,"id":%q,"state":"valid","as_of":"2026-11-14T00:00:00Z"}`, statement.StatusSchema, id)
	s, err := statement.ParseStatus([]byte(good))
	if err != nil || s.ID != id {
		t.Fatalf("%v %v", s, err)
	}
	if _, err := s.Canonical(); err != nil {
		t.Error(err)
	}
	cases := map[string]string{
		"empty":            "",
		"not json":         "{",
		"unknown field":    strings.Replace(good, `"state"`, `"extra":1,"state"`, 1),
		"trailing data":    good + good,
		"trailing garbage": good + " x",
		"fails the check":  strings.Replace(good, `"valid"`, `"weird"`, 1),
		"too large":        good[:len(good)-1] + `,"as_of_pad":"` + strings.Repeat("x", statement.MaxStatusBytes) + `"}`,
	}
	for name, body := range cases {
		if _, err := statement.ParseStatus([]byte(body)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestParseRefusalsAndRoundTrip(t *testing.T) {
	d := build(t, statement.ProfileInsurer, nil)
	raw, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	got, err := statement.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	d1, err1 := d.Digest()
	d2, err2 := got.Digest()
	if err1 != nil || err2 != nil || d1 != d2 || len(d1) != 64 {
		t.Fatalf("%q %q %v %v", d1, d2, err1, err2)
	}
	c1, _ := d.Canonical()
	c2, _ := got.Canonical()
	if string(c1) != string(c2) || len(c1) == 0 {
		t.Error("canonical forms differ")
	}
	cases := map[string][]byte{
		"empty":         nil,
		"unknown field": []byte(strings.Replace(string(raw), `{"_type"`, `{"zzz":1,"_type"`, 1)),
		"trailing":      append(slices.Clone(raw), []byte(`{}`)...),
		"too large":     append([]byte(`{"_type":"`), []byte(strings.Repeat("x", statement.MaxEnvelopeBytes))...),
		"wrong type":    []byte(strings.Replace(string(raw), statement.Schema, "other/v1", 1)),
	}
	for name, b := range cases {
		if _, err := statement.Parse(b); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestDocumentCheckRefusals(t *testing.T) {
	cases := map[string]func(*statement.Document){
		"bad id":                          func(d *statement.Document) { d.ID = "x" },
		"unknown profile":                 func(d *statement.Document) { d.Profile = "gold" },
		"insurer profile without figures": func(d *statement.Document) { d.Insurer = nil },
		"unprintable label":               func(d *statement.Document) { d.Scope.Label = "<b>" },
		"unprintable policy version":      func(d *statement.Document) { d.PolicyVersion = "a b" },
		"bad packet id":                   func(d *statement.Document) { d.Packet.ID = "pk-zz" },
		"short packet digest":             func(d *statement.Document) { d.Packet.Digest = "ab" },
		"supersedes itself":               func(d *statement.Document) { d.Supersedes = d.ID },
		"supersedes a bad id":             func(d *statement.Document) { d.Supersedes = "st-1" },
		"internal issuer":                 func(d *statement.Document) { d.Issuer = "https://host.internal/" },
		"bad time":                        func(d *statement.Document) { d.Period.To = "tomorrow" },
		"unknown ledger state":            func(d *statement.Document) { d.Summary.Ledger.State = "?" },
		"checkpoint size zero":            func(d *statement.Document) { d.Checkpoint.Size = 0 },
		"checkpoint root not hex":         func(d *statement.Document) { d.Checkpoint.Root = strings.Repeat("G", 64) },
		"checkpoint root upper case":      func(d *statement.Document) { d.Checkpoint.Root = strings.Repeat("A", 64) },
		"cited digest short":              func(d *statement.Document) { d.Cited.SHA256 = "x" },
		"too many blind windows": func(d *statement.Document) {
			d.Summary.Health.BlindWindows = make([]statement.BlindWindow, statement.MaxBlindWindows+1)
		},
		"too many scopes observed": func(d *statement.Document) { d.Scope.Observed = statement.MaxScopes + 1 },
		"too many unresolved": func(d *statement.Document) {
			d.Insurer.Unresolved = make([]statement.Unresolved, statement.MaxUnresolved+1)
		},
		"too many telemetry rows": func(d *statement.Document) {
			d.Insurer.Telemetry = make([]statement.TelemetryShare, statement.MaxScopes+1)
		},
		"too many mapping lines": func(d *statement.Document) { d.Mapping = make([]statement.MappingEntry, 65) },
		"too many witnesses":     func(d *statement.Document) { d.Witness.Independent = make([]string, 33) },
		"blind window bad kind":  func(d *statement.Document) { d.Summary.Health.BlindWindows[0].Kind = "?" },
		"blind window bad time":  func(d *statement.Document) { d.Summary.Health.BlindWindows[0].From = "?" },
		"blind window negative":  func(d *statement.Document) { d.Summary.Health.BlindWindows[0].Seconds = -1 },
		"blind window bad index": func(d *statement.Document) { d.Summary.Health.BlindWindows[0].Index = 99 },
		"blind window neg index": func(d *statement.Document) { d.Summary.Health.BlindWindows[0].Index = -1 },
		"scope state unknown":    func(d *statement.Document) { d.Summary.Health.Scopes[0].State = "?" },
		"unresolved unknown class": func(d *statement.Document) {
			d.Insurer.Unresolved = []statement.Unresolved{{Class: "mystery", Disposition: "still-live"}}
		},
		"unresolved unknown disposition": func(d *statement.Document) {
			d.Insurer.Unresolved = []statement.Unresolved{{Class: "out-of-band", Disposition: "free text"}}
		},
	}
	for name, mod := range cases {
		d := build(t, statement.ProfileInsurer, nil)
		if err := d.Check(); err != nil {
			t.Fatal(err)
		}
		mod(d)
		if err := d.Check(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// the standard profile refuses insurer figures
	d := build(t, statement.ProfileStandard, nil)
	d.Insurer = &statement.Insurer{}
	if d.Check() == nil {
		t.Error("standard profile with insurer figures accepted")
	}
}

func TestBuildRefusals(t *testing.T) {
	cases := map[string]func(*statement.Input){
		"unknown profile":     func(in *statement.Input) { in.Profile = "gold" },
		"empty label":         func(in *statement.Input) { in.ScopeLabel = "" },
		"label with a scheme": func(in *statement.Input) { in.ScopeLabel = "a://b" },
		"empty policy":        func(in *statement.Input) { in.PolicyVersion = "" },
		"policy with a space": func(in *statement.Input) { in.PolicyVersion = "a b" },
		"bad statement id":    func(in *statement.Input) { in.ID = "nope" },
		"bad issued at":       func(in *statement.Input) { in.IssuedAt = "yesterday" },
		"bad packet":          func(in *statement.Input) { in.PacketJSON = []byte("{") },
		"bad records":         func(in *statement.Input) { in.RecordsJSONL = []byte("not json\n") },
	}
	for name, mod := range cases {
		in := input(nil)
		mod(&in)
		if _, err := statement.Build(in); err == nil {
			t.Errorf("%s: built", name)
		}
	}
	// the default profile is standard, witnesses are sorted and deduplicated, and nil is an empty list
	in := input(nil)
	in.Profile = ""
	in.IndependentWitnesses = []string{"w2", "w1", "w2"}
	d, err := statement.Build(in)
	if err != nil || d.Profile != statement.ProfileStandard || d.Insurer != nil || !slices.Equal(d.Witness.Independent, []string{"w1", "w2"}) {
		t.Fatalf("%+v %v", d, err)
	}
	in.IndependentWitnesses = nil
	if d, err = statement.Build(in); err != nil || d.Witness.Independent == nil || len(d.Witness.Independent) != 0 {
		t.Fatalf("%+v %v", d, err)
	}
}

func TestSummarizeRefusals(t *testing.T) {
	cases := map[string]func(map[string]any){
		"other schema":    func(p map[string]any) { p["schema"] = "clearance.packet/v2" },
		"period reversed": func(p map[string]any) { p["header"].(map[string]any)["to"] = "2026-10-01T00:00:00Z" },
		"period unparsed": func(p map[string]any) { p["header"].(map[string]any)["from"] = "x" },
		"period empty":    func(p map[string]any) { p["header"].(map[string]any)["to"] = p["header"].(map[string]any)["from"] },
		"unknown class": func(p map[string]any) {
			e := p["exceptions"].(map[string]any)
			e["by_class"] = append(e["by_class"].([]any), map[string]any{"state": "mystery", "count": 1})
		},
		"class count is not its rows": func(p map[string]any) {
			p["exceptions"].(map[string]any)["by_class"].([]any)[0].(map[string]any)["count"] = 9
		},
		"optional class count is not its rows": func(p map[string]any) {
			e := p["exceptions"].(map[string]any)
			e["by_class"] = append(e["by_class"].([]any), map[string]any{"state": "gate-exemption", "count": 3})
		},
	}
	for name, mod := range cases {
		if _, err := statement.Summarize(packetJSON(mod), nil, statement.ProfileStandard); err == nil {
			t.Errorf("%s: summarized", name)
		}
	}
	if _, err := statement.Summarize([]byte("[]"), nil, statement.ProfileStandard); err == nil {
		t.Error("an array is not a packet")
	}
	// too many unresolved exceptions for the insurer profile (the standard profile does not list them)
	many := func(p map[string]any) {
		rows := make([]any, 0, statement.MaxUnresolved+1)
		for i := 0; i <= statement.MaxUnresolved; i++ {
			rows = append(rows, map[string]any{"class": "out-of-band", "seq": i, "resolution": "still-live"})
		}
		e := p["exceptions"].(map[string]any)
		e["rows"] = rows
		e["by_class"].([]any)[0].(map[string]any)["count"] = len(rows)
	}
	if _, err := statement.Summarize(packetJSON(many), nil, statement.ProfileInsurer); err == nil || !strings.Contains(err.Error(), "unresolved") {
		t.Errorf("insurer profile: %v", err)
	}
	if _, err := statement.Summarize(packetJSON(many), nil, statement.ProfileStandard); err != nil {
		t.Errorf("standard profile: %v", err)
	}
}

func TestDispositionsOfUnresolvedExceptions(t *testing.T) {
	rows := func(res ...string) func(map[string]any) {
		return func(p map[string]any) {
			var rs []any
			for i, r := range res {
				rs = append(rs, map[string]any{"class": "out-of-band", "seq": i, "resolution": r})
			}
			e := p["exceptions"].(map[string]any)
			e["rows"] = rs
			e["by_class"].([]any)[0].(map[string]any)["count"] = len(rs)
		}
	}
	d, err := statement.Summarize(packetJSON(rows("", "none recorded", "still-live", "token revoked; no later clearance for it", "reverted by a person", "token revoked")), nil, statement.ProfileInsurer)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, u := range d.Insurer.Unresolved {
		got = append(got, u.Disposition)
	}
	want := []string{"none-recorded", "none-recorded", "still-live", "revoked-not-recleared"}
	if !slices.Equal(got, want) || d.Summary.Exceptions.Total != 6 || d.Summary.Exceptions.Unresolved != 4 {
		t.Errorf("%v %+v", got, d.Summary.Exceptions)
	}
}

func TestRecordsOfAndCitedOf(t *testing.T) {
	if rs, err := statement.RecordsOf(nil); rs != nil || err != nil {
		t.Errorf("%v %v", rs, err)
	}
	good := record(t, 2, false) + "\n" + record(t, 1, false) + "\n"
	rs, err := statement.RecordsOf([]byte(good))
	if err != nil || len(rs) != 2 || rs[0].Seq != 2 {
		t.Fatalf("%v %v", rs, err)
	}
	c := statement.CitedOf(rs)
	rev := statement.CitedOf([]statement.SeqHash{rs[1], rs[0]})
	if c.Count != 2 || c != rev || len(c.SHA256) != 64 {
		t.Errorf("%+v %+v", c, rev)
	}
	if statement.CitedOf(rs[:1]) == c || rs[0].Seq != 2 {
		t.Error("the digest ignores a record, or CitedOf reordered its input")
	}
	if e := statement.CitedOf(nil); e.Count != 0 || len(e.SHA256) != 64 {
		t.Errorf("%+v", e)
	}
	cases := map[string]string{
		"not json":          "nope\n",
		"not an object":     "[1]\n",
		"no seq":            `{"hash":"` + strings.Repeat("a", 64) + `"}` + "\n",
		"seq is a string":   `{"seq":"1","hash":"` + strings.Repeat("a", 64) + `"}` + "\n",
		"seq is a float":    `{"seq":1.5,"hash":"` + strings.Repeat("a", 64) + `"}` + "\n",
		"no hash":           `{"seq":1}` + "\n",
		"short hash":        `{"seq":1,"hash":"abc"}` + "\n",
		"hash is a number":  `{"seq":1,"hash":5}` + "\n",
		"hash mismatch":     record(t, 1, true) + "\n",
		"second line wrong": record(t, 1, false) + "\n" + record(t, 2, true) + "\n",
	}
	for name, body := range cases {
		if _, err := statement.RecordsOf([]byte(body)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestSameDerivedNamesWhatDiffers(t *testing.T) {
	recs := []byte(record(t, 1, false) + "\n")
	in := input(nil)
	in.RecordsJSONL = recs
	d, err := statement.Build(in)
	if err != nil {
		t.Fatal(err)
	}
	der, err := statement.Summarize(in.PacketJSON, recs, statement.ProfileInsurer)
	if err != nil {
		t.Fatal(err)
	}
	if bad := statement.SameDerived(d, der); len(bad) != 0 {
		t.Fatalf("a fresh statement differs: %v", bad)
	}
	cases := map[string]func(*statement.Document){
		"period":                             func(d *statement.Document) { d.Period.From = "2026-10-11T00:00:00Z" },
		"observed scopes":                    func(d *statement.Document) { d.Scope.Observed++ },
		"checkpoint":                         func(d *statement.Document) { d.Checkpoint.Size++ },
		"cited records":                      func(d *statement.Document) { d.Cited.Count++ },
		"total records":                      func(d *statement.Document) { d.Summary.TotalRecords++ },
		"counts by coverage state":           func(d *statement.Document) { d.Summary.ByCoverage[0].Count++ },
		"exceptions by class and unresolved": func(d *statement.Document) { d.Summary.Exceptions.Unresolved++ },
		"observation health":                 func(d *statement.Document) { d.Summary.Health.BlindSeconds++ },
		"the packet's verification result":   func(d *statement.Document) { d.Summary.Ledger.State = "off" },
		"receipts":                           func(d *statement.Document) { d.Summary.Receipts.Count++ },
		"insurer figures":                    func(d *statement.Document) { d.Insurer.Changes++ },
	}
	for want, mod := range cases {
		x, _ := statement.Build(in)
		mod(x)
		if bad := statement.SameDerived(x, der); !slices.Equal(bad, []string{want}) {
			t.Errorf("%s: %v", want, bad)
		}
	}
}

// A statement made before a coverage state was added does not list it: that is no difference while no record has the
// state, and one as soon as a record has it.
func TestAStateTheStatementDoesNotListIsADifferenceOnlyWhenCounted(t *testing.T) {
	in := input(nil)
	in.RecordsJSONL = []byte(record(t, 1, false) + "\n")
	d, err := statement.Build(in)
	if err != nil {
		t.Fatal(err)
	}
	der, err := statement.Summarize(in.PacketJSON, in.RecordsJSONL, statement.ProfileInsurer)
	if err != nil {
		t.Fatal(err)
	}
	all := slices.Clone(d.Summary.ByCoverage)
	zero, counted := 0, 0
	for i, c := range all {
		d.Summary.ByCoverage = slices.Delete(slices.Clone(all), i, i+1)
		var want []string
		if c.Count == 0 {
			zero++
		} else {
			counted++
			want = []string{"counts by coverage state"}
		}
		if bad := statement.SameDerived(d, der); !slices.Equal(bad, want) {
			t.Errorf("%s (%d) left out: %v, want %v", c.State, c.Count, bad, want)
		}
	}
	if zero == 0 || counted == 0 {
		t.Fatalf("the packet needs a state with and one without records: %v", all)
	}
	d.Summary.ByCoverage = append(slices.Clone(all), statement.Count{State: "not-a-state"})
	if bad := statement.SameDerived(d, der); len(bad) != 1 {
		t.Errorf("a state nobody knows: %v", bad)
	}
}

func TestQuestionnaireJSONIsACopy(t *testing.T) {
	a := statement.QuestionnaireJSON()
	if len(a) == 0 {
		t.Fatal("empty")
	}
	a[0] ^= 0xff
	if b := statement.QuestionnaireJSON(); b[0] == a[0] {
		t.Error("the caller can change the embedded mapping")
	}
}
