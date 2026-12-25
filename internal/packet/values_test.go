package packet_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"reflect"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/describe"
	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/kinds/kindstest"
	"github.com/jfillman/clearance/internal/packet"
	"github.com/jfillman/clearance/internal/store"
	"github.com/jfillman/clearance/internal/store/memory"
)

var dbW = evidence.Writer{Provider: evidence.Provider{Name: "db-gate", Version: "1.0.0"}, Verified: evidence.ProviderVerified}

// dbItems are a table with a digest, a sensitive field and a field the kind does not declare, and an index.
func dbItems() []describe.Item {
	return []describe.Item{
		{Type: "table", ID: "public.accounts", Op: "update", Fields: []string{"/checksum", "/owner"},
			ValueDigests: map[string]string{"/checksum": hexOf('a'), "/password": describe.ValuePresent}},
		{Type: "index", ID: "accounts_by_owner", Op: "create", ValueDigests: map[string]string{"/columns": hexOf('b')}},
	}
}

// valued is a chain with one described change, chA: its row, its registration, its clearing and its applied outcome.
type valued struct {
	*labber
	desc map[string]any
	root string
}

func valuedChain(t *testing.T, items ...describe.Item) *valued {
	t.Helper()
	st := memory.New()
	t.Cleanup(st.Close)
	v := &valued{labber: &labber{t: t, st: st}, desc: kindstest.Description(t, "prod", map[string]any{"engine": "postgres", "rows": json.Number("1200000000000000001")}, items...)}
	v.root = v.desc["subject"].(map[string]any)["root"].(string)
	v.put(chA, v.desc)
	v.lifecycle(chA)
	return v
}

func (v *valued) put(id string, desc map[string]any) {
	v.t.Helper()
	raw, err := json.Marshal(map[string]any{"id": id, "app": "billing", "description": desc})
	if err != nil {
		v.t.Fatal(err)
	}
	if err := v.st.Atomic(bg, func(tx store.Tx) error {
		return tx.PutChange(bg, store.Change{ID: id, App: "billing", Env: "prod", State: "cleared", Repo: "example/migrations", Head: hexOf('a')[:40],
			ExpiresAt: mustTime(v.t, nowAt), Record: raw})
	}); err != nil {
		v.t.Fatal(err)
	}
}

func (v *valued) subject() map[string]any {
	return map[string]any{"kind": kindstest.KindName, "name": "billing/prod", "digests": map[string]any{"sha256": v.root, "gitCommit": hexOf('a')[:40]}}
}

func (v *valued) lifecycle(id string) {
	v.add(coreW, gate("2026-10-12T07:00:00Z", "deploy.request", "billing", "prod", map[string]any{"change": change(id, "billing", "prod", "db-main", 1, "holding"), "subject": v.subject()}))
	v.add(coreW, gate("2026-10-12T07:01:00Z", "deploy.clear", "billing", "prod", map[string]any{"change": change(id, "billing", "prod", "db-main", 1, "cleared"), "subject": v.subject()}))
	v.outcome("2026-10-12T07:10:00Z", id, true)
}

func (v *valued) outcome(ts, id string, applied bool) {
	v.add(dbW, gate(ts, "deploy.outcome", "billing", "prod", map[string]any{"change": map[string]any{"id": id}, "subject": v.subject(),
		"destination": map[string]any{"cluster": "db-main", "environment": "prod"},
		"outcome":     map[string]any{"applied": applied, "digests": map[string]any{"sha256": v.root}}}))
}

func (v *valued) readback(ts, id string, rb map[string]any) int64 {
	full := map[string]any{"status": "ran", "at": ts}
	maps.Copy(full, rb)
	return seqI(v.add(dbW, store.Event{"ts": ts, "tool": "deploy.readback", "boundary": "deployment", "app": "billing", "change": map[string]any{"id": id},
		"destination": map[string]any{"cluster": "db-main", "environment": "prod"}, "readback": full}))
}

func entry(typ, id, pointer, check string, matched bool) map[string]any {
	return map[string]any{"type": typ, "id": id, "pointer": pointer, "check": check, "matched": matched}
}

func (v *valued) build(src packet.Source) *packet.Result {
	v.t.Helper()
	res, err := packet.Build(bg, src, packet.Params{From: mustTime(v.t, winFrom), To: mustTime(v.t, winTo), Now: mustTime(v.t, nowAt), Version: "test"})
	if err != nil {
		v.t.Fatal(err)
	}
	v.t.Cleanup(func() { res.Close() })
	return res
}

func changeOf(t *testing.T, res *packet.Result, id string) packet.Change {
	t.Helper()
	for _, c := range res.Packet.Changes {
		if c.ID == id {
			return c
		}
	}
	t.Fatalf("no change %s", id)
	return packet.Change{}
}

func valueLines(c packet.Change) []string {
	out := []string{}
	for _, l := range c.Values {
		out = append(out, l.Type+"/"+l.ID+"#"+l.Pointer+" "+l.Line)
	}
	return out
}

func wantLines(t *testing.T, c packet.Change, want ...string) {
	t.Helper()
	if got := valueLines(c); !reflect.DeepEqual(got, append([]string{}, want...)) {
		t.Errorf("the lines are\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// Every line of the table, and who reported the readback; the same in the CSV and the PDF. No digest is printed with
// them.
func TestPacketPrintsALineForEachValue(t *testing.T) {
	v := valuedChain(t, dbItems()...)
	seq := v.readback("2026-10-12T07:11:00Z", chA, map[string]any{"values": []any{
		entry("table", "public.accounts", "/checksum", "value", true), entry("table", "public.accounts", "/password", "presence", true),
		entry("index", "accounts_by_owner", "/columns", "value", false)}})
	res := v.build(v.st)
	c := changeOf(t, res, chA)
	want := []string{
		"index/accounts_by_owner#/columns value checked: differs from what was cleared", // a difference first
		"table/public.accounts#/checksum value checked",
		"table/public.accounts#/password present, value not checked",
		"table/public.accounts#/owner not checked: the change's description holds no value for this field",
	}
	wantLines(t, c, want...)
	rb := c.Readback
	if rb == nil || rb.Seq != seq || rb.Reporter.Name != "db-gate" || rb.Status != "ran" || rb.At != "2026-10-12T07:11:00Z" || c.ValuesNote != "" || rb.BeforeOutcome {
		t.Errorf("%+v %q", rb, c.ValuesNote)
	}
	cs, err := packet.CSVs(res.Packet)
	if err != nil {
		t.Fatal(err)
	}
	if got, exp := string(cs["values.csv"]), fmt.Sprintf(`change,type,id,pointer,result,readback_seq,readback_reported_by,readback_before_latest_outcome
%[1]s,index,accounts_by_owner,/columns,value checked: differs from what was cleared,%[2]d,db-gate,false
%[1]s,table,public.accounts,/checksum,value checked,%[2]d,db-gate,false
%[1]s,table,public.accounts,/password,"present, value not checked",%[2]d,db-gate,false
%[1]s,table,public.accounts,/owner,not checked: the change's description holds no value for this field,%[2]d,db-gate,false
`, chA, seq); got != exp {
		t.Errorf("values.csv\n%s\nwant\n%s", got, exp)
	}
	if head, _, _ := strings.Cut(string(cs["changes.csv"]), "\n"); head != "change,app,env,place,subject_kind,subject_sha256,git_commit,tier,operational_class,state,"+
		"request_seq,clear_seq,cleared_by,applied,matched,reported_by,conformance,rollback,failed,exception_seqs" {
		t.Errorf("changes.csv has other columns: %s", head)
	}
	text := strings.Join(strings.Fields(pdfText(packet.PDF(res.Packet))), " ") // a long result wraps
	for _, s := range []string{fmt.Sprintf("readback reported by db-gate 1.0.0 (seq %d)", seq), "present, value not checked", "value checked: differs from what was cleared",
		"not checked: the change's description holds no value for this field"} {
		if !strings.Contains(text, s) {
			t.Errorf("the PDF does not say %q:\n%s", s, text)
		}
	}
	raw, _ := json.Marshal([]any{c.Readback, c.Values})
	if strings.Contains(string(raw)+string(cs["values.csv"]), hexOf('a')) || strings.Contains(string(raw)+string(cs["values.csv"]), hexOf('b')) {
		t.Error("a digest is printed with the values")
	}
}

// What is not checked says so and why: no readback, a failed one for each reason, a value it does not list, a cut list,
// an absent sensitive field.
func TestPacketSaysWhyAValueIsNotChecked(t *testing.T) {
	all := func(why string) []string {
		return []string{"table/public.accounts#/checksum " + why, "table/public.accounts#/password " + why}
	}
	item := dbItems()[0]
	item.Fields = nil
	for _, c := range []struct {
		name string
		rb   map[string]any
		want []string
	}{
		{"no readback", nil, all("not checked: no readback is on record")},
		{"an empty list", map[string]any{"values": []any{}}, all("not checked: not in the readback's list")},
		{"a cut list", map[string]any{"values": []any{entry("table", "public.accounts", "/checksum", "value", true)}, "truncated": true},
			[]string{"table/public.accounts#/checksum value checked", "table/public.accounts#/password not checked: not in the readback's list, which was cut"}},
		{"an absent sensitive field", map[string]any{"values": []any{entry("table", "public.accounts", "/password", "presence", false)}},
			[]string{"table/public.accounts#/password absent, value not checked", "table/public.accounts#/checksum not checked: not in the readback's list"}},
		// A record the core would refuse, were it in a chain all the same: a sensitive field is never said to be checked, and a
		// failed readback checked nothing.
		{"a sensitive field said to be checked", map[string]any{"values": []any{entry("table", "public.accounts", "/password", "value", true)}},
			[]string{"table/public.accounts#/checksum not checked: not in the readback's list", "table/public.accounts#/password present, value not checked"}},
		{"failed with values", map[string]any{"status": "failed", "reason": "other", "values": []any{entry("table", "public.accounts", "/checksum", "value", true)}},
			all("not checked: the readback failed (other)")},
	} {
		t.Run(c.name, func(t *testing.T) {
			v := valuedChain(t, item)
			if c.rb != nil {
				v.readback("2026-10-12T07:11:00Z", chA, c.rb)
			}
			wantLines(t, changeOf(t, v.build(v.st), chA), c.want...)
		})
	}
	for _, reason := range []string{"inventory-missing", "command-failed", "output-unreadable", "applied-changes-unavailable", "applied-changes-incomplete", "timeout", "other"} {
		v := valuedChain(t, item)
		v.readback("2026-10-12T07:11:00Z", chA, map[string]any{"status": "failed", "reason": reason})
		res := v.build(v.st)
		wantLines(t, changeOf(t, res, chA), all("not checked: the readback failed ("+reason+")")...)
		if text := pdfText(packet.PDF(res.Packet)); !strings.Contains(text, "failed ("+reason+")") {
			t.Errorf("the PDF does not say %s", reason)
		}
	}
}

// The newest readback of the window stands, one after the window is not on record, and one older than the change's last
// outcome says so.
func TestPacketTakesTheNewestReadbackOfTheWindow(t *testing.T) {
	item := dbItems()[1]
	v := valuedChain(t, item)
	ok := entry("index", "accounts_by_owner", "/columns", "value", true)
	bad := entry("index", "accounts_by_owner", "/columns", "value", false)
	v.readback("2026-10-12T07:11:00Z", chA, map[string]any{"values": []any{bad}})
	seq := v.readback("2026-10-12T07:12:00Z", chA, map[string]any{"values": []any{ok}})
	v.readback("2026-11-09T01:00:00Z", chA, map[string]any{"values": []any{bad}}) // after winTo
	c := changeOf(t, v.build(v.st), chA)
	wantLines(t, c, "index/accounts_by_owner#/columns value checked")
	if c.Readback.Seq != seq {
		t.Errorf("%+v", c.Readback)
	}

	v = valuedChain(t, item)
	v.readback("2026-10-12T07:11:00Z", chA, map[string]any{"values": []any{ok}})
	v.outcome("2026-10-12T09:00:00Z", chA, true)
	res := v.build(v.st)
	if c := changeOf(t, res, chA); !c.Readback.BeforeOutcome || c.Readback.BeforeByTime {
		t.Errorf("a readback of an earlier apply: %+v", c.Readback)
	}
	if cs, err := packet.CSVs(res.Packet); err != nil || !strings.Contains(string(cs["values.csv"]), "/columns,value checked,") ||
		!strings.Contains(string(cs["values.csv"]), ",db-gate,true\n") {
		t.Errorf("values.csv does not say it is of an earlier apply: %v\n%s", err, cs["values.csv"])
	}
	if text := pdfText(packet.PDF(res.Packet)); !strings.Contains(strings.Join(strings.Fields(text), " "), "the change has a later outcome") {
		t.Errorf("the PDF does not say so:\n%s", text)
	}
}

// A readback that reaches the core after a second outcome has the higher seq. The packet goes by when the gate read the
// target too, and says that it may be of an earlier apply: no more is known, as two clocks are compared.
func TestPacketMarksAReadbackThatWasReadBeforeTheLatestOutcome(t *testing.T) {
	const byTime, later = "its read time does not show that it followed the latest outcome, so it may be of an earlier apply", "the change has a later outcome"
	for _, c := range []struct {
		name, at string
		second   string // a second outcome's time, recorded before the readback; the first is at 07:10:00
		marked   bool
	}{
		{"applied again while the readback waited", "2026-10-12T07:11:00Z", "2026-10-12T07:12:00Z", true},
		{"read after the second apply", "2026-10-12T07:13:00Z", "2026-10-12T07:12:00Z", false},
		{"read in the second of the outcome", "2026-10-12T07:10:00Z", "", false},
		{"read in the second of an outcome with a fraction", "2026-10-12T07:12:00Z", "2026-10-12T07:12:00.900Z", false},
		{"a gate clock that is behind", "2026-10-12T07:09:59Z", "", true},
		{"no time", "", "", true},
		{"a time that cannot be read", "yesterday", "", true},
	} {
		t.Run(c.name, func(t *testing.T) {
			v := valuedChain(t, dbItems()[1])
			if c.second != "" {
				v.outcome(c.second, chA, true)
			}
			v.readback("2026-10-12T07:20:00Z", chA, map[string]any{"at": c.at, "values": []any{entry("index", "accounts_by_owner", "/columns", "value", true)}})
			res := v.build(v.st)
			if rb := changeOf(t, res, chA).Readback; rb.BeforeOutcome != c.marked || rb.BeforeByTime != c.marked {
				t.Errorf("%+v, want marked %t", rb, c.marked)
			}
			cs, err := packet.CSVs(res.Packet)
			if err != nil || !strings.Contains(string(cs["values.csv"]), fmt.Sprintf(",db-gate,%t\n", c.marked)) {
				t.Errorf("values.csv, want %t: %v\n%s", c.marked, err, cs["values.csv"])
			}
			text := strings.Join(strings.Fields(pdfText(packet.PDF(res.Packet))), " ")
			if strings.Contains(text, byTime) != c.marked || strings.Contains(text, later) {
				t.Errorf("the PDF, want marked %t:\n%s", c.marked, text)
			}
		})
	}
}

// noRows is a source that keeps no change rows: a dump.
type noRows struct{ packet.Source }

// The description is used only when it is the one the chain names: a row that is gone, one whose root is another's and
// one whose items were edited under its root leave the values unknown, and the packet prints only what was listed.
func TestPacketDoesNotTrustADescriptionTheChainDoesNotName(t *testing.T) {
	const note = "other values: not known, the description is not available"
	edited := func(edit func(d map[string]any)) func(*valued) packet.Source {
		return func(v *valued) packet.Source {
			raw, _ := json.Marshal(v.desc)
			var d map[string]any
			dec := json.NewDecoder(strings.NewReader(string(raw)))
			dec.UseNumber()
			if err := dec.Decode(&d); err != nil {
				t.Fatal(err)
			}
			edit(d)
			v.put(chA, d)
			return v.st
		}
	}
	other := kindstest.Description(t, "prod", nil, dbItems()[1])
	for name, src := range map[string]func(*valued) packet.Source{
		"a dump":       func(v *valued) packet.Source { return noRows{v.st} },
		"another root": edited(func(d map[string]any) { maps.Copy(d, other) }),
		"another root of a function this build cannot recompute": edited(func(d map[string]any) {
			d["subject"].(map[string]any)["rootFn"], d["subject"].(map[string]any)["root"] = "tree/9", hexOf('c')
		}),
		"an edited item under the same root": edited(func(d map[string]any) {
			d["items"].([]any)[0].(map[string]any)["valueDigests"].(map[string]any)["/extra"] = hexOf('c')
		}),
		"an edited fact under the same root": edited(func(d map[string]any) {
			d["subject"].(map[string]any)["facts"].(map[string]any)["rows"] = json.Number("1200000000000000002")
		}),
		"no description": edited(func(d map[string]any) { clear(d) }),
	} {
		t.Run(name, func(t *testing.T) {
			v := valuedChain(t, dbItems()...)
			v.readback("2026-10-12T07:11:00Z", chA, map[string]any{"values": []any{entry("table", "public.accounts", "/checksum", "value", true)}})
			res := v.build(src(v))
			c := changeOf(t, res, chA)
			wantLines(t, c, "table/public.accounts#/checksum value checked")
			cs, err := packet.CSVs(res.Packet)
			if err != nil || c.ValuesNote != note || !strings.Contains(string(cs["values.csv"]), note) ||
				!strings.Contains(strings.Join(strings.Fields(pdfText(packet.PDF(res.Packet))), " "), note) {
				t.Errorf("note %q, %v\n%s", c.ValuesNote, err, cs["values.csv"])
			}
		})
	}
	// With no readback either, the packet still does not leave the change out in silence.
	v := valuedChain(t, dbItems()...)
	if c := changeOf(t, v.build(noRows{v.st}), chA); c.ValuesNote != note || len(c.Values) != 0 || c.Readback != nil {
		t.Errorf("%+v", c)
	}
}

// downRows is a store whose change rows cannot be read.
type downRows struct{ store.Store }

var errDown = errors.New("connection refused")

func (downRows) Change(context.Context, string) (store.Change, error) { return store.Change{}, errDown }

// A row that is gone leaves the values unknown; a store that does not answer fails the packet, which must not say that a
// description is not available because a read failed.
func TestPacketFailsWhenAChangesRowCannotBeRead(t *testing.T) {
	v := valuedChain(t, dbItems()...)
	if _, err := packet.Build(bg, downRows{v.st}, packet.Params{From: mustTime(t, winFrom), To: mustTime(t, winTo), Now: mustTime(t, nowAt), Version: "test"}); !errors.Is(err, errDown) || !strings.Contains(err.Error(), chA) {
		t.Errorf("error %v", err)
	}
}

// At most MaxValueLines are printed, the differences among them, then a count.
func TestPacketCountsTheValuesItDoesNotPrint(t *testing.T) {
	var items []describe.Item
	n := packet.MaxValueLines/2 + 2 // two values each: four lines too many
	for i := range n {
		items = append(items, describe.Item{Type: "t", ID: fmt.Sprintf("i%05d", i), Op: "create", ValueDigests: map[string]string{"/v": hexOf('a'), "/w": hexOf('a')}})
	}
	v := valuedChain(t, items...)
	v.readback("2026-10-12T07:11:00Z", chA, map[string]any{"truncated": true, "values": []any{
		entry("t", fmt.Sprintf("i%05d", n-1), "/v", "value", false), entry("t", fmt.Sprintf("i%05d", n-1), "/w", "value", true)}})
	res := v.build(v.st)
	c := changeOf(t, res, chA)
	if len(c.Values) != packet.MaxValueLines || c.ValuesOmitted != 4 || c.ValuesOmittedNotChecked != 3 || c.Values[0].Line != packet.LineValueDiffers {
		t.Errorf("%d lines, %d omitted (%d not checked), first %+v", len(c.Values), c.ValuesOmitted, c.ValuesOmittedNotChecked, c.Values[0])
	}
	if text := pdfText(packet.PDF(res.Packet)); !strings.Contains(text, "4 more values are not printed; 3 of them had no value checked") {
		t.Error("the PDF does not count the rest")
	}
}

// A chain with no readback and no described change gives the packet it gave: no member, no file, and the other sections
// of one with a readback are those of the same chain without it.
func TestAReadbackChangesNoOtherSection(t *testing.T) {
	st, _ := labChain(t)
	v := &valued{labber: &labber{t: t, st: st}, root: hexOf('b')}
	before := v.build(st)
	raw, err := json.Marshal(before.Packet)
	if err != nil {
		t.Fatal(err)
	}
	cs, err := packet.CSVs(before.Packet)
	if err != nil {
		t.Fatal(err)
	}
	if _, has := cs["values.csv"]; has || strings.Contains(string(raw), `"readback"`) || strings.Contains(string(raw), `"values`) {
		t.Error("a packet of a chain with no readback speaks of one")
	}
	v.readback("2026-11-08T06:00:00Z", chA, map[string]any{"values": []any{entry("table", "x", "/y", "value", true)}})
	after := v.build(st)
	if c := changeOf(t, after, chA); c.Readback == nil {
		t.Fatal("the readback is not in the packet")
	} else {
		was := changeOf(t, before, chA)
		c.Readback, c.Values, c.ValuesNote = nil, nil, ""
		if !reflect.DeepEqual(c, was) {
			t.Errorf("the change's other members moved:\n%+v\n%+v", c, was)
		}
	}
	a, b := before.Packet, after.Packet
	// One assertion counts every record of the window, and there is one more.
	others := func(cs []packet.Control) (out []packet.Assertion) {
		for _, c := range cs {
			for _, x := range c.Assertions {
				if x.Evaluator != "records-checkpointed" {
					out = append(out, x)
				}
			}
		}
		return out
	}
	for name, p := range map[string][2]any{"human_cleared": {a.HumanCleared, b.HumanCleared}, "ai_identities": {a.AIIdentities, b.AIIdentities},
		"exceptions": {a.Exceptions, b.Exceptions}, "policy": {a.Policy, b.Policy}, "assertions": {others(a.Assertions), others(b.Assertions)},
		"acceptances": {a.Acceptances, b.Acceptances}, "scopes": {a.Coverage.Scopes, b.Coverage.Scopes}} {
		if !reflect.DeepEqual(p[0], p[1]) {
			t.Errorf("%s changed", name)
		}
	}
	if len(a.Changes) != len(b.Changes) {
		t.Errorf("%d changes, then %d: a readback is no change of its own", len(a.Changes), len(b.Changes))
	}
}
