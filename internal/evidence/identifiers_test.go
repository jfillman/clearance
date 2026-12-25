package evidence

import (
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/jfillman/clearance/internal/canon"
)

func runtimeDecision() map[string]any {
	return map[string]any{"ts": "2026-11-01T00:00:00Z", "tool": "catalog.read", "agent": "coder", "principal": "user:a", "session": "s-1",
		"task_id": "t-1", "parent": nil, "target": nil, "decision": "allow", "result": "ok", "args_sha256": strings.Repeat("0", 64),
		"policy": map[string]any{"ref": "core", "version": "1"}}
}

// Seal holds a runtime decision to the caps the decoders hold its request to, and its result to the engine's bound.
func TestSealRefusesADecisionWithAnIdentifierOverItsCap(t *testing.T) {
	for field, max := range map[string]int{"tool": MaxNameID, "agent": MaxNameID, "principal": MaxPrincipalID, "session": MaxSessionID,
		"task_id": MaxSessionID, "parent": MaxSessionID, "target": MaxNameID, "result": MaxResult} {
		ev := runtimeDecision()
		if field == "target" { // a model call's target is the model's name
			ev["tool"] = "model.call"
		}
		ev[field] = strings.Repeat("é", max/2)
		if _, _, err := Seal(Start, ev, goWriter); err != nil {
			t.Errorf("%s exactly at its cap: %.200s", field, err)
		}
		ev[field] = strings.Repeat("é", max/2) + "a"
		_, _, err := Seal(Start, ev, goWriter)
		var long *IdentifierError
		if !errors.Is(err, ErrInvalid) || !errors.As(err, &long) || long.Field != field || long.Length != max+1 || long.Max != max {
			t.Errorf("%s one byte over its cap: %.200v", field, err)
		} else if strings.Contains(err.Error(), "éé") {
			t.Errorf("%s: the error quotes the value", field)
		}
	}
}

// A record of something that has already happened is never refused for an identifier it copies from an earlier record.
func TestSealTakesALongIdentifierOnAnyOtherRecord(t *testing.T) {
	long := strings.Repeat("a", 3<<10)
	for name, edit := range map[string]map[string]any{
		"an outcome":           {"outcome_of": map[string]any{"seq": 0, "hash": strings.Repeat("0", 64)}},
		"a provenance verdict": {"tool": "provenance.verify", "policy": nil, "boundary": "deployment"},
		"a gate decision":      {"tool": "deploy.clear", "boundary": "deployment"},
		"a provider's record":  {"policy": nil},
	} {
		ev := runtimeDecision()
		maps.Copy(ev, edit)
		if ev["policy"] == nil {
			delete(ev, "policy")
		}
		for _, k := range []string{"agent", "principal", "session", "task_id", "parent"} {
			ev[k] = long
		}
		ev["result"] = strings.Repeat("r", MaxResult+1)
		rec, _, err := Seal(Start, ev, goWriter)
		if err != nil {
			t.Errorf("%s: %.200s", name, err)
		} else if rec["session"] != long {
			t.Errorf("%s: the identifier was changed", name)
		}
	}
}

// A decision made before the caps is still read, projected and verified, and a new record chains onto it.
func TestAnOldDecisionOverTheCapsStillVerifies(t *testing.T) {
	rec, _, err := Seal(Start, runtimeDecision(), goWriter)
	if err != nil {
		t.Fatal(err)
	}
	old := clone(rec)
	delete(old, "hash")
	old["principal"], old["session"] = strings.Repeat("p", 2<<20), strings.Repeat("s", 3<<10)
	body, err := canon.Canonical(old)
	if err != nil {
		t.Fatal(err)
	}
	old["hash"] = canon.SHA256Hex(body)
	next, _, err := Seal(Checkpoint{Count: 1, Head: old["hash"].(string)}, runtimeDecision(), goWriter)
	if err != nil {
		t.Fatal(err)
	}
	if ok, bad := Verify([]map[string]any{old, next}); !ok {
		t.Fatalf("the chain breaks at %d", bad)
	}
	if p := Project(old); p["principal"] != old["principal"] {
		t.Fatal("the reader's view differs")
	}
	if err := CheckStorable(old); err != nil {
		t.Fatal(err)
	}
}

// A decoder refuses invalid UTF-8, so no request puts it in a message; a cut one is a legal string all the same.
func TestCutResultIsValidUTF8(t *testing.T) {
	for name, m := range map[string]string{
		"continuation bytes": strings.Repeat("\x80", 2*MaxResult),
		"alternating":        strings.Repeat("a\xff", MaxResult),
		"short once valid":   strings.Repeat("\xff", 2*MaxResult),
		"three-byte":         strings.Repeat("\u306e", MaxResult),
	} {
		got := CutResult(m)
		if len(got) > MaxResult || !utf8.ValidString(got) || !strings.HasSuffix(got, cutMark) {
			t.Errorf("%s: %d bytes, valid %v", name, len(got), utf8.ValidString(got))
		}
	}
	if m := strings.Repeat("x", MaxResult); CutResult(m) != m {
		t.Error("a message at the cap is changed")
	}
}

// A list is bounded as a whole: whole entries while they fit, the next cut and marked, the rest dropped.
func TestCutResultsBoundsTheWholeList(t *testing.T) {
	size := func(l []string) (n int) {
		for _, s := range l {
			n += len(s)
		}
		return n
	}
	at := []string{strings.Repeat("a", MaxResult-1), "b"}
	if got := CutResults(at); !slices.Equal(got, at) {
		t.Errorf("a list at the bound is cut to %d entries of %d bytes", len(got), size(got))
	}
	var many []string
	for range 100 {
		many = append(many, strings.Repeat("é", 100))
	}
	room := MaxResult - len(cutMark)
	for name, l := range map[string][]string{
		"many":          many,
		"one":           {strings.Repeat("x", 1<<20)},
		"nothing left":  {strings.Repeat("a", room), strings.Repeat("b", 100)},
		"one byte over": {strings.Repeat("a", MaxResult), "b"},
		"a long second": {"a", strings.Repeat("é", MaxResult), "c"},
		"invalid UTF-8": {strings.Repeat("\xff", MaxResult+1), "b"},
	} {
		got := CutResults(l)
		last := len(got) - 1
		if size(got) > MaxResult || last < 0 || !strings.HasSuffix(got[last], cutMark) || !utf8.ValidString(got[last]) {
			t.Errorf("%s: %d entries of %d bytes", name, len(got), size(got))
			continue
		}
		if !slices.Equal(got[:last], l[:last]) {
			t.Errorf("%s: an entry before the last is not as it was sent", name)
		}
	}
	if got := CutResults(many); len(got) != 41 {
		t.Errorf("%d entries of 200 bytes, want 40 whole and one cut", len(got))
	}
}
