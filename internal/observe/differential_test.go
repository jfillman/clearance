package observe

import (
	"encoding/json"
	"math/rand/v2"
	"reflect"
	"strconv"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/evidence"
)

// The scopes of a random chain. The last is never used by a record.
var chainScopes = []string{"account-a", "cluster-b", "quiet", "", "nobody"}

const chainSpan = 48 * time.Hour

// randomChain is n records of every observation kind and of others, seqs 0 to n-1, over chainSpan from t0. Times mostly
// rise with the seqs, but some are late, backdated, in the future or not times. Records about another name one before
// or after them, of their own scope or not, an observation or not.
func randomChain(rng *rand.Rand, n int) []Record {
	pick := func(l ...string) string { return l[rng.IntN(len(l))] }
	pct := func(p int) bool { return rng.IntN(100) < p }
	scopeOf := func() string {
		switch x := rng.IntN(100); {
		case x < 45:
			return chainScopes[0]
		case x < 90:
			return chainScopes[1]
		case x < 97:
			return chainScopes[2]
		}
		return chainScopes[3]
	}
	step := chainSpan / time.Duration(n)
	var observed []Record
	out := make([]Record, 0, n)
	for i := range n {
		at := t0.Add(time.Duration(i) * step)
		switch x := rng.IntN(100); {
		case x < 10: // backdated, or late
			at = at.Add(-time.Duration(rng.Int64N(int64(chainSpan / 2))))
		case x < 13:
			at = at.Add(time.Duration(rng.Int64N(int64(chainSpan))))
		case x < 30:
			at = at.Add(time.Duration(rng.IntN(1200)-600) * time.Second)
		}
		ts := at.Format("2006-01-02T15:04:05Z")
		switch rng.IntN(200) {
		case 0:
			ts = "not-a-time"
		case 1:
			ts = ""
		case 2:
			ts = at.Format("2006-01-02T15:04:05.5Z")
		}
		r := Record{"seq": num(i), "ts": ts}
		if sc := scopeOf(); sc != "" || pct(50) {
			r["scope"] = sc
		}
		about := func() {
			if len(observed) > 0 && pct(80) {
				o := observed[rng.IntN(len(observed))]
				r["about"] = map[string]any{"seq": o["seq"]}
				if sc, ok := o["scope"]; ok && pct(95) {
					r["scope"] = sc
				}
				return
			}
			if pct(95) {
				r["about"] = map[string]any{"seq": num(rng.IntN(n + 5))}
			}
		}
		source := map[string]any{"name": pick("trail", "config")}
		switch x := rng.IntN(100); {
		case x < 35:
			r["tool"], r["source"] = evidence.KindObservation, source
			if pct(3) {
				delete(r, "source")
			}
			ac := map[string]any{"api": pick("Create", "Delete", "Update"), "verb": "write"}
			if pct(90) {
				ac["succeeded"] = pct(80)
			}
			r["action"] = ac
			if pct(95) {
				res := map[string]any{"kind": pick("Bucket", "Widget")}
				if pct(60) {
					res["name"] = "n-" + strconv.Itoa(i)
				}
				if pct(60) {
					res["id"] = "i-" + strconv.Itoa(i)
				}
				r["resource"] = res
			}
			if pct(60) {
				r["tier"] = num(rng.IntN(4))
			}
			if pct(30) {
				r["verified"] = []any{"tier"}
			}
			if pct(50) {
				r["completeness_supported"] = pct(50)
			}
			r["integrity"] = map[string]any{"sourceVerified": pct(30)}
			observed = append(observed, r)
		case x < 65:
			r["tool"], r["coverage"] = evidence.KindAssessment, evidence.CoverageAuthorizedAndVerified
			if pct(25) {
				r["coverage"] = evidence.CoverageObservedNotAttributed
			}
			if pct(90) {
				r["tier"] = num(rng.IntN(4))
			}
			about()
		case x < 72:
			r["tool"], r["provider"] = evidence.KindResolution, map[string]any{"name": "ops"}
			res := map[string]any{"state": pick(ResolutionStates...)}
			if pct(50) {
				res["cause"] = pick(RevertCauses...)
			}
			if pct(50) {
				res["by"] = pick("alice", "bob")
			}
			r["resolution"] = res
			about()
		case x < 80:
			r["tool"] = evidence.KindVerification
			about()
		case x < 94:
			r["tool"], r["source"], r["provider"] = evidence.KindHealth, source, map[string]any{"name": "collector"}
			state := pick(Healthy, Healthy, Healthy, Degraded, Blind)
			if pct(10) {
				r["provider"], state = map[string]any{"name": evidence.CoreProviderName}, pick(Degraded, Blind)
			}
			if pct(1) {
				state = "odd"
			}
			h := map[string]any{"state": state, "checks": []any{map[string]any{"name": "up", "ok": state == Healthy}, map[string]any{"name": "other", "ok": pct(90)}}}
			if pct(85) {
				h["interval_seconds"] = num(rng.IntN(1800))
			}
			r["health"] = h
			switch rng.IntN(100) {
			case 0:
				delete(r, "health")
			case 1:
				delete(r, "source")
			}
		case x < 96:
			r["tool"], r["source"] = evidence.KindAuditGap, source
			r["gap"] = map[string]any{"state": pick(Degraded, Blind), "reason": "lost " + strconv.Itoa(i)}
		default:
			r["tool"], r["source"] = "deploy.outcome", source
		}
		out = append(out, r)
	}
	return out
}

// randomWindow is a window over a random chain, and a now that is after it, in it or, rarely, before it.
func randomWindow(rng *rand.Rand) (Window, time.Time) {
	w := Window{From: t0.Add(chainSpan * time.Duration(5+rng.IntN(15)) / 100), To: t0.Add(chainSpan * time.Duration(80+rng.IntN(20)) / 100)}
	if rng.IntN(4) == 0 { // a short one
		w.To = w.From.Add(time.Duration(1+rng.IntN(7200)) * time.Second)
	}
	switch rng.IntN(10) {
	case 0, 1:
		return w, w.From.Add(w.To.Sub(w.From) / 2)
	case 2:
		return w, w.From.Add(-time.Minute)
	}
	return w, t0.Add(chainSpan + 1500*time.Millisecond)
}

// inputOf selects a scope's records from a chain as the packet and the verifier do.
func inputOf(chain []Record, scope string, w Window) Input {
	in := Input{Scope: scope, Window: w}
	from, to := iso(w.From), iso(w.To)
	for _, r := range chain {
		if s(r, "scope") != scope {
			continue
		}
		ts := s(r, "ts")
		switch s(r, "tool") {
		case evidence.KindObservation:
			if ts >= from && ts < to {
				in.Observations = append(in.Observations, r)
			}
		case evidence.KindAssessment:
			in.Assessments = append(in.Assessments, r)
		case evidence.KindResolution:
			in.Resolutions = append(in.Resolutions, r)
		case evidence.KindVerification:
			in.Verifications = append(in.Verifications, r)
		case evidence.KindHealth:
			if ts < to {
				in.Health = append(in.Health, r)
			}
		case evidence.KindAuditGap:
			if ts >= from && ts < to {
				in.Gaps = append(in.Gaps, r)
			}
		}
	}
	return in
}

// lists are in's record lists, for a test that changes each.
func lists(in *Input) []*[]Record {
	return []*[]Record{&in.Observations, &in.Assessments, &in.Resolutions, &in.Verifications, &in.Health, &in.Gaps}
}

// ownLists is in with lists of its own (Build and the reference sort one in place).
func ownLists(in Input) Input {
	for _, l := range lists(&in) {
		*l = append([]Record(nil), *l...)
	}
	return in
}

func sameStatement(t *testing.T, what string, got, want Statement) {
	t.Helper()
	if reflect.DeepEqual(got, want) {
		return
	}
	g, _ := json.Marshal(got)
	w, _ := json.Marshal(want)
	i := 0
	for i < len(g) && i < len(w) && g[i] == w[i] {
		i++
	}
	cut := func(b []byte) string { return string(b[max(0, i-200):min(len(b), i+200)]) }
	t.Fatalf("%s: the statement differs from the reference (JSON byte %d):\n got ...%s...\nwant ...%s...", what, i, cut(g), cut(w))
}

// chainSizes are the chains a differential test reads, by seed: many small ones, and a few with more observations in
// each part than a statement lists.
func chainSizes() []int {
	var out []int
	for i := range 200 {
		out = append(out, 5+3*i/2)
	}
	return append(out, 8000, 8000, 8000)
}

// Build gives what it gave when it held every record, for lists in any order, with seqs missing or given twice, and
// with times outside the window.
func TestBuildAgainstTheReference(t *testing.T) {
	for seed, n := range chainSizes() {
		rng := rand.New(rand.NewPCG(uint64(seed), 1))
		chain := randomChain(rng, n)
		w, now := randomWindow(rng)
		for _, scope := range chainScopes {
			in := inputOf(chain, scope, w)
			in.Truncated = rng.IntN(5) == 0
			what := "seed " + strconv.Itoa(seed) + ", scope " + strconv.Quote(scope)
			sameStatement(t, what+", in seq order", Build(ownLists(in), now), refBuild(ownLists(in), now))
			for _, l := range lists(&in) {
				rng.Shuffle(len(*l), func(i, j int) { (*l)[i], (*l)[j] = (*l)[j], (*l)[i] })
			}
			sameStatement(t, what+", shuffled", Build(ownLists(in), now), refBuild(ownLists(in), now))
			far := in
			far.Window = Window{From: w.From.Add(time.Hour), To: w.From.Add(2 * time.Hour)}
			sameStatement(t, what+", records outside the window", Build(ownLists(far), now), refBuild(ownLists(far), now))
			for _, l := range lists(&in) {
				for i, r := range *l {
					if rng.IntN(4) > 0 {
						continue
					}
					c := make(Record, len(r))
					for k, v := range r {
						c[k] = v
					}
					if c["seq"] = num(rng.IntN(n)); rng.IntN(4) == 0 {
						delete(c, "seq")
					}
					(*l)[i] = c
				}
			}
			sameStatement(t, what+", seqs missing and repeated", Build(ownLists(in), now), refBuild(ownLists(in), now))
		}
	}
}
