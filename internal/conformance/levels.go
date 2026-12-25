package conformance

import "fmt"

// Conformance levels of the gate role (SDK-4, D-10). A level is what the conformance report and the conforming list
// say a gate reached; no evidence record carries one (a level a provider wrote into its own records would prove
// nothing).
//
//   - L1: the deployment role's assertions, refusal (deny, expiry, supersession, a replayed clearance, a changed
//     artifact, a wait that ends with no decision), describe determinism, the root vectors, outcome mismatch, redaction
//     and the kind's fixture tests;
//   - L2: L1, plus the outage rule at every tier (known tier: the gate's declared action; unknown: hold) and the
//     deploy.degraded report after recovery (the outbox);
//   - L3: L2, plus readback (SDK-11). No assertion of L3 is built yet, so no gate reaches it.
type Level string

// The levels, lowest first.
const (
	L1 Level = "L1"
	L2 Level = "L2"
	L3 Level = "L3"
)

// Levels are the levels in order.
var Levels = []Level{L1, L2, L3}

// ParseLevel reads L1, L2 or L3.
func ParseLevel(s string) (Level, error) {
	for _, l := range Levels {
		if string(l) == s {
			return l, nil
		}
	}
	return "", fmt.Errorf("a level is L1, L2 or L3, not %q", s)
}

func (l Level) rank() int {
	for i, x := range Levels {
		if x == l {
			return i + 1
		}
	}
	return 0
}

// AtLeast reports whether l is want or higher ("" is no level).
func (l Level) AtLeast(want Level) bool { return l.rank() >= want.rank() }

// GateLevels is the level of each gate assertion: what testdata/conformance/assertions.json pins as gateLevels.
var GateLevels = map[string]Level{
	"control.info":                     L1,
	"deployment.register-subject":      L1,
	"deployment.hold":                  L1,
	"deployment.clear":                 L1,
	"deployment.release-once":          L1,
	"deployment.outcome-digest":        L1,
	"deployment.policy-clear":          L1,
	"deployment.deny-never-applied":    L1,
	"deployment.expiry-never-applied":  L1,
	"gate.describe-deterministic":      L1,
	"gate.root-vectors":                L1,
	"gate.supersede-never-applied":     L1,
	"gate.replayed-clearance-refused":  L1,
	"gate.changed-digest-refused":      L1,
	"gate.wait-timeout-not-a-decision": L1,
	"gate.outcome-mismatch":            L1,
	"gate.kind-fixtures":               L1,
	"gate.outage-unknown-tier":         L2,
	"gate.outage-known-tier":           L2,
	"gate.degraded-report":             L2,
	"gate.redaction":                   L1,
	"chain.verify":                     L1,
}

// reached is the highest level whose assertions, and every lower level's, all ran and passed. L3 has no assertion
// yet (readback is SDK-11), so it is never reached.
func reached(as []Assertion) Level {
	byID := map[string]bool{}
	for _, a := range as {
		byID[a.ID] = a.Pass
	}
	var got Level
	for _, l := range Levels {
		n := 0
		for id, lv := range GateLevels {
			if lv != l {
				continue
			}
			n++
			if pass, ran := byID[id]; !ran || !pass {
				return got
			}
		}
		if n == 0 {
			return got
		}
		got = l
	}
	return got
}
