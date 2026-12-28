package waitname

import (
	"strings"
	"testing"
)

func TestForIsPerApplicationAndStable(t *testing.T) {
	a := For("gate-api", "prod", "example-cluster")
	b := For("gate-ui", "prod", "example-cluster")
	if a == b {
		t.Fatalf("two Applications in one namespace share the wait Job name %q", a)
	}
	if again := For("gate-api", "prod", "example-cluster"); again != a {
		t.Fatalf("the same Application got %q then %q", a, again)
	}
	// The NUL separator keeps the three values apart: ("ab", "c") is not ("a", "bc").
	if For("ab", "c", "x") == For("a", "bc", "x") {
		t.Fatal("app and environment run together")
	}
	for _, n := range []string{a, b, For("", "", ""), For(strings.Repeat("a", 300), strings.Repeat("e", 300), strings.Repeat("c", 300))} {
		if len(n) > 63 || len(n) != 38 {
			t.Fatalf("%q is %d characters, want 38 (at most 63)", n, len(n))
		}
		if !Is(n) {
			t.Fatalf("Is refuses the name For gives: %q", n)
		}
	}
}

func TestIs(t *testing.T) {
	for name, want := range map[string]bool{
		"clearance-awaiting-approval":             false, // the fixed name of releases before 0.71.0
		"clearance-awaiting-approval-0123456789":  true,
		"clearance-awaiting-approval-abcdef0123":  true,
		"clearance-awaiting-approval-x":           false,
		"clearance-awaiting-approval-012345678":   false, // 9
		"clearance-awaiting-approval-0123456789a": false, // 11
		"clearance-awaiting-approval-ABCDEF0123":  false, // upper case
		"clearance-awaiting-approval-abcdeg0123":  false,
		"clearance-awaiting-approval-":            false,
		"clearance-awaiting-approvals":            false,
		"clearance-awaiting-approval-0123456789-": false,
		"other-awaiting-approval-0123456789":      false,
		"":                                        false,
	} {
		if got := Is(name); got != want {
			t.Errorf("Is(%q) = %v, want %v", name, got, want)
		}
	}
}

func TestTheTwoNamesAreRecognisedApart(t *testing.T) {
	hook, sync := For("gate-api", "prod", "example-cluster"), ForSync("gate-api", "prod", "example-cluster")
	if hook[len(Prefix):] != sync[len(SyncPrefix):] || len(sync) > 63 {
		t.Fatalf("%q and %q", hook, sync)
	}
	if !Is(hook) || IsSync(hook) || Is(sync) || !IsSync(sync) {
		t.Fatalf("%q or %q is taken for the other", hook, sync)
	}
	job := ForSyncJob("gate-api", "prod", "example-cluster", []byte("{}"))
	if !IsSync(job) || Is(job) || job == sync || job != ForSyncJob("gate-api", "prod", "example-cluster", []byte("{}")) ||
		job == ForSyncJob("gate-api", "prod", "example-cluster", []byte("{ }")) || job == ForSyncJob("gate-api", "test", "example-cluster", []byte("{}")) {
		t.Fatalf("the Job's name %q", job)
	}
	for _, n := range []string{SyncPrefix, SyncPrefix + "012345678", SyncPrefix + "0123456789a", SyncPrefix + "ABCDEF0123", SyncPrefix + "012345678x", "x" + sync, ""} {
		if IsSync(n) {
			t.Errorf("IsSync(%q)", n)
		}
	}
}
