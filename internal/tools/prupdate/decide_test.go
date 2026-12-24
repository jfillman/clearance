package main

import (
	"encoding/json"
	"os"
	"reflect"
	"testing"
	"time"
)

type fixturePR struct {
	Number      int         `json:"number"`
	Base        string      `json:"base"`
	Draft       bool        `json:"draft"`
	Fork        bool        `json:"fork"`
	MergeState  string      `json:"mergeState"`
	Head        string      `json:"head"`
	AutoMergeAt time.Time   `json:"autoMergeAt"`
	Comments    []string    `json:"comments"`
	Checks      []fixtureCk `json:"checks"`
}

type fixtureCk struct {
	Name     string `json:"name"`
	Required bool   `json:"required"`
	State    string `json:"state"`
}

func loadFixture(t *testing.T) []PR {
	t.Helper()
	raw, err := os.ReadFile("testdata/prs.json")
	if err != nil {
		t.Fatal(err)
	}
	var fx []fixturePR
	if err := json.Unmarshal(raw, &fx); err != nil {
		t.Fatal(err)
	}
	var prs []PR
	for _, f := range fx {
		pr := PR{Number: f.Number, Base: f.Base, Draft: f.Draft, Fork: f.Fork, MergeState: f.MergeState, HeadSHA: f.Head,
			AutoMergeAt: f.AutoMergeAt, Comments: f.Comments}
		for _, c := range f.Checks {
			pr.Checks = append(pr.Checks, Check(c))
		}
		prs = append(prs, pr)
	}
	return prs
}

var testNow = time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)

func decide(prs []PR, base string) Plan { return Decide(prs, base, testNow) }

func byNum(prs []PR, n int) *PR {
	for i := range prs {
		if prs[i].Number == n {
			return &prs[i]
		}
	}
	return nil
}

func TestOldestArmedFirstAndIneligibleNeverTouched(t *testing.T) {
	plan := decide(loadFixture(t), "main")
	// 11 and 12 share a time (lower number first), 10 is later; 13 draft, 14 fork, 15 auto-merge off, 16 other base.
	if want := []int{11, 12, 10}; !reflect.DeepEqual(plan.Order, want) {
		t.Fatalf("order = %v, want %v", plan.Order, want)
	}
	if plan.InFlight != 0 {
		t.Fatalf("unexpected in flight %d", plan.InFlight)
	}
}

func req(state string) []Check {
	return []Check{{Name: "go", Required: true, State: CheckSuccess}, {Name: "install", Required: true, State: state}, {Name: "lint", State: CheckFailure}}
}

func TestOneInFlightBlocks(t *testing.T) {
	prs := loadFixture(t)
	f := byNum(prs, 10)
	f.MergeState = "BLOCKED"
	f.Checks = req(CheckPending)
	plan := decide(prs, "main")
	if plan.InFlight != 10 || len(plan.Order) != 0 {
		t.Fatalf("plan = %+v, want #10 in flight and nothing to update", plan)
	}
}

func TestUpToDateWithNoChecksYetIsInFlightOnlyBriefly(t *testing.T) {
	prs := loadFixture(t)
	f := byNum(prs, 10)
	f.MergeState = "BLOCKED"
	f.HeadPushedAt = testNow.Add(-2 * time.Minute)
	if plan := decide(prs, "main"); plan.InFlight != 10 {
		t.Fatalf("plan = %+v", plan)
	}
	// Checks that never started must not hold the queue forever.
	f.HeadPushedAt = testNow.Add(-2 * startGrace)
	if plan := decide(prs, "main"); plan.InFlight != 0 || len(plan.Order) != 2 {
		t.Fatalf("stalled plan = %+v", plan)
	}
}

func TestIneligibleUpToDateDoesNotBlock(t *testing.T) {
	prs := loadFixture(t)
	for _, n := range []int{13, 14, 15, 16} {
		p := byNum(prs, n)
		p.MergeState = "BLOCKED"
		p.Checks = req(CheckPending)
	}
	if plan := decide(prs, "main"); plan.InFlight != 0 || len(plan.Order) != 3 {
		t.Fatalf("plan = %+v", plan)
	}
}

func TestFailedHeadIsSkippedAndDoesNotBlock(t *testing.T) {
	prs := loadFixture(t)
	f := byNum(prs, 10)
	f.MergeState = "BLOCKED"
	f.Checks = req(CheckFailure)
	plan := decide(prs, "main")
	if plan.InFlight != 0 || !reflect.DeepEqual(plan.Order, []int{11, 12}) {
		t.Fatalf("plan = %+v", plan)
	}
}

func TestGreenUpToDateDoesNotBlock(t *testing.T) {
	prs := loadFixture(t)
	f := byNum(prs, 10)
	f.MergeState = "CLEAN"
	f.Checks = req(CheckSuccess)
	if plan := decide(prs, "main"); plan.InFlight != 0 || len(plan.Order) != 2 {
		t.Fatalf("plan = %+v", plan)
	}
}

func TestHeadWithConflictNoticeIsLeftOut(t *testing.T) {
	prs := loadFixture(t)
	f := byNum(prs, 11)
	f.Comments = []string{"hello " + ConflictMarker(f.HeadSHA)}
	if plan := decide(prs, "main"); !reflect.DeepEqual(plan.Order, []int{12, 10}) {
		t.Fatalf("plan = %+v", plan)
	}
	// A new head gets another chance.
	f.HeadSHA = "bbbb"
	if plan := decide(prs, "main"); plan.Order[0] != 11 {
		t.Fatalf("plan = %+v", plan)
	}
}

func TestNothingBehind(t *testing.T) {
	plan := decide(nil, "main")
	if len(plan.Order) != 0 || plan.InFlight != 0 || plan.Reason == "" {
		t.Fatalf("plan = %+v", plan)
	}
}

func TestCheckStateMapping(t *testing.T) {
	cases := []struct{ status, concl, want string }{
		{"IN_PROGRESS", "", CheckPending}, {"QUEUED", "", CheckPending},
		{"COMPLETED", "SUCCESS", CheckSuccess}, {"COMPLETED", "SKIPPED", CheckSuccess}, {"COMPLETED", "NEUTRAL", CheckSuccess},
		{"COMPLETED", "FAILURE", CheckFailure}, {"COMPLETED", "CANCELLED", CheckFailure}, {"COMPLETED", "TIMED_OUT", CheckFailure},
	}
	for _, c := range cases {
		if got := runState(c.status, c.concl); got != c.want {
			t.Errorf("runState(%s,%s) = %s, want %s", c.status, c.concl, got, c.want)
		}
	}
	for s, want := range map[string]string{"SUCCESS": CheckSuccess, "PENDING": CheckPending, "EXPECTED": CheckPending, "ERROR": CheckFailure, "FAILURE": CheckFailure} {
		if got := statusState(s); got != want {
			t.Errorf("statusState(%s) = %s, want %s", s, got, want)
		}
	}
}

func TestDirtyIsAConflictNotAnUpdate(t *testing.T) {
	prs := loadFixture(t)
	byNum(prs, 11).MergeState = "DIRTY"
	byNum(prs, 13).MergeState = "DIRTY" // a draft is still never touched
	plan := decide(prs, "main")
	if !reflect.DeepEqual(plan.Conflicted, []int{11}) || !reflect.DeepEqual(plan.Order, []int{12, 10}) || plan.InFlight != 0 {
		t.Fatalf("plan = %+v", plan)
	}
}

func TestUnlabel(t *testing.T) {
	prs := loadFixture(t)
	for _, n := range []int{10, 11, 12, 13} {
		byNum(prs, n).Labels = []string{needsRebaseLabel}
	}
	p := byNum(prs, 11)
	p.Comments = []string{ConflictMarker(p.HeadSHA)} // still the conflicting head
	byNum(prs, 12).MergeState = "DIRTY"
	// 10 is behind with a new head; 11 still conflicts; 12 conflicts; 13 is a draft.
	if plan := decide(prs, "main"); !reflect.DeepEqual(plan.Unlabel, []int{10}) {
		t.Fatalf("plan = %+v", plan)
	}
}
