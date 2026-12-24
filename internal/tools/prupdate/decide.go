package main

import (
	"fmt"
	"sort"
	"strings"
	"time"
)

// Check states, normalised from GitHub's check runs and commit statuses by the network layer.
const (
	CheckPending = "pending"
	CheckSuccess = "success"
	CheckFailure = "failure"
)

// GitHub mergeStateStatus values the rule treats specially.
const (
	mergeStateBehind  = "BEHIND"  // not up to date with the base
	mergeStateDirty   = "DIRTY"   // conflicts with the base
	mergeStateUnknown = "UNKNOWN" // GitHub is still computing it
)

// Check is one check context on a pull request's head commit.
type Check struct {
	Name     string
	Required bool
	State    string // CheckPending, CheckSuccess or CheckFailure
}

// PR is what the decision needs to know about one open pull request.
type PR struct {
	Number      int
	Base        string
	Draft       bool
	Fork        bool      // the head lives in another repository
	MergeState  string    // GitHub mergeStateStatus
	HeadSHA     string    // head commit
	HeadRef     string    // head branch name
	AutoMergeAt time.Time // when auto-merge was enabled; zero when it is off
	Labels      []string
	Comments    []string // bodies of the latest comments, to find our own marker
	Checks      []Check  // contexts of the head commit
	// HeadPushedAt is when the head was pushed (the commit date when the push time is not known). It is filled in
	// only for up-to-date candidates.
	HeadPushedAt time.Time
}

// Plan is the outcome of Decide.
type Plan struct {
	// InFlight is the number of the up-to-date pull request still waiting on a required check; 0 when none.
	InFlight int
	// Order lists the pull requests to update, first choice first. Empty when InFlight is set or nothing is behind.
	Order []int
	// Conflicted lists the candidates that conflict with the base (DIRTY): they are labelled and commented, not updated.
	Conflicted []int
	// Unlabel lists the candidates that carry the needs-rebase label and no longer need it.
	Unlabel []int
	// NoChecks lists the up-to-date candidates whose head has no required check reported.
	NoChecks []int
	// Reason says, in one sentence, why Order is empty (or what it holds).
	Reason string
}

// ConflictMarker is the hidden comment text that records that a head was already reported as conflicting.
func ConflictMarker(sha string) string {
	return "<!-- pr-auto-update:needs-rebase head=" + sha + " -->"
}

// HasConflictMarker reports whether pr already carries the conflict notice for its current head.
func HasConflictMarker(pr PR) bool {
	m := ConflictMarker(pr.HeadSHA)
	for _, c := range pr.Comments {
		if strings.Contains(c, m) {
			return true
		}
	}
	return false
}

// candidate reports whether the workflow may touch pr at all: open (the caller lists only open pull requests), based on
// base, not a draft, from this repository and with auto-merge on.
func candidate(pr PR, base string) bool {
	return pr.Base == base && !pr.Draft && !pr.Fork && !pr.AutoMergeAt.IsZero()
}

// startGrace is how long a head with no required check reported yet still counts as in flight: its checks have not
// started (a branch update was just pushed). After that it is treated as stalled and does not hold the queue.
const startGrace = 15 * time.Minute

func hasRequired(pr PR) bool {
	for _, c := range pr.Checks {
		if c.Required {
			return true
		}
	}
	return false
}

func hasLabel(pr PR, label string) bool {
	for _, l := range pr.Labels {
		if l == label {
			return true
		}
	}
	return false
}

// requiredState folds the required checks of pr into one state. A head with no required check reported yet counts as
// pending for startGrace after it was pushed, and as success (not blocking) after that.
func requiredState(pr PR, now time.Time) string {
	if !hasRequired(pr) {
		if now.Sub(pr.HeadPushedAt) < startGrace {
			return CheckPending
		}
		return CheckSuccess
	}
	state := CheckSuccess
	for _, c := range pr.Checks {
		if !c.Required {
			continue
		}
		switch c.State {
		case CheckFailure:
			return CheckFailure
		case CheckPending:
			state = CheckPending
		}
	}
	return state
}

// Decide is the pure selection rule. It looks at candidates only (base branch `base`, not draft, not a fork, auto-merge
// on). A DIRTY candidate conflicts: it is reported in Conflicted and never updated. If an up-to-date candidate still
// waits on a required check, it is in flight and nothing is updated. Otherwise the BEHIND candidates are ordered by when
// auto-merge was enabled (ties: lower number); a head already reported as conflicting is left out until it changes. An
// up-to-date candidate whose required check failed never blocks the queue.
func Decide(prs []PR, base string, now time.Time) Plan {
	var plan Plan
	var behind []PR
	waitingRebase := 0
	for _, pr := range prs {
		if !candidate(pr, base) {
			continue
		}
		if pr.MergeState == mergeStateDirty {
			plan.Conflicted = append(plan.Conflicted, pr.Number)
			waitingRebase++
			continue
		}
		reported := pr.MergeState == mergeStateBehind && HasConflictMarker(pr)
		if hasLabel(pr, needsRebaseLabel) && pr.MergeState != mergeStateUnknown && !reported {
			plan.Unlabel = append(plan.Unlabel, pr.Number)
		}
		if pr.MergeState != mergeStateBehind {
			if !hasRequired(pr) {
				plan.NoChecks = append(plan.NoChecks, pr.Number)
			}
			if plan.InFlight == 0 && requiredState(pr, now) == CheckPending {
				plan.InFlight = pr.Number
			}
			continue
		}
		if reported {
			waitingRebase++
			continue
		}
		behind = append(behind, pr)
	}
	if plan.InFlight != 0 {
		plan.Reason = fmt.Sprintf("#%d is up to date and waiting on required checks", plan.InFlight)
		return plan
	}
	if len(behind) == 0 {
		plan.Reason = "no auto-merge pull request is behind " + base
		if waitingRebase > 0 {
			plan.Reason += fmt.Sprintf(" (%d waiting for a rebase)", waitingRebase)
		}
		return plan
	}
	sort.SliceStable(behind, func(i, j int) bool {
		a, b := behind[i], behind[j]
		if !a.AutoMergeAt.Equal(b.AutoMergeAt) {
			return a.AutoMergeAt.Before(b.AutoMergeAt)
		}
		return a.Number < b.Number
	})
	for _, pr := range behind {
		plan.Order = append(plan.Order, pr.Number)
	}
	plan.Reason = fmt.Sprintf("%d behind, oldest armed first", len(plan.Order))
	return plan
}
