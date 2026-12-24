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

// mergeStateBehind is GitHub's mergeStateStatus for a branch that is not up to date with its base.
const mergeStateBehind = "BEHIND"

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
	AutoMergeAt time.Time // when auto-merge was enabled; zero when it is off
	Labels      []string
	Comments    []string  // bodies of the latest comments, to find our own marker
	Checks      []Check   // contexts of the head commit
	UpdatedAt   time.Time // last activity on the pull request (a branch update counts)
}

// Plan is the outcome of Decide.
type Plan struct {
	// InFlight is the number of the up-to-date pull request still waiting on a required check; 0 when none.
	InFlight int
	// Order lists the pull requests to update, first choice first. Empty when InFlight is set or nothing is behind.
	Order []int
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

// requiredState folds the required checks of pr into one state. A head with no required check reported yet counts as
// pending for startGrace after the pull request's last activity, and as success (not blocking) after that.
func requiredState(pr PR, now time.Time) string {
	pending, seen := false, false
	for _, c := range pr.Checks {
		if !c.Required {
			continue
		}
		seen = true
		switch c.State {
		case CheckFailure:
			return CheckFailure
		case CheckPending:
			pending = true
		}
	}
	if pending {
		return CheckPending
	}
	if !seen && now.Sub(pr.UpdatedAt) < startGrace {
		return CheckPending
	}
	return CheckSuccess
}

// Decide is the pure selection rule. It looks at candidates only (base branch `base`, not draft, not a fork, auto-merge
// on). If an up-to-date candidate still waits on a required check, it is in flight and nothing else is updated. Otherwise
// the BEHIND candidates are ordered by when auto-merge was enabled (ties: lower number); a head already reported as
// conflicting is left out until it changes. An up-to-date candidate whose required check failed never blocks the queue.
func Decide(prs []PR, base string, now time.Time) Plan {
	var behind []PR
	skippedConflict := 0
	for _, pr := range prs {
		if !candidate(pr, base) {
			continue
		}
		if pr.MergeState != mergeStateBehind {
			if requiredState(pr, now) == CheckPending && pr.MergeState != "DIRTY" {
				return Plan{InFlight: pr.Number, Reason: fmt.Sprintf("#%d is up to date and waiting on required checks", pr.Number)}
			}
			continue
		}
		if HasConflictMarker(pr) {
			skippedConflict++
			continue
		}
		behind = append(behind, pr)
	}
	if len(behind) == 0 {
		reason := "no auto-merge pull request is behind " + base
		if skippedConflict > 0 {
			reason += fmt.Sprintf(" (%d waiting for a rebase)", skippedConflict)
		}
		return Plan{Reason: reason}
	}
	sort.SliceStable(behind, func(i, j int) bool {
		a, b := behind[i], behind[j]
		if !a.AutoMergeAt.Equal(b.AutoMergeAt) {
			return a.AutoMergeAt.Before(b.AutoMergeAt)
		}
		return a.Number < b.Number
	})
	order := make([]int, len(behind))
	for i, pr := range behind {
		order[i] = pr.Number
	}
	return Plan{Order: order, Reason: fmt.Sprintf("%d behind, oldest armed first", len(order))}
}
