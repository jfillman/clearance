// Command prupdate keeps pull requests that have auto-merge on up to date with main, one at a time.
//
// main requires branches to be up to date, so every merge leaves the other auto-merge pull requests BEHIND. Each run
// (see .github/workflows/pr-auto-update.yaml) picks at most one BEHIND pull request, the one whose auto-merge was enabled
// first, and merges main into its branch with GitHub's update-branch call. It does nothing while an up-to-date pull
// request is still waiting on a required check, so the pull requests go through like a queue. A pull request whose
// branch conflicts with main gets the needs-rebase label and one comment per head commit, and the run moves on; the
// label is removed once the conflict is gone. An API error on one pull request is reported, the run goes on to the
// others, and the command exits non-zero at the end.
//
// The selection rule is the pure function Decide (decide.go); github.go is the network layer. Standard library only.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

var now = time.Now

// GitHub computes mergeStateStatus lazily and answers UNKNOWN right after a push to the base branch.
const (
	unknownTries = 3
	unknownWait  = 5 * time.Second
)

var sleep = func(ctx context.Context, d time.Duration) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(d):
		return nil
	}
}

const needsRebaseLabel = "needs-rebase"

// API is what run needs from GitHub; *Client implements it.
type API interface {
	ListPRs(ctx context.Context, base string) ([]PR, error)
	LoadChecks(ctx context.Context, pr *PR) error
	LoadPushTime(ctx context.Context, pr *PR) error
	UpdateBranch(ctx context.Context, number int, expectedSHA string) error
	AddLabel(ctx context.Context, number int, label string) error
	RemoveLabel(ctx context.Context, number int, label string) error
	Comment(ctx context.Context, number int, body string) error
}

func conflictComment(sha string) string {
	return ConflictMarker(sha) + "\nThe automatic branch update could not merge `main` into this branch because of a merge " +
		"conflict. Rebase or merge `main` locally and push; the `needs-rebase` label is added until then. To keep this pull " +
		"request out of the automatic updates, turn auto-merge off."
}

// listSettled lists the pull requests, asking again while a candidate's merge state is still UNKNOWN.
func listSettled(ctx context.Context, api API, base string) ([]PR, error) {
	for try := 1; ; try++ {
		prs, err := api.ListPRs(ctx, base)
		if err != nil {
			return nil, err
		}
		unknown := false
		for _, p := range prs {
			unknown = unknown || (candidate(p, base) && p.MergeState == mergeStateUnknown)
		}
		if !unknown || try == unknownTries {
			return prs, nil
		}
		if err := sleep(ctx, unknownWait); err != nil {
			return nil, err
		}
	}
}

// run performs one pass and returns the one-line summary. A non-nil error with a summary means that some pull requests
// failed and the others were still handled.
func run(ctx context.Context, api API, base string, dryRun bool) (string, error) {
	all, err := listSettled(ctx, api, base)
	if err != nil {
		return "", err
	}
	var errs []error
	var notes []string
	fail := func(n int, err error) {
		errs = append(errs, fmt.Errorf("#%d: %w", n, err))
		notes = append(notes, fmt.Sprintf(" #%d failed: %s.", n, oneLine(err)))
	}
	// Checks are only needed for the candidates that are up to date (to see whether one is in flight). A candidate
	// whose checks cannot be read is left out of this run.
	var prs []PR
	for _, p := range all {
		if candidate(p, base) && p.MergeState != mergeStateBehind && p.MergeState != mergeStateDirty {
			err := api.LoadChecks(ctx, &p)
			if err == nil && !hasRequired(p) {
				err = api.LoadPushTime(ctx, &p)
			}
			if err != nil {
				fail(p.Number, err)
				continue
			}
		}
		prs = append(prs, p)
	}
	plan := Decide(prs, base, now())
	byNumber := map[int]PR{}
	for _, p := range prs {
		byNumber[p.Number] = p
	}
	for _, n := range plan.NoChecks {
		notes = append(notes, fmt.Sprintf(" no required checks seen on #%d.", n))
	}
	for _, n := range plan.Unlabel {
		if dryRun {
			notes = append(notes, fmt.Sprintf(" Would remove %s from #%d.", needsRebaseLabel, n))
			continue
		}
		if err := api.RemoveLabel(ctx, n, needsRebaseLabel); err != nil {
			fail(n, err)
			continue
		}
		p := byNumber[n]
		p.Labels = without(p.Labels, needsRebaseLabel)
		byNumber[n] = p
	}
	for _, n := range plan.Conflicted {
		if dryRun {
			notes = append(notes, fmt.Sprintf(" #%d conflicts, would be labelled %s.", n, needsRebaseLabel))
			continue
		}
		if err := markConflict(ctx, api, byNumber[n]); err != nil {
			fail(n, err)
			continue
		}
		notes = append(notes, fmt.Sprintf(" #%d conflicts, labelled %s.", n, needsRebaseLabel))
	}
	line := ""
	if plan.InFlight != 0 || len(plan.Order) == 0 {
		line = "No update: " + plan.Reason + "."
	}
	for _, n := range plan.Order {
		if line != "" {
			break
		}
		pr := byNumber[n]
		if dryRun {
			line = fmt.Sprintf("Dry run: would update #%d (head %.12s) with %s.", n, pr.HeadSHA, base)
			break
		}
		switch err := api.UpdateBranch(ctx, n, pr.HeadSHA); {
		case err == nil:
			line = fmt.Sprintf("Updated #%d (head %.12s) with %s.", n, pr.HeadSHA, base)
		case errors.Is(err, ErrHeadMoved):
			notes = append(notes, fmt.Sprintf(" #%d head moved, skipped.", n))
		case errors.Is(err, ErrConflict):
			if err := markConflict(ctx, api, pr); err != nil {
				fail(n, err)
				continue
			}
			notes = append(notes, fmt.Sprintf(" #%d conflicts, labelled %s.", n, needsRebaseLabel))
		default:
			fail(n, err)
		}
	}
	if line == "" {
		line = "No update: no behind pull request could be updated."
	}
	return line + strings.Join(notes, ""), errors.Join(errs...)
}

// oneLine keeps an API error from breaking the one-line summary.
func oneLine(err error) string { return strings.Join(strings.Fields(err.Error()), " ") }

func without(labels []string, label string) []string {
	var out []string
	for _, l := range labels {
		if l != label {
			out = append(out, l)
		}
	}
	return out
}

// markConflict comments once per head (HasConflictMarker keeps later runs from repeating it) and labels pr. The label is
// added even if the comment fails, and the other way round.
func markConflict(ctx context.Context, api API, pr PR) error {
	var errs []error
	if !HasConflictMarker(pr) {
		errs = append(errs, api.Comment(ctx, pr.Number, conflictComment(pr.HeadSHA)))
	}
	if !hasLabel(pr, needsRebaseLabel) {
		errs = append(errs, api.AddLabel(ctx, pr.Number, needsRebaseLabel))
	}
	return errors.Join(errs...)
}

func main() {
	dry := flag.Bool("dry-run", os.Getenv("DRY_RUN") == "true", "print the pick and change nothing")
	base := flag.String("base", "main", "base branch")
	flag.Parse()
	if err := mainErr(*dry, *base, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "prupdate:", err)
		os.Exit(1)
	}
}

func mainErr(dry bool, base string, out io.Writer) error {
	repo := os.Getenv("GITHUB_REPOSITORY")
	if repo == "" {
		repo = "jfillman/clearance"
	}
	owner, name, ok := strings.Cut(repo, "/")
	if !ok || owner == "" || name == "" {
		return fmt.Errorf("GITHUB_REPOSITORY %q is not owner/name", repo)
	}
	token := os.Getenv("GH_TOKEN")
	if token == "" {
		return fmt.Errorf("GH_TOKEN is not set")
	}
	api := getenv("GITHUB_API_URL", "https://api.github.com")
	gql := os.Getenv("GITHUB_GRAPHQL_URL")
	if gql == "" {
		gql = strings.TrimRight(api, "/") + "/graphql"
	}
	c := &Client{HTTP: &http.Client{Timeout: 30 * time.Second}, APIURL: api, GraphQLURL: gql, Token: token, Owner: owner, Repo: name}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	line, runErr := run(ctx, c, base, dry)
	if line == "" {
		return runErr
	}
	fmt.Fprintln(out, line)
	if p := os.Getenv("GITHUB_STEP_SUMMARY"); p != "" {
		if f, err := os.OpenFile(p, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o644); err == nil {
			fmt.Fprintln(f, line)
			f.Close()
		}
	}
	return runErr
}

func getenv(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
