// Command prupdate keeps pull requests that have auto-merge on up to date with main, one at a time.
//
// main requires branches to be up to date, so every merge leaves the other auto-merge pull requests BEHIND. Each run
// (see .github/workflows/pr-auto-update.yml) picks at most one BEHIND pull request, the one whose auto-merge was enabled
// first, and merges main into its branch with GitHub's update-branch call. It does nothing while an up-to-date pull
// request is still waiting on a required check, so the pull requests go through like a queue. A pull request whose
// branch conflicts with main gets the needs-rebase label and one comment per head commit, and the run moves on.
//
// The selection rule is the pure function Decide (decide.go); github.go is the network layer. Standard library only.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

var now = time.Now

const needsRebaseLabel = "needs-rebase"

// API is what run needs from GitHub; *Client implements it.
type API interface {
	ListPRs(ctx context.Context, base string) ([]PR, error)
	LoadChecks(ctx context.Context, pr *PR) error
	UpdateBranch(ctx context.Context, number int, expectedSHA string) error
	AddLabel(ctx context.Context, number int, label string) error
	Comment(ctx context.Context, number int, body string) error
}

func conflictComment(sha string) string {
	return ConflictMarker(sha) + "\nThe automatic branch update could not merge `main` into this branch because of a merge " +
		"conflict. Rebase or merge `main` locally and push; the `needs-rebase` label is added until then. To keep this pull " +
		"request out of the automatic updates, turn auto-merge off."
}

// run performs one pass and returns the one-line summary.
func run(ctx context.Context, api API, base string, dryRun bool) (string, error) {
	prs, err := api.ListPRs(ctx, base)
	if err != nil {
		return "", err
	}
	// Checks are only needed for the candidates that are up to date (to see whether one is in flight).
	for i := range prs {
		if candidate(prs[i], base) && prs[i].MergeState != mergeStateBehind {
			if err := api.LoadChecks(ctx, &prs[i]); err != nil {
				return "", fmt.Errorf("checks of #%d: %w", prs[i].Number, err)
			}
		}
	}
	plan := Decide(prs, base, now())
	if plan.InFlight != 0 || len(plan.Order) == 0 {
		return "No update: " + plan.Reason + ".", nil
	}
	byNumber := map[int]PR{}
	for _, p := range prs {
		byNumber[p.Number] = p
	}
	var notes []string
	for _, n := range plan.Order {
		pr := byNumber[n]
		if dryRun {
			return fmt.Sprintf("Dry run: would update #%d (head %.12s) with %s.", n, pr.HeadSHA, base), nil
		}
		err := api.UpdateBranch(ctx, n, pr.HeadSHA)
		switch err {
		case nil:
			return fmt.Sprintf("Updated #%d (head %.12s) with %s.%s", n, pr.HeadSHA, base, join(notes)), nil
		case ErrHeadMoved:
			notes = append(notes, fmt.Sprintf(" #%d head moved, skipped.", n))
		case ErrConflict:
			if err := markConflict(ctx, api, pr); err != nil {
				return "", err
			}
			notes = append(notes, fmt.Sprintf(" #%d conflicts, labelled %s.", n, needsRebaseLabel))
		default:
			return "", err
		}
	}
	return "No update: every behind pull request conflicts or moved." + join(notes), nil
}

func join(notes []string) string { return strings.Join(notes, "") }

// markConflict labels pr and comments once for its head; HasConflictMarker keeps later runs from repeating it.
func markConflict(ctx context.Context, api API, pr PR) error {
	if !HasConflictMarker(pr) {
		if err := api.Comment(ctx, pr.Number, conflictComment(pr.HeadSHA)); err != nil {
			return err
		}
	}
	for _, l := range pr.Labels {
		if l == needsRebaseLabel {
			return nil
		}
	}
	return api.AddLabel(ctx, pr.Number, needsRebaseLabel)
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
	line, err := run(ctx, c, base, dry)
	if err != nil {
		return err
	}
	fmt.Fprintln(out, line)
	if p := os.Getenv("GITHUB_STEP_SUMMARY"); p != "" {
		if f, err := os.OpenFile(p, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o644); err == nil {
			fmt.Fprintln(f, line)
			f.Close()
		}
	}
	return nil
}

func getenv(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
