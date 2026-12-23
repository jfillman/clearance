// Command selfgate is the helper of the self-gate workflow (.github/workflows/self-gate.yaml, docs/self-gate.md):
// Clearance gating its own pull requests in Warn. It runs from the base branch's checkout and reads the pull
// request only as JSON files the workflow fetched through the GitHub API; it never opens, builds or runs anything the
// pull request contains.
//
//	selfgate request -facts DIR -policy FILE -repo OWNER/NAME -out DIR     writes request.json and author.json
//	selfgate report  -out DIR -head SHA [-details-url URL]
//	                 (-undecided WHY | -response FILE -packet DIR -verify-exit N -artifact NAME)
//	                                                                        writes check.json and summary.md
//
// The conclusion it writes is always neutral.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "selfgate: request or report")
		return 2
	}
	var err error
	switch args[0] {
	case "request":
		err = requestCmd(args[1:], stdout)
	case "report":
		err = reportCmd(args[1:])
	default:
		fmt.Fprintf(stderr, "selfgate: unknown command %q\n", args[0])
		return 2
	}
	if err != nil {
		fmt.Fprintln(stderr, "selfgate:", err)
		return 1
	}
	return 0
}

func requestCmd(args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("request", flag.ContinueOnError)
	factsDir := fs.String("facts", "", "the directory collect.sh filled")
	policyFile := fs.String("policy", "", "the policy file (.github/clearance/policy.yaml of the base branch)")
	repo := fs.String("repo", "", "owner/name")
	out := fs.String("out", "", "the directory request.json and author.json go to")
	selfCheck := fs.String("ignore-checks", "self-gate", "comma-separated names of this gate's own checks, left out of the CI verdict and the reviewers")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *factsDir == "" || *policyFile == "" || *repo == "" || *out == "" {
		return fmt.Errorf("request needs -facts, -policy, -repo and -out")
	}
	f, err := loadFacts(*factsDir)
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(*policyFile)
	if err != nil {
		return err
	}
	body, a, err := buildRequest(f, raw, *repo, *selfCheck)
	if err != nil {
		return err
	}
	for name, v := range map[string]any{"request.json": body, "author.json": a} {
		b, err := marshalIndent(v)
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(*out, name), b, 0o644); err != nil {
			return err
		}
	}
	fmt.Fprintf(stdout, "request: %s %s, %d paths, proposer %v, agent %v\n", a.Kind, a.Login, a.Paths, body["proposerKind"], body["agent"])
	return nil
}

func reportCmd(args []string) error {
	fs := flag.NewFlagSet("report", flag.ContinueOnError)
	out := fs.String("out", "", "the directory check.json and summary.md go to (and request.json, author.json are read from)")
	head := fs.String("head", "", "the pull request's head commit")
	details := fs.String("details-url", "", "the workflow run's URL")
	undecided := fs.String("undecided", "", "the gate could not decide: why")
	respFile := fs.String("response", "", "the core's answer to the registration")
	packet := fs.String("packet", "", "the evidence packet directory")
	verifyExit := fs.Int("verify-exit", -1, "`clearance verify`'s exit code (-1: it did not run)")
	artifact := fs.String("artifact", "", "the evidence artifact's name")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *out == "" || *head == "" {
		return fmt.Errorf("report needs -out and -head")
	}
	if *undecided != "" {
		return reportUndecided(*out, *head, *details, *undecided)
	}
	var resp response
	var a author
	for path, dst := range map[string]any{*respFile: &resp, filepath.Join(*out, "author.json"): &a} {
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if err := json.Unmarshal(raw, dst); err != nil {
			return fmt.Errorf("%s: %w", filepath.Base(path), err)
		}
	}
	return reportDecided(*out, *head, *details, &resp, &a, *packet, *verifyExit, *artifact)
}
