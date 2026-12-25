package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/jfillman/clearance/internal/cli"
	dirfile "github.com/jfillman/clearance/internal/directory/file"
	"github.com/jfillman/clearance/internal/vocab"
)

// `clearance doctor directory` (OS-13, docs/directory.md): validates the group directory file and names what would
// leave a change nobody can clear. The general `clearance doctor` (N-3) is not built yet; this is its directory check.
func init() {
	cli.Register(cli.Command{Name: "doctor directory", Summary: "check the group directory file (OS-13): [--file F] [--apps a,b]; exit 1 when the file is invalid", Run: doctorDirectory})
}

func doctorDirectory(_ context.Context, args []string, stdout, stderr io.Writer) int {
	return directoryChecks(args, stdout, stderr, true)
}

// directoryChecks are the directory's checks. people says whether to name people: on the operator's terminal it does, in
// a support bundle, which leaves the machine, it gives their number.
func directoryChecks(args []string, stdout, stderr io.Writer, people bool) int {
	fs := flag.NewFlagSet("doctor directory", flag.ContinueOnError)
	fs.SetOutput(stderr)
	path := fs.String("file", os.Getenv("CLEARANCE_DIRECTORY_FILE"), "the directory file (default $CLEARANCE_DIRECTORY_FILE)")
	apps := fs.String("apps", "", "comma-separated apps the install gates; each the file does not list is reported as having no owner")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *path == "" {
		for _, v := range []string{"CLEARANCE_DIRECTORY_URL", "BACKSTAGE_URL"} {
			if os.Getenv(v) != "" {
				fmt.Fprintf(stdout, "directory: Backstage (%s); no file to check\n", v)
				return 0
			}
		}
		fmt.Fprintln(stderr, "doctor directory: no file: set CLEARANCE_DIRECTORY_FILE or pass --file")
		return 2
	}
	s, err := dirfile.Check(*path)
	if err != nil {
		fmt.Fprintln(stdout, "directory: file", *path, "is INVALID")
		fmt.Fprintln(stdout, "  error:", err)
		return 1
	}
	fmt.Fprintf(stdout, "directory: file %s (sha256 %s): %d groups, %d apps\n", *path, s.Hash, len(s.Groups), len(s.Apps))
	var gated []string
	for _, a := range strings.Split(*apps, ",") {
		if a = strings.TrimSpace(a); a != "" {
			gated = append(gated, a)
		}
	}
	for _, w := range s.Warnings(gated) {
		fmt.Fprintf(stdout, "  warning [%s]: %s\n", w.Kind, w.Message)
	}
	v, err := vocab.FromEnv(os.Getenv)
	if err != nil {
		fmt.Fprintln(stderr, "doctor directory: the approver aliases are not checked:", err)
		return 0
	}
	const cannot = "the rule against clearing your own change cannot compare them with a proposer named by a login (docs/gate/people.md)"
	switch only := s.EmailOnly(v); {
	case len(only) == 0:
	case !people:
		fmt.Fprintf(stdout, "  warning [email-only]: %d of %d people have an email address and no login: %s\n", len(only), s.People(), cannot)
	default:
		for _, m := range only {
			fmt.Fprintf(stdout, "  warning [email-only]: user:%s has no login, itself or in CLEARANCE_APPROVER_ALIASES: %s\n", m, cannot)
		}
	}
	return 0
}
