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
)

// `clearance doctor directory` (OS-13, docs/directory.md): validates the group directory file and names what would
// leave a change nobody can clear. The general `clearance doctor` (N-3) is not built yet; this is its directory check.
func init() {
	cli.Register(cli.Command{Name: "doctor directory", Summary: "check the group directory file (OS-13): [--file F] [--apps a,b]; exit 1 when the file is invalid", Run: doctorDirectory})
}

func doctorDirectory(_ context.Context, args []string, stdout, stderr io.Writer) int {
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
	return 0
}
