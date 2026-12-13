// Command changelog assembles the entries waiting in changes/ into CHANGELOG.md (internal/release).
//
//	go run ./tools/changelog                               # check changes/ and print the section the next release gets
//	go run ./tools/changelog -release 0.70.0 [-date DATE]  # write that section into CHANGELOG.md and delete the entries
//
// A pull request adds its entry as changes/<section>/<name>.md (changes/README.md); a release PR runs -release.
package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/jfillman/clearance/internal/release"
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, time.Now)) }

func run(args []string, stdout, stderr io.Writer, now func() time.Time) int {
	fs := flag.NewFlagSet("changelog", flag.ContinueOnError)
	fs.SetOutput(stderr)
	root := fs.String("root", ".", "the module root")
	version := fs.String("release", "", "assemble the entries into a section for this version (X.Y.Z)")
	date := fs.String("date", "", "the release date, YYYY-MM-DD (default: today, UTC)")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		if err == nil {
			fmt.Fprintln(stderr, "usage: changelog [-release X.Y.Z [-date YYYY-MM-DD]] [-root DIR]")
		}
		return 2
	}
	frags, problems := release.Fragments(*root)
	if len(problems) > 0 {
		for _, p := range problems {
			fmt.Fprintln(stderr, "changelog:", p)
		}
		return 1
	}
	if *version == "" {
		if len(frags) == 0 {
			fmt.Fprintln(stdout, "No entries in changes/.")
			return 0
		}
		fmt.Fprint(stdout, release.Render(frags))
		return 0
	}
	if *date == "" {
		*date = now().UTC().Format("2006-01-02")
	}
	path := filepath.Join(*root, release.ChangelogPath)
	b, err := os.ReadFile(path)
	if err != nil {
		fmt.Fprintln(stderr, "changelog:", err)
		return 1
	}
	out, err := release.Assemble(string(b), *version, *date, frags)
	if err != nil {
		fmt.Fprintln(stderr, "changelog:", err)
		return 1
	}
	if err := os.WriteFile(path, []byte(out), 0o644); err != nil {
		fmt.Fprintln(stderr, "changelog:", err)
		return 1
	}
	var left []string
	for _, f := range frags {
		if err := os.Remove(filepath.Join(*root, filepath.FromSlash(f.Path))); err != nil && !os.IsNotExist(err) {
			fmt.Fprintln(stderr, "changelog:", err)
			left = append(left, f.Path)
		}
	}
	if len(left) > 0 {
		// CHANGELOG.md already has the section, so a rerun would refuse: say exactly what is left to do by hand.
		fmt.Fprintf(stderr, "changelog: CHANGELOG.md has the [%s] section, but %d entries could not be removed; delete them by hand:\n", *version, len(left))
		for _, p := range left {
			fmt.Fprintln(stderr, "  "+p)
		}
		return 1
	}
	for _, s := range release.Sections {
		_ = os.Remove(filepath.Join(*root, release.ChangesDir, s.Dir)) // only an empty directory goes; Git does not track them
	}
	fmt.Fprintf(stdout, "CHANGELOG.md: added [%s] - %s from %d entries; removed them from changes/\n", *version, *date, len(frags))
	return 0
}
