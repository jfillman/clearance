package release

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// ChangesDir holds the changelog entries of changes that are merged but not yet released, one file per entry, as
// changes/<section>/<name>.md. A release PR assembles them into CHANGELOG.md (tools/changelog) and deletes them.
// Pull requests that each add their own file do not touch the same lines, so they merge in any order; entries
// written under `## [Unreleased]` did, and a branch cut before a release put its entry into the released section.
const ChangesDir = "changes"

// Section is one heading of a release's section and the directory its entries live in.
type Section struct {
	Dir     string
	Heading string
}

// Sections are listed in this order in a release's section. Breaking comes first, so an operator reads it first.
var Sections = []Section{
	{"breaking", "Breaking"},
	{"added", "Added"},
	{"changed", "Changed"},
	{"deprecated", "Deprecated"},
	{"removed", "Removed"},
	{"fixed", "Fixed"},
	{"security", "Security"},
}

// Fragment is one changelog entry waiting for a release.
type Fragment struct {
	Path    string // relative to the module root, slash-separated
	Section Section
	Body    string // the entry: Markdown list item(s), trimmed
}

func sectionByDir(dir string) (Section, bool) {
	for _, s := range Sections {
		if s.Dir == dir {
			return s, true
		}
	}
	return Section{}, false
}

var headingLine = regexp.MustCompile(`(?m)^#{1,6} `)

// checkBody is the reason an entry's text is not a valid fragment, or "".
func checkBody(body string) string {
	switch {
	case body == "":
		return "is empty"
	case !strings.HasPrefix(body, "- "):
		return `must start with "- " (a Markdown list item)`
	case headingLine.MatchString(body):
		return "must not contain a heading: the section comes from the directory"
	}
	return ""
}

// Fragments reads root/changes. It returns the valid fragments, sorted by section order and then by path, and a
// problem for everything that does not belong there: a directory that is not a section, a file that is not .md, a
// nested directory, or an entry that is empty, has a heading or is not a list item. A missing directory is no
// fragments.
func Fragments(root string) ([]Fragment, []string) {
	dir := filepath.Join(root, ChangesDir)
	top, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, []string{err.Error()}
	}
	var frags []Fragment
	var problems []string
	for _, e := range top {
		rel := ChangesDir + "/" + e.Name()
		if !e.IsDir() {
			if e.Name() != "README.md" {
				problems = append(problems, fmt.Sprintf("%s: only README.md and section directories belong in %s/", rel, ChangesDir))
			}
			continue
		}
		sec, ok := sectionByDir(e.Name())
		if !ok {
			problems = append(problems, fmt.Sprintf("%s: not a section; use one of %s", rel, sectionDirs()))
			continue
		}
		files, err := os.ReadDir(filepath.Join(dir, e.Name()))
		if err != nil {
			problems = append(problems, err.Error())
			continue
		}
		for _, f := range files {
			frel := rel + "/" + f.Name()
			if f.Name() == ".gitkeep" {
				continue
			}
			if f.IsDir() || !strings.HasSuffix(f.Name(), ".md") {
				problems = append(problems, fmt.Sprintf("%s: an entry is one .md file directly in its section directory", frel))
				continue
			}
			b, err := os.ReadFile(filepath.Join(dir, e.Name(), f.Name()))
			if err != nil {
				problems = append(problems, err.Error())
				continue
			}
			body := strings.TrimSpace(strings.ReplaceAll(string(b), "\r\n", "\n"))
			if why := checkBody(body); why != "" {
				problems = append(problems, fmt.Sprintf("%s: %s", frel, why))
				continue
			}
			frags = append(frags, Fragment{Path: frel, Section: sec, Body: body})
		}
	}
	order := map[string]int{}
	for i, s := range Sections {
		order[s.Dir] = i
	}
	sort.SliceStable(frags, func(i, j int) bool {
		if a, b := order[frags[i].Section.Dir], order[frags[j].Section.Dir]; a != b {
			return a < b
		}
		return frags[i].Path < frags[j].Path
	})
	return frags, problems
}

func sectionDirs() string {
	var d []string
	for _, s := range Sections {
		d = append(d, s.Dir)
	}
	return strings.Join(d, ", ")
}

const unreleasedHeading = "## [Unreleased]"

// UnreleasedBody is what the changelog holds under `## [Unreleased]`, trimmed. ok is false when there is no such
// heading. Entries belong in changes/, so on main this is empty.
func UnreleasedBody(changelog string) (body string, ok bool) {
	lines := strings.Split(changelog, "\n")
	for i, line := range lines {
		if strings.TrimRight(line, " ") != unreleasedHeading {
			continue
		}
		var out []string
		for _, l := range lines[i+1:] {
			if strings.HasPrefix(l, "## ") || strings.HasPrefix(l, "[") && strings.Contains(l, "]: ") {
				break
			}
			out = append(out, l)
		}
		return strings.TrimSpace(strings.Join(out, "\n")), true
	}
	return "", false
}

// Render is the body of a release section built from frags: each section's heading, then its entries, separated by
// blank lines.
func Render(frags []Fragment) string {
	var b strings.Builder
	for _, s := range Sections {
		var entries []string
		for _, f := range frags {
			if f.Section.Dir == s.Dir {
				entries = append(entries, f.Body)
			}
		}
		if len(entries) == 0 {
			continue
		}
		if b.Len() > 0 {
			b.WriteString("\n")
		}
		b.WriteString("### " + s.Heading + "\n\n")
		b.WriteString(strings.Join(entries, "\n\n"))
		b.WriteString("\n")
	}
	return b.String()
}

// Assemble returns changelog with a `## [version] - date` section built from frags, placed under an empty
// `## [Unreleased]`. It refuses when there are no fragments, when [Unreleased] holds entries, when the version already
// has a section, or when the version or date is malformed.
func Assemble(changelog, version, date string, frags []Fragment) (string, error) {
	if !versionRx.MatchString(version) {
		return "", fmt.Errorf("version %q is not X.Y.Z", version)
	}
	if !regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`).MatchString(date) {
		return "", fmt.Errorf("date %q is not YYYY-MM-DD", date)
	}
	if len(frags) == 0 {
		return "", fmt.Errorf("%s/ holds no entries: nothing to release", ChangesDir)
	}
	body, ok := UnreleasedBody(changelog)
	if !ok {
		return "", fmt.Errorf("%s has no %s heading", ChangelogPath, unreleasedHeading)
	}
	if body != "" {
		return "", fmt.Errorf("%s has entries under %s: move them into %s/<section>/ first", ChangelogPath, unreleasedHeading, ChangesDir)
	}
	if regexp.MustCompile(`(?m)^## \[` + regexp.QuoteMeta(version) + `\]`).MatchString(changelog) {
		return "", fmt.Errorf("%s already has a section for %s", ChangelogPath, version)
	}
	lines := strings.Split(changelog, "\n")
	for i, line := range lines {
		if strings.TrimRight(line, " ") != unreleasedHeading {
			continue
		}
		j := i + 1
		for j < len(lines) && strings.TrimSpace(lines[j]) == "" {
			j++
		}
		section := fmt.Sprintf("## [%s] - %s\n\n%s", version, date, Render(frags))
		head := strings.Join(lines[:i+1], "\n")
		tail := strings.Join(lines[j:], "\n")
		if tail == "" {
			return head + "\n\n" + section, nil
		}
		return head + "\n\n" + section + "\n" + tail, nil
	}
	return "", fmt.Errorf("%s has no %s heading", ChangelogPath, unreleasedHeading)
}
