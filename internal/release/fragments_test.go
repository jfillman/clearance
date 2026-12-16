package release

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

// Every entry waiting in changes/ on this branch is one a release can assemble.
func TestTheRepositorysPendingEntriesAreValid(t *testing.T) {
	_, problems := Fragments(root)
	for _, p := range problems {
		t.Error(p)
	}
}

// Entries go in changes/<section>/, not under [Unreleased]: an entry written there by a branch cut before a release
// lands in the released section when the branch merges.
func TestUnreleasedIsEmptyOnThisBranch(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(root, ChangelogPath))
	if err != nil {
		t.Fatal(err)
	}
	body, ok := UnreleasedBody(string(b))
	if !ok {
		t.Fatal("CHANGELOG.md has no ## [Unreleased] heading")
	}
	if body != "" {
		t.Errorf("CHANGELOG.md has entries under ## [Unreleased]; put each in its own file under changes/<section>/ "+
			"(see changes/README.md) instead:\n%s", body)
	}
}

func TestFragmentsAreReadInSectionOrderAndChecked(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "changes/README.md"), "# How\n")
	writeFile(t, filepath.Join(dir, "changes/fixed/b.md"), "- Fixed b.\n")
	writeFile(t, filepath.Join(dir, "changes/added/z.md"), "- Added z.\n  More of z.\n")
	writeFile(t, filepath.Join(dir, "changes/added/a.md"), "\r\n- Added a.\r\n")
	writeFile(t, filepath.Join(dir, "changes/breaking/x.md"), "- **Broke x.**\n")
	writeFile(t, filepath.Join(dir, "changes/added/.gitkeep"), "")
	frags, problems := Fragments(dir)
	if len(problems) != 0 {
		t.Fatalf("problems: %v", problems)
	}
	var got []string
	for _, f := range frags {
		got = append(got, f.Path)
	}
	want := "changes/breaking/x.md changes/added/a.md changes/added/z.md changes/fixed/b.md"
	if strings.Join(got, " ") != want {
		t.Errorf("order = %v, want %s", got, want)
	}
	if frags[1].Body != "- Added a." {
		t.Errorf("body not trimmed and normalised: %q", frags[1].Body)
	}
}

func TestFragmentsRefuseWhatDoesNotBelong(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "changes/notes.txt"), "x")
	writeFile(t, filepath.Join(dir, "changes/misc/a.md"), "- x\n")
	writeFile(t, filepath.Join(dir, "changes/added/empty.md"), "\n\n")
	writeFile(t, filepath.Join(dir, "changes/added/prose.md"), "Added a thing.\n")
	writeFile(t, filepath.Join(dir, "changes/added/heading.md"), "- x\n\n### Added\n")
	writeFile(t, filepath.Join(dir, "changes/added/a.txt"), "- x\n")
	writeFile(t, filepath.Join(dir, "changes/added/sub/a.md"), "- x\n")
	frags, problems := Fragments(dir)
	if len(frags) != 0 {
		t.Errorf("accepted %v", frags)
	}
	for _, want := range []string{"changes/notes.txt", "changes/misc", "empty.md: is empty", "prose.md: must start",
		"heading.md: must not contain a heading", "changes/added/a.txt", "changes/added/sub"} {
		found := false
		for _, p := range problems {
			if strings.Contains(p, want) {
				found = true
			}
		}
		if !found {
			t.Errorf("no problem mentions %q in %v", want, problems)
		}
	}
}

func TestNoChangesDirectoryIsNoFragments(t *testing.T) {
	frags, problems := Fragments(t.TempDir())
	if len(frags) != 0 || len(problems) != 0 {
		t.Errorf("got %v, %v", frags, problems)
	}
}

const sampleChangelog = `# Changelog

Intro.

## [Unreleased]

## [1.0.0] - 2026-01-01

### Added

- Old.

[1.0.0]: https://example.com
`

func TestAssemblePutsTheNewSectionUnderUnreleased(t *testing.T) {
	frags := []Fragment{
		{Path: "changes/breaking/a.md", Section: Sections[0], Body: "- **Broke.**"},
		{Path: "changes/added/a.md", Section: Sections[1], Body: "- One.\n  Two."},
		{Path: "changes/added/b.md", Section: Sections[1], Body: "- Three."},
	}
	got, err := Assemble(sampleChangelog, "1.1.0", "2026-02-02", frags)
	if err != nil {
		t.Fatal(err)
	}
	want := `# Changelog

Intro.

## [Unreleased]

## [1.1.0] - 2026-02-02

### Breaking

- **Broke.**

### Added

- One.
  Two.

- Three.

## [1.0.0] - 2026-01-01

### Added

- Old.

[1.0.0]: https://example.com
`
	if got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
	notes, ok := Notes(got, "1.1.0")
	if !ok || !strings.HasPrefix(notes, "### Breaking") || !strings.HasSuffix(notes, "- Three.") {
		t.Errorf("notes of the new section = %q", notes)
	}
	if body, _ := UnreleasedBody(got); body != "" {
		t.Errorf("[Unreleased] not left empty: %q", body)
	}
}

func TestAssembleRefuses(t *testing.T) {
	one := []Fragment{{Path: "changes/added/a.md", Section: Sections[1], Body: "- One."}}
	withEntry := strings.Replace(sampleChangelog, "## [Unreleased]\n", "## [Unreleased]\n\n- Stray.\n", 1)
	cases := []struct {
		name, changelog, version, date string
		frags                          []Fragment
		want                           string
	}{
		{"no fragments", sampleChangelog, "1.1.0", "2026-02-02", nil, "nothing to release"},
		{"entries under Unreleased", withEntry, "1.1.0", "2026-02-02", one, "entries under"},
		{"existing version", sampleChangelog, "1.0.0", "2026-02-02", one, "already has a section"},
		{"existing empty undated heading", strings.Replace(sampleChangelog, "## [1.0.0] - 2026-01-01", "## [1.1.0]\n\n## [1.0.0] - 2026-01-01", 1), "1.1.0", "2026-02-02", one, "already has a section"},
		{"bad version", sampleChangelog, "v1.1.0", "2026-02-02", one, "not X.Y.Z"},
		{"bad date", sampleChangelog, "1.1.0", "2 Feb 2026", one, "not YYYY-MM-DD"},
		{"added entry in a patch", sampleChangelog, "1.0.1", "2026-02-02", one, "release the next minor instead"},
		{"no Unreleased", "# Changelog\n", "1.1.0", "2026-02-02", one, "no ## [Unreleased]"},
	}
	for _, c := range cases {
		_, err := Assemble(c.changelog, c.version, c.date, c.frags)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want %q", c.name, err, c.want)
		}
	}
}

func TestAPatchReleaseHoldsOnlyFixes(t *testing.T) {
	cases := []struct {
		version  string
		headings []string
		ok       bool
	}{
		{"0.73.1", []string{"Fixed", "Security"}, true},
		{"0.73.1", []string{"Added", "Fixed"}, false},
		{"0.73.1", []string{"Changed"}, false},
		{"0.73.1", []string{"Breaking"}, false},
		{"0.73.1", []string{"Deprecated"}, false},
		{"0.73.1", []string{"Removed"}, false},
		{"0.73.10", []string{"Added"}, false},
		{"0.74.0", []string{"Breaking", "Added", "Changed", "Deprecated", "Removed", "Fixed"}, true},
		{"0.74.0rc1", []string{"Added"}, true},
		{"0.73.1rc1", []string{"Added"}, false},
		{"0.73", nil, false},
	}
	for _, c := range cases {
		if err := CheckBump(c.version, c.headings); (err == nil) != c.ok {
			t.Errorf("CheckBump(%s, %v) = %v, want ok %v", c.version, c.headings, err, c.ok)
		}
	}
}

func TestAssembleAllowsFixesInAPatch(t *testing.T) {
	fixed, _ := sectionByDir("fixed")
	got, err := Assemble(sampleChangelog, "1.0.1", "2026-02-02", []Fragment{{Path: "changes/fixed/a.md", Section: fixed, Body: "- One."}})
	if err != nil {
		t.Fatal(err)
	}
	if notes, ok := Notes(got, "1.0.1"); !ok || notes != "### Fixed\n\n- One." {
		t.Errorf("notes = %q, %v", notes, ok)
	}
}

// The version this branch carries is the right kind for what its changelog section holds. A release PR edited by hand
// is caught here, before the tag. Released sections are not rechecked: some from before ADR 0007 do not follow it.
func TestThisVersionsSectionFitsItsNumber(t *testing.T) {
	v, err := os.ReadFile(filepath.Join(root, "VERSION"))
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(root, ChangelogPath))
	if err != nil {
		t.Fatal(err)
	}
	version := strings.TrimSpace(string(v))
	notes, ok := Notes(string(b), version)
	if !ok {
		t.Fatalf("CHANGELOG.md has no section for VERSION %s", version)
	}
	if err := CheckBump(version, Headings(notes)); err != nil {
		t.Error(err)
	}
}
