package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func write(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func fixed() time.Time { return time.Date(2026, 3, 4, 23, 0, 0, 0, time.FixedZone("x", -7*3600)) }

func TestPreviewThenRelease(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "CHANGELOG.md"), "# Changelog\n\n## [Unreleased]\n\n## [0.1.0] - 2026-01-01\n\n### Added\n\n- Old.\n")
	write(t, filepath.Join(dir, "changes/README.md"), "how\n")
	write(t, filepath.Join(dir, "changes/fixed/one.md"), "- Fixed one.\n")

	var out, errs bytes.Buffer
	if code := run([]string{"-root", dir}, &out, &errs, fixed); code != 0 || out.String() != "### Fixed\n\n- Fixed one.\n" {
		t.Fatalf("preview: code %d, out %q, errs %q", code, out.String(), errs.String())
	}

	out.Reset()
	if code := run([]string{"-root", dir, "-release", "0.2.0"}, &out, &errs, fixed); code != 0 {
		t.Fatalf("release: code %d, errs %q", code, errs.String())
	}
	b, _ := os.ReadFile(filepath.Join(dir, "CHANGELOG.md"))
	if !strings.Contains(string(b), "## [Unreleased]\n\n## [0.2.0] - 2026-03-05\n\n### Fixed\n\n- Fixed one.\n\n## [0.1.0]") {
		t.Errorf("CHANGELOG.md (date must be UTC):\n%s", b)
	}
	if _, err := os.Stat(filepath.Join(dir, "changes/fixed/one.md")); !os.IsNotExist(err) {
		t.Errorf("entry not removed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "changes/fixed")); !os.IsNotExist(err) {
		t.Errorf("empty section directory left behind: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "changes/README.md")); err != nil {
		t.Errorf("README.md removed: %v", err)
	}

	out.Reset()
	if code := run([]string{"-root", dir, "-release", "0.3.0"}, &out, &errs, fixed); code != 1 || !strings.Contains(errs.String(), "nothing to release") {
		t.Errorf("empty release: code %d, errs %q", code, errs.String())
	}
}

func TestABadEntryStopsEverything(t *testing.T) {
	dir := t.TempDir()
	write(t, filepath.Join(dir, "CHANGELOG.md"), "# Changelog\n\n## [Unreleased]\n")
	write(t, filepath.Join(dir, "changes/added/ok.md"), "- Fine.\n")
	write(t, filepath.Join(dir, "changes/added/bad.md"), "Not a list item.\n")
	var out, errs bytes.Buffer
	if code := run([]string{"-root", dir, "-release", "0.2.0", "-date", "2026-03-04"}, &out, &errs, fixed); code != 1 || !strings.Contains(errs.String(), "bad.md") {
		t.Errorf("code %d, errs %q", code, errs.String())
	}
	if _, err := os.Stat(filepath.Join(dir, "changes/added/ok.md")); err != nil {
		t.Errorf("a refused release removed an entry: %v", err)
	}
}

// When an entry cannot be removed, CHANGELOG.md already has the section, so the tool names what is left instead of
// leaving a rerun to fail on "already has a section".
func TestAnEntryThatCannotBeRemovedIsNamed(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores directory permissions")
	}
	dir := t.TempDir()
	write(t, filepath.Join(dir, "CHANGELOG.md"), "# Changelog\n\n## [Unreleased]\n")
	write(t, filepath.Join(dir, "changes/fixed/stuck.md"), "- Stuck.\n")
	write(t, filepath.Join(dir, "changes/added/fine.md"), "- Fine.\n")
	locked := filepath.Join(dir, "changes/fixed")
	if err := os.Chmod(locked, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(locked, 0o755) })
	var out, errs bytes.Buffer
	if code := run([]string{"-root", dir, "-release", "0.2.0", "-date", "2026-03-04"}, &out, &errs, fixed); code != 1 ||
		!strings.Contains(errs.String(), "delete them by hand") || !strings.Contains(errs.String(), "changes/fixed/stuck.md") {
		t.Fatalf("code %d, errs %q", code, errs.String())
	}
	if _, err := os.Stat(filepath.Join(dir, "changes/added/fine.md")); !os.IsNotExist(err) {
		t.Errorf("the removable entry was kept: %v", err)
	}
}
