// Package goversion guards the Go toolchain pins: the Go version of every Dockerfile's GO_IMAGE (the images that ship) must
// equal the go-version / GO_VERSION the workflows test and release with, and the workflows must agree with each other. A
// bump that moves only one of them leaves released images on a stdlib the CI never tested, or the reverse.
package goversion

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// root is the repository root (the directory holding go.mod), found upward from the test's directory.
func root(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("no go.mod above the test directory")
		}
		dir = parent
	}
}

var (
	imagePin    = regexp.MustCompile(`(?m)^\s*ARG\s+GO_IMAGE=golang:(\d+\.\d+\.\d+)(?:[-@\s]|$)`)
	workflowPin = regexp.MustCompile(`(?m)^\s*(?:go-version|GO_VERSION):\s*"?(\d+\.\d+\.\d+)"?\s*$`)
)

// dockerfiles lists every Dockerfile in the repository.
func dockerfiles(t *testing.T, repo string) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(repo, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if n := d.Name(); n == ".git" || n == "node_modules" {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasPrefix(d.Name(), "Dockerfile") {
			out = append(out, p)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestGoVersionPinsAgree(t *testing.T) {
	repo := root(t)

	// workflow pins: file -> versions
	wf, err := filepath.Glob(filepath.Join(repo, ".github/workflows/*.yaml"))
	if err != nil || len(wf) == 0 {
		t.Fatalf("no workflows found: %v", err)
	}
	workflows := map[string][]string{}
	total := 0
	for _, f := range wf {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		all := workflowPin.FindAllStringSubmatch(string(b), -1)
		for _, m := range all {
			workflows[filepath.Base(f)] = append(workflows[filepath.Base(f)], m[1])
			total++
		}
	}
	if total < 5 {
		t.Fatalf("found only %d workflow Go pins: did the workflows change shape?", total)
	}
	want := map[string][]string{} // version -> where
	for f, vs := range workflows {
		for _, v := range vs {
			want[v] = append(want[v], f)
		}
	}
	if len(want) != 1 {
		var keys []string
		for v, fs := range want {
			sort.Strings(fs)
			keys = append(keys, v+" in "+strings.Join(dedupe(fs), ", "))
		}
		sort.Strings(keys)
		t.Fatalf("workflows disagree on the Go version: %s", strings.Join(keys, "; "))
	}
	var version string
	for v := range want {
		version = v
	}

	images := 0
	for _, f := range dockerfiles(t, repo) {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		rel, _ := filepath.Rel(repo, f)
		m := imagePin.FindAllStringSubmatch(string(b), -1)
		if len(m) == 0 {
			if strings.Contains(string(b), "GO_IMAGE") {
				t.Errorf("%s: GO_IMAGE is set in a form this check cannot read", rel)
			}
			continue
		}
		for _, mm := range m {
			images++
			if mm[1] != version {
				t.Errorf("%s: GO_IMAGE is golang:%s but the workflows use Go %s", rel, mm[1], version)
			}
		}
	}
	if images < 10 {
		t.Fatalf("found only %d GO_IMAGE pins, want at least 10: did a Dockerfile change shape?", images)
	}
}

func dedupe(s []string) []string {
	var out []string
	for i, v := range s {
		if i == 0 || v != s[i-1] {
			out = append(out, v)
		}
	}
	return out
}
