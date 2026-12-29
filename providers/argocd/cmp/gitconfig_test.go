package main

import (
	"context"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The plugin's git uses a bare repository only when the command names it, and still clones, fetches from and lists one.
func TestGitUsesABareRepositoryOnlyWhenNamed(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	root := t.TempDir()
	work, bare, clone := filepath.Join(root, "work"), filepath.Join(root, "bare.git"), filepath.Join(root, "clone")
	git := func(dir string, args ...string) (string, error) {
		out, err := OSRun(context.Background(), dir, nil, "git", args...)
		return strings.TrimSpace(string(out)), err
	}
	must := func(dir string, args ...string) string {
		t.Helper()
		out, err := git(dir, args...)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	must(root, "init", "--quiet", "--initial-branch=main", work)
	must(work, "-c", "user.name=t", "-c", "user.email=t@example.test", "-c", "commit.gpgsign=false", "commit", "--quiet", "--allow-empty", "-m", "one")
	must(root, "clone", "--quiet", "--bare", work, bare)
	head := must(work, "rev-parse", "HEAD")

	if out, err := git(bare, "rev-parse", "HEAD"); err == nil || !strings.Contains(err.Error(), "safe.bareRepository") {
		t.Fatalf("git used the bare repository it was started in: %q, %v", out, err)
	}
	if got := must(root, "--git-dir="+bare, "rev-parse", "HEAD"); got != head {
		t.Fatalf("named with --git-dir: %s, want %s", got, head)
	}
	if out := must(root, "ls-remote", "--", bare, "refs/heads/main"); !strings.HasPrefix(out, head) {
		t.Fatalf("ls-remote: %q", out)
	}
	must(root, "clone", "--quiet", "--depth", "1", "--branch", "main", "--", "file://"+bare, clone)
	must(clone, "fetch", "--quiet", "origin", "main")
	if got := must(clone, "rev-parse", "FETCH_HEAD"); got != head {
		t.Fatalf("fetched %s, want %s", got, head)
	}
}
