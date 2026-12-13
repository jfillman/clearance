package argosrc

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// symlink makes link -> target and fails the test when the platform cannot.
func symlink(t *testing.T, target, link string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlinks are not available: %v", err)
	}
}

// realTemp is a temp directory with its symlinks resolved (macOS /var is a link), so the comparisons are exact.
func realTemp(t *testing.T) string {
	t.Helper()
	d, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// A path a tenant writes into a value file or file parameter may not leave the repository, by `..`, by a link, or by
// a chain of links; a leading slash means "from the repository root", never the host's root.
func TestResolveFileOrDirectoryStaysInsideTheRepository(t *testing.T) {
	outside := realTemp(t)
	write(t, outside, "secret.yaml", "token: x\n")
	root := realTemp(t)
	write(t, root, "chart/values.yaml", "a: 1\n")
	write(t, root, "env/dev.yaml", "a: 2\n")
	appPath := filepath.Join(root, "chart")
	symlink(t, filepath.Join(outside, "secret.yaml"), filepath.Join(root, "chart", "abs-link.yaml"))
	symlink(t, "../../"+filepath.Base(outside)+"/secret.yaml", filepath.Join(root, "chart", "rel-link.yaml"))
	symlink(t, "values.yaml", filepath.Join(root, "chart", "ok-link.yaml"))
	symlink(t, "loop-b", filepath.Join(root, "chart", "loop-a"))
	symlink(t, "loop-a", filepath.Join(root, "chart", "loop-b"))

	refused := []struct{ name, p, want string }{
		{"parent of the chart reaching out", "../../" + filepath.Base(outside) + "/secret.yaml", "outside repository root"},
		{"many parents", strings.Repeat("../", 30) + "etc/passwd", "outside repository root"},
		{"absolute link target", "abs-link.yaml", "outside repository root"},
		{"relative link target", "rel-link.yaml", "outside repository root"},
		{"link loop", "loop-a", "failed to resolve path"},
		{"the root itself", "..", "repository root, which is not allowed"},
		{"the root by a leading slash", "/", "repository root, which is not allowed"},
	}
	for _, c := range refused {
		got, err := resolveFileOrDirectory(appPath, root, c.p, false)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %q, %v; want an error with %q", c.name, got, err, c.want)
		}
	}
	// The root is allowed only when the caller says so.
	if got, err := resolveFileOrDirectory(appPath, root, "..", true); err != nil || got != root {
		t.Errorf("allowRoot: %q, %v", got, err)
	}
	ok := []struct{ name, p, want string }{
		{"plain", "values.yaml", filepath.Join(root, "chart", "values.yaml")},
		{"sibling directory", "../env/dev.yaml", filepath.Join(root, "env", "dev.yaml")},
		{"leading slash is the repository root", "/env/dev.yaml", filepath.Join(root, "env", "dev.yaml")},
		{"a host path written with a leading slash stays under the root", "/etc/passwd", filepath.Join(root, "etc", "passwd")},
		{"link inside", "ok-link.yaml", filepath.Join(root, "chart", "values.yaml")},
	}
	for _, c := range ok {
		got, err := resolveFileOrDirectory(appPath, root, c.p, false)
		if err != nil || got != c.want {
			t.Errorf("%s: %q, %v; want %q", c.name, got, err, c.want)
		}
	}
}

// A chain of links more than ten deep is refused rather than followed.
func TestFollowLinksStopsAtTenHops(t *testing.T) {
	d := realTemp(t)
	write(t, d, "end", "x")
	prev := filepath.Join(d, "end")
	for i := 0; i < 12; i++ {
		l := filepath.Join(d, fmt.Sprintf("l%d", i))
		symlink(t, prev, l)
		prev = l
	}
	if _, err := followLinks(prev, 10); err == nil || !strings.Contains(err.Error(), "maximum nesting") {
		t.Fatalf("a 12-deep chain was followed: %v", err)
	}
	if got, err := followLinks(filepath.Join(d, "l3"), 10); err != nil || got != filepath.Join(d, "end") {
		t.Fatalf("a 4-deep chain: %q, %v", got, err)
	}
}

func TestResolveValueFileRefusesAnyURLScheme(t *testing.T) {
	root := realTemp(t)
	for _, u := range []string{"https://example.test/v.yaml", "http://example.test/v.yaml", "file:///etc/passwd", "s3://b/k.yaml"} {
		_, err := resolveValueFile(root, root, u)
		if !IsUnsupported(err) {
			t.Errorf("%s: want an UnsupportedError, got %v", u, err)
		}
	}
	// A relative path (no scheme) is resolved, and a Windows-looking one is not mistaken for a URL.
	if _, err := resolveValueFile(root, root, "a/b.yaml"); err != nil {
		t.Errorf("a relative path: %v", err)
	}
}

func TestSourcePathRefusals(t *testing.T) {
	outside := realTemp(t)
	write(t, outside, "x/a.yaml", "a: 1\n")
	root := realTemp(t)
	write(t, root, "ok/a.yaml", "a: 1\n")
	write(t, root, "file.txt", "x")
	symlink(t, outside, filepath.Join(root, "out-link"))
	symlink(t, "ok", filepath.Join(root, "in-link"))
	cases := []struct{ name, rel, want string }{
		{"parent escape", "../" + filepath.Base(outside), "outside the repository"},
		{"deep parent escape", strings.Repeat("../", 20) + "etc", "outside the repository"},
		{"link to a directory outside", "out-link", "outside the repository"},
		{"link to a directory outside, then in", "out-link/x", "outside the repository"},
		{"missing", "nope", "does not exist"},
		{"a file", "file.txt", "not a directory"},
	}
	for _, c := range cases {
		if got, err := sourcePath(root, c.rel); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %q, %v; want %q", c.name, got, err, c.want)
		}
	}
	if got, err := sourcePath(root, "in-link"); err != nil || got != filepath.Join(root, "ok") {
		t.Errorf("a link inside: %q, %v", got, err)
	}
	if got, err := sourcePath(root, "."); err != nil || got != root {
		t.Errorf("the root: %q, %v", got, err)
	}
	// An absolute path is joined under the root, not used as written.
	if _, err := sourcePath(root, outside); err == nil {
		t.Error("an absolute host path was accepted")
	}
}

func TestCheckSymlinksIn(t *testing.T) {
	outside := realTemp(t)
	write(t, outside, "secret", "s")
	root := realTemp(t)
	write(t, root, "a/f.yaml", "x")
	if err := CheckSymlinksIn(filepath.Join(root, "absent"), root); err != nil {
		t.Errorf("an absent directory is nothing to read: %v", err)
	}
	if err := CheckSymlinksIn(root, filepath.Join(root, "no-such-root")); err == nil {
		t.Error("an unresolvable root was accepted")
	}
	symlink(t, "f.yaml", filepath.Join(root, "a", "ok"))
	symlink(t, filepath.Join(root, "missing-target"), filepath.Join(root, "a", "dangling"))
	if err := CheckSymlinksIn(root, root); err != nil {
		t.Errorf("a link inside and a dangling one are fine: %v", err)
	}
	symlink(t, filepath.Join(outside, "secret"), filepath.Join(root, "a", "bad"))
	err := CheckSymlinksIn(root, root)
	if err == nil || !strings.Contains(err.Error(), "out-of-bounds symlink") || !strings.Contains(err.Error(), filepath.Join("a", "bad")) {
		t.Errorf("a link to a host file: %v", err)
	}
	// The directory handed in may itself be the link.
	d := realTemp(t)
	symlink(t, outside, filepath.Join(d, "chart"))
	if err := CheckSymlinksIn(filepath.Join(d, "chart"), d); err == nil || !strings.Contains(err.Error(), "resolves outside") {
		t.Errorf("a chart directory that is a link out: %v", err)
	}
	// A link to a directory outside is refused too, not only a link to a file.
	r2 := realTemp(t)
	symlink(t, outside, filepath.Join(r2, "dirlink"))
	if err := CheckSymlinksIn(r2, r2); err == nil {
		t.Error("a link to a directory outside was accepted")
	}
}

func TestNetworkOffEnvAndScope(t *testing.T) {
	scratch := t.TempDir()
	env, err := NetworkOffEnv(scratch)
	if err != nil {
		t.Fatal(err)
	}
	joined := "\n" + strings.Join(env, "\n") + "\n"
	for _, want := range []string{"\nGIT_ALLOW_PROTOCOL=none\n", "\nHTTPS_PROXY=http://127.0.0.1:9\n", "\nhttp_proxy=http://127.0.0.1:9\n", "\nNO_PROXY=\n",
		"\nHELM_REPOSITORY_CONFIG=" + filepath.Join(scratch, "no-repositories.yaml") + "\n"} {
		if !strings.Contains(joined, want) {
			t.Errorf("the environment lacks %q:\n%s", strings.TrimSpace(want), joined)
		}
	}
	if b, err := os.ReadFile(filepath.Join(scratch, "no-registry.json")); err != nil || strings.TrimSpace(string(b)) != "{}" {
		t.Errorf("registry config: %q %v", b, err)
	}
	if _, err := NetworkOffEnv(filepath.Join(scratch, "missing", "dir")); err == nil {
		t.Error("an unwritable scratch directory was accepted")
	}
	for _, c := range []struct {
		name string
		args []string
		want bool
	}{
		{"helm", []string{"template", "."}, true}, {"helm", nil, true}, {"helm", []string{"dependency", "build"}, true},
		{"helm", []string{"pull", "x"}, false}, {"kustomize", []string{"build"}, true}, {"git", []string{"fetch"}, false}, {"sh", nil, false},
	} {
		if got := NetworkOffFor(c.name, c.args); got != c.want {
			t.Errorf("NetworkOffFor(%s %v) = %v", c.name, c.args, got)
		}
	}
	st := &state{o: Options{Work: t.TempDir()}}
	e, err := st.renderEnv(true)
	if err != nil || !strings.Contains(strings.Join(e, "\n"), "HELM_CACHE_HOME=") || !strings.Contains(strings.Join(e, "\n"), "GIT_ALLOW_PROTOCOL=none") {
		t.Errorf("helm render env: %v %v", e, err)
	}
	e, err = st.renderEnv(false)
	if err != nil || strings.Contains(strings.Join(e, "\n"), "HELM_CACHE_HOME=") {
		t.Errorf("non-helm render env: %v %v", e, err)
	}
}

// copyCheckout is the path for the Application's own repository: it must refuse what a fetch refuses.
func TestCopyCheckoutRefusals(t *testing.T) {
	co := func(dir string) Checkout { return Checkout{RepoURL: ownRepo, Commit: ownCommit, Dir: dir} }
	o := Options{Work: t.TempDir()}
	ctx := context.Background()

	outside := realTemp(t)
	write(t, outside, "secret", "s")
	bad := realTemp(t)
	write(t, bad, "a.yaml", "a: 1\n")
	symlink(t, filepath.Join(outside, "secret"), filepath.Join(bad, "leak"))
	if _, err := o.copyCheckout(ctx, 1, co(bad)); err == nil || !strings.Contains(err.Error(), "out-of-bounds symlink") {
		t.Errorf("a link out of the checkout: %v", err)
	}

	sub := realTemp(t)
	write(t, sub, ".gitmodules", "[submodule \"x\"]\n")
	if _, err := o.copyCheckout(ctx, 2, co(sub)); !IsUnsupported(err) || !strings.Contains(err.Error(), "submodules") {
		t.Errorf("submodules: %v", err)
	}
	if _, err := o.copyCheckout(ctx, 1, co(filepath.Join(sub, "absent"))); err == nil || !IsSources(err) {
		t.Errorf("a missing checkout directory: %v", err)
	}
	f := filepath.Join(sub, ".gitmodules")
	if _, err := o.copyCheckout(ctx, 1, co(f)); err == nil || !strings.Contains(err.Error(), "not a directory") {
		t.Errorf("a file as the checkout: %v", err)
	}

	good := realTemp(t)
	write(t, good, "run.sh", "#!/bin/sh\n")
	if err := os.Chmod(filepath.Join(good, "run.sh"), 0o700); err != nil {
		t.Fatal(err)
	}
	write(t, good, "plain.yaml", "a: 1\n")
	write(t, good, ".git/config", "x")
	write(t, good, "sub/.git", "gitdir: elsewhere") // only a .git at the root is skipped
	dir, err := o.copyCheckout(ctx, 1, co(good))
	if err != nil {
		t.Fatalf("copy: %v", err)
	}
	if st, err := os.Stat(filepath.Join(dir, "run.sh")); err != nil || st.Mode().Perm() != 0o755 {
		t.Errorf("an executable file keeps only the executable bit: %v %v", st, err)
	}
	if st, err := os.Stat(filepath.Join(dir, "plain.yaml")); err != nil || st.Mode().Perm() != 0o644 {
		t.Errorf("a plain file: %v %v", st, err)
	}
	if _, err := os.Stat(filepath.Join(dir, ".git")); err == nil {
		t.Error("the root .git was copied")
	}
	if _, err := os.Stat(filepath.Join(dir, "sub", ".git")); err != nil {
		t.Errorf("a nested .git entry is an ordinary file: %v", err)
	}

	// The copy stops when the context is done.
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := o.copyCheckout(cctx, 1, co(good)); !errors.Is(err, context.Canceled) {
		t.Errorf("a cancelled copy: %v", err)
	}
}

func TestCopyFileHonoursCancellationAndExistingTarget(t *testing.T) {
	d := t.TempDir()
	write(t, d, "in", strings.Repeat("x", 3<<20))
	if err := copyFile(context.Background(), filepath.Join(d, "in"), filepath.Join(d, "out"), 0o644, 3<<20); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(filepath.Join(d, "out")); st == nil || st.Size() != 3<<20 {
		t.Errorf("copied %v", st)
	}
	if err := copyFile(context.Background(), filepath.Join(d, "in"), filepath.Join(d, "out"), 0o644, 3<<20); err == nil {
		t.Error("an existing target was overwritten")
	}
	if err := copyFile(context.Background(), filepath.Join(d, "absent"), filepath.Join(d, "o2"), 0o644, 1); err == nil {
		t.Error("a missing source was copied")
	}
	// Only the counted size is copied: a file that grew after the walk is cut.
	if err := copyFile(context.Background(), filepath.Join(d, "in"), filepath.Join(d, "o3"), 0o644, 10); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(filepath.Join(d, "o3")); st == nil || st.Size() != 10 {
		t.Errorf("a bounded copy: %v", st)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := copyFile(ctx, filepath.Join(d, "in"), filepath.Join(d, "o4"), 0o644, 3<<20); !errors.Is(err, context.Canceled) {
		t.Errorf("a cancelled copy: %v", err)
	}
}

func TestCheckoutSelectionNeedsAFullCommitAndAnExactRevision(t *testing.T) {
	dir := t.TempDir()
	good := Checkout{RepoURL: ownRepo, TargetRevision: "", Commit: ownCommit, Dir: dir}
	o := Options{Local: []Checkout{good}}
	if _, ok := o.local(ownRepo, "HEAD"); !ok {
		t.Error("an empty revision is HEAD")
	}
	for _, c := range []struct{ name, repo, rev string }{
		{"other revision", ownRepo, "main"}, {"other repository", ownRepo + "x", "HEAD"},
	} {
		if _, ok := o.local(c.repo, c.rev); ok {
			t.Errorf("%s matched", c.name)
		}
	}
	for _, c := range []Checkout{
		{RepoURL: ownRepo, Commit: "main", Dir: dir},                     // not a commit
		{RepoURL: ownRepo, Commit: strings.ToUpper(ownCommit), Dir: dir}, // not lower-case hex
		{RepoURL: ownRepo, Commit: ownCommit},                            // no directory
	} {
		if _, ok := (Options{Local: []Checkout{c}}).local(ownRepo, "HEAD"); ok {
			t.Errorf("%+v was used", c)
		}
	}
}

// fetchGit: what a tenant-written repository URL and revision may do, against local repositories (no network).
func TestFetchGitRefusalsAndFailures(t *testing.T) {
	repo := gitRepo(t, map[string]string{"a.yaml": "kind: ConfigMap\n"})
	r := &recorder{}
	o := opts(t, r)
	ctx := context.Background()

	for _, rev := range []string{"--upload-pack=x", "a b", "-x", "main;id", "$(id)", strings.Repeat("a", 300)} {
		if _, _, err := o.fetchGit(ctx, 1, repo, rev); err == nil || !strings.Contains(err.Error(), "not a branch, tag or commit") {
			t.Errorf("revision %q: %v", rev, err)
		}
	}
	if n := len(r.calls); n != 0 {
		t.Errorf("a refused revision still ran %d commands: %v", n, r.calls)
	}
	if _, _, err := o.fetchGit(ctx, 1, repo, "no-such-branch"); err == nil || !IsSources(err) || !strings.Contains(err.Error(), "fetch") {
		t.Errorf("a wrong ref: %v", err)
	}
	// A semver constraint reads as one, with the hint.
	repoRev := func(rev string) error { _, _, err := o.fetchGit(ctx, 1, repo, rev); return err }
	if err := repoRev("1.x"); err == nil || !strings.Contains(err.Error(), "not an exact revision") {
		t.Errorf("1.x: %v", err)
	}
	if err := repoRev("v1.2"); err == nil || strings.Contains(err.Error(), "not an exact revision") {
		t.Errorf("a missing tag is just a missing tag: %v", err)
	}
	missing := filepath.Join(t.TempDir(), "nowhere")
	if _, _, err := o.fetchGit(ctx, 3, missing, "main"); err == nil || !strings.HasPrefix(err.Error(), "source 3: fetch") {
		t.Errorf("an unreachable repository: %v", err)
	}
	dir, commit, err := o.fetchGit(ctx, 1, repo, "")
	if err != nil || len(commit) != 40 {
		t.Fatalf("HEAD: %q %q %v", dir, commit, err)
	}
	if _, err := os.Stat(filepath.Join(dir, ".git")); err == nil {
		t.Error(".git was left in the checkout")
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "a.yaml")); string(b) != "kind: ConfigMap\n" {
		t.Errorf("the file: %q", b)
	}
	// Local paths are a test-only convenience: without it they are a read of the sidecar's own disk.
	prod := Options{Run: r.run, Work: t.TempDir()}
	if _, _, err := prod.fetchGit(ctx, 1, repo, "main"); err == nil || !strings.Contains(err.Error(), "not a remote URL") {
		t.Errorf("a local path without AllowLocalRepos: %v", err)
	}
}

func TestFetchGitRefusesALinkOutOfTheRepository(t *testing.T) {
	outside := realTemp(t)
	write(t, outside, "secret", "s")
	repo := gitRepo(t, map[string]string{"a.yaml": "kind: ConfigMap\n"})
	symlink(t, filepath.Join(outside, "secret"), filepath.Join(repo, "leak.yaml"))
	r := &recorder{}
	for _, a := range [][]string{{"add", "-A"}, {"commit", "-q", "-m", "link"}} {
		if _, err := r.run(context.Background(), repo, nil, "git", a...); err != nil {
			t.Fatal(err)
		}
	}
	o := opts(t, r)
	_, _, err := o.fetchGit(context.Background(), 2, repo, "main")
	if err == nil || !strings.Contains(err.Error(), "out-of-bounds symlink") || !strings.HasPrefix(err.Error(), "source 2:") {
		t.Fatalf("a committed link to a host file: %v", err)
	}
	// And Render stops there, rather than rendering the link's target.
	_, err = Render(context.Background(), o, Request{AppName: "a", Namespace: "n", Sources: []Source{{RepoURL: repo, Path: ".", Directory: &Directory{}}}})
	if err == nil || !IsSources(err) {
		t.Fatalf("render: %v", err)
	}
}

func TestRedactURLAndRepositoryKinds(t *testing.T) {
	for in, want := range map[string]string{
		"https://user:pw@example.test/r.git": "https://%2A%2A%2A@example.test/r.git",
		"https://example.test/r.git":         "https://example.test/r.git",
		"git@example.test:org/r.git":         "git@example.test:org/r.git",
		"::bad":                              "::bad",
	} {
		got := redactURL(in)
		if strings.Contains(got, "pw") || (in != "https://user:pw@example.test/r.git" && got != want) {
			t.Errorf("redactURL(%q) = %q", in, got)
		}
		if in == "https://user:pw@example.test/r.git" && !strings.Contains(got, "***") && !strings.Contains(got, "%2A%2A%2A") {
			t.Errorf("redactURL(%q) = %q has no mask", in, got)
		}
	}
	for repo, want := range map[string]bool{"": false, "ghcr.io/org/charts": true, "https://charts.example.test": false, "http://charts.example.test/x": false} {
		if got := isOCIChartRepo(repo); got != want {
			t.Errorf("isOCIChartRepo(%q) = %v", repo, got)
		}
	}
	if (Options{}).extraProtocols() != "" || (Options{AllowLocalRepos: true}).extraProtocols() != ":file" {
		t.Error("extraProtocols")
	}
	// A failed fetch never shows the credential in the repository URL.
	run := func(_ context.Context, _ string, _ []string, name string, args ...string) ([]byte, error) {
		return nil, errors.New("exit status 128: unable to access")
	}
	o := Options{Run: run, Work: t.TempDir()}
	_, _, err := o.fetchGit(context.Background(), 1, "https://alice:hunter2@git.example.invalid/x.git", "main")
	if err == nil || strings.Contains(err.Error(), "hunter2") {
		t.Fatalf("the credential leaked or the fetch passed: %v", err)
	}
}

// fetchChart's own checks, and what it does with a package helm hands back, without a registry or helm binary.
func TestFetchChartRefusalsAndPackageChecks(t *testing.T) {
	ctx := context.Background()
	noRun := func(context.Context, string, []string, string, ...string) ([]byte, error) {
		t.Error("helm ran for a refused chart")
		return nil, nil
	}
	o := Options{Run: noRun, Work: t.TempDir()}
	for _, c := range []struct{ name, repo, chart, ver, want string }{
		{"bad chart name", "https://charts.example.test", "-x", "1.0.0", "chart name"},
		{"chart name with parent", "https://charts.example.test", "a/../b", "1.0.0", "chart name"},
		{"chart name with space", "https://charts.example.test", "a b", "1.0.0", "chart name"},
		{"chart name that is empty-ish", "https://charts.example.test", "", "1.0.0", "chart name"},
		{"constraint", "https://charts.example.test", "c", "^1.0.0", "chart version constraint"},
		{"range", "https://charts.example.test", "c", "1.x", "chart version constraint"},
		{"oci needs a version", "ghcr.io/org/charts", "c", "", "OCI chart without a version"},
		{"oci registry flag", "-oops/charts", "c", "1.0.0", "not valid"},
		{"oci registry space", "ghcr.io/o r", "c", "1.0.0", "not valid"},
		{"ftp repo", "ftp://charts.example.test", "c", "1.0.0", "not an http(s) URL"},
	} {
		_, _, err := o.fetchChart(ctx, 1, c.repo, c.chart, c.ver)
		if err == nil || !IsSources(err) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v (want %q)", c.name, err, c.want)
		}
	}

	// helm pull fails (unreachable repository): the error names the chart and hides a credential.
	failing := Options{Work: t.TempDir(), Run: func(context.Context, string, []string, string, ...string) ([]byte, error) {
		return nil, errors.New("Error: looks like \"https://charts.example.test\" is not a valid chart repository")
	}}
	_, _, err := failing.fetchChart(ctx, 2, "https://bob:pw9@charts.example.test", "c", "1.0.0")
	if err == nil || !strings.HasPrefix(err.Error(), "source 2: pull chart c") || strings.Contains(err.Error(), "pw9") {
		t.Errorf("a failed pull: %v", err)
	}

	pkg := func(files []tar.Header, bodies map[string]string) []byte {
		var buf bytes.Buffer
		zw := gzip.NewWriter(&buf)
		tw := tar.NewWriter(zw)
		for _, h := range files {
			h.Mode = 0o644
			h.Size = int64(len(bodies[h.Name]))
			if h.Typeflag != tar.TypeReg {
				h.Size = 0
			}
			if err := tw.WriteHeader(&h); err != nil {
				t.Fatal(err)
			}
			if h.Typeflag == tar.TypeReg {
				tw.Write([]byte(bodies[h.Name]))
			}
		}
		tw.Close()
		zw.Close()
		return buf.Bytes()
	}
	// serve is a helm that writes the given files into the pull directory.
	serve := func(files map[string][]byte) Options {
		return Options{Work: t.TempDir(), Run: func(_ context.Context, _ string, _ []string, name string, args ...string) ([]byte, error) {
			for i, a := range args {
				if a == "--destination" {
					for n, b := range files {
						if err := os.WriteFile(filepath.Join(args[i+1], n), b, 0o644); err != nil {
							return nil, err
						}
					}
				}
			}
			return nil, nil
		}}
	}
	reg := "https://charts.example.test"
	good := pkg([]tar.Header{{Name: "c/", Typeflag: tar.TypeDir}, {Name: "c/Chart.yaml", Typeflag: tar.TypeReg}}, map[string]string{"c/Chart.yaml": chartYAML})
	root, digest, err := serve(map[string][]byte{"c-1.0.0.tgz": good}).fetchChart(ctx, 1, reg, "c", "1.0.0")
	if err != nil || !strings.HasPrefix(digest, "sha256:") || filepath.Base(root) != "c" {
		t.Fatalf("a good package: %q %q %v", root, digest, err)
	}
	if b, _ := os.ReadFile(filepath.Join(root, "Chart.yaml")); string(b) != chartYAML {
		t.Errorf("Chart.yaml: %q", b)
	}
	// The digest is of the package bytes: another package, another digest.
	_, d2, _ := serve(map[string][]byte{"c-1.0.0.tgz": pkg([]tar.Header{{Name: "c/", Typeflag: tar.TypeDir}}, nil)}).fetchChart(ctx, 1, reg, "c", "1.0.0")
	if d2 == digest || d2 == "" {
		t.Errorf("digests %q %q", digest, d2)
	}
	for _, c := range []struct {
		name  string
		files map[string][]byte
		want  string
	}{
		{"no package", map[string][]byte{}, "left 0 files"},
		{"two packages", map[string][]byte{"a.tgz": good, "b.tgz": good}, "left 2 files"},
		{"not a gzip", map[string][]byte{"a.tgz": []byte("plain text")}, "unpack the chart"},
		{"two top directories", map[string][]byte{"a.tgz": pkg([]tar.Header{{Name: "x/", Typeflag: tar.TypeDir}, {Name: "y/", Typeflag: tar.TypeDir}}, nil)}, "exactly one directory"},
		{"a file at the top", map[string][]byte{"a.tgz": pkg([]tar.Header{{Name: "x", Typeflag: tar.TypeReg}}, map[string]string{"x": "1"})}, "exactly one directory"},
		{"path escape", map[string][]byte{"a.tgz": pkg([]tar.Header{{Name: "../x", Typeflag: tar.TypeReg}}, map[string]string{"../x": "1"})}, "illegal path"},
		{"link out of the chart", map[string][]byte{"a.tgz": pkg([]tar.Header{{Name: "c/", Typeflag: tar.TypeDir}, {Name: "c/l", Typeflag: tar.TypeSymlink, Linkname: "../../../etc/passwd"}}, nil)}, "points outside"},
	} {
		_, _, err := serve(c.files).fetchChart(ctx, 1, reg, "c", "1.0.0")
		if err == nil || !IsSources(err) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v (want %q)", c.name, err, c.want)
		}
	}
	// A link inside the chart that stays inside it passes the unpack, and is then checked against the chart root.
	in := pkg([]tar.Header{{Name: "c/", Typeflag: tar.TypeDir}, {Name: "c/a", Typeflag: tar.TypeReg}, {Name: "c/l", Typeflag: tar.TypeSymlink, Linkname: "a"}}, map[string]string{"c/a": "1"})
	if _, _, err := serve(map[string][]byte{"a.tgz": in}).fetchChart(ctx, 1, reg, "c", "1.0.0"); err != nil {
		t.Errorf("an inner link: %v", err)
	}
	// A link that stays inside the package directory tree but leaves the chart directory: the unpack allows any place
	// under its destination, the chart-root check must refuse it.
	sib := pkg([]tar.Header{{Name: "c/", Typeflag: tar.TypeDir}, {Name: "other/", Typeflag: tar.TypeDir}, {Name: "c/l", Typeflag: tar.TypeSymlink, Linkname: "../other"}}, nil)
	if _, _, err := serve(map[string][]byte{"a.tgz": sib}).fetchChart(ctx, 1, reg, "c", "1.0.0"); err == nil {
		t.Error("a link out of the chart directory into a sibling was accepted")
	}
}

func tgzOf(t *testing.T, hs []tar.Header, body string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	for _, h := range hs {
		if h.Typeflag == tar.TypeXGlobalHeader {
			h.Name = ""
		} else {
			h.Mode = 0o644
		}
		if h.Typeflag == tar.TypeReg {
			h.Size = int64(len(body))
		}
		if err := tw.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		if h.Typeflag == tar.TypeReg {
			tw.Write([]byte(body))
		}
	}
	tw.Close()
	zw.Close()
	return buf.Bytes()
}

func TestUntarAcceptsOrdinaryPackagesAndRefusesTheRest(t *testing.T) {
	d := t.TempDir()
	ok := tgzOf(t, []tar.Header{
		{Name: "pax", Typeflag: tar.TypeXGlobalHeader, PAXRecords: map[string]string{"comment": "x"}},
		{Name: "c/", Typeflag: tar.TypeDir},
		{Name: "c/Chart.yaml", Typeflag: tar.TypeReg},
		{Name: "c/deep/er/f.yaml", Typeflag: tar.TypeReg},
		{Name: "c/ln", Typeflag: tar.TypeSymlink, Linkname: "Chart.yaml"},
	}, "k: v\n")
	if err := untar(ok, d); err != nil {
		t.Fatalf("untar: %v", err)
	}
	for _, f := range []string{"c/Chart.yaml", "c/deep/er/f.yaml", "c/ln"} {
		if _, err := os.Stat(filepath.Join(d, f)); err != nil {
			t.Errorf("%s: %v", f, err)
		}
	}
	for _, c := range []struct {
		name string
		data []byte
		want string
	}{
		{"not gzip", []byte("hello"), ""},
		{"empty", nil, ""},
		{"absolute symlink target", tgzOf(t, []tar.Header{{Name: "l", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"}}, ""), "points outside"},
		{"hard link", tgzOf(t, []tar.Header{{Name: "h", Typeflag: tar.TypeLink, Linkname: "/etc/passwd"}}, ""), "refused"},
		{"fifo", tgzOf(t, []tar.Header{{Name: "f", Typeflag: tar.TypeFifo}}, ""), "refused"},
		{"dot dot only", tgzOf(t, []tar.Header{{Name: "..", Typeflag: tar.TypeDir}}, ""), "illegal path"},
		{"dot dot in the middle that leaves", tgzOf(t, []tar.Header{{Name: "a/../../x", Typeflag: tar.TypeReg}}, "1"), "illegal path"},
	} {
		err := untar(c.data, t.TempDir())
		if err == nil || (c.want != "" && !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	// A name that cleans to something inside is fine and lands inside.
	dd := t.TempDir()
	if err := untar(tgzOf(t, []tar.Header{{Name: "a/../b/f", Typeflag: tar.TypeReg}}, "1"), dd); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dd, "b", "f")); err != nil {
		t.Error(err)
	}
	// A truncated gzip stream is an error, not a partial success.
	if err := untar(ok[:len(ok)/2], t.TempDir()); err == nil {
		t.Error("a truncated package was unpacked")
	}
}

func TestUntarBounds(t *testing.T) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	for i := 0; i <= maxUnpackFiles; i++ {
		if err := tw.WriteHeader(&tar.Header{Name: fmt.Sprintf("d%d/", i), Typeflag: tar.TypeDir, Mode: 0o755}); err != nil {
			t.Fatal(err)
		}
	}
	tw.Close()
	zw.Close()
	if err := untar(buf.Bytes(), t.TempDir()); err == nil || !strings.Contains(err.Error(), "too many files") {
		t.Errorf("a package of %d entries: %v", maxUnpackFiles+1, err)
	}
	// A header that declares more bytes than the limit is refused before it is written.
	buf.Reset()
	zw = gzip.NewWriter(&buf)
	tw = tar.NewWriter(zw)
	big := int64(maxUnpackBytes) + 1
	if err := tw.WriteHeader(&tar.Header{Name: "big", Typeflag: tar.TypeReg, Mode: 0o644, Size: big}); err != nil {
		t.Fatal(err)
	}
	zw.Close() // the body is never written: the declared size is what is refused
	d := t.TempDir()
	if err := untar(buf.Bytes(), d); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Errorf("a package declaring %d bytes: %v", big, err)
	}
	if _, err := os.Stat(filepath.Join(d, "big")); err == nil {
		t.Error("the oversized file was created")
	}
}

// The render runs commands under the caller's context: a deadline ends a fetch that hangs, with the cause in the error.
func TestRenderStopsWhenTheContextEnds(t *testing.T) {
	hang := func(ctx context.Context, _ string, _ []string, name string, _ ...string) ([]byte, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	o := Options{Run: hang, Work: t.TempDir()}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := Render(ctx, o, Request{AppName: "a", Namespace: "n", Sources: []Source{{RepoURL: "https://git.example.invalid/x.git", Path: "."}}})
	if err == nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("want the deadline in the error, got %v", err)
	}
	if time.Since(start) > 5*time.Second {
		t.Errorf("took %v", time.Since(start))
	}
	// The same for a chart pull.
	ctx2, cancel2 := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel2()
	_, err = Render(ctx2, o, Request{AppName: "a", Namespace: "n", Sources: []Source{{RepoURL: "https://charts.example.test", Chart: "c", TargetRevision: "1.0.0"}}})
	if err == nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("a chart pull: %v", err)
	}
	// And a source that was cancelled before it started never runs a command.
	called := false
	o.Run = func(context.Context, string, []string, string, ...string) ([]byte, error) {
		called = true
		return nil, nil
	}
	cctx, ccancel := context.WithCancel(context.Background())
	ccancel()
	co := realTemp(t)
	write(t, co, "a.yaml", "kind: ConfigMap\n")
	o.Local = []Checkout{{RepoURL: ownRepo, Commit: ownCommit, Dir: co}}
	if _, err := Render(cctx, o, Request{AppName: "a", Namespace: "n", Sources: []Source{{RepoURL: ownRepo, Path: "."}}}); !errors.Is(err, context.Canceled) {
		t.Errorf("a cancelled render: %v", err)
	}
	if called {
		t.Error("a command ran after cancellation")
	}
}
