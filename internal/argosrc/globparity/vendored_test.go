package glob

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// The vendored copy of v1.0.0's matcher (internal/argosrc/globv1) says it is upstream with only the import paths
// rewritten, below a header block. This test proves it: every vendored .go file, with the header removed and the import
// paths rewritten back, must equal the upstream file in the module cache byte for byte, and the two sets of non-test .go
// files must be the same, bar the allowlists below.

const (
	vendoredDir  = "../globv1"
	vendoredPath = "github.com/jfillman/clearance/internal/argosrc/globv1"
	upstreamPath = "github.com/gobwas/glob"
)

// header is the block globv1 adds above every upstream .go file.
const header = `// Copyright (c) 2016 Sergey Kamardin. Licensed under the MIT License (the LICENSE file in this directory).
//
// Vendored from github.com/gobwas/glob v1.0.0 (the matcher Argo CD 3.6 links), with only the import paths rewritten to
// this package's path. It is a copy, not a module dependency: v0.2.3, which the rest of this repository links, has the
// same module path, so both cannot be dependencies. See the NOTICE file and docs/install-argocd-plugin.md.

`

// notCopied are upstream non-test .go files the copy leaves out, each with the reason.
var notCopied = map[string]string{
	"cmd/globtest/main.go": "upstream's command-line tool for trying a pattern; the matcher does not import it",
}

// modified are vendored files that differ from upstream beyond the header and the import paths, with the reason.
// None: the copy is unchanged. A file listed here must also say "modified" in its header.
var modified = map[string]string{}

func upstreamDir(t *testing.T) string {
	t.Helper()
	out, err := exec.Command("go", "list", "-m", "-json", upstreamPath+"@v1.0.0").Output()
	if err != nil {
		t.Fatalf("go list -m -json %s@v1.0.0: %v", upstreamPath, err)
	}
	var m struct{ Dir, Version string }
	if err := json.Unmarshal(out, &m); err != nil || m.Dir == "" || m.Version != "v1.0.0" {
		t.Fatalf("the module cache has no %s v1.0.0: %+v %v", upstreamPath, m, err)
	}
	return m.Dir
}

// goFiles lists the non-test .go files under root, slash-separated and relative to it.
func goFiles(t *testing.T, root string) []string {
	t.Helper()
	var out []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && strings.HasSuffix(p, ".go") && !strings.HasSuffix(p, "_test.go") {
			rel, err := filepath.Rel(root, p)
			if err != nil {
				return err
			}
			out = append(out, filepath.ToSlash(rel))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(out)
	return out
}

func TestVendoredCopyIsUpstream(t *testing.T) {
	up := upstreamDir(t)
	upFiles, ourFiles := goFiles(t, up), goFiles(t, vendoredDir)
	if len(upFiles) < 5 || len(ourFiles) < 5 {
		t.Fatalf("too few files to be the matcher: upstream %v, vendored %v", upFiles, ourFiles)
	}
	inSet := func(list []string, f string) bool {
		i := sort.SearchStrings(list, f)
		return i < len(list) && list[i] == f
	}
	for _, f := range upFiles {
		if _, skip := notCopied[f]; !skip && !inSet(ourFiles, f) {
			t.Errorf("upstream has %s and the copy does not: copy it, or list it in notCopied with the reason", f)
		}
	}
	for f, why := range notCopied {
		if !inSet(upFiles, f) {
			t.Errorf("notCopied lists %s, which upstream no longer has", f)
		}
		if inSet(ourFiles, f) || strings.TrimSpace(why) == "" {
			t.Errorf("notCopied entry %s is copied after all, or has no reason", f)
		}
	}
	for _, f := range ourFiles {
		if !inSet(upFiles, f) {
			t.Errorf("the copy has %s and upstream does not", f)
			continue
		}
		ours, err := os.ReadFile(filepath.Join(vendoredDir, filepath.FromSlash(f)))
		if err != nil {
			t.Fatal(err)
		}
		theirs, err := os.ReadFile(filepath.Join(up, filepath.FromSlash(f)))
		if err != nil {
			t.Fatal(err)
		}
		why, isModified := modified[f]
		body, ok := strings.CutPrefix(string(ours), header)
		if isModified {
			if strings.TrimSpace(why) == "" || !strings.Contains(string(ours), "modified") {
				t.Errorf("%s is listed as modified without a reason, or its header does not say modified", f)
			}
			continue
		}
		if !ok {
			t.Errorf("%s does not start with the header", f)
			continue
		}
		body = strings.ReplaceAll(body, vendoredPath, upstreamPath)
		if body != string(theirs) {
			t.Errorf("%s differs from upstream v1.0.0 beyond the header and the import paths", f)
		}
	}
}

func TestVendoredLicenceIsUpstream(t *testing.T) {
	theirs, err := os.ReadFile(filepath.Join(upstreamDir(t), "LICENSE"))
	if err != nil {
		t.Fatal(err)
	}
	ours, err := os.ReadFile(filepath.Join(vendoredDir, "LICENSE"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ours, theirs) || !bytes.Contains(ours, []byte("MIT License")) {
		t.Error("globv1/LICENSE is not upstream v1.0.0's LICENSE")
	}
}
