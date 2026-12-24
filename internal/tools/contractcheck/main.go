// Command contractcheck holds a pull request to the contracts' version policy (docs/consumers.md, "Version policy"):
// each contract document's info.version is an API revision, an additive change bumps its minor number and a
// breaking change its major number. It compares contract/clearance-core.json and contract/clearance-api.json in the
// working tree with their copies at a base git revision.
//
//	go run ./internal/tools/contractcheck -base origin/main   # from the module root
//
// It exits 1 when a document changed without the revision bump the change needs, and 2 when it cannot compare.
// The classification (compare.go) is conservative: what it cannot prove additive is breaking.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

// contracts are the documents that carry an API revision, with where each one's revision is set.
var contracts = []struct{ path, source string }{
	{"contract/clearance-core.json", "internal/server/contract.go"},
	{"contract/clearance-api.json", "internal/api/contract.go"},
}

func main() {
	base := flag.String("base", "origin/main", "the git revision to compare with")
	root := flag.String("root", ".", "the module root")
	flag.Parse()
	ok, err := run(os.Stdout, *root, *base)
	if err != nil {
		fmt.Fprintln(os.Stderr, "contractcheck:", err)
		os.Exit(2)
	}
	if !ok {
		os.Exit(1)
	}
}

// run reports on each contract and says whether all of them carry the revision their changes need.
func run(w io.Writer, root, base string) (bool, error) {
	if _, err := git(root, "rev-parse", "--verify", "--quiet", "--end-of-options", base+"^{commit}"); err != nil {
		return false, fmt.Errorf("the base %q is not a commit here (fetch it first): %w", base, err)
	}
	ok := true
	for _, c := range contracts {
		// ls-tree, not show: a document the base does not have is not the same as a git failure.
		listed, err := git(root, "ls-tree", "--name-only", base, "--", c.path)
		if err != nil {
			return false, err
		}
		head, err := os.ReadFile(filepath.Join(root, c.path))
		if errors.Is(err, fs.ErrNotExist) {
			if len(listed) > 0 {
				fmt.Fprintf(w, "FAIL %s: removed, and the base has it\n", c.path)
				ok = false
			}
			continue
		}
		if err != nil {
			return false, err
		}
		if len(listed) == 0 {
			fmt.Fprintf(w, "ok   %s: new, nothing to compare with\n", c.path)
			continue
		}
		old, err := git(root, "show", base+":./"+c.path)
		if err != nil {
			return false, err
		}
		oldDoc, oldRev, err := parse(old)
		if err != nil {
			return false, fmt.Errorf("%s at %s: %w", c.path, base, err)
		}
		newDoc, newRev, err := parse(head)
		if err != nil {
			return false, fmt.Errorf("%s: %w", c.path, err)
		}
		changes := compare(oldDoc, newDoc)
		problem := judge(oldRev, newRev, changes)
		if problem == "" {
			fmt.Fprintf(w, "ok   %s: %s -> %s, %d change(s)\n", c.path, oldRev, newRev, len(changes))
			continue
		}
		ok = false
		fmt.Fprintf(w, "FAIL %s: %s. Set ContractVersion in %s, then go generate ./internal/server ./internal/api "+
			"and go run ./tools/pyclient (docs/consumers.md, Version policy).\n", c.path, problem, c.source)
		for _, ch := range changes {
			kind := "additive"
			if ch.breaking {
				kind = "BREAKING"
			}
			fmt.Fprintf(w, "       %s %s: %s\n", kind, ch.where, ch.what)
		}
	}
	return ok, nil
}

func git(root string, args ...string) ([]byte, error) {
	cmd := exec.Command("git", append([]string{"-C", root}, args...)...)
	var out, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("git %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return out.Bytes(), nil
}

type revision [3]int

func (r revision) String() string { return fmt.Sprintf("%d.%d.%d", r[0], r[1], r[2]) }

func (r revision) less(o revision) bool {
	for i := range r {
		if r[i] != o[i] {
			return r[i] < o[i]
		}
	}
	return false
}

func parse(b []byte) (map[string]any, revision, error) {
	var doc map[string]any
	var rev revision
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	if err := dec.Decode(&doc); err != nil {
		return nil, rev, err
	}
	info, _ := doc["info"].(map[string]any)
	v, _ := info["version"].(string)
	parts := strings.Split(v, ".")
	if len(parts) != len(rev) {
		return nil, rev, fmt.Errorf("info.version %q is not MAJOR.MINOR.PATCH", v)
	}
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 || strconv.Itoa(n) != p {
			return nil, rev, fmt.Errorf("info.version %q is not MAJOR.MINOR.PATCH", v)
		}
		rev[i] = n
	}
	return doc, rev, nil
}

// judge is "" when the new revision covers the changes, else what is wrong.
func judge(old, rev revision, changes []change) string {
	breaking := false
	for _, c := range changes {
		breaking = breaking || c.breaking
	}
	switch {
	case rev.less(old):
		return fmt.Sprintf("the revision went back from %s to %s", old, rev)
	case rev[0] > old[0]:
		return ""
	case breaking:
		return fmt.Sprintf("a breaking change needs a new major revision (%s -> %d.0.0, the file says %s)", old, old[0]+1, rev)
	case len(changes) > 0 && rev[1] <= old[1]:
		return fmt.Sprintf("an additive change needs a new minor revision (%s -> %d.%d.0, the file says %s)",
			old, old[0], old[1]+1, rev)
	}
	return ""
}
