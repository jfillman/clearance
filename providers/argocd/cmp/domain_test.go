package main

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/product"
)

// N-7: the stamp's prefixes follow the migration step, the hash does not depend on them, and a tenant-written gate
// annotation under either prefix is never trusted.
func TestTheStampFollowsTheMigrationStep(t *testing.T) {
	const d = "clearance.example"
	doc := "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: a, annotations: {clearance.example/rendered: forged, clearance.example/grant: forged, keep: me}}\ndata: {a: b}\n"
	for _, tc := range []struct {
		step           string
		domain         string
		legacy, newOne bool
	}{{"", "", true, false}, {"1", d, true, false}, {"2", d, true, true}, {"3", d, false, true}} {
		m, err := product.NewMigration(tc.domain, tc.step)
		if err != nil {
			t.Fatal(err)
		}
		tree, err := CanonicalizeFor([]byte(doc), "dest", nil, m)
		if err != nil {
			t.Fatal(err)
		}
		tree.Stamp("ch-1")
		a := ann(tree.Emitted[0])
		h := tree.Hashes[tree.Keys[0]]
		if got := a["clearance.hangar.io/rendered"] == h && a["clearance.hangar.io/grant"] == "ch-1"; got != tc.legacy {
			t.Errorf("step %q: legacy stamp %v, want %v (%v)", tc.step, got, tc.legacy, a)
		}
		if tc.domain == "" {
			if a["clearance.example/rendered"] != "forged" {
				t.Errorf("no domain: a key outside the gate's prefix is the tenant's, untouched: %v", a)
			}
			continue
		}
		if got := a["clearance.example/rendered"] == h && a["clearance.example/grant"] == "ch-1"; got != tc.newOne {
			t.Errorf("step %s: new stamp %v, want %v (%v)", tc.step, got, tc.newOne, a)
		}
		if !tc.newOne && (a["clearance.example/rendered"] != nil || a["clearance.example/grant"] != nil) {
			t.Errorf("step %s: a forged product-domain stamp survived: %v", tc.step, a)
		}
		if !tc.legacy && a["clearance.hangar.io/rendered"] != nil {
			t.Errorf("step %s: a legacy stamp at step 3: %v", tc.step, a)
		}
		if a["keep"] != "me" {
			t.Errorf("step %s: a tenant annotation was dropped: %v", tc.step, a)
		}
	}
	// The hash is the same at every step (the prefix is not part of it).
	var roots []string
	for _, s := range []string{"1", "2", "3"} {
		m, _ := product.NewMigration(d, s)
		tree, _ := CanonicalizeFor([]byte(doc), "dest", nil, m)
		roots = append(roots, tree.Root)
	}
	if roots[0] != roots[1] || roots[1] != roots[2] {
		t.Fatalf("the root depends on the step: %v", roots)
	}
}

// A cached render or last-known-good stream is stamped for one step: the keys change with the migration (a stream
// stamped at step 1 is never served at step 3), and stay what they were with none.
func TestTheCacheKeysFollowTheMigration(t *testing.T) {
	cfg := Config{RenderCacheTTL: 1, Revision: "0123456789012345678901234567890123456789", AppName: "a", Destination: "d"}
	none := renderKey(cfg)
	lkgNone := lkgHash(cfg, "c")
	if none == "" {
		t.Fatal("no render key")
	}
	seen := map[string]bool{none: true}
	lseen := map[string]bool{lkgNone: true}
	for _, s := range []string{"1", "2", "3"} {
		m, _ := product.NewMigration("clearance.example", s)
		c := cfg
		c.Product = m
		if k := renderKey(c); seen[k] {
			t.Errorf("step %s: the render key did not change", s)
		} else {
			seen[k] = true
		}
		if k := lkgHash(c, "c"); lseen[k] {
			t.Errorf("step %s: the last-known-good key did not change", s)
		} else {
			lseen[k] = true
		}
	}
	legacy, _ := product.NewMigration("", "3")
	c := cfg
	c.Product = legacy
	if renderKey(c) != none || lkgHash(c, "c") != lkgNone {
		t.Error("no migration changed the keys")
	}
}

// The plugin, run as Argo CD runs it, warns once on stderr when no product domain is set, with the line that keeps
// today's names; with one set, the legacy domain by name included, it does not. The run fails after its settings are read
// (exit 1, not 2): the source is empty and no core answers.
func TestThePluginWarnsOnceWhenNoProductDomainIsSet(t *testing.T) {
	for domain, want := range map[string]int{"": 1, "clearance.hangar.io": 0, "clearance.example": 0} {
		c := exec.Command(os.Args[0], "-test.run=^$")
		c.Dir = t.TempDir()
		c.Env = []string{"CMP_TEST_MAIN=1", "PATH=" + os.Getenv("PATH"), "HOME=" + c.Dir}
		m := baseEnv()
		m["CLEARANCE_URL"], m["CLEARANCE_CMP_CACHE_DIR"], m["CLEARANCE_PRODUCT_DOMAIN"] = "http://127.0.0.1:1", t.TempDir(), domain
		delete(m, "PARAM_CHARTREPO") // no chart: nothing is fetched
		delete(m, "PARAM_CHARTREVISION")
		for k, v := range m {
			c.Env = append(c.Env, k+"="+v)
		}
		var stderr bytes.Buffer
		c.Stderr = &stderr
		err := c.Run()
		var ee *exec.ExitError
		if !errors.As(err, &ee) || ee.ExitCode() != 1 {
			t.Fatalf("domain %q: %v, want exit 1\n%s", domain, err, stderr.String())
		}
		if got := strings.Count(stderr.String(), "the product domain is not set"); got != want {
			t.Errorf("domain %q: %d warning(s), want %d\n%s", domain, got, want, stderr.String())
		}
		if want == 1 && !strings.Contains(stderr.String(), "clearance-cmp: WARNING the product domain is not set") ||
			want == 1 && !strings.Contains(stderr.String(), "set CLEARANCE_PRODUCT_DOMAIN=clearance.hangar.io before") {
			t.Errorf("the warning does not give the line:\n%s", stderr.String())
		}
	}
}
