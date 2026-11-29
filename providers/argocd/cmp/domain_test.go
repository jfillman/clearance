package main

import (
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
