package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// The license check: every module this binary is built from (go list -deps) ships a license file that reads as one of
// the permissive licenses the project allows. A new dependency with another license, or none, fails here.
func TestEveryDependencyHasAnAllowedLicense(t *testing.T) {
	out, err := exec.Command("go", "list", "-deps", "-f", "{{with .Module}}{{if not .Main}}{{.Path}} {{.Dir}}{{end}}{{end}}", ".").Output()
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			t.Fatalf("go list: %v: %s", err, ee.Stderr)
		}
		t.Fatalf("go list: %v", err) // never a skip: a broken module graph must not pass the licence check
	}
	seen := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if path, dir, ok := strings.Cut(line, " "); ok {
			seen[path] = dir
		}
	}
	if len(seen) < 5 {
		t.Fatalf("only %d modules found: %v", len(seen), seen)
	}
	paths := make([]string, 0, len(seen))
	for p := range seen {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		lic := licenseOf(seen[p])
		t.Logf("%-55s %s", p, lic)
		if lic == "" {
			t.Errorf("%s: no license file, or one that is not Apache-2.0, BSD-2-Clause, BSD-3-Clause or MIT", p)
		}
	}
}

func licenseOf(dir string) string {
	for _, n := range []string{"LICENSE", "LICENSE.txt", "LICENSE.md", "COPYING"} {
		b, err := os.ReadFile(filepath.Join(dir, n))
		if err != nil {
			continue
		}
		s := string(b)
		switch {
		case strings.Contains(s, "Apache License") && strings.Contains(s, "Version 2.0"):
			return "Apache-2.0"
		case strings.Contains(s, "Permission is hereby granted, free of charge"):
			return "MIT"
		case strings.Contains(s, "Redistribution and use in source and binary forms") && strings.Contains(s, "Neither the name"):
			return "BSD-3-Clause"
		case strings.Contains(s, "Redistribution and use in source and binary forms"):
			return "BSD-2-Clause"
		}
	}
	return ""
}
