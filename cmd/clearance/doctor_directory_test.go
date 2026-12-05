package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/cli"
)

func TestDoctorDirectory(t *testing.T) {
	dir := t.TempDir()
	good, bad := filepath.Join(dir, "good.yaml"), filepath.Join(dir, "bad.yaml")
	_ = os.WriteFile(good, []byte("apiVersion: clearance.directory/v1\ngroups:\n  a:\n    members: []\napps:\n  web:\n    owner: a\n"), 0o600)
	_ = os.WriteFile(bad, []byte("apiVersion: clearance.directory/v1\ngroups:\n  a:\n    members: [alice]\n"), 0o600)
	run := func(args ...string) (int, string) {
		var out, errb bytes.Buffer
		code := cli.Main(context.Background(), append([]string{"doctor", "directory"}, args...), &out, &errb)
		return code, out.String() + errb.String()
	}
	if code, out := run("--file", good, "--apps", "web,other"); code != 0 ||
		!strings.Contains(out, "empty-owner-group") || !strings.Contains(out, `app "other" has no owner`) {
		t.Fatalf("good: %d %s", code, out)
	}
	if code, out := run("--file", bad); code != 1 || !strings.Contains(out, `member "alice" is not in the form user:<login>`) {
		t.Fatalf("bad: %d %s", code, out)
	}
}
