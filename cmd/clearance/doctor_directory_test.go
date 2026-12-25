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

// SEP-3: with no file, either name of the catalog URL is a Backstage directory; the new name is reported first.
func TestDoctorDirectoryBackstageNames(t *testing.T) {
	t.Setenv("CLEARANCE_DIRECTORY_FILE", "")
	for _, c := range []struct {
		set  map[string]string
		want string
	}{
		{map[string]string{"BACKSTAGE_URL": "http://catalog.example.com"}, "directory: Backstage (BACKSTAGE_URL); no file to check"},
		{map[string]string{"CLEARANCE_DIRECTORY_URL": "http://catalog.example.com"}, "directory: Backstage (CLEARANCE_DIRECTORY_URL); no file to check"},
		{map[string]string{"CLEARANCE_DIRECTORY_URL": "http://a.example.com", "BACKSTAGE_URL": "http://b.example.com"}, "(CLEARANCE_DIRECTORY_URL)"},
	} {
		t.Setenv("BACKSTAGE_URL", c.set["BACKSTAGE_URL"])
		t.Setenv("CLEARANCE_DIRECTORY_URL", c.set["CLEARANCE_DIRECTORY_URL"])
		var out, errb bytes.Buffer
		if code := cli.Main(context.Background(), []string{"doctor", "directory"}, &out, &errb); code != 0 || !strings.Contains(out.String(), c.want) {
			t.Errorf("%v: %d %q %q", c.set, code, out.String(), errb.String())
		}
	}
}

// People with an email address and no login are named on the terminal, and only counted in a support bundle.
func TestDoctorDirectoryPeopleWithoutALogin(t *testing.T) {
	path := filepath.Join(t.TempDir(), "directory.yaml")
	_ = os.WriteFile(path, []byte("apiVersion: clearance.directory/v1\ngroups:\n  a:\n    members: [user:erin@example.com, user:fay@example.com, user:gus]\napps:\n  web:\n    owner: a\n"), 0o600)
	t.Setenv("CLEARANCE_DIRECTORY_FILE", path)
	t.Setenv("CLEARANCE_APPROVER_ALIASES", "fay@example.com=fay")
	var out, errb bytes.Buffer
	if code := cli.Main(context.Background(), []string{"doctor", "directory"}, &out, &errb); code != 0 ||
		strings.Count(out.String(), "[email-only]") != 1 || !strings.Contains(out.String(), "user:erin@example.com has no login") {
		t.Errorf("the terminal: %d %s%s", code, out.String(), errb.String())
	}
	if text := doctorText(); !strings.Contains(text, "1 of 3 people have an email address and no login") || strings.Contains(text, "erin") {
		t.Errorf("the support bundle: %s", text)
	}
	t.Setenv("CLEARANCE_APPROVER_ALIASES", "erin@example.com=erin;fay@example.com") // the second group is no pair
	if text := doctorText(); !strings.Contains(text, "group 2 has fewer than two names") || strings.Contains(text, "fay") {
		t.Errorf("the support bundle with a wrong alias: %s", text)
	}
}
