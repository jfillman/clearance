package file

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

const fixture = `apiVersion: clearance.directory/v1
groups:
  team-web:
    members: [user:alice, user:Bob]
  team-data:
    members: [user:bob, user:carol]
  team-empty:
    members: []
apps:
  web:
    owner: team-web
  pipeline:
    owner: team-data
  orphan:
    owner: team-empty
`

func load(t *testing.T, doc string) *Directory {
	t.Helper()
	s, err := Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	d := &Directory{}
	d.set(s)
	return d
}

func TestLookups(t *testing.T) {
	d := load(t, fixture)
	ctx := context.Background()
	for _, c := range []struct {
		person string
		groups []string
		apps   []string
	}{
		{"user:alice", []string{"group:default/team-web"}, []string{"web"}},
		{"user:bob", []string{"group:default/team-data", "group:default/team-web"}, []string{"pipeline", "web"}}, // two groups
		{"user:BOB", []string{"group:default/team-data", "group:default/team-web"}, []string{"pipeline", "web"}},
		{"user:nobody", nil, nil},
		{"alice", nil, nil},
		{"github:alice", nil, nil},
		{"user:", nil, nil},
	} {
		if g := d.Groups(ctx, c.person); !reflect.DeepEqual(g, c.groups) {
			t.Errorf("Groups(%s) = %v, want %v", c.person, g, c.groups)
		}
		if a := d.Apps(ctx, c.person); !reflect.DeepEqual(a, c.apps) {
			t.Errorf("Apps(%s) = %v, want %v", c.person, a, c.apps)
		}
	}
	for app, want := range map[string]string{"web": "group:default/team-web", "orphan": "group:default/team-empty", "missing": ""} {
		if o := d.OwnerOf(ctx, app); o != want {
			t.Errorf("OwnerOf(%s) = %q, want %q", app, o, want)
		}
	}
	// An app whose owner group is empty: nobody owns it, and doctor says so.
	for _, u := range []string{"alice", "bob", "carol"} {
		for _, a := range d.Apps(ctx, "user:"+u) {
			if a == "orphan" {
				t.Errorf("%s owns an app whose group is empty", u)
			}
		}
	}
	var kinds []string
	for _, w := range d.Snapshot().Warnings([]string{"web", "unlisted"}) {
		kinds = append(kinds, w.Kind+":"+w.Subject)
	}
	want := []string{"empty-owner-group:orphan", "no-owner:unlisted"}
	if !reflect.DeepEqual(kinds, want) {
		t.Errorf("warnings = %v, want %v", kinds, want)
	}
}

func TestNoSnapshotAnswersNothing(t *testing.T) {
	d := &Directory{}
	if d.Groups(context.Background(), "user:a") != nil || d.OwnerOf(context.Background(), "web") != "" || d.Apps(context.Background(), "user:a") != nil {
		t.Fatal("an empty directory answered")
	}
}

func TestParseRefusals(t *testing.T) {
	head := "apiVersion: clearance.directory/v1\n"
	for name, c := range map[string]struct{ doc, want string }{
		"no apiVersion":       {"groups: {}\n", "apiVersion is required"},
		"wrong apiVersion":    {"apiVersion: other/v1\n", "apiVersion must be"},
		"unknown top field":   {head + "teams: {}\n", `unknown field "teams"`},
		"unknown group field": {head + "groups:\n  a:\n    members: []\n    owner: x\n", `group "a": unknown field "owner"`},
		"unknown app field":   {head + "groups:\n  a:\n    members: []\napps:\n  w:\n    owner: a\n    tier: 3\n", `app "w": unknown field "tier"`},
		"bad member form":     {head + "groups:\n  a:\n    members: [alice]\n", `member "alice" is not in the form user:<login>`},
		"service member":      {head + "groups:\n  a:\n    members: [\"github:ci\"]\n", `member "github:ci"`},
		"member listed twice": {head + "groups:\n  a:\n    members: [user:x, user:X]\n", "listed twice"},
		"undefined owner":     {head + "groups:\n  a:\n    members: []\napps:\n  w:\n    owner: b\n", `owned by group "b", which is not defined`},
		"app without owner":   {head + "apps:\n  w: {}\n", `app "w" has no owner`},
		"repeated group":      {head + "groups:\n  a:\n    members: []\n  a:\n    members: []\n", `repeated key "a"`},
		"repeated top key":    {head + "groups: {}\ngroups: {}\n", `repeated key "groups"`},
		"alias":               {head + "groups:\n  a: &x\n    members: []\n  b: *x\n", "anchors and aliases"},
		"bad group name":      {head + "groups:\n  Team_X:\n    members: []\n", "not a lowercase name"},
		"members not a list":  {head + "groups:\n  a:\n    members: user:x\n", "members must be a list"},
		"two documents":       {head + "---\n" + head, "more than one"},
		"not a mapping":       {"- a\n", "must be a mapping"},
		"later doc is broken": {head + "---\na: [\n", "not YAML"},
		"scalar anchor":       {head + "groups:\n  a:\n    members: [&m user:x]\n", "anchors and aliases"},
		"anchor on a mapping": {head + "groups: {}\napps: &x {}\n", "anchors and aliases"},
		"not yaml":            {"a: [\n", "not YAML"},
		"too large":           {head + "#" + strings.Repeat("x", MaxBytes), "larger than"},
	} {
		_, err := Parse([]byte(c.doc))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want it to name %q", name, err, c.want)
		}
	}
}

func TestPollKeepsLastGood(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dir.yaml")
	write := func(s string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(fixture)
	l := NewLoader(path, nil)
	first, err := l.Load()
	if err != nil {
		t.Fatal(err)
	}
	var recorded []string
	l.OnChange = func(_ context.Context, s *Snapshot, publish func()) error {
		recorded = append(recorded, s.Hash)
		publish()
		return nil
	}
	ctx := context.Background()

	l.Poll(ctx) // same file: nothing
	if len(recorded) != 0 {
		t.Fatalf("recorded an unchanged file: %v", recorded)
	}
	write("apiVersion: clearance.directory/v1\ngroups:\n  a:\n    members: [user:x\n")
	l.Poll(ctx)
	if len(recorded) != 0 || l.Dir.Snapshot().Hash != first.Hash {
		t.Fatalf("an invalid file took effect or was recorded: %v", recorded)
	}
	if st := l.Status(); st.Error == "" || st.Hash != first.Hash {
		t.Fatalf("status = %+v", st)
	}
	write(strings.Replace(fixture, "user:alice", "user:dana", 1))
	l.Poll(ctx)
	if len(recorded) != 1 || l.Dir.Snapshot().Hash != recorded[0] || l.Status().Error != "" {
		t.Fatalf("a valid change: recorded %v, status %+v", recorded, l.Status())
	}
	if g := l.Dir.Groups(ctx, "user:dana"); len(g) != 1 {
		t.Fatalf("dana's groups = %v", g)
	}
}

// Apps reads groups and owners from one snapshot: with two files in play, each answer comes wholly from one of them.
func TestAppsAndGroupsUseOneSnapshot(t *testing.T) {
	a, err := Parse([]byte(fixture))
	if err != nil {
		t.Fatal(err)
	}
	b, err := Parse([]byte(strings.Replace(fixture, "[user:alice, user:Bob]", "[user:Bob]", 1)))
	if err != nil {
		t.Fatal(err)
	}
	if g := groupsIn(a, "user:alice"); len(g) != 1 {
		t.Fatalf("alice in a: %v", g)
	}
	if g, ap := groupsIn(b, "user:alice"), appsIn(b, "user:alice"); g != nil || ap != nil {
		t.Fatalf("alice removed in b still has %v %v", g, ap)
	}
	if ap := appsIn(a, "user:alice"); !reflect.DeepEqual(ap, []string{"web"}) {
		t.Fatalf("alice's apps in a: %v", ap)
	}
	d := &Directory{}
	d.set(a)
	if d.Apps(context.Background(), "user:alice")[0] != "web" {
		t.Fatal("Apps through the directory")
	}
}

// A change whose record fails does not stay published; one whose record is written publishes inside OnChange.
func TestPollPublishesInsideTheRecordAndRestoresOnFailure(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dir.yaml")
	write := func(s string) {
		if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(fixture)
	l := NewLoader(path, nil)
	first, _ := l.Load()
	ctx := context.Background()
	write(strings.Replace(fixture, "user:alice", "user:dana", 1))
	l.OnChange = func(_ context.Context, s *Snapshot, publish func()) error {
		if l.Dir.Snapshot().Hash != first.Hash {
			t.Error("published before OnChange")
		}
		publish()
		return context.DeadlineExceeded
	}
	l.Poll(ctx)
	if l.Dir.Snapshot().Hash != first.Hash || l.Status().Error == "" {
		t.Fatalf("a failed record left the new file in force: %+v", l.Status())
	}
	l.OnChange = func(_ context.Context, s *Snapshot, publish func()) error { publish(); return nil }
	l.Poll(ctx)
	if l.Dir.Snapshot().Hash == first.Hash || l.Status().Error != "" {
		t.Fatalf("retry: %+v", l.Status())
	}
}

// A lookup that arrives after publish waits for the record's outcome: when the record fails it never sees the
// candidate, and Status does not wait at all.
func TestLookupNeverSeesAnUnrecordedSnapshot(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dir.yaml")
	write := func(s string) {
		if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(fixture)
	l := NewLoader(path, nil)
	first, _ := l.Load()
	write(strings.Replace(fixture, "user:alice", "user:dana", 1))
	seen := make(chan string, 1)
	l.OnChange = func(_ context.Context, s *Snapshot, publish func()) error {
		publish()
		go func() { seen <- l.Dir.Snapshot().Hash }()
		time.Sleep(50 * time.Millisecond) // the reader is waiting
		if st := l.Status(); st.Hash != first.Hash {
			t.Errorf("status during the hold: %+v", st)
		}
		return context.DeadlineExceeded
	}
	l.Poll(context.Background())
	if h := <-seen; h != first.Hash {
		t.Fatalf("a lookup saw the unrecorded snapshot %s", h)
	}
}
