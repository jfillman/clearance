package render

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func write(t *testing.T, dir, name, body string) {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestLoadDirEmptyAndMissingAreEmptySets(t *testing.T) {
	file := filepath.Join(t.TempDir(), "f.yaml")
	if err := os.WriteFile(file, []byte("kind: A\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, dir := range map[string]string{"empty": "", "missing": filepath.Join(t.TempDir(), "nope"), "a file": file} {
		s, err := LoadDir(dir)
		if err != nil || s == nil || len(s) != 0 {
			t.Errorf("%s: %v, %v", name, s, err)
		}
	}
}

func TestLoadDirRefusals(t *testing.T) {
	cases := map[string]string{
		"malformed yaml": "kind: [unclosed\n",
		"bad json":       "{\"kind\": ",
	}
	for name, body := range cases {
		dir := t.TempDir()
		write(t, dir, "bad.yaml", body)
		if _, err := LoadDir(dir); err == nil || !strings.Contains(err.Error(), "bad.yaml") {
			t.Errorf("%s: err %v, want one naming the file", name, err)
		}
	}
	// an unreadable file is an error too
	dir := t.TempDir()
	write(t, dir, "x.yaml", "kind: A\n")
	if err := os.Chmod(filepath.Join(dir, "x.yaml"), 0); err != nil {
		t.Fatal(err)
	}
	if f, err := os.Open(filepath.Join(dir, "x.yaml")); err == nil {
		f.Close() // running as a user who can read anything
	} else if _, err := LoadDir(dir); err == nil {
		t.Error("unreadable file: no error")
	}
}

func TestLoadDirSkipsWhatIsNotAnObject(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "ok.yml", "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: a, namespace: n}\n")
	write(t, dir, "notes.txt", "apiVersion: v1\nkind: ConfigMap\nmetadata: {name: ignored}\n")
	write(t, dir, "sub/two.json", `{"apiVersion":"v1","kind":"Secret","metadata":{"name":"b"}}`)
	write(t, dir, "skip.yaml", "- a\n- b\n---\nkind: NoVersion\nmetadata: {name: c}\n---\napiVersion: v1\nkind: NoName\n---\napiVersion: v1\nkind: NoName2\nmetadata: {name: ''}\n")
	write(t, dir, "list.yaml", "apiVersion: v1\nkind: ConfigMapList\nitems:\n- apiVersion: v1\n  kind: ConfigMap\n  metadata: {name: l1}\n- not a map\n- {apiVersion: v1, kind: ConfigMap, metadata: {name: l2}}\n")
	write(t, dir, "badlist.yaml", "apiVersion: v1\nkind: FooList\nitems: nope\nmetadata: {name: whole}\n")
	s, err := LoadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for k := range s {
		got = append(got, strings.Join(k[:], "|"))
	}
	want := map[string]bool{"v1|ConfigMap|n|a": true, "v1|Secret||b": true, "v1|ConfigMap||l1": true, "v1|ConfigMap||l2": true, "v1|FooList||whole": true}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for _, g := range got {
		if !want[g] {
			t.Errorf("unexpected %s", g)
		}
	}
}

func TestKeyLess(t *testing.T) {
	a, b := Key{"a", "b", "c", "d"}, Key{"a", "b", "c", "e"}
	if !a.less(b) || b.less(a) || a.less(a) {
		t.Error("ordering wrong")
	}
	if !(Key{"a"}).less(Key{"b"}) {
		t.Error("first element should decide")
	}
}

func TestKeyStringForms(t *testing.T) {
	set := Set{}
	err := Add(set, []byte("apiVersion: v1\nkind: ConfigMap\nmetadata: {name: k}\ndata:\n  true: a\n  null: b\n  12: c\n  1.5: d\n  2001-02-03: e\n  false: f\n"))
	if err != nil {
		t.Fatal(err)
	}
	d := set[Key{"v1", "ConfigMap", "", "k"}].Value.(map[string]any)["data"].(map[string]any)
	for _, k := range []string{"true", "false", "null", "12", "1.5", "2001-02-03"} {
		if _, ok := d[k]; !ok {
			t.Errorf("key %q missing in %v", k, d)
		}
	}
}

func TestNonStringMetadataFieldsAreStringified(t *testing.T) {
	set := Set{}
	if err := Add(set, []byte("apiVersion: v1\nkind: ConfigMap\nmetadata: {name: 123, namespace: yes}\n")); err != nil {
		t.Fatal(err)
	}
	if len(set) != 1 {
		t.Fatalf("%v", set)
	}
	for k := range set {
		if k[3] != "123" || k[2] != "True" {
			t.Errorf("key %v", k)
		}
	}
}

func TestTooManyError(t *testing.T) {
	e := &TooMany{N: 2001}
	if got := e.Error(); !strings.Contains(got, "2001") || !strings.Contains(got, "2000") {
		t.Errorf("%q", got)
	}
}

func TestObjectsRefusesMoreThanMaxObjects(t *testing.T) {
	after := Set{}
	for i := 0; i <= MaxObjects; i++ {
		after[Key{"v1", "ConfigMap", "", "n" + strings.Repeat("x", i%7) + string(rune('a'+i%26)) + itoa(i)}] = Doc{Value: map[string]any{"i": i}}
	}
	_, err := Objects(Set{}, after)
	var tm *TooMany
	if !errors.As(err, &tm) || tm.N != MaxObjects+1 {
		t.Fatalf("err %v", err)
	}
	// exactly MaxObjects is allowed
	for k := range after {
		delete(after, k)
		break
	}
	if out, err := Objects(Set{}, after); err != nil || len(out) != MaxObjects {
		t.Fatalf("%d, %v", len(out), err)
	}
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b []byte
	for ; i > 0; i /= 10 {
		b = append([]byte{byte('0' + i%10)}, b...)
	}
	return string(b)
}

func TestObjectsOps(t *testing.T) {
	k1, k2, k3, k4 := Key{"v1", "A", "", "added"}, Key{"v1", "A", "", "gone"}, Key{"v1", "A", "", "same"}, Key{"v1", "A", "", "chg"}
	before := Set{k2: {Value: map[string]any{"x": 1}}, k3: {Value: map[string]any{"x": 1}}, k4: {Value: map[string]any{"x": 1, "y": 2}}}
	after := Set{k1: {Value: map[string]any{"x": 1}}, k3: {Value: map[string]any{"x": 1}}, k4: {Value: map[string]any{"x": 2, "y": 2}}}
	out, err := Objects(before, after)
	if err != nil {
		t.Fatal(err)
	}
	var ops []string
	for _, o := range out {
		ops = append(ops, o.Name+"="+o.Op)
		if o.Name == "chg" && !reflect.DeepEqual(o.Fields, []string{"/x"}) {
			t.Errorf("fields %v", o.Fields)
		}
		if o.Name != "chg" && len(o.Fields) != 0 {
			t.Errorf("%s fields %v", o.Name, o.Fields)
		}
	}
	if !reflect.DeepEqual(ops, []string{"added=added", "chg=changed", "gone=removed"}) {
		t.Errorf("%v", ops)
	}
}

func TestObjectsCapsFieldsAtMaxFields(t *testing.T) {
	a, b := map[string]any{}, map[string]any{}
	for i := 0; i < MaxFields+50; i++ {
		a["k"+itoa(i)] = 1
		b["k"+itoa(i)] = 2
	}
	k := Key{"v1", "A", "", "big"}
	out, err := Objects(Set{k: {Value: a}}, Set{k: {Value: b}})
	if err != nil || len(out) != 1 || len(out[0].Fields) != MaxFields {
		t.Fatalf("%v %v", out, err)
	}
}

func TestObjectsGivesModelValuesOnlyForKServe(t *testing.T) {
	mk := func(uri string) Doc {
		return Doc{Value: map[string]any{"spec": map[string]any{"predictor": map[string]any{"model": map[string]any{"storageUri": uri}}}}}
	}
	for apiv, want := range map[string]int{"serving.kserve.io/v1beta1": 1, "example.io/v1": 0} {
		k := Key{apiv, "InferenceService", "ns", "m"}
		out, err := Objects(Set{k: mk("s3://a")}, Set{k: mk("s3://b")})
		if err != nil || len(out) != 1 || len(out[0].Values) != want {
			t.Errorf("%s: %+v %v", apiv, out, err)
		}
	}
}

func TestDiffPointersTypeChangesAndLists(t *testing.T) {
	cases := []struct {
		name string
		a, b any
		want []string
	}{
		{"scalar root", 1, 2, []string{"/"}},
		{"equal root", "x", "x", nil},
		{"map to list", map[string]any{"a": map[string]any{"b": 1}}, map[string]any{"a": []any{1}}, []string{"/a"}},
		{"list longer", []any{1}, []any{1, 2, 3}, []string{"/1", "/2"}},
		{"list shorter", []any{1, 2}, []any{1}, []string{"/1"}},
		{"escaped keys", map[string]any{"a/b": 1, "c~d": 1}, map[string]any{"a/b": 2, "c~d": 1, "e": 1}, []string{"/a~1b", "/e"}},
		{"removed key", map[string]any{"a": 1}, map[string]any{}, []string{"/a"}},
	}
	for _, c := range cases {
		if got := DiffPointers(c.a, c.b, ""); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

func TestIsModelField(t *testing.T) {
	for p, want := range map[string]bool{
		"/spec/predictor/model/storageUri":       true,
		"/spec/predictor/model/modelFormat/name": true,
		"/spec/predictor/model/runtime":          true,
		"/spec/predictor/model/storageUriX":      false,
		"/spec/predictor/replicas":               false,
		"":                                       false,
	} {
		if got := IsModelField(p); got != want {
			t.Errorf("%q: %v", p, got)
		}
	}
}

func TestStringAtRefusals(t *testing.T) {
	doc := map[string]any{"a": []any{"x", map[string]any{"b/c": "y", "d~e": "z"}}, "n": 1}
	cases := []struct {
		ptr  string
		want string
		ok   bool
	}{
		{"/a/0", "x", true},
		{"/a/1/b~1c", "y", true},
		{"/a/1/d~0e", "z", true},
		{"/a/2", "", false},
		{"/a/-1", "", false},
		{"/a/zz", "", false},
		{"/n", "", false},
		{"/n/deeper", "", false},
		{"/missing", "", false},
	}
	for _, c := range cases {
		got, ok := stringAt(doc, c.ptr)
		if got != c.want || ok != c.ok {
			t.Errorf("%s: %q,%v", c.ptr, got, ok)
		}
	}
}

func TestModelValuesBounds(t *testing.T) {
	long := strings.Repeat("x", MaxValueLen+10)
	old := map[string]any{"a": map[string]any{"storageUri": long}}
	nw := map[string]any{"a": map[string]any{"storageUri": "short"}}
	got := ModelValues(old, nw, []string{"/a/storageUri"})
	if len(got) != 1 || len(got[0].From) != MaxValueLen || got[0].To != "short" {
		t.Fatalf("%+v", got)
	}
	// unchanged, non-model and non-string fields are left out
	if got := ModelValues(old, old, []string{"/a/storageUri", "/a/other"}); len(got) != 0 {
		t.Errorf("%+v", got)
	}
	if got := ModelValues(map[string]any{"storageUri": 1}, map[string]any{"storageUri": 2}, []string{"/storageUri"}); len(got) != 0 {
		t.Errorf("%+v", got)
	}
	// at most MaxFieldValues
	o, n := map[string]any{}, map[string]any{}
	var ptrs []string
	for i := 0; i < MaxFieldValues+3; i++ {
		k := "m" + itoa(i)
		o[k] = map[string]any{"runtime": "a"}
		n[k] = map[string]any{"runtime": "b"}
		ptrs = append(ptrs, "/"+k+"/runtime")
	}
	if got := ModelValues(o, n, ptrs); len(got) != MaxFieldValues {
		t.Errorf("%d values", len(got))
	}
}

func TestChangedFiles(t *testing.T) {
	before, after := t.TempDir(), t.TempDir()
	write(t, before, "same.yaml", "a")
	write(t, after, "same.yaml", "a")
	write(t, before, "mod.yaml", "a")
	write(t, after, "mod.yaml", "b")
	write(t, before, "sub/gone.yaml", "a")
	write(t, after, "new.yaml", "a")
	got, err := ChangedFiles(before, after)
	if err != nil || !reflect.DeepEqual(got, []string{"mod.yaml", "new.yaml", "sub/gone.yaml"}) {
		t.Fatalf("%v %v", got, err)
	}
	// identical, missing and empty dirs give a non-nil empty list
	for _, c := range [][2]string{{before, before}, {"", ""}, {filepath.Join(before, "nope"), ""}} {
		got, err := ChangedFiles(c[0], c[1])
		if err != nil || got == nil || len(got) != 0 {
			t.Errorf("%v: %#v %v", c, got, err)
		}
	}
	got, _ = ChangedFiles("", after)
	if len(got) != 3 {
		t.Errorf("%v", got)
	}
}

func TestObjectDigestIsStable(t *testing.T) {
	a := ObjectDigest(Doc{Value: map[string]any{"b": 1, "a": "é"}})
	b := ObjectDigest(Doc{Value: map[string]any{"a": "é", "b": 1}})
	if a != b || len(a) != 64 || a != strings.ToLower(a) {
		t.Errorf("%s %s", a, b)
	}
	if a == ObjectDigest(Doc{Value: map[string]any{"a": "e", "b": 1}}) {
		t.Error("different documents share a digest")
	}
}
