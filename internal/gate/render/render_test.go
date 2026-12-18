package render

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"
)

// golden is register.py's own output over testdata/manifests (testdata/tricky.python.json, written by PyYAML 6.0.3
// and register.load_dir/canonical/images/tree_digest/objects): YAML 1.1 booleans, octal and sexagesimal ints,
// "1e3" as a string, timestamps as str(datetime), merges, big ints, non-ASCII escapes and a List's items.
type golden struct {
	Keys      [][]string          `json:"keys"`
	Canonical map[string]string   `json:"canonical"`
	Images    map[string][]string `json:"images"`
	Tree      string              `json:"tree"`
	Objects   []Object            `json:"objects"`
}

func TestLoadDirMatchesRegisterPy(t *testing.T) {
	raw, err := os.ReadFile("testdata/tricky.python.json")
	if err != nil {
		t.Fatal(err)
	}
	var g golden
	if err := json.Unmarshal(raw, &g); err != nil {
		t.Fatal(err)
	}
	set, err := LoadDir("testdata/manifests")
	if err != nil {
		t.Fatal(err)
	}
	if len(set) != len(g.Keys) || len(set) == 0 {
		t.Fatalf("%d objects, Python found %d", len(set), len(g.Keys))
	}
	for k, d := range set {
		id := strings.Join(k[:], "|")
		if got := canonical(d.Value); got != g.Canonical[id] {
			t.Errorf("%s:\n go %s\n py %s", id, got, g.Canonical[id])
		}
		if got := Images(d); !reflect.DeepEqual(got, g.Images[id]) && !(len(got) == 0 && len(g.Images[id]) == 0) {
			t.Errorf("%s images: %v, Python %v", id, got, g.Images[id])
		}
	}
	// The tree is the manifest-tree digest (not register.py's, which hashed the canonical documents themselves):
	// recomputed here from Python's canonical forms, so the definition is checked independently of TreeDigest.
	var lines []string
	for _, k := range g.Keys {
		sum := sha256.Sum256([]byte(g.Canonical[strings.Join(k, "|")]))
		lines = append(lines, strings.Join(k, "/")+":"+hex.EncodeToString(sum[:]))
	}
	sort.Strings(lines)
	want := sha256.Sum256([]byte(strings.Join(lines, "\n")))
	if got := TreeDigest(set); got != hex.EncodeToString(want[:]) {
		t.Errorf("tree %s, want %x", got, want)
	}
	objs, err := Objects(Set{}, set)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(objs, g.Objects) {
		t.Errorf("objects:\n go %+v\n py %+v", objs, g.Objects)
	}
}

// TestTreeDigestIsGlidepaths: the manifest-tree digest of testdata/parity is the tree Glidepath's clearance-gate check
// computes for the same render (its Python, run over app.yaml with PyYAML 6.0.3 on 2026-11-03:
// sha256("\n".join(sorted(f"{apiVersion}/{kind}/{namespace}/{name}:{sha256(canonical json)}")))), so `clearance
// register`, the Tekton check and the Argo CD plugin bind a change to the same digest.
func TestTreeDigestIsGlidepaths(t *testing.T) {
	set, err := LoadDir("testdata/parity")
	if err != nil {
		t.Fatal(err)
	}
	objects := map[string]string{
		"apps/v1/Deployment/app-shop-prod/shop":                 "6bf2a416cc8bf2abebca0dda6c0f4793e284dfc3b04964e4178b98c5e3916a7a",
		"rbac.authorization.k8s.io/v1/ClusterRole//shop-reader": "2f8966b1556655c957622a418fd2aa4b1680078ed800bf2d4260f7ab67deab24",
		"v1/Service/app-shop-prod/shop":                         "d677c244ccd9ce9bdeaa0f00ae94da8e3620bf88b64e6a249a36662fd29f01bb",
	}
	if len(set) != len(objects) {
		t.Fatalf("%d objects, want %d", len(set), len(objects))
	}
	for k, d := range set {
		if got, want := ObjectDigest(d), objects[strings.Join(k[:], "/")]; got != want {
			t.Errorf("%v: %s, Glidepath %s", k, got, want)
		}
	}
	if got := TreeDigest(set); got != "27cbba8e2f2c096b28ffba850f594304e273c79145fd8f8e7ed3ee1337ec1238" {
		t.Errorf("tree %s", got)
	}
	// The order objects are read in does not matter; an empty render is sha256 of nothing.
	if got := TreeDigest(Set{}); got != "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" {
		t.Errorf("empty tree %s", got)
	}
}

func TestSafeLoaderRefusals(t *testing.T) {
	for _, doc := range []string{"a: =\n", "a: !!python/object:os.system x\n", "a: !custom x\n", "a: 2026-02-31\n", "a: !!bool foo\n"} {
		if err := Add(Set{}, []byte(doc)); err == nil {
			t.Errorf("%q loaded; PyYAML's SafeLoader refuses it", doc)
		}
	}
}

func TestDiffPointers(t *testing.T) {
	a := map[string]any{"a": map[string]any{"b/c": int64(1), "x~": []any{int64(1), int64(2)}}, "same": true}
	b := map[string]any{"a": map[string]any{"b/c": 1.0, "x~": []any{int64(1)}, "new": "n"}, "same": true}
	if got := DiffPointers(a, b, ""); !reflect.DeepEqual(got, []string{"/a/new", "/a/x~0/1"}) {
		t.Fatal(got) // 1 == 1.0, as in Python
	}
	if got := DiffPointers("x", "y", ""); !reflect.DeepEqual(got, []string{"/"}) {
		t.Fatal(got)
	}
}

func FuzzRegisterDiff(f *testing.F) {
	seed, _ := os.ReadFile("testdata/manifests/tricky.yaml")
	f.Add(seed, []byte("apiVersion: v1\nkind: ConfigMap\nmetadata: {name: tricky, namespace: ns}\ndata: {a: 1}\n"))
	f.Add([]byte("a: &x [*x]\n"), []byte("---\n---\n"))
	f.Add([]byte("apiVersion: v1\nkind: XList\nitems: [{apiVersion: v1, kind: K, metadata: {name: n}, spec: {<<: [{a: 1}, {b: 2}]}}]\n"), []byte{})
	f.Fuzz(func(t *testing.T, before, after []byte) {
		if len(before)+len(after) > 1<<16 {
			return
		}
		b, a := Set{}, Set{}
		if Add(b, before) != nil || Add(a, after) != nil {
			return
		}
		objs, err := Objects(b, a)
		if err != nil {
			return
		}
		again, _ := Objects(b, a)
		if !reflect.DeepEqual(objs, again) {
			t.Fatal("Objects is not deterministic")
		}
		_ = TreeDigest(a)
		if same, _ := Objects(a, a); len(same) != 0 {
			t.Fatal("a set differs from itself", same)
		}
	})
}

func TestAnAliasBombIsRefused(t *testing.T) {
	bomb := "a: &a [x,x,x,x,x,x,x,x,x,x]\nb: &b [*a,*a,*a,*a,*a,*a,*a,*a,*a,*a]\nc: &c [*b,*b,*b,*b,*b,*b,*b,*b,*b,*b]\n" +
		"d: &d [*c,*c,*c,*c,*c,*c,*c,*c,*c,*c]\ne: &e [*d,*d,*d,*d,*d,*d,*d,*d,*d,*d]\nf: &f [*e,*e,*e,*e,*e,*e,*e,*e,*e,*e]\n" +
		"g: &g [*f,*f,*f,*f,*f,*f,*f,*f,*f,*f]\nh: [*g,*g,*g,*g,*g,*g,*g,*g,*g,*g]\n"
	if err := Add(Set{}, []byte(bomb)); err == nil {
		t.Fatal("a billion laughs loaded")
	}
}

func TestModelValuesOfAnInferenceService(t *testing.T) {
	old := map[string]any{"spec": map[string]any{"predictor": map[string]any{"model": map[string]any{
		"storageUri": "s3://m/a", "runtime": "vllm", "modelFormat": map[string]any{"name": "pytorch"}}}}}
	nw := map[string]any{"spec": map[string]any{"predictor": map[string]any{"model": map[string]any{
		"storageUri": "s3://m/b", "runtime": "vllm", "modelFormat": map[string]any{"name": "onnx"}}, "minReplicas": 2.0}}}
	got := ModelValues(old, nw, DiffPointers(old, nw, ""))
	if len(got) != 2 || got[0] != (FieldValue{"/spec/predictor/model/modelFormat/name", "pytorch", "onnx"}) ||
		got[1] != (FieldValue{"/spec/predictor/model/storageUri", "s3://m/a", "s3://m/b"}) {
		t.Fatalf("%+v", got)
	}
	if IsModelField("/spec/predictor/minReplicas") || IsModelField("/spec/storageUriX") {
		t.Fatal("not a model field")
	}
}

func TestAddedModelValuesHaveOnlyTheNewSide(t *testing.T) {
	doc := map[string]any{"spec": map[string]any{"predictor": map[string]any{"minReplicas": "2", "model": map[string]any{
		"storageUri": "s3://m/a", "runtime": "vllm", "modelFormat": map[string]any{"name": "pytorch"}}}}}
	got := AddedModelValues(doc)
	want := []FieldValue{{"/spec/predictor/model/modelFormat/name", "", "pytorch"},
		{"/spec/predictor/model/runtime", "", "vllm"}, {"/spec/predictor/model/storageUri", "", "s3://m/a"}}
	if len(got) != len(want) {
		t.Fatalf("%+v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("%d: %+v, want %+v", i, got[i], want[i])
		}
	}
	if got := AddedModelValues(map[string]any{"spec": map[string]any{"storageUri": 1.0}}); len(got) != 0 {
		t.Errorf("a non-string value: %+v", got)
	}
}

// The redaction comes before the cut: a cut cannot remove the "@" the pattern needs, and a long password is not kept.
func TestModelValuesRedactBeforeTheCut(t *testing.T) {
	long := "https://user:" + strings.Repeat("p", 600) + "@models.example/m"
	got := ModelValues(map[string]any{"storageUri": "s3://a"}, map[string]any{"storageUri": long}, []string{"/storageUri"})
	if len(got) != 1 || got[0].To != "https://REDACTED@models.example/m" {
		t.Fatalf("%+v", got)
	}
	added := AddedModelValues(map[string]any{"spec": map[string]any{"storageUri": "https://u:" + strings.Repeat("q", 520) + "@h/m"}})
	if len(added) != 1 || strings.Contains(added[0].To, "qq") || added[0].To != "https://REDACTED@h/m" {
		t.Fatalf("%+v", added)
	}
	// A value already cut by an older client has no "@" left: the core cannot know it held a password.
	if got := RedactURL("https://user:ppppp"); got != "https://user:ppppp" {
		t.Fatalf("%q", got)
	}
}

// redactCases: the value, what it is shown as, and the secrets that must not appear in it.
var redactCases = []struct {
	in, want string
	secrets  []string
}{
	{"s3://models/llama/v1", "s3://models/llama/v1", nil},
	{"pytorch", "pytorch", nil},
	{"", "", nil},
	{"https://user:pw1@host/m", "https://REDACTED@host/m", []string{"pw1", "user"}},
	{"s3://user:p@ss2@host/x", "s3://REDACTED@host/x", []string{"ss2", "p@ss2"}}, // an unencoded "@" in the password: up to the last one
	{"https://host/path/a@b/c", "https://host/path/a@b/c", nil},                  // an "@" in the path stays
	{"https://host/m?sig=abc3&se=2026-01-01", "https://host/m?sig=REDACTED&se=REDACTED", []string{"abc3", "2026"}},
	{"https://host/m?sig=abc4&flag&empty=&x=1#frag", "https://host/m?sig=REDACTED&flag&empty=REDACTED&x=REDACTED#frag", []string{"abc4"}},
	{"https://host?sig=abc5", "https://host?sig=REDACTED", []string{"abc5"}},
	{"https://u:p6@host/m?sig=a@b6&se=c", "https://REDACTED@host/m?sig=REDACTED&se=REDACTED", []string{"p6", "b6"}}, // an "@" in a query value
	{"https://host/m?next=/a/b#x?y=z", "https://host/m?next=REDACTED#x?y=z", []string{"/a/b"}},
	{"https://host/m#f?x=7", "https://host/m#f?x=7", nil}, // a "?" in the fragment is not a query
	{"https://host/m?a=b=c7", "https://host/m?a=REDACTED", []string{"c7"}},
	{"HTTPS://u:p8@Host/m", "HTTPS://REDACTED@Host/m", []string{"p8"}}, // an upper-case scheme
	{"https://host/m?", "https://host/m?", nil},                        // an empty query
	{"https://u:p9@host", "https://REDACTED@host", []string{"p9"}},
	{" https://u:pw10@h/m", " https://REDACTED@h/m", []string{"pw10"}},             // a leading space
	{"s3://a,https://u:pw11@h/m", "s3://a,https://REDACTED@h/m", []string{"pw11"}}, // a URL inside a longer value
	{"https://u:p?w12@h/m", "https://REDACTED@h/m", []string{"w12", "p?w"}},        // an unencoded "?" in the password
	{"https://u:p#w13@h/m", "https://REDACTED@h/m", []string{"w13", "p#w"}},        // an unencoded "#" in the password
	{"https://host?email=a@b14", "https://REDACTED@b14", []string{"email"}},        // wide on purpose: the host goes too
	{"a https://u:pw15@h/x?sig=s15 b s3://v:pw16@k/y\nhttps://w:pw17@z/q", "a https://REDACTED@h/x?sig=REDACTED b s3://REDACTED@k/y\nhttps://REDACTED@z/q", []string{"pw15", "s15", "pw16", "pw17"}}, // several URLs, a newline
	{"https://u:pw18@h/m\nnote a@b", "https://REDACTED@h/m\nnote a@b", []string{"pw18"}},                                                                                                             // text after a newline is not the URL
	{"https://REDACTED@h/m?sig=REDACTED", "https://REDACTED@h/m?sig=REDACTED", nil},
	{"a://?@b://pw28@", "a://REDACTED@b://REDACTED@", []string{"pw28"}}, // found by the fuzz test
	{"a://?://#pw29@", "a://REDACTED@", []string{"pw29"}},               // and this one: it takes two passes
	// A URL in a query value: what follows it is still the outer URL's query.
	{"https://h/get?url=https://store/m&sig=s19", "https://h/get?url=REDACTED&sig=REDACTED", []string{"s19", "store"}},
	{"https://h?url=https://store/m&sig=s20", "https://h?url=REDACTED&sig=REDACTED", []string{"s20"}},
	{"https://h/m?a=1&sig=ab://s21", "https://h/m?a=REDACTED&sig=REDACTED", []string{"s21"}},
	{"https://h/m?https://u:pw22@k/x&sig=s22", "https://h/m?REDACTED&sig=REDACTED", []string{"pw22", "s22"}},
	{"https://h/m?https://k/x?sig=s23", "https://h/m?REDACTED", []string{"s23"}},
	{"https://h/m?sig=s24,https://u:pw24@k/x", "https://h/m?sig=REDACTED", []string{"s24", "pw24"}},
	{"https://u:pw25@proxy/https://v:pw26@h/m?sig=s26", "https://REDACTED@proxy/https://REDACTED@h/m?sig=REDACTED", []string{"pw25", "pw26", "s26"}}, // a URL in a path
	{"https://h/m?a=1#https://u:pw27@k/x?sig=s27", "https://h/m?a=REDACTED#https://REDACTED@k/x?sig=REDACTED", []string{"pw27", "s27"}},              // and in a fragment
}

func TestRedactURL(t *testing.T) {
	for _, c := range redactCases {
		got := RedactURL(c.in)
		if got != c.want {
			t.Errorf("%q: got %q, want %q", c.in, got, c.want)
		}
		if again := RedactURL(got); again != got {
			t.Errorf("%q is not idempotent: %q then %q", c.in, got, again)
		}
		for _, s := range c.secrets {
			if strings.Contains(got, s) {
				t.Errorf("%q shows %q: %q", c.in, s, got)
			}
		}
	}
}

// A value just under the cap that redaction takes over it is hidden whole on the first pass, not the second (#486).
func TestRedactURLCapsTheRedactedValue(t *testing.T) {
	head, tail := "AA000://S0000?A00=&A=#A000", "0000"
	v := head + strings.Repeat("A", maxRedactLen-len(head)-len(tail)-1) + tail
	once := RedactURL(v)
	if once != "REDACTED" {
		t.Fatalf("a %d-byte value that redacts past the cap: got %d bytes, want REDACTED", len(v), len(once))
	}
	if twice := RedactURL(once); twice != once {
		t.Errorf("not idempotent: %q then %q", once, twice)
	}
}

// Whatever the value, redacting twice is redacting once: the client, the core and the API each redact it.
func FuzzRedactURLIsIdempotent(f *testing.F) {
	for _, c := range redactCases {
		f.Add(c.in)
	}
	f.Fuzz(func(t *testing.T, v string) {
		once := RedactURL(v)
		if twice := RedactURL(once); twice != once {
			t.Errorf("%q: %q then %q", v, once, twice)
		}
	})
}

// A value is cut after it is redacted: a long password or query is not kept, whatever the cut would have taken.
func TestRedactionComesBeforeTheCutForEveryShape(t *testing.T) {
	for _, in := range []string{
		"https://u:" + strings.Repeat("p", 600) + "@h/m",
		"https://h/m?sig=" + strings.Repeat("q", 600),
		strings.Repeat("a", 500) + " https://u:secretpw@h/m",
	} {
		got := ModelValues(nil, map[string]any{"storageUri": in}, []string{"/storageUri"})
		if len(got) != 1 || len(got[0].To) > MaxValueLen || strings.Contains(got[0].To, "ppp") || strings.Contains(got[0].To, "qqq") ||
			strings.Contains(got[0].To, "secretpw") {
			t.Errorf("%q: %+v", in[:20], got)
		}
	}
}

// The work grows with the square of a value's length, and the value may come from any manifest: a long one is hidden whole.
func TestAVeryLongValueWithAURLIsHiddenWhole(t *testing.T) {
	for _, in := range []string{
		strings.Repeat("a://", 250_000),
		"https://u:" + strings.Repeat("p", maxRedactLen) + "@h/m",
	} {
		if got := RedactURL(in); got != "REDACTED" {
			t.Errorf("%d bytes: got %d bytes", len(in), len(got))
		}
	}
	if long := strings.Repeat("a", maxRedactLen+1); RedactURL(long) != long {
		t.Error("a long value with no URL changed")
	}
}

func TestModelValuesKeepAFieldWhoseOnlyDifferenceIsHidden(t *testing.T) {
	old := map[string]any{"storageUri": "https://host/m?sig=one"}
	nw := map[string]any{"storageUri": "https://host/m?sig=two"}
	got := ModelValues(old, nw, DiffPointers(old, nw, ""))
	if len(got) != 1 || got[0].From != got[0].To || strings.Contains(got[0].To, "one") || strings.Contains(got[0].To, "two") {
		t.Fatalf("%+v", got)
	}
}
