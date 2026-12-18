// Package render is `clearance register`'s manifest work (register.py): the Kubernetes objects of two directories
// of rendered manifests, their difference as the gate's objects (added, changed with the JSON pointers of every leaf
// that differs, removed), the images each runs, and the digests.
package render

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/jfillman/clearance/internal/describe"
	"github.com/jfillman/clearance/internal/pycompat"
)

// MaxObjects and MaxFields are the gate's (gate.MAX_OBJECTS, gate.MAX_FIELDS).
const (
	MaxObjects = 2000
	MaxFields  = 400
)

// Key is (apiVersion, kind, namespace, name).
type Key [4]string

func (k Key) less(o Key) bool {
	for i := range k {
		if k[i] != o[i] {
			return k[i] < o[i]
		}
	}
	return false
}

// Doc is one object: its value (maps, lists, scalars) and its ordered form (for the images walk).
type Doc struct {
	Value   any
	ordered any
}

// Set is the objects of one directory.
type Set map[Key]Doc

// canonical is register.canonical: json.dumps(doc, sort_keys=True, separators=(",", ":"), default=str) - ASCII.
func canonical(v any) string {
	b, err := pycompat.Dumps(v, pycompat.Options{ASCII: true})
	if err != nil {
		return pycompat.Str(v)
	}
	return string(b)
}

// LoadDir is register.load_dir: every object with a kind, an apiVersion and a name in the directory's *.yaml,
// *.yml and *.json files (a *List's items too). A missing directory is an empty set.
func LoadDir(dir string) (Set, error) {
	out := Set{}
	if dir == "" {
		return out, nil
	}
	if st, err := os.Stat(dir); err != nil || !st.IsDir() {
		return out, nil
	}
	var files []string
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		switch filepath.Ext(p) {
		case ".yaml", ".yml", ".json":
		default:
			return nil
		}
		if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() {
			files = append(files, p)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	for _, f := range files {
		data, err := os.ReadFile(f)
		if err != nil {
			return nil, err
		}
		if err := Add(out, data); err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
	}
	return out, nil
}

// Add reads one file's documents into s.
func Add(s Set, data []byte) error {
	docs, err := loadAll(data)
	if err != nil {
		return err
	}
	for _, raw := range docs {
		doc, ok := raw.(*pycompat.Map)
		if !ok || !pycompat.Truthy(get(doc, "kind")) || !pycompat.Truthy(get(doc, "apiVersion")) {
			continue
		}
		items := []*pycompat.Map{doc}
		if kind, _ := get(doc, "kind").(string); strings.HasSuffix(kind, "List") {
			if list, ok := get(doc, "items").([]any); ok {
				items = nil
				for _, it := range list {
					if m, ok := it.(*pycompat.Map); ok {
						items = append(items, m)
					}
				}
			}
		}
		for _, d := range items {
			meta := get(d, "metadata")
			field := func(k string) string {
				if !pycompat.Truthy(get(meta, k)) {
					return ""
				}
				return pycompat.Str(plain(get(meta, k)))
			}
			key := Key{pycompat.Str(plain(get(d, "apiVersion"))), pycompat.Str(plain(get(d, "kind"))), field("namespace"), field("name")}
			if key[3] != "" {
				out := Doc{Value: plain(d), ordered: d}
				s[key] = out
			}
		}
	}
	return nil
}

func escape(k string) string { return strings.ReplaceAll(strings.ReplaceAll(k, "~", "~0"), "/", "~1") }

// DiffPointers is register.diff_pointers: the JSON pointers of every leaf that differs (a whole subtree when its
// type changed).
func DiffPointers(a, b any, path string) []string {
	am, aok := a.(map[string]any)
	bm, bok := b.(map[string]any)
	if aok && bok {
		keys := map[string]bool{}
		for k := range am {
			keys[k] = true
		}
		for k := range bm {
			keys[k] = true
		}
		sorted := make([]string, 0, len(keys))
		for k := range keys {
			sorted = append(sorted, k)
		}
		sort.Strings(sorted)
		var out []string
		for _, k := range sorted {
			av, ina := am[k]
			bv, inb := bm[k]
			if !ina || !inb {
				out = append(out, path+"/"+escape(k))
			} else {
				out = append(out, DiffPointers(av, bv, path+"/"+escape(k))...)
			}
		}
		return out
	}
	al, aok := a.([]any)
	bl, bok := b.([]any)
	if aok && bok {
		var out []string
		for i := 0; i < max(len(al), len(bl)); i++ {
			p := path + "/" + strconv.Itoa(i)
			if i >= len(al) || i >= len(bl) {
				out = append(out, p)
			} else {
				out = append(out, DiffPointers(al[i], bl[i], p)...)
			}
		}
		return out
	}
	if pycompat.Equal(a, b) {
		return nil
	}
	if path == "" {
		path = "/"
	}
	return []string{path}
}

// Images is register.images: every string under an `image` key, in document order, first occurrence kept.
func Images(d Doc) []string {
	var found []string
	var walk func(any)
	walk = func(x any) {
		switch v := x.(type) {
		case *pycompat.Map:
			for i := range v.Len() {
				k, e := v.At(i)
				if s, ok := e.(string); ok && k == "image" {
					found = append(found, s)
				} else {
					walk(e)
				}
			}
		case []any:
			for _, e := range v {
				walk(e)
			}
		}
	}
	walk(d.ordered)
	seen := map[string]bool{}
	out := []string{}
	for _, s := range found {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// Object is one entry of the change's objects, in the gate's field order.
type Object struct {
	APIVersion string   `json:"apiVersion"`
	Kind       string   `json:"kind"`
	Namespace  string   `json:"namespace"`
	Name       string   `json:"name"`
	Op         string   `json:"op"`
	Fields     []string `json:"fields"`
	Images     []string `json:"images"`
	Digest     string   `json:"digest"`
	// Values are the old and new value of each model field of an updated KServe InferenceService (see ModelValues).
	Values []FieldValue `json:"values,omitempty"`
}

// FieldValue is a field's value before and after: Field is its JSON pointer, a side that is absent is "".
type FieldValue struct {
	Field string `json:"field"`
	From  string `json:"from"`
	To    string `json:"to"`
}

// MaxFieldValues and MaxValueLen bound Object.Values (the gate refuses more).
const (
	MaxFieldValues = 8
	MaxValueLen    = 512
)

// modelFieldTokens are the JSON-pointer endings that name what model a serving object runs.
var modelFieldTokens = []string{"/storageUri", "/runtime", "/modelFormat"}

// IsModelField says whether a pointer names the model of an InferenceService: where its weights are (storageUri),
// which runtime serves them (runtime) or their format (modelFormat and its name and version).
func IsModelField(pointer string) bool {
	for _, t := range modelFieldTokens {
		if strings.HasSuffix(pointer, t) || strings.Contains(pointer, t+"/") {
			return true
		}
	}
	return false
}

// ModelValues are the values of the model fields among pointers, read from the object before and after. Only
// strings are kept (a longer one than MaxValueLen is cut), and at most MaxFieldValues of them: a field whose value
// is not a string is left out, so the reason names the field only.
func ModelValues(old, nw any, pointers []string) []FieldValue {
	var out []FieldValue
	for _, ptr := range pointers {
		if !IsModelField(ptr) || len(out) == MaxFieldValues {
			continue
		}
		from, fok := stringAt(old, ptr)
		to, tok := stringAt(nw, ptr)
		if (!fok && !tok) || (fok && tok && from == to) {
			continue
		}
		out = append(out, FieldValue{ptr, cut(from), cut(to)})
	}
	return out
}

// AddedModelValues are the model fields of an object that has no before render (the Argo CD plugin registers its
// tree as added objects): each string under a model field, with an empty From and the value as To, in pointer order.
// The bounds of ModelValues apply.
func AddedModelValues(doc any) []FieldValue {
	var pointers []string
	var walk func(v any, path string)
	walk = func(v any, path string) {
		switch t := v.(type) {
		case map[string]any:
			for k, x := range t {
				walk(x, path+"/"+escape(k))
			}
		case []any:
			for i, x := range t {
				walk(x, path+"/"+strconv.Itoa(i))
			}
		case string:
			if IsModelField(path) {
				pointers = append(pointers, path)
			}
		}
	}
	walk(doc, "")
	sort.Strings(pointers)
	return ModelValues(nil, doc, pointers)
}

// cut redacts a URL's login and query first, then bounds the value: the cut can then not take away the "@" the redaction
// needs, and what is cut off is never the password.
func cut(s string) string {
	s = RedactURL(s)
	if len(s) > MaxValueLen {
		return s[:MaxValueLen]
	}
	return s
}

// maxRedactLen is the longest value RedactURL reads for URLs, eight times what a value is cut to.
const maxRedactLen = 8 * MaxValueLen

var urlScheme = regexp.MustCompile(`(?i)[a-z][a-z0-9+.-]*://`)

// RedactURL hides what in a URL gives access: a login ("user:pass@" becomes "REDACTED@") and the value of every query
// parameter (a signed storage link is a credential like a password). Every "scheme://" in the value is a URL, wherever
// it sits (after a space, after a comma, in a path, one of several), and the text around it is kept.
//
// The login is everything before the first "/" up to the LAST "@", so an unencoded "@", "?" or "#" in a password leaves
// no tail visible, and an "@" in the path stays. The rule is deliberately wide: "https://host?email=a@b" has no "/"
// before its "@", so it is shown as "https://REDACTED@b" and loses its host; hiding too much is the safe side.
//
// The query runs to the "#", whitespace or the end, through any URL inside it: the "sig" in "?url=https://a/b&sig=c"
// belongs to the outer URL. It keeps its keys: "?sig=abc&se=1" becomes "?sig=REDACTED&se=REDACTED". A parameter with no
// "=" is kept as it is, unless it holds a URL, and so is a fragment, but for a URL in it. A value with no scheme is
// returned as it is. The redaction is idempotent: a redacted value redacts to itself.
//
// A value that holds a URL and is longer than maxRedactLen is hidden whole: no model address is that long, the work grows
// with the square of the length, and the value may come from a manifest anybody wrote.
func RedactURL(v string) string {
	if len(v) > maxRedactLen && urlScheme.MatchString(v) {
		return "REDACTED"
	}
	// Until nothing changes: hiding a query value can take away the "/" that kept an "@" after it out of the login. One
	// or two passes in practice; a value that still changes after ten is hidden whole.
	for range 10 {
		red := redactURLs(v)
		if red == v {
			// Redacting can lengthen a value (an empty query value becomes REDACTED), so the cap is checked again
			// on the result: otherwise a value just under it comes out over it, and redacting that hides it whole.
			if len(v) > maxRedactLen && urlScheme.MatchString(v) {
				return "REDACTED"
			}
			return v
		}
		v = red
	}
	return "REDACTED"
}

// redactURLs is one pass of RedactURL.
func redactURLs(v string) string {
	var out strings.Builder
	for {
		m := urlScheme.FindStringIndex(v)
		if m == nil {
			out.WriteString(v)
			return out.String()
		}
		out.WriteString(v[:m[1]])
		v = v[m[1]:]
		end := strings.IndexFunc(v, unicode.IsSpace)
		if end < 0 {
			end = len(v)
		}
		red, n := redactURLBody(v[:end])
		out.WriteString(red)
		v = v[n:]
	}
}

// RedactQuoted redacts the Go-quoted strings of s (what strconv.Quote wrote) and nothing else: each is unquoted,
// RedactURL'd and quoted again, so a reason's sentence keeps its words and a query cannot run on into the closing
// quote. A quoted part that does not parse stays as it is, and so does a sentence with nothing to redact (the same
// bytes): redacting a redacted reason changes nothing.
func RedactQuoted(s string) string {
	if !strings.Contains(s, `"`) {
		return s
	}
	var out strings.Builder
	for i := 0; i < len(s); {
		if s[i] == '"' {
			if q, err := strconv.QuotedPrefix(s[i:]); err == nil {
				if v, err := strconv.Unquote(q); err == nil {
					if red := RedactURL(v); red != v {
						out.WriteString(strconv.Quote(red))
					} else {
						out.WriteString(q)
					}
					i += len(q)
					continue
				}
			}
		}
		out.WriteByte(s[i])
		i++
	}
	return out.String()
}

// redactURLBody redacts b, what follows "scheme://" up to whitespace, and says how much of b it read: the rest (a
// fragment, or the next URL of the value) is for the caller to look through.
func redactURLBody(b string) (string, int) {
	next := len(b) // where another URL starts
	if m := urlScheme.FindStringIndex(b); m != nil {
		next = m[0]
	}
	auth := strings.IndexByte(b, '/')
	if auth < 0 {
		auth = len(b)
	}
	// Another URL before the first "/" ends this one ("s3://a,https://b"), unless it is in this one's query.
	if next < auth && !strings.Contains(b[:next], "?") {
		auth = next
	}
	red, pos := "", 0
	if at := strings.LastIndexByte(b[:auth], '@'); at >= 0 {
		red, pos = "REDACTED@", at+1
		if next >= pos && next < auth && !strings.Contains(b[pos:next], "?") {
			auth = next // the "?" was in the login, so the URL after it is not in a query
		}
	}
	q := strings.IndexAny(b[pos:], "?#")
	if q < 0 || b[pos+q] == '#' || (pos+q > next && next >= auth) {
		// No query of its own: up to the end of the authority, the path has nothing to hide but another URL.
		return red + b[pos:auth], auth
	}
	q += pos
	end := len(b)
	if h := strings.IndexByte(b[q:], '#'); h >= 0 {
		end = q + h
	}
	parts := strings.Split(b[q+1:end], "&")
	for i, p := range parts {
		if eq := strings.IndexByte(p, '='); eq >= 0 && !strings.Contains(p[:eq], "://") {
			parts[i] = p[:eq+1] + "REDACTED"
		} else if strings.Contains(p, "://") {
			parts[i] = "REDACTED"
		}
	}
	return red + b[pos:q+1] + strings.Join(parts, "&"), end
}

// stringAt is the string at a JSON pointer, if there is one.
func stringAt(doc any, ptr string) (string, bool) {
	cur := doc
	for _, tok := range strings.Split(strings.TrimPrefix(ptr, "/"), "/") {
		tok = strings.NewReplacer("~1", "/", "~0", "~").Replace(tok)
		switch v := cur.(type) {
		case map[string]any:
			cur = v[tok]
		case []any:
			i, err := strconv.Atoi(tok)
			if err != nil || i < 0 || i >= len(v) {
				return "", false
			}
			cur = v[i]
		default:
			return "", false
		}
	}
	s, ok := cur.(string)
	return s, ok
}

// TooMany is register's UsageError for a change of more than MaxObjects objects.
type TooMany struct{ N int }

func (e *TooMany) Error() string {
	return fmt.Sprintf("%d objects changed; Clearance takes at most %d in one change", e.N, MaxObjects)
}

func sortedKeys(sets ...Set) []Key {
	all := map[Key]bool{}
	for _, s := range sets {
		for k := range s {
			all[k] = true
		}
	}
	keys := make([]Key, 0, len(all))
	for k := range all {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i].less(keys[j]) })
	return keys
}

// Objects is register.objects: the difference of two sets.
func Objects(before, after Set) ([]Object, error) {
	out := []Object{}
	for _, key := range sortedKeys(before, after) {
		old, hasOld := before[key]
		nw, hasNew := after[key]
		if hasOld && hasNew && canonical(old.Value) == canonical(nw.Value) {
			continue
		}
		op := "changed"
		switch {
		case !hasOld:
			op = "added"
		case !hasNew:
			op = "removed"
		}
		fields := []string{}
		if op == "changed" {
			fields = append(fields, DiffPointers(old.Value, nw.Value, "")...)
			if len(fields) > MaxFields {
				fields = fields[:MaxFields]
			}
		}
		doc := nw
		if !hasNew {
			doc = old
		}
		images := []string{}
		if hasNew {
			images = Images(nw)
		}
		var values []FieldValue
		if op == "changed" && key[1] == "InferenceService" && strings.HasPrefix(key[0], "serving.kserve.io/") {
			values = ModelValues(old.Value, nw.Value, fields)
		}
		out = append(out, Object{key[0], key[1], key[2], key[3], op, fields, images, ObjectDigest(doc), values})
	}
	if len(out) > MaxObjects {
		return nil, &TooMany{len(out)}
	}
	return out, nil
}

// ObjectDigest is one rendered object's hash: the lowercase hex sha256 of its canonical JSON (canonical: keys
// sorted, separators "," and ":", every character outside space..~ escaped as \uXXXX). It is Objects' digest.
func ObjectDigest(d Doc) string {
	sum := sha256.Sum256([]byte(canonical(d.Value)))
	return hex.EncodeToString(sum[:])
}

// TreeDigest is the manifest-tree digest of a rendered directory (docs/gate.md, "The manifest-tree digest"): one
// line per object, "apiVersion/kind/namespace/name:" and its ObjectDigest (namespace empty when the object has
// none), the lines sorted byte-wise and joined with "\n" (no trailing newline), and the lowercase hex sha256 of that.
// It is what a CI clearance-gate check computes for the same render, and what the Argo CD plugin stamps. It is
// manifest-tree's root function, tree/1 (internal/describe Tree1).
func TreeDigest(after Set) string {
	entries := make([]describe.TreeEntry, 0, len(after))
	for k, d := range after {
		entries = append(entries, describe.TreeEntry{APIVersion: k[0], Kind: k[1], Namespace: k[2], Name: k[3], Digest: ObjectDigest(d)})
	}
	return describe.Tree1(entries)
}

// ChangedFiles is register.changed_files: the files that differ between the two directories, by relative path.
func ChangedFiles(beforeDir, afterDir string) ([]string, error) {
	files := func(d string) (map[string][]byte, error) {
		out := map[string][]byte{}
		if d == "" {
			return out, nil
		}
		if st, err := os.Stat(d); err != nil || !st.IsDir() {
			return out, nil
		}
		err := filepath.WalkDir(d, func(p string, e fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if e.IsDir() {
				return nil
			}
			if st, err := os.Stat(p); err != nil || !st.Mode().IsRegular() {
				return nil
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			rel, _ := filepath.Rel(d, p)
			out[filepath.ToSlash(rel)] = b
			return nil
		})
		return out, err
	}
	a, err := files(beforeDir)
	if err != nil {
		return nil, err
	}
	b, err := files(afterDir)
	if err != nil {
		return nil, err
	}
	var out []string
	seen := map[string]bool{}
	for _, m := range []map[string][]byte{a, b} {
		for p := range m {
			if seen[p] {
				continue
			}
			seen[p] = true
			x, inA := a[p]
			y, inB := b[p]
			if inA != inB || string(x) != string(y) {
				out = append(out, p)
			}
		}
	}
	sort.Strings(out)
	if out == nil {
		out = []string{}
	}
	return out, nil
}
