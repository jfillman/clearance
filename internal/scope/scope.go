// Package scope is scope.py: path and repo scope, and AF-9a's field scope over JSON pointers. The decision engine
// and provenance both use it (one port of scope.py; fnmatch.fnmatchcase itself is pycompat's).
//
// Globs are compiled to the regular expressions the Python builds and matched with Python's `re.match`
// semantics, where `$` also matches just before a final newline.
package scope

import (
	"errors"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/jfillman/clearance/internal/pycompat"
)

// ErrBadPath is scope.BadPath.
var ErrBadPath = errors.New("bad path")

// Normalize is scope.normalize: a repo-relative path, normalised, or ErrBadPath.
func Normalize(p string) (string, error) {
	if p == "" || strings.ContainsAny(p, "\x00\\") || strings.HasPrefix(p, "/") {
		return "", ErrBadPath
	}
	n := path.Clean(p) // equals posixpath.normpath for a relative path
	if n == ".." || strings.HasPrefix(n, "../") || n == "." {
		return "", ErrBadPath
	}
	return n, nil
}

// NormalizeAny is Normalize on a value that may not be a string (which is a bad path).
func NormalizeAny(v any) (string, error) {
	s, ok := v.(string)
	if !ok {
		return "", ErrBadPath
	}
	return Normalize(s)
}

// Normal is provenance.normal: the normalised path, or the path itself when it is not a safe one.
func Normal(p string) string {
	if n, err := Normalize(p); err == nil {
		return n
	}
	return p
}

func globBody(g string) string {
	var b strings.Builder
	for i := 0; i < len(g); {
		switch {
		case strings.HasPrefix(g[i:], "**/"):
			b.WriteString("(?:.*/)?")
			i += 3
		case strings.HasPrefix(g[i:], "**"):
			b.WriteString(".*")
			i += 2
		case g[i] == '*':
			b.WriteString("[^/]*")
			i++
		case g[i] == '?':
			b.WriteString("[^/]")
			i++
		default:
			_, size := utf8.DecodeRuneInString(g[i:])
			b.WriteString(regexp.QuoteMeta(g[i : i+size]))
			i += size
		}
	}
	return b.String()
}

// pyEnd is Python's `$` under re.match: the end, or just before a final newline.
const pyEnd = `\n?\z`

// Globs caches compiled globs. The zero value is ready; it is safe for concurrent use and bounded.
type Globs struct {
	mu   sync.RWMutex
	path map[string]*regexp.Regexp
	ptr  map[string]*regexp.Regexp
	fn   map[string]*regexp.Regexp
}

const maxCached = 4096

func (c *Globs) get(m *map[string]*regexp.Regexp, key string, build func() string) *regexp.Regexp {
	c.mu.RLock()
	re, ok := (*m)[key]
	c.mu.RUnlock()
	if ok {
		return re
	}
	re, err := regexp.Compile(build())
	if err != nil {
		re = pycompat.NeverMatch // fail closed: a glob that does not compile matches nothing
	}
	c.mu.Lock()
	if *m == nil || len(*m) >= maxCached {
		*m = make(map[string]*regexp.Regexp)
	}
	(*m)[key] = re
	c.mu.Unlock()
	return re
}

// Path is scope.glob_to_regex.
func (c *Globs) Path(g string) *regexp.Regexp {
	return c.get(&c.path, g, func() string { return `\A` + globBody(g) + pyEnd })
}

// Pointer is scope.pointer_glob_to_regex.
func (c *Globs) Pointer(g string) *regexp.Regexp {
	return c.get(&c.ptr, g, func() string { return `\A` + globBody(g) + `(?:/.*)?` + pyEnd })
}

// PathViolations is len(scope.path_violations(paths, deny)): unsafe paths count too.
func (c *Globs) PathViolations(paths []any, deny []string) int {
	bad := 0
	for _, p := range paths {
		n, err := NormalizeAny(p)
		if err != nil {
			bad++
			continue
		}
		for _, g := range deny {
			if c.Path(g).MatchString(n) {
				bad++
				break
			}
		}
	}
	return bad
}

// PathViolationList is scope.path_violations(paths, deny): the paths themselves, in order.
func (c *Globs) PathViolationList(paths []string, deny []string) []string {
	var bad []string
	for _, p := range paths {
		n, err := Normalize(p)
		if err != nil {
			bad = append(bad, p)
			continue
		}
		for _, g := range deny {
			if c.Path(g).MatchString(n) {
				bad = append(bad, p)
				break
			}
		}
	}
	return bad
}

// RepoAllowed is scope.repo_allowed.
func (c *Globs) RepoAllowed(repo string, allow []string) bool {
	if strings.Count(repo, "/") != 1 || strings.HasPrefix(repo, "/") || strings.HasSuffix(repo, "/") {
		return false
	}
	for _, g := range allow {
		if c.Path(g).MatchString(repo) {
			return true
		}
	}
	return false
}

func ptrEscape(k any) string {
	return strings.ReplaceAll(strings.ReplaceAll(pycompat.Str(k), "~", "~0"), "/", "~1")
}

// MaxNameBytes bounds the names of fields that one comparison builds. The pointer of a field repeats every key above it.
const MaxNameBytes = 64 << 20

// ErrTooManyNames is a comparison that builds more than its Room.
var ErrTooManyNames = errors.New("the names of the compared fields are too long together")

// Room is what is left of MaxNameBytes in one comparison. It is not safe for concurrent use.
type Room struct{ left int }

// NewRoom is the room of one comparison.
func NewRoom() *Room { return &Room{left: MaxNameBytes} }

// Take uses n bytes of the room.
func (r *Room) Take(n int) error {
	if r.left -= n; r.left < 0 {
		return ErrTooManyNames
	}
	return nil
}

// Left is the bytes that are left.
func (r *Room) Left() int { return r.left }

// Pointer is the pointer of a field: seg, already escaped, under prefix.
func (r *Room) Pointer(prefix, seg string) (string, error) {
	if err := r.Take(len(prefix) + 1 + len(seg)); err != nil {
		return "", err
	}
	return prefix + "/" + seg, nil
}

// DiffPointers is scope.diff_pointers, except that `1` and `true` differ (pycompat.Same) and that what it
// builds has a bound (ErrTooManyNames).
func DiffPointers(before, after any, room *Room) (map[string]struct{}, error) {
	d := pointerDiff{out: map[string]struct{}{}, room: room}
	if err := d.diff(before, after, ""); err != nil {
		return nil, err
	}
	return d.out, nil
}

type pointerDiff struct {
	out  map[string]struct{}
	room *Room
}

func (d *pointerDiff) diff(before, after any, prefix string) error {
	if pycompat.Same(before, after) {
		return nil
	}
	bm, bIsMap := before.(*pycompat.Map)
	am, aIsMap := after.(*pycompat.Map)
	if bIsMap && aIsMap {
		keys := pycompat.NewMap(bm.Len() + am.Len())
		for _, k := range bm.Keys() {
			keys.Set(k, nil)
		}
		for _, k := range am.Keys() {
			keys.Set(k, nil)
		}
		ks := append([]any(nil), keys.Keys()...)
		sort.SliceStable(ks, func(i, j int) bool { return pycompat.Str(ks[i]) < pycompat.Str(ks[j]) })
		for _, k := range ks {
			ptr, err := d.room.Pointer(prefix, ptrEscape(k))
			if err != nil {
				return err
			}
			bv, inB := bm.Get(k)
			av, inA := am.Get(k)
			if !inB || !inA {
				d.out[ptr] = struct{}{}
			} else if !pycompat.Same(bv, av) {
				if err := d.diff(bv, av, ptr); err != nil {
					return err
				}
			}
		}
		return nil
	}
	bl, bIsList := before.([]any)
	al, aIsList := after.([]any)
	if bIsList && aIsList && len(bl) == len(al) {
		for i := range bl {
			if !pycompat.Same(bl[i], al[i]) {
				ptr, err := d.room.Pointer(prefix, strconv.Itoa(i))
				if err != nil {
					return err
				}
				if err := d.diff(bl[i], al[i], ptr); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if prefix == "" {
		prefix = "/"
	}
	d.out[prefix] = struct{}{}
	return nil
}

// DeniedChanges counts the places where before and after differ and the pattern list deny covers the place or any field in
// the part that came, went or was replaced there. A pointer list cannot answer that: it names an added part by its own
// pointer only. Lists are compared index by index, so an entry that moves counts like one that changed.
func (c *Globs) DeniedChanges(before, after any, deny []string, room *Room) (int, error) {
	if len(deny) == 0 {
		return 0, nil
	}
	return c.deniedChanges(before, after, "", deny, room)
}

func (c *Globs) deniedChanges(before, after any, ptr string, deny []string, room *Room) (int, error) {
	if pycompat.Same(before, after) {
		return 0, nil
	}
	n := 0
	// field compares the field seg under ptr, or looks for a denied one in it when only one side has it.
	field := func(seg string, bv, av any, both bool) error {
		p, err := room.Pointer(ptr, seg)
		if err != nil {
			return err
		}
		if both {
			sub, err := c.deniedChanges(bv, av, p, deny, room)
			n += sub
			return err
		}
		held, err := c.holdsDenied(av, p, deny, room)
		if held {
			n++
		}
		return err
	}
	bm, bIsMap := before.(*pycompat.Map)
	am, aIsMap := after.(*pycompat.Map)
	if bIsMap && aIsMap {
		for i := range bm.Len() {
			k, bv := bm.At(i)
			av, both := am.Get(k)
			if !both {
				av = bv
			}
			if err := field(ptrEscape(k), bv, av, both); err != nil {
				return 0, err
			}
		}
		for i := range am.Len() {
			k, av := am.At(i)
			if _, ok := bm.Get(k); !ok {
				if err := field(ptrEscape(k), nil, av, false); err != nil {
					return 0, err
				}
			}
		}
		return n, nil
	}
	bl, bIsList := before.([]any)
	al, aIsList := after.([]any)
	if bIsList && aIsList {
		both := min(len(bl), len(al))
		for i := range both {
			if err := field(strconv.Itoa(i), bl[i], al[i], true); err != nil {
				return 0, err
			}
		}
		for _, rest := range [][]any{bl[both:], al[both:]} {
			for i, v := range rest {
				if err := field(strconv.Itoa(both+i), nil, v, false); err != nil {
					return 0, err
				}
			}
		}
		return n, nil
	}
	held, err := c.holdsDenied(before, ptr, deny, room)
	if err == nil && !held {
		held, err = c.holdsDenied(after, ptr, deny, room)
	}
	if held {
		n++
	}
	return n, err
}

// holdsDenied says whether deny covers ptr or any field of v, the value at ptr.
func (c *Globs) holdsDenied(v any, ptr string, deny []string, room *Room) (bool, error) {
	at := ptr
	if at == "" {
		at = "/"
	}
	for _, g := range deny {
		if c.Pointer(g).MatchString(at) {
			return true, nil
		}
	}
	below := func(seg string, e any) (bool, error) {
		p, err := room.Pointer(ptr, seg)
		if err != nil {
			return false, err
		}
		return c.holdsDenied(e, p, deny, room)
	}
	switch v := v.(type) {
	case *pycompat.Map:
		for i := range v.Len() {
			k, e := v.At(i)
			if held, err := below(ptrEscape(k), e); held || err != nil {
				return held, err
			}
		}
	case []any:
		for i, e := range v {
			if held, err := below(strconv.Itoa(i), e); held || err != nil {
				return held, err
			}
		}
	}
	return false, nil
}

// FieldOutsideAllow is len(scope.field_outside_allow(pointers, allow)).
func (c *Globs) FieldOutsideAllow(pointers map[string]struct{}, allow []string) int {
	if len(allow) == 0 {
		return 0
	}
	n := 0
	for p := range pointers {
		ok := false
		for _, g := range allow {
			if c.Pointer(g).MatchString(p) {
				ok = true
				break
			}
		}
		if !ok {
			n++
		}
	}
	return n
}
