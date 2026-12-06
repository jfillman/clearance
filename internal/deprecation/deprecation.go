// Package deprecation is the registry of deprecated items and the helpers that tell a caller about one: a
// once-per-process log line, a counter, the Deprecation, Sunset and Link headers on an HTTP response, and a
// stderr warning for a CLI flag. The policy and the list of items are in docs/deprecations.md.
package deprecation

import (
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// DocsURL is the page the Link header points to.
const DocsURL = "https://github.com/jfillman/clearance/blob/main/docs/deprecations.md"

// MetricName is the counter every use of a deprecated item increments, labelled item="<id>".
const MetricName = "clearance_deprecated_use_total"

var idPattern = regexp.MustCompile(`^D-[a-z0-9]+(-[a-z0-9]+)*$`)

// Item is one deprecated thing.
type Item struct {
	ID           string    // D-<short-name>
	What         string    // what is deprecated
	Replacement  string    // what to use instead
	DeprecatedIn string    // the release that deprecated it, such as v0.62.0
	DeprecatedOn time.Time // the date of that release; the Deprecation header carries it
	RemoveAfter  time.Time // the earliest removal date; the Sunset header carries it
}

// Registry holds items and the once-per-process state for them.
type Registry struct {
	mu     sync.Mutex
	items  map[string]Item
	logged map[string]bool
	counts map[string]uint64
	log    *slog.Logger
}

// NewRegistry returns a registry holding items. An item with an invalid or repeated id panics: that is a programming error.
func NewRegistry(log *slog.Logger, items ...Item) *Registry {
	r := &Registry{items: map[string]Item{}, logged: map[string]bool{}, counts: map[string]uint64{}, log: log}
	for _, it := range items {
		if !idPattern.MatchString(it.ID) {
			panic("deprecation: id must look like D-<short-name>: " + it.ID)
		}
		if _, dup := r.items[it.ID]; dup {
			panic("deprecation: id registered twice: " + it.ID)
		}
		r.items[it.ID] = it
	}
	return r
}

// Default is the registry of the clearance binaries, filled from items.go.
var Default = NewRegistry(nil, items...)

// SetLogger sets the logger Use writes to; nil means slog.Default at the time of the call.
func (r *Registry) SetLogger(l *slog.Logger) {
	r.mu.Lock()
	r.log = l
	r.mu.Unlock()
}

// All returns the items sorted by id.
func (r *Registry) All() []Item {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]Item, 0, len(r.items))
	for _, it := range r.items {
		out = append(out, it)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// Get returns the item with that id.
func (r *Registry) Get(id string) (Item, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	it, ok := r.items[id]
	return it, ok
}

func (it Item) message() string {
	return fmt.Sprintf("%s is deprecated since %s: use %s instead; it is removed no earlier than %s",
		it.What, it.DeprecatedIn, it.Replacement, it.RemoveAfter.UTC().Format(time.DateOnly))
}

// count increments the counter for id.
func (r *Registry) count(id string) (Item, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	it, ok := r.items[id]
	if ok {
		r.counts[id]++
	}
	return it, ok
}

// firstLog reports whether key has not been logged yet in this process, and marks it logged.
func (r *Registry) firstLog(key string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	first := !r.logged[key]
	r.logged[key] = true
	return first
}

// Use records one use of the item: the counter always goes up, and the first use in the process logs one warning that
// names the replacement and the removal date. An unknown id is logged once as an error and counts nothing.
func (r *Registry) Use(id string) {
	it, known := r.count(id)
	r.mu.Lock()
	l := r.log
	r.mu.Unlock()
	if l == nil {
		l = slog.Default()
	}
	switch {
	case !known:
		if r.firstLog("?" + id) {
			l.Error("deprecation: use of an item that is not in the registry", "item", id)
		}
	case r.firstLog(id):
		l.Warn(it.message(), "item", id, "replacement", it.Replacement, "removal_not_before", it.RemoveAfter.UTC().Format(time.DateOnly))
	}
}

// Use records one use of a deprecated item in the Default registry.
func Use(id string) { Default.Use(id) }

// Count returns how many uses of id were recorded.
func (r *Registry) Count(id string) uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.counts[id]
}

// WriteMetrics writes the counter in the Prometheus text format; it writes nothing while no item was used.
func (r *Registry) WriteMetrics(w io.Writer) error {
	r.mu.Lock()
	ids := make([]string, 0, len(r.counts))
	for id := range r.counts {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	var b strings.Builder
	if len(ids) > 0 {
		fmt.Fprintf(&b, "# HELP %s Uses of a deprecated item.\n# TYPE %s counter\n", MetricName, MetricName)
		for _, id := range ids {
			fmt.Fprintf(&b, "%s{item=%q} %d\n", MetricName, id, r.counts[id])
		}
	}
	r.mu.Unlock()
	_, err := io.WriteString(w, b.String())
	return err
}

// WriteMetrics writes the Default registry's counter.
func WriteMetrics(w io.Writer) error { return Default.WriteMetrics(w) }

// SetHeaders adds the Deprecation (RFC 9745, a structured-field date: @ and Unix seconds), Sunset (RFC 8594, an
// HTTP-date) and Link (rel="deprecation", pointing at the docs page) headers for the item. An unknown id sets nothing.
func (r *Registry) SetHeaders(h http.Header, id string) {
	it, ok := r.Get(id)
	if !ok {
		return
	}
	if !it.DeprecatedOn.IsZero() {
		h.Set("Deprecation", "@"+strconv.FormatInt(it.DeprecatedOn.Unix(), 10))
	}
	if !it.RemoveAfter.IsZero() {
		h.Set("Sunset", it.RemoveAfter.UTC().Format(http.TimeFormat))
	}
	h.Add("Link", `<`+DocsURL+`>; rel="deprecation"; type="text/html"`)
}

// Middleware marks every request through it as a use of the item and adds the headers to the response. Wrap one route
// with it, or call Mark from a handler when only a parameter is deprecated.
func (r *Registry) Middleware(id string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			r.Mark(w, id)
			next.ServeHTTP(w, req)
		})
	}
}

// Mark records one use of the item and sets the headers on w; call it before the response is written.
func (r *Registry) Mark(w http.ResponseWriter, id string) {
	r.Use(id)
	r.SetHeaders(w.Header(), id)
}

// Middleware wraps a route with the Default registry's item.
func Middleware(id string) func(http.Handler) http.Handler { return Default.Middleware(id) }

// Mark is Registry.Mark on the Default registry.
func Mark(w http.ResponseWriter, id string) { Default.Mark(w, id) }

// CLIWarner prints a deprecated-flag warning to its writer, at most once per item for the life of the value; make one
// per invocation.
type CLIWarner struct {
	r    *Registry
	w    io.Writer
	seen map[string]bool
}

// NewCLIWarner returns a warner for one invocation that writes to w (stderr).
func (r *Registry) NewCLIWarner(w io.Writer) *CLIWarner {
	return &CLIWarner{r: r, w: w, seen: map[string]bool{}}
}

// NewCLIWarner returns a warner on the Default registry.
func NewCLIWarner(w io.Writer) *CLIWarner { return Default.NewCLIWarner(w) }

// Flag records the use of a deprecated flag and prints the warning the first time in this invocation.
func (c *CLIWarner) Flag(flag, id string) {
	it, known := c.r.count(id)
	if !known || c.seen[id] {
		return
	}
	c.seen[id] = true
	fmt.Fprintf(c.w, "warning: flag %s: %s\n", flag, it.message())
}
