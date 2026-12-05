package file

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"sort"
	"strings"
	"sync"
	"time"
)

// Directory serves the three lookups from the file's last good snapshot. It is gate.Directory, gate.Owners and
// api.Ownership at once. Safe for concurrent use.
type Directory struct {
	mu   sync.RWMutex
	snap *Snapshot
}

// Groups is the person's group refs (group:default/<name>), sorted; not a person or an unknown person: none.
func (d *Directory) Groups(_ context.Context, person string) []string {
	login, ok := strings.CutPrefix(person, "user:")
	if !ok || login == "" {
		return nil
	}
	s := d.Snapshot()
	if s == nil {
		return nil
	}
	return append([]string(nil), s.byPerson[strings.ToLower(login)]...)
}

// OwnerOf is the app's owner group ref, "" for an app the file does not list.
func (d *Directory) OwnerOf(_ context.Context, app string) string {
	s := d.Snapshot()
	if s == nil {
		return ""
	}
	if o, ok := s.Apps[strings.ToLower(app)]; ok {
		return GroupRef(o)
	}
	return ""
}

// Apps is the apps whose owner group the person is in, sorted.
func (d *Directory) Apps(ctx context.Context, person string) []string {
	groups := d.Groups(ctx, person)
	if len(groups) == 0 {
		return nil
	}
	in := map[string]bool{}
	for _, g := range groups {
		in[g] = true
	}
	s := d.Snapshot()
	var out []string
	for app, o := range s.Apps {
		if in[GroupRef(o)] {
			out = append(out, app)
		}
	}
	sort.Strings(out)
	return out
}

// Snapshot is the snapshot in force, nil before the first load.
func (d *Directory) Snapshot() *Snapshot {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.snap
}

func (d *Directory) set(s *Snapshot) {
	d.mu.Lock()
	d.snap = s
	d.mu.Unlock()
}

// Status is what readiness says of the directory.
type Status struct {
	Source string `json:"source"`
	// Hash is the sha256 of the file in force.
	Hash string `json:"hash,omitempty"`
	// Error is why the file on disk is refused ("" when it is the one in force); the last good file stays in force.
	Error string `json:"error,omitempty"`
}

// Loader keeps a Directory current with a file: Load once, then Run to poll.
type Loader struct {
	Path string
	Dir  *Directory
	Log  *slog.Logger
	// Every is the poll interval (<= 0: 10 s). A poll reads and hashes the file, which also follows a mounted
	// ConfigMap's symlink swap.
	Every time.Duration
	// OnChange is called with each valid new snapshot (not the first, which Load returns) before it takes effect;
	// an error keeps the old snapshot and the change is tried again at the next poll.
	OnChange func(context.Context, *Snapshot) error

	mu      sync.Mutex
	errText string
}

// NewLoader is a loader for path on a new Directory.
func NewLoader(path string, log *slog.Logger) *Loader {
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return &Loader{Path: path, Dir: &Directory{}, Log: log}
}

func read(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, MaxBytes+1))
	if err != nil {
		return nil, err
	}
	return b, nil
}

// Check reads and validates the file at path without a directory.
func Check(path string) (*Snapshot, error) {
	b, err := read(path)
	if err != nil {
		return nil, fmt.Errorf("directory file: %w", err)
	}
	return Parse(b)
}

// Load reads the file and makes it the snapshot in force; an invalid file is an error and nothing is in force.
func (l *Loader) Load() (*Snapshot, error) {
	s, err := Check(l.Path)
	if err != nil {
		return nil, err
	}
	l.Dir.set(s)
	return s, nil
}

// Status is the loader's readiness: the hash in force and the refusal of a newer file, if any.
func (l *Loader) Status() Status {
	l.mu.Lock()
	defer l.mu.Unlock()
	st := Status{Source: "file", Error: l.errText}
	if s := l.Dir.Snapshot(); s != nil {
		st.Hash = s.Hash
	}
	return st
}

// Poll reads the file once and applies it if it is valid and new.
func (l *Loader) Poll(ctx context.Context) {
	s, err := Check(l.Path)
	l.mu.Lock()
	defer l.mu.Unlock()
	cur := l.Dir.Snapshot()
	if err != nil {
		text := err.Error()
		if text != l.errText {
			l.Log.WarnContext(ctx, "directory: the file is refused; the last good one stays in force", "error", text)
		}
		l.errText = text
		return
	}
	if cur != nil && cur.Hash == s.Hash {
		l.errText = ""
		return
	}
	if l.OnChange != nil {
		if err := l.OnChange(ctx, s); err != nil {
			l.errText = "recording the change: " + err.Error()
			l.Log.WarnContext(ctx, "directory: the change could not be recorded; the last good file stays in force", "error", err.Error())
			return
		}
	}
	l.Dir.set(s)
	l.errText = ""
	l.Log.InfoContext(ctx, "directory: loaded a new file", "hash", s.Hash)
}

// Run polls until ctx ends.
func (l *Loader) Run(ctx context.Context) {
	every := l.Every
	if every <= 0 {
		every = 10 * time.Second
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			l.Poll(ctx)
		}
	}
}
