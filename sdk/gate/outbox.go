package gate

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/jfillman/clearance/client"
)

// The durable outbox: every report the gate makes is written here first, one fsynced file per report, and sent from
// here in the order it was written. A report leaves the outbox only when the core has recorded it (or recorded it
// before: each report carries its own source.event_id, so the core de-duplicates a replay) or refused it for good, in
// which case it is moved to rejected/ beside the pending ones and never resent. Files are <seq>.json, seq a
// zero-padded counter that only grows; a write in progress is a .tmp file, removed at open.

const (
	outboxExt      = ".json"
	outboxTmp      = ".tmp-"
	outboxRejected = "rejected"
)

type outbox struct {
	dir string

	mu   sync.Mutex // one writer of files; sends are serialised by sendMu
	next uint64

	sendMu sync.Mutex
}

// openOutbox checks dir is a directory this process can write and fsync, and reads where the counter is.
func openOutbox(dir string) (*outbox, error) {
	if dir == "" {
		return nil, errors.New("gate: OutboxDir is required (the outbox cannot be disabled)")
	}
	fi, err := os.Stat(dir)
	if err != nil {
		return nil, fmt.Errorf("gate: OutboxDir: %w", err)
	}
	if !fi.IsDir() {
		return nil, fmt.Errorf("gate: OutboxDir %s is not a directory", dir)
	}
	probe, err := os.CreateTemp(dir, outboxTmp+"probe-")
	if err != nil {
		return nil, fmt.Errorf("gate: OutboxDir %s is not writable: %w", dir, err)
	}
	_, werr := probe.Write([]byte("probe"))
	serr := probe.Sync()
	cerr := probe.Close()
	rerr := os.Remove(probe.Name())
	if err := errors.Join(werr, serr, cerr, rerr); err != nil {
		return nil, fmt.Errorf("gate: OutboxDir %s is not writable: %w", dir, err)
	}
	if err := syncDir(dir); err != nil {
		return nil, fmt.Errorf("gate: OutboxDir %s: %w", dir, err)
	}
	o := &outbox{dir: dir, next: 1}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("gate: OutboxDir: %w", err)
	}
	rej, err := os.ReadDir(filepath.Join(dir, outboxRejected))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("gate: OutboxDir: %w", err)
	}
	for _, e := range append(ents, rej...) {
		if strings.HasPrefix(e.Name(), outboxTmp) {
			_ = os.Remove(filepath.Join(dir, e.Name())) // a write a crash cut short was never a report
			continue
		}
		if n, ok := outboxSeq(e.Name()); ok && n >= o.next {
			o.next = n + 1
		}
	}
	return o, nil
}

func outboxSeq(name string) (uint64, bool) {
	s, ok := strings.CutSuffix(name, outboxExt)
	if !ok || len(s) != 20 {
		return 0, false
	}
	n, err := strconv.ParseUint(s, 10, 64)
	return n, err == nil
}

// put writes req durably (file and directory fsynced) and returns its name. The report's source.event_id is set
// here, once, so every send of it is the same event to the core.
func (o *outbox) put(req client.RecordRequest, provider string) (string, error) {
	var id [12]byte
	if _, err := rand.Read(id[:]); err != nil {
		return "", err
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	name := fmt.Sprintf("%020d%s", o.next, outboxExt)
	src := map[string]any{}
	for k, v := range req.Record.Source {
		src[k] = v
	}
	src["name"] = provider
	src["event_id"] = fmt.Sprintf("%s-%d-%s", provider, o.next, hex.EncodeToString(id[:]))
	req.Record.Source = src
	raw, err := json.Marshal(req)
	if err != nil {
		return "", err
	}
	if err := writeFileSync(o.dir, name, raw); err != nil {
		return "", fmt.Errorf("gate: outbox: %w", err)
	}
	o.next++
	return name, nil
}

// pending is the reports waiting, oldest first.
func (o *outbox) pending() ([]string, error) {
	ents, err := os.ReadDir(o.dir)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range ents {
		if _, ok := outboxSeq(e.Name()); ok && e.Type().IsRegular() {
			out = append(out, e.Name())
		}
	}
	sort.Strings(out) // zero-padded: lexical order is seq order
	return out, nil
}

func (o *outbox) read(name string) (client.RecordRequest, error) {
	var req client.RecordRequest
	raw, err := os.ReadFile(filepath.Join(o.dir, name))
	if err != nil {
		return req, err
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		return req, fmt.Errorf("gate: outbox %s: %w", name, err)
	}
	return req, nil
}

func (o *outbox) remove(name string) error {
	if err := os.Remove(filepath.Join(o.dir, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return syncDir(o.dir)
}

// reject moves a report the core refused for good to rejected/, kept for a person to read.
func (o *outbox) reject(name string) error {
	rd := filepath.Join(o.dir, outboxRejected)
	if err := os.MkdirAll(rd, 0o700); err != nil {
		return err
	}
	if err := os.Rename(filepath.Join(o.dir, name), filepath.Join(rd, name)); err != nil {
		return err
	}
	if err := syncDir(rd); err != nil {
		return err
	}
	return syncDir(o.dir)
}

// writeFileSync writes name in dir through a temporary file: written, fsynced, renamed, and the directory fsynced,
// so the report is either whole on disk or absent.
func writeFileSync(dir, name string, data []byte) error {
	f, err := os.CreateTemp(dir, outboxTmp)
	if err != nil {
		return err
	}
	tmp := f.Name()
	_, werr := f.Write(data)
	serr := f.Sync()
	cerr := f.Close()
	if err := errors.Join(werr, serr, cerr); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, filepath.Join(dir, name)); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return syncDir(dir)
}

// syncDir makes a directory's entries durable. Windows has no directory fsync; there a rename is all there is.
func syncDir(dir string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	serr := d.Sync()
	cerr := d.Close()
	return errors.Join(serr, cerr)
}
