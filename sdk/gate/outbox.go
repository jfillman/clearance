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
	"time"

	"github.com/jfillman/clearance/client"
)

// The durable outbox: every report the gate makes is written here first, one fsynced file per report, and sent from
// here in the order it was written. A report leaves the outbox only when the core has recorded it (or recorded it
// before: each report carries its own source.event_id, so the core de-duplicates a replay) or refused it for good, in
// which case it is moved to rejected/ beside the pending ones and never resent. Files are <seq>-<nonce>.json:
// seq a zero-padded counter that only grows, nonce random hex. Two runners on one directory (or a directory a crash
// rolled back) can pick the same seq, after the other's report has left it as well as before; the nonce keeps every
// name unique, so no report, pending or in rejected/, is ever overwritten or removed by another's send. A write in
// progress is a .tmp file, removed at open once stale. Order holds within one runner's reports only: each runner
// has its own counter and its own send lock, so two runners on one directory interleave and may both send a report
// (the core records it once). One runner should own a directory.

const (
	outboxExt      = ".json"
	outboxTmp      = ".tmp-"
	outboxRejected = "rejected"
	staleTmp       = 10 * time.Minute
	outboxNonce    = 8 // bytes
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
	// The directory's own entry, in case it was just made: best effort, as the parent may not be ours to open.
	_ = syncDir(filepath.Dir(filepath.Clean(dir)))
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
			// A write a crash cut short was never a report. One younger than staleTmp may be another runner's, writing now.
			if fi, err := e.Info(); err == nil && time.Since(fi.ModTime()) > staleTmp {
				_ = os.Remove(filepath.Join(dir, e.Name()))
			}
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
	if !ok {
		return 0, false
	}
	seq, nonce, ok := strings.Cut(s, "-")
	if !ok || len(seq) != 20 || len(nonce) != 2*outboxNonce {
		return 0, false
	}
	if _, err := hex.DecodeString(nonce); err != nil {
		return 0, false
	}
	n, err := strconv.ParseUint(seq, 10, 64)
	return n, err == nil
}

// put writes req durably (file and directory fsynced) and returns its name. The report's source.event_id is set
// here, once, so every send of it is the same event to the core. A name is never reused: it carries a random nonce,
// the file is linked into place only if no file has that name, and the counter moves past every name tried.
func (o *outbox) put(req client.RecordRequest, provider string) (string, error) {
	var id [12]byte
	if _, err := rand.Read(id[:]); err != nil {
		return "", err
	}
	src := map[string]any{}
	for k, v := range req.Record.Source {
		src[k] = v
	}
	src["name"] = provider
	src["event_id"] = provider + "-" + hex.EncodeToString(id[:])
	req.Record.Source = src
	raw, err := json.Marshal(req)
	if err != nil {
		return "", err
	}
	tmp, err := writeTemp(o.dir, raw)
	if err != nil {
		return "", fmt.Errorf("gate: outbox: %w", err)
	}
	defer os.Remove(tmp)
	o.mu.Lock()
	defer o.mu.Unlock()
	for tries := 0; tries < 1000; tries++ {
		var nonce [outboxNonce]byte
		if _, err := rand.Read(nonce[:]); err != nil {
			return "", err
		}
		name := fmt.Sprintf("%020d-%s%s", o.next, hex.EncodeToString(nonce[:]), outboxExt)
		o.next++
		err := os.Link(tmp, filepath.Join(o.dir, name))
		if errors.Is(err, os.ErrExist) {
			continue
		}
		if err != nil {
			return "", fmt.Errorf("gate: outbox: %w", err)
		}
		if err := syncDir(o.dir); err != nil {
			return name, fmt.Errorf("gate: outbox: %w", err)
		}
		return name, nil
	}
	return "", errors.New("gate: outbox: no free name")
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
	sort.Strings(out) // zero-padded seq first: lexical order is seq order
	return out, nil
}

// errUnreadable is a pending file that does not decode as a report: it never will, so it is moved to rejected/.
var errUnreadable = errors.New("not a report")

func (o *outbox) read(name string) (client.RecordRequest, error) {
	var req client.RecordRequest
	raw, err := os.ReadFile(filepath.Join(o.dir, name))
	if err != nil {
		return req, err
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		return req, fmt.Errorf("gate: outbox %s: %w: %w", name, errUnreadable, err)
	}
	return req, nil
}

// rejected says whether name was moved to rejected/.
func (o *outbox) rejected(name string) bool {
	_, err := os.Stat(filepath.Join(o.dir, outboxRejected, name))
	return err == nil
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

// writeTemp writes data to a new temporary file in dir and fsyncs it.
func writeTemp(dir string, data []byte) (string, error) {
	f, err := os.CreateTemp(dir, outboxTmp)
	if err != nil {
		return "", err
	}
	_, werr := f.Write(data)
	serr := f.Sync()
	cerr := f.Close()
	if err := errors.Join(werr, serr, cerr); err != nil {
		_ = os.Remove(f.Name())
		return "", err
	}
	return f.Name(), nil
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
