package packet

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/jfillman/clearance/internal/canon"
)

// span is a place in a tempFile.
type span struct{ off, n int64 }

// tempFile is a private file for evidence the job does not hold in memory. It is made in $TMPDIR with mode 0600 and
// loses its name at once, so nothing is left of it whatever ends the process, a kill included. Bytes are appended and
// read back by place. It is not safe for concurrent use.
type tempFile struct {
	f       backing
	w       *bufio.Writer
	n       int64  // the bytes appended
	flushed int64  // how many of them are in f
	path    string // set where the system cannot remove an open file: close removes it
}

// backing is where a tempFile's bytes are: a file, or memory (memFile).
type backing interface {
	io.Writer
	io.ReaderAt
	io.Closer
}

// memFile is the backing of a build that may not use a disk (Params.against): a core has none it can write to.
type memFile struct{ b []byte }

func (m *memFile) Write(p []byte) (int, error) { m.b = append(m.b, p...); return len(p), nil }

func (m *memFile) ReadAt(p []byte, off int64) (int, error) {
	if off >= int64(len(m.b)) {
		return 0, io.EOF
	}
	n := copy(p, m.b[off:])
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

func (m *memFile) Close() error { m.b = nil; return nil }

func newMemTempFile() *tempFile {
	m := &memFile{}
	return &tempFile{f: m, w: bufio.NewWriterSize(m, 4<<10)}
}

func newTempFile() (*tempFile, error) {
	f, err := os.CreateTemp("", "clearance-packet-*")
	if err != nil {
		return nil, fmt.Errorf("packet: a temporary file: %w", err)
	}
	t := &tempFile{f: f, w: bufio.NewWriterSize(f, 64<<10)}
	if err := os.Remove(f.Name()); err != nil {
		t.path = f.Name()
	}
	return t, nil
}

// put appends b and a newline, and gives the place of both.
func (t *tempFile) put(b []byte) (span, error) {
	s := span{t.n, int64(len(b)) + 1}
	_, err := t.w.Write(b)
	if err == nil {
		err = t.w.WriteByte('\n')
	}
	if err != nil {
		return span{}, fmt.Errorf("packet: writing a temporary file: %w", err)
	}
	t.n += s.n
	return s, nil
}

func (t *tempFile) flush() error {
	if t.flushed == t.n {
		return nil
	}
	if err := t.w.Flush(); err != nil {
		return fmt.Errorf("packet: writing a temporary file: %w", err)
	}
	t.flushed = t.n
	return nil
}

// section reads the bytes at s.
func (t *tempFile) section(s span) (*io.SectionReader, error) {
	if s.off+s.n > t.flushed {
		if err := t.flush(); err != nil {
			return nil, err
		}
	}
	return io.NewSectionReader(t.f, s.off, s.n), nil
}

// line is what one put appended, without its newline.
func (t *tempFile) line(s span) ([]byte, error) {
	r, err := t.section(s)
	if err != nil {
		return nil, err
	}
	b := make([]byte, s.n)
	if _, err := io.ReadFull(r, b); err != nil {
		return nil, fmt.Errorf("packet: reading a temporary file: %w", err)
	}
	return b[:s.n-1], nil
}

func (t *tempFile) close() error {
	if t == nil || t.f == nil {
		return nil
	}
	err := t.f.Close()
	if t.path != "" {
		err = errors.Join(err, os.Remove(t.path))
	}
	t.f = nil
	return err
}

func parseRecord(raw []byte) (Record, error) {
	v, err := canon.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("packet: reading a temporary file: %w", err)
	}
	r, ok := v.(Record)
	if !ok {
		return nil, errors.New("packet: reading a temporary file: not a record")
	}
	return r, nil
}

type probeKey struct{}

// WithProbe has Build, BuildStream and Write call f at fixed points: "page" after each page of the chain, "chain-read",
// "replayed", "built", then for each file "begin <name>", "held <name>" when its content is in memory whole, and "end
// <name>", "proofs" every thousand proofs, and "staged" once every file but the manifest is there. It is for tests: what is held in memory at a
// point, and what is left when the job ends at one.
func WithProbe(ctx context.Context, f func(point string)) context.Context {
	return context.WithValue(ctx, probeKey{}, f)
}

func probe(ctx context.Context, point string) {
	if f, ok := ctx.Value(probeKey{}).(func(string)); ok {
		f(point)
	}
}
