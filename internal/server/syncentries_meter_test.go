package server

import (
	"errors"
	"io"
	"testing"
)

// failingReader fails the test if it is read.
type failingReader struct{ t *testing.T }

func (f failingReader) Read([]byte) (int, error) {
	f.t.Helper()
	f.t.Error("the underlying reader was read with no budget left")
	return 0, io.EOF
}

// With the budget spent, the meter answers the refusal without reading the underlying reader at all, and with budget it
// reads and charges each read.
func TestRateReaderDoesNotReadWithoutBudget(t *testing.T) {
	m := &rateReader{r: failingReader{t}, has: func() (bool, int) { return false, 7 },
		charge: func(int) (bool, int) { t.Error("charged"); return false, 0 }}
	if n, err := m.Read(make([]byte, 16)); n != 0 || !errors.Is(err, errByteRate) || !m.limited || m.wait != 7 {
		t.Fatalf("%d %v limited=%v wait=%d", n, err, m.limited, m.wait)
	}
	left := 10
	m = &rateReader{r: io.LimitReader(zeros{}, 100), has: func() (bool, int) { return left > 0, 1 },
		charge: func(n int) (bool, int) { left -= n; return left >= 0, 1 }}
	got, err := io.ReadAll(m)
	if !errors.Is(err, errByteRate) || len(got) > 10 || !m.limited {
		t.Fatalf("%d bytes, %v", len(got), err)
	}
}

type zeros struct{}

func (zeros) Read(b []byte) (int, error) { clear(b); return len(b), nil }
