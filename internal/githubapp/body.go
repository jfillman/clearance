package githubapp

import (
	"errors"
	"io"
	"strings"
	"sync"
)

// The signature covers all of the body, so a body is read before it is checked. The bytes that all requests hold at once have a limit
// (bodyMemory). A request takes its part as its body arrives. Bodies under smallBody have memory of their own, and a body that
// passes smallBody gives its part of that back: almost all of GitHub's messages fit in it. A request that finds no memory is answered 503 at once.
const (
	smallBody   = 64 << 10
	smallMemory = 16 << 20
	largeMemory = 52 << 20 // two bodies of MaxWebhookBody, in parts
	minPart     = 4 << 10
	maxPart     = 1 << 20
)

var (
	errBusy     = errors.New("the webhook bodies in memory are at their limit")
	errTooLarge = errors.New("the webhook body is over MaxWebhookBody")
)

// memory is a number of bytes that requests take and give back.
type memory struct {
	mu   sync.Mutex
	left int
}

func (m *memory) take(n int) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if n > m.left {
		return false
	}
	m.left -= n
	return true
}

func (m *memory) give(n int) {
	m.mu.Lock()
	m.left += n
	m.mu.Unlock()
}

// bodyMemory is what the bodies of all requests can hold at once.
type bodyMemory struct{ small, large memory }

func newBodyMemory(small, large int) *bodyMemory {
	return &bodyMemory{small: memory{left: small}, large: memory{left: large}}
}

// read is r's body in parts. The caller calls done when it no longer needs them, also after an error.
func (b *bodyMemory) read(r io.Reader) (parts [][]byte, done func(), err error) {
	small, large, total := 0, 0, 0
	done = func() {
		b.small.give(small)
		b.large.give(large)
		small, large = 0, 0
	}
	for {
		size := min(max(total, minPart), maxPart, MaxWebhookBody-total+1)
		if total+size <= smallBody {
			if !b.small.take(size) {
				return nil, done, errBusy
			}
			small += size
		} else {
			if !b.large.take(size + small) { // from here on it is a large body, with all its bytes
				return nil, done, errBusy
			}
			b.small.give(small)
			small, large = 0, large+size+small
		}
		part, n := make([]byte, size), 0
		for n < size && err == nil {
			var m int
			m, err = r.Read(part[n:])
			n += m
		}
		total += n
		if total > MaxWebhookBody {
			return nil, done, errTooLarge
		}
		parts = append(parts, part[:n])
		if err == io.EOF {
			return parts, done, nil
		}
		if err != nil {
			return nil, done, err
		}
	}
}

// wellFormed is whether header can be a signature at all: "sha256=" and 64 hex digits. It is asked before the body is read.
func wellFormed(header string) bool {
	digits, ok := strings.CutPrefix(header, "sha256=")
	return ok && len(digits) == 64 && strings.Trim(digits, "0123456789abcdefABCDEF") == ""
}
