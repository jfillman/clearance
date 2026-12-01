package syncrecv

import (
	"math"
	"sync"
	"time"
)

// Limiter is a token bucket per authenticated principal, for requests and for bytes. It is per process, and a principal
// only gets a bucket after it has authenticated, so an unauthenticated caller cannot spend anyone's budget.
type Limiter struct {
	reqRate, byteRate   float64
	reqBurst, byteBurst float64

	mu sync.Mutex
	by map[string]*buckets
}

type buckets struct {
	req, bytes float64
	at         time.Time
}

// maxPrincipals bounds the table: past it the oldest idle entries are dropped (a dropped bucket restarts full).
const maxPrincipals = 4096

// NewLimiter builds the limiter of c (resolved). The byte bucket holds at least one maximal body, so a valid request is
// never refused for its size alone.
func NewLimiter(c Config) *Limiter {
	return &Limiter{reqRate: float64(c.RequestsPerSecond), byteRate: float64(c.BytesPerSecond),
		reqBurst: float64(c.RequestsPerSecond), byteBurst: math.Max(float64(c.BytesPerSecond), float64(c.MaxBody)),
		by: map[string]*buckets{}}
}

func (l *Limiter) get(principal string, now time.Time) *buckets {
	b := l.by[principal]
	if b == nil {
		if len(l.by) >= maxPrincipals {
			for k, v := range l.by { // any idle bucket will do: it is full again after a second at most
				if now.Sub(v.at) > time.Second {
					delete(l.by, k)
				}
			}
			if len(l.by) >= maxPrincipals {
				l.by = map[string]*buckets{}
			}
		}
		b = &buckets{req: l.reqBurst, bytes: l.byteBurst, at: now}
		l.by[principal] = b
		return b
	}
	if d := now.Sub(b.at).Seconds(); d > 0 {
		b.req = math.Min(l.reqBurst, b.req+d*l.reqRate)
		b.bytes = math.Min(l.byteBurst, b.bytes+d*l.byteRate)
		b.at = now
	}
	return b
}

// Request takes one request token. When there is none it returns false and the whole seconds to wait (at least 1).
func (l *Limiter) Request(principal string, now time.Time) (bool, int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.get(principal, now)
	if b.req >= 1 {
		b.req--
		return true, 0
	}
	return false, wait((1 - b.req) / l.reqRate)
}

// Bytes takes n byte tokens. When there are not enough it takes none, and returns false and the whole seconds to wait.
func (l *Limiter) Bytes(principal string, n int, now time.Time) (bool, int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.get(principal, now)
	need := float64(n)
	if need > l.byteBurst {
		need = l.byteBurst
	}
	if b.bytes >= need {
		b.bytes -= need
		return true, 0
	}
	return false, wait((need - b.bytes) / l.byteRate)
}

func wait(seconds float64) int {
	s := int(math.Ceil(seconds))
	if s < 1 {
		s = 1
	}
	if s > 3600 {
		s = 3600
	}
	return s
}
