package server

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/jfillman/clearance/internal/packet"
	"github.com/jfillman/clearance/internal/store"
)

// A published packet is what an admin sent. Before the core signs a statement over one, it makes the packet again from its own
// chain and compares the two (packet.Differs). That reads the chain from its first record to the packet's head, which for a
// long chain takes longer than a request may. So the comparison is not the request's: it runs by itself, one at a time, and
// a request that runs out of time is told to ask again and then finds the answer. It is the only build of a packet in a core, and
// what it holds grows with the chain, so a packet whose turn has not come waits with its request and is not kept after it.

const (
	// chainCompareMax is how long one comparison may take. It is there so that a store that never answers does not hold the
	// place of the next packet for ever.
	chainCompareMax = 30 * time.Minute
	// chainComparesKept is how many answers are held. Records are only ever added to a chain, so an answer stays true.
	chainComparesKept = 256
)

// chainCompareWait is how long a request waits for the comparison. It leaves the rest of HandlerTimeout for the signing. A
// variable for the tests.
var chainCompareWait = 15 * time.Second

// errStillComparing is a comparison that has not ended within the request's time.
var errStillComparing = errors.New("the packet is still being compared with the chain")

type chainCompares struct {
	mu   sync.Mutex
	one  ctxMutex // held by the comparison that runs
	byID map[string]*chainCompare
}

type chainCompare struct {
	done chan struct{}
	why  []string
	err  error
}

// packetDiffers says how the published packet b is not what this core's chain gives; nothing when it is. ctx and
// chainCompareWait are how long the caller waits, not how long the comparison takes.
func (s *Server) packetDiffers(ctx context.Context, b *packet.Bundle) ([]string, error) {
	x := &s.compares
	ctx, cancel := context.WithTimeout(ctx, chainCompareWait)
	defer cancel()
	x.mu.Lock()
	c := x.byID[b.Digest]
	if c == nil {
		x.mu.Unlock()
		if x.one.Lock(ctx) != nil { // comparePacket unlocks it
			return nil, errStillComparing
		}
		x.mu.Lock()
		c = x.byID[b.Digest] // another request with this packet may have had its turn meanwhile
		if c != nil {
			x.one.Unlock()
		}
	}
	if c == nil {
		if len(x.byID) >= chainComparesKept {
			for k, old := range x.byID {
				select {
				case <-old.done:
					delete(x.byID, k)
				default:
				}
			}
		}
		if x.byID == nil {
			x.byID = map[string]*chainCompare{}
		}
		c = &chainCompare{done: make(chan struct{})}
		x.byID[b.Digest] = c
		go s.comparePacket(s.opt.Store, c, b)
	}
	x.mu.Unlock()
	select {
	case <-c.done:
		return c.why, c.err
	case <-ctx.Done():
		return nil, errStillComparing
	}
}

// comparePacket is called with x.one held, and releases it.
func (s *Server) comparePacket(st store.Reader, c *chainCompare, b *packet.Bundle) {
	x := &s.compares
	defer x.one.Unlock()
	defer func() {
		if p := recover(); p != nil { // a packet is input: none may end the core
			c.why, c.err = nil, fmt.Errorf("the comparison stopped: %v", p)
		}
		if c.err != nil { // nothing is known of the packet: the next request starts again
			x.mu.Lock()
			delete(x.byID, b.Digest)
			x.mu.Unlock()
		}
		close(c.done)
	}()
	ctx, cancel := context.WithTimeout(s.life, chainCompareMax)
	defer cancel()
	c.why, c.err = packet.Differs(ctx, st, b)
}
