package main

import (
	"context"
	"sync"
)

// The byte bounds beside the counts (maxBatch): records waiting to be exported, and the records one request covers.
const (
	maxQueueBytes = 8 << 20
	maxBatchBytes = 4 << 20
)

// budget bounds the bytes of the records that wait. One goroutine acquires and one releases.
type budget struct {
	mu        sync.Mutex
	used, max int
	freed     chan struct{}
}

func newBudget(max int) *budget {
	return &budget{max: max, freed: make(chan struct{}, 1)}
}

// acquire waits until n more bytes fit. A record over the whole budget is let in when nothing else waits, so that it
// cannot stop the stream.
func (b *budget) acquire(ctx context.Context, n int) error {
	for {
		b.mu.Lock()
		if b.used == 0 || b.used+n <= b.max {
			b.used += n
			b.mu.Unlock()
			return nil
		}
		b.mu.Unlock()
		select {
		case <-b.freed:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

func (b *budget) release(n int) {
	b.mu.Lock()
	b.used -= n
	b.mu.Unlock()
	select {
	case b.freed <- struct{}{}:
	default:
	}
}
