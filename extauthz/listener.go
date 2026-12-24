package main

// The listener's bounds (#600). The bound on calls in flight does not cover two things that stay with a connection:
//
//   - the connection itself: its buffers, goroutines and TLS state, also when it is idle. TestAnIdleConnectionsMemory
//     measures about 120 KiB for both ends of a plain one;
//   - a refused call with a grpc-timeout: grpc-go (1.85) does not cancel the context of a stream the tap handle
//     refuses, so its timer keeps it until the timeout passes, which a caller may set to years. grpc-go also serves a
//     connection on a context that is never cancelled, so closing the connection would not free it either.
//
// So each connection gets a context that ends with it (connContext), one pod takes at most maxConnections connections,
// and a connection is closed once it has had maxLingeringRefusals calls refused that would be kept: those with no
// grpc-timeout, or one longer than an admitted call may take. A shorter one (Envoy sends its filter's timeout) frees
// itself and is not counted, so a gateway that keeps the adapter full is not disconnected.
//
// A place among the 128 is also given back by time: a connection that has not finished its handshake (TLS and HTTP/2)
// is closed after connectionTimeout, and one with no call in flight for maxConnectionIdle is told to go away (GOAWAY,
// which cuts no call) and closed; the caller connects again when it next calls.
//
// At the bounds: 128 connections at no more than 120 KiB are 15 MiB, and 128 x 256 = 32768 refused calls kept, at the
// 330 bytes TestRefusedStreamsDoNotAccumulate measures, are 11 MiB. With the 64 MiB for calls in flight that is 90 MiB
// of the 108 MiB GOMEMLIMIT of the chart's default limit.

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/stats"
)

const (
	// maxConnections is room for several gateway replicas, each with a connection for every worker thread.
	maxConnections       = 128
	maxLingeringRefusals = 256
	// connectionTimeout is far longer than a handshake takes and, unlike grpc-go's 120s, soon frees a stalled one's place.
	connectionTimeout = 10 * time.Second
	// maxConnectionIdle keeps a gateway's connection over ordinary quiet spells, and frees a forgotten one's place.
	maxConnectionIdle = 5 * time.Minute
)

// connContext gives each connection a context that is cancelled when the connection ends, which every call's context
// on it descends from.
type connContext struct{}

type connCancelKey struct{}

func (connContext) TagConn(ctx context.Context, _ *stats.ConnTagInfo) context.Context {
	ctx, cancel := context.WithCancel(ctx)
	return context.WithValue(ctx, connCancelKey{}, cancel)
}

func (connContext) HandleConn(ctx context.Context, s stats.ConnStats) {
	if _, ended := s.(*stats.ConnEnd); !ended {
		return
	}
	if cancel, ok := ctx.Value(connCancelKey{}).(context.CancelFunc); ok {
		cancel()
	}
}

func (connContext) TagRPC(ctx context.Context, _ *stats.RPCTagInfo) context.Context { return ctx }

func (connContext) HandleRPC(context.Context, stats.RPCStats) {}

// connLimiter is the listener with those bounds. A connection over maxConnections is accepted and closed at once, so a
// kubelet's TCP probe still connects and the gateway takes the failed call as a deny.
type connLimiter struct {
	net.Listener
	a *admission

	mu   sync.Mutex
	open map[string]*limitedConn // by remote address, which is how a call's peer names its connection

	// One for each message, so that neither hides the other.
	capLog, lingerLog atomic.Int64
}

// limitedConn is one counted connection. lingering is guarded by the listener's mu.
type limitedConn struct {
	net.Conn
	l         *connLimiter
	key       string
	lingering int
}

// listen wraps lis with the connection bounds.
func (a *admission) listen(lis net.Listener) net.Listener {
	a.conns = &connLimiter{Listener: lis, a: a, open: map[string]*limitedConn{}}
	return a.conns
}

func (l *connLimiter) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		key := c.RemoteAddr().String()
		l.mu.Lock()
		if len(l.open) < l.a.maxConnections {
			lc := &limitedConn{Conn: c, l: l, key: key}
			l.open[key] = lc
			l.mu.Unlock()
			return lc, nil
		}
		l.mu.Unlock()
		_ = c.Close()
		if due(&l.capLog) {
			l.a.log.Warn("closed a new connection: the limit of connections is reached", "max_connections", l.a.maxConnections)
		}
	}
}

func (c *limitedConn) Close() error {
	c.l.mu.Lock()
	if c.l.open[c.key] == c {
		delete(c.l.open, c.key)
	}
	c.l.mu.Unlock()
	return c.Conn.Close()
}

// lingeringRefusal counts a refused call whose context grpc-go will keep, and closes its connection at the limit, which
// frees them. It runs in the tap handle, so it must not block.
func (a *admission) lingeringRefusal(ctx context.Context) {
	if d, ok := ctx.Deadline(); ok && time.Until(d) <= a.maxDuration {
		return
	}
	p, ok := peer.FromContext(ctx)
	if !ok || a.conns == nil {
		return
	}
	a.conns.mu.Lock()
	c := a.conns.open[p.Addr.String()]
	full := false
	if c != nil {
		c.lingering++
		full = c.lingering >= a.maxLingering
	}
	a.conns.mu.Unlock()
	if !full {
		return
	}
	_ = c.Close()
	if due(&a.conns.lingerLog) {
		go a.log.Warn("closed a connection: too many calls refused on it with no short grpc-timeout", "max_refusals", a.maxLingering)
	}
}
