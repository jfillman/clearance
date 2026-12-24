package main

// The pod-wide bound on calls in flight (#600). maxConcurrentStreams bounds one connection, and nothing bounds the
// number of connections, so without this the memory held by calls grows with the number of connections.
//
// A call over the bound is refused when its headers arrive, before any of its message is read: it is answered with the
// gRPC status RESOURCE_EXHAUSTED, which the gateway takes as a deny, as for a message over maxRecvMsgSize, and nothing
// is recorded. A denying CheckResponse would need the message read first, which is the memory the bound protects.

import (
	"context"
	"log/slog"
	"sync/atomic"
	"time"

	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/tap"
)

// The default bound, from the chart's default memory limit of 128Mi (GOMEMLIMIT 85% of it, about 108 MiB).
//
//	one call, worst case from a gateway: the message as received and decoded        maxRecvMsgSize  2 MiB
//	                                     the arguments, a copy of the body         maxBody         1 MiB
//	                                     the evaluation sent to the core           maxBody         1 MiB
//	                                     (encodeEvaluation: without HTML escaping)
//	                                                                                               4 MiB
//	the budget for calls in flight: half the limit, the rest for the process, its connections and the garbage collector
//	                                                                                              64 MiB
//	calls in flight: 64 MiB / 4 MiB                                                               16
//
// A message built by something other than a gateway to decode into far more than its size (very many tiny headers, or a
// path of control characters, which JSON writes as six bytes each) is not covered by the 4 MiB.
// TestAHeldCallStaysInsideItsMemoryFigure measures a held call against callMemory. A higher bound needs a higher
// memory limit: about 4 MiB a call.
const (
	callMemory          = maxRecvMsgSize + 2*maxBody
	callMemoryBudget    = 64 << 20
	defaultMaxCalls     = callMemoryBudget / callMemory
	callReceiveLimit    = 5 * time.Second // added to the decision timeout: how long a call may hold its slot
	refusalLogInterval  = time.Second
	refusedCallsMessage = "the adapter has its limit of calls in flight, so the call is denied"
)

// admission is the bound: one slot per Check call, held from its headers until its handler returns, or until the call
// ends without reaching the handler.
type admission struct {
	slots chan struct{}
	// maxDuration is the deadline put on an admitted call, so that a caller that sends headers and no message does not
	// keep its slot.
	maxDuration time.Duration
	log         *slog.Logger

	// The listener's bounds (listener.go). conns is set by listen.
	maxConnections, maxLingering int
	conns                        *connLimiter
	connectionTimeout, maxIdle   time.Duration

	refused atomic.Int64
	lastLog atomic.Int64
}

func newAdmission(maxCalls int, timeout time.Duration, log *slog.Logger) *admission {
	return &admission{slots: make(chan struct{}, maxCalls), maxDuration: timeout + callReceiveLimit, log: log,
		maxConnections: maxConnections, maxLingering: maxLingeringRefusals,
		connectionTimeout: connectionTimeout, maxIdle: maxConnectionIdle}
}

type slotKey struct{}

// slot is one admitted call's. stop unhooks the release that runs when the call's context ends.
type slot struct{ stop func() bool }

// tap runs when a call's headers arrive, on the connection's reader, so it must not block. Only Check is counted: the
// health service holds no message of size, and a probe is not to be refused under load.
func (a *admission) tap(ctx context.Context, info *tap.Info) (context.Context, error) {
	if info.FullMethodName != authv3.Authorization_Check_FullMethodName {
		return ctx, nil
	}
	select {
	case a.slots <- struct{}{}:
	default:
		a.refuse()
		a.lingeringRefusal(ctx)
		return ctx, status.Error(codes.ResourceExhausted, refusedCallsMessage)
	}
	ctx, cancel := context.WithTimeout(ctx, a.maxDuration)
	s := &slot{}
	ctx = context.WithValue(ctx, slotKey{}, s)
	// The context ends with the call, however it ends: answered, cancelled, past its deadline or its connection lost.
	s.stop = context.AfterFunc(ctx, func() {
		cancel()
		<-a.slots
	})
	return ctx, nil
}

// intercept keeps the slot until the handler has returned: a call cancelled while it is being decided still holds its
// memory.
func (a *admission) intercept(ctx context.Context, req any, _ *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
	s, ok := ctx.Value(slotKey{}).(*slot)
	if !ok {
		return handler(ctx, req)
	}
	if !s.stop() { // the call ended before its handler began, and its slot is already free
		return nil, status.FromContextError(context.Cause(ctx)).Err()
	}
	defer func() { <-a.slots }()
	return handler(ctx, req)
}

// refuse counts a refusal and logs the count, at most once in refusalLogInterval, off the connection's reader.
func (a *admission) refuse() {
	total := a.refused.Add(1)
	if !due(&a.lastLog) {
		return
	}
	go a.log.Warn("denied: the limit of calls in flight is reached", "max_calls", cap(a.slots), "refused_total", total)
}

// due reports whether a repeated message may be logged now: at most once in refusalLogInterval.
func due(last *atomic.Int64) bool {
	now, then := time.Now().UnixNano(), last.Load()
	return now-then >= int64(refusalLogInterval) && last.CompareAndSwap(then, now)
}
