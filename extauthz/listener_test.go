package main

import (
	"context"
	"io"
	"log/slog"
	"math"
	"net"
	"runtime"
	"strings"
	"testing"
	"time"

	authv3 "github.com/envoyproxy/go-control-plane/envoy/service/auth/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

func allowingCore() *fakeCore {
	return &fakeCore{answer: func(Evaluation) (*Answer, error) { return answer(true, "1", "", "", ""), nil }}
}

// The measurement behind maxLingeringRefusals: calls refused on one connection, with headers near maxHeaderListSize,
// and the heap they leave while the caller keeps calling. The unbounded run with a long grpc-timeout shows the
// measurement sees what grpc-go keeps; without it a bounded run that kept nothing would prove nothing.
func TestRefusedStreamsDoNotAccumulate(t *testing.T) {
	const warm, first, second = 200, 1000, 3000
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	grown := map[string]int64{}
	const long = 10 * time.Hour
	for _, tc := range []struct {
		name         string
		timeout      time.Duration // the grpc-timeout of the refused calls; 0 sends none
		maxLingering int
	}{
		{"no timeout, unbounded", 0, math.MaxInt},
		{"long timeout, unbounded", long, math.MaxInt},
		{"long timeout, bounded", long, maxLingeringRefusals},
		{"no timeout, bounded", 0, maxLingeringRefusals},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := newAdmission(1, 2*time.Second, quiet)
			a.maxLingering = tc.maxLingering
			hostile, addr := serveBounded(t, allowingCore(), a)
			normal := dial(t, addr)
			req := fixture(t, "mcp-tools-call")
			// normalCall is a call on the other connection, with the slot freed for it; it returns that connection's end.
			normalCall := func() string {
				<-a.slots
				defer func() { a.slots <- struct{}{} }()
				ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
				defer cancel()
				var p peer.Peer
				if _, err := normal.Check(ctx, req, grpc.Peer(&p)); err != nil {
					t.Fatalf("a normal call: %v", err)
				}
				waitFor(t, "its slot to be free", func() bool { return len(a.slots) == 0 })
				return p.LocalAddr.String()
			}
			a.slots <- struct{}{} // the adapter is full
			before := normalCall()

			// Cancelled only if the test hangs, so that without tc.timeout no grpc-timeout is sent.
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			defer time.AfterFunc(time.Minute, cancel).Stop()
			if tc.timeout > 0 {
				ctx, cancel = context.WithTimeout(ctx, tc.timeout)
				defer cancel()
			}
			ctx = metadata.AppendToOutgoingContext(ctx, "x-big", strings.Repeat("z", maxHeaderListSize-1024))
			flood := func(n int) {
				for range n {
					_, err := hostile.Check(ctx, req, grpc.WaitForReady(true))
					// Unavailable: the call that was on the connection when it was closed.
					if c := status.Code(err); c != codes.ResourceExhausted && c != codes.Unavailable {
						t.Fatalf("a call at the bound: %v", err)
					}
				}
			}
			flood(warm)
			base := settledHeap()
			flood(first)
			g1 := settledHeap() - base
			flood(second)
			g2 := settledHeap() - base
			t.Logf("heap grown after %d refusals: %d bytes (%d each); after %d: %d bytes (%d each)",
				first, g1, g1/first, first+second, g2, g2/(first+second))
			if got := a.refused.Load(); got < (warm+first+second)*9/10 {
				t.Fatalf("only %d calls were refused: nothing was measured", got)
			}
			grown[tc.name] = g2

			// A caller with a short grpc-timeout, as Envoy sends, is refused often and not disconnected.
			for range 2 * maxLingeringRefusals {
				short, done := context.WithTimeout(context.Background(), 3*time.Second)
				if _, err := normal.Check(short, req); status.Code(err) != codes.ResourceExhausted {
					t.Fatalf("a short call at the bound: %v", err)
				}
				done()
			}
			if after := normalCall(); after != before {
				t.Errorf("the other connection was replaced: %s, then %s", before, after)
			}
		})
	}
	kept := grown["long timeout, unbounded"]
	if kept < (first+second)*100 {
		t.Fatalf("the unbounded run grew %d bytes: the measurement does not see refused streams", kept)
	}
	for _, name := range []string{"long timeout, bounded", "no timeout, bounded"} {
		if grown[name] > kept/4 {
			t.Errorf("%s: the heap still grew %d bytes (unbounded %d)", name, grown[name], kept)
		}
	}
}

// What one open connection costs, logged for maxConnections. The client's half is in the figure too.
func TestAnIdleConnectionsMemory(t *testing.T) {
	const conns = 64
	a := newAdmission(1, time.Second, slog.Default())
	_, addr := serveBounded(t, allowingCore(), a)
	used := func() int64 {
		h := settledHeap()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return h + int64(m.StackInuse)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	before := used()
	for range conns {
		if _, err := dial(t, addr).Check(ctx, fixture(t, "mcp-tools-call")); err != nil {
			t.Fatal(err)
		}
	}
	t.Logf("an idle connection, both ends: %d KiB of heap and stack", (used()-before)/conns/1024)
}

func TestTheConnectionOverTheCapIsClosedAndAFreedPlaceIsTaken(t *testing.T) {
	a := newAdmission(4, time.Second, slog.Default())
	a.maxConnections = 2
	gs := newGRPCServer(grpc.Creds(nil), a)
	authv3.RegisterAuthorizationServer(gs, server(allowingCore()))
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go gs.Serve(a.listen(lis))
	t.Cleanup(gs.Stop)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	req := fixture(t, "mcp-tools-call")
	var conns []*grpc.ClientConn
	for range 3 {
		conn, err := grpc.NewClient(lis.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		conns = append(conns, conn)
	}
	for _, conn := range conns[:2] {
		if _, err := authv3.NewAuthorizationClient(conn).Check(ctx, req); err != nil {
			t.Fatal(err)
		}
	}
	third := authv3.NewAuthorizationClient(conns[2])
	if _, err := third.Check(ctx, req); status.Code(err) != codes.Unavailable {
		t.Fatalf("over the cap: %v", err)
	}
	conns[0].Close()
	if _, err := third.Check(ctx, req, grpc.WaitForReady(true)); err != nil {
		t.Errorf("after a place was freed: %v", err)
	}
}

// serveCapped serves core on a listener that takes a.maxConnections.
func serveCapped(t *testing.T, core Decider, a *admission) string {
	t.Helper()
	gs := newGRPCServer(grpc.Creds(nil), a)
	authv3.RegisterAuthorizationServer(gs, server(core))
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go gs.Serve(a.listen(lis))
	t.Cleanup(gs.Stop)
	return lis.Addr().String()
}

func openConns(a *admission) int {
	a.conns.mu.Lock()
	defer a.conns.mu.Unlock()
	return len(a.conns.open)
}

func TestAStalledHandshakeGivesItsPlaceBack(t *testing.T) {
	a := newAdmission(4, time.Second, slog.Default())
	a.maxConnections, a.connectionTimeout = 1, 2*time.Second
	addr := serveCapped(t, allowingCore(), a)
	silent, err := net.Dial("tcp", addr) // connects and sends nothing
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	waitFor(t, "the silent connection to take the place", func() bool { return openConns(a) == 1 })
	waitFor(t, "the place to be given back", func() bool { return openConns(a) == 0 })
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := dial(t, addr).Check(ctx, fixture(t, "mcp-tools-call")); err != nil {
		t.Errorf("a call in the freed place: %v", err)
	}
}

func TestAnIdleConnectionGivesItsPlaceBackAndCutsNoCall(t *testing.T) {
	const idle = 300 * time.Millisecond
	a := newAdmission(4, 5*time.Second, slog.Default())
	a.maxConnections, a.maxIdle = 1, idle
	core := &heldCore{release: make(chan struct{})}
	client := dial(t, serveCapped(t, core, a))
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	req := fixture(t, "mcp-tools-call")
	done := make(chan error, 1)
	go func() { _, err := client.Check(ctx, req); done <- err }()
	waitFor(t, "the call to be in flight", func() bool { return core.count() == 1 })
	time.Sleep(3 * idle) // a call in flight for far longer than the idle limit
	close(core.release)
	if err := <-done; err != nil {
		t.Fatalf("the call in flight: %v", err)
	}
	waitFor(t, "the idle connection's place to be given back", func() bool { return openConns(a) == 0 })
	// The same client connects again by itself.
	if _, err := client.Check(ctx, req); err != nil {
		t.Errorf("a call after the idle close: %v", err)
	}
}
