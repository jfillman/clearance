package pg

import (
	"context"
	"io"
	"log/slog"
	"os"
	"runtime"
	"strconv"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/store/pg/chaingen"
)

// The start-time measurements (FS-1): how fast verifyStream reads a chain, and how long a full Open takes, per core.
//
//	CLEARANCE_BENCH_DSN  a database to measure; with CLEARANCE_BENCH_N it is filled up to that many records first
//	                     (tools/startbench.sh keeps one per N, so a million-record chain is generated once).
//	                     Without it each benchmark builds a scratch chain of CLEARANCE_BENCH_N (default 10000) records.
//
// Both benchmarks pin GOMAXPROCS to 1: the result is per core.

var quiet = Options{Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}

func benchN() int64 {
	if v := os.Getenv("CLEARANCE_BENCH_N"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 1 {
			panic("CLEARANCE_BENCH_N: " + v)
		}
		return n
	}
	return 10000
}

// benchDB returns a database holding a chain of at least benchN() records, and the count it actually holds (a
// reused database may hold more than N: the benchmarks divide by what they read, not by N).
func benchDB(tb testing.TB) (string, int64) {
	tb.Helper()
	dsn := os.Getenv("CLEARANCE_BENCH_DSN")
	if dsn == "" {
		dsn = newDB(tb)
	}
	have, err := fill(dsn, benchN())
	if err != nil {
		tb.Fatal(err)
	}
	return dsn, have
}

// fill appends through the writer's normal path until the chain holds at least n records, and returns how many it
// holds.
func fill(dsn string, n int64) (int64, error) {
	s, err := Open(bg, dsn, quiet)
	if err != nil {
		return 0, err
	}
	defer s.Close()
	if _, err = chaingen.Append(bg, s, n); err != nil {
		return 0, err
	}
	seq, _, err := s.Head(bg)
	return seq + 1, err
}

func TestFillChain(t *testing.T) {
	if os.Getenv("CLEARANCE_BENCH_FILL") == "" || os.Getenv("CLEARANCE_BENCH_DSN") == "" {
		t.Skip("CLEARANCE_BENCH_FILL and CLEARANCE_BENCH_DSN not set")
	}
	if _, err := fill(os.Getenv("CLEARANCE_BENCH_DSN"), benchN()); err != nil {
		t.Fatal(err)
	}
}

// TestStartBenchSmoke is the CI run at 10,000 records: a generated chain verifies, Open reads it back whole, and
// the measurement paths work. It is not a timing gate.
func TestStartBenchSmoke(t *testing.T) {
	if os.Getenv("CLEARANCE_BENCH_DSN") != "" {
		t.Skip("CLEARANCE_BENCH_DSN set: a measurement run, not the smoke test")
	}
	const n = 10000
	dsn := newDB(t)
	if have, err := fill(dsn, n); err != nil || have != n {
		t.Fatalf("filled to %d records (want %d): %v", have, n, err)
	}
	r, err := OpenReader(bg, dsn, quiet)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	cp, err := verifyStream(bg, r.pool, evidence.Start, r.opt, nil)
	if err != nil {
		t.Fatal(err)
	}
	if cp.Count != n {
		t.Fatalf("verified %d records, want %d", cp.Count, n)
	}
	start := time.Now()
	s, err := Open(bg, dsn, quiet)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if s.committed.Count != n || s.committed.Head != cp.Head {
		t.Fatalf("Open read %d records head %s, want %d head %s", s.committed.Count, s.committed.Head, n, cp.Head)
	}
	t.Logf("open of %d records: %s", n, time.Since(start))
}

// perCore runs fn with GOMAXPROCS(1) and restores it.
func perCore(fn func()) {
	prev := runtime.GOMAXPROCS(1)
	defer runtime.GOMAXPROCS(prev)
	fn()
}

// BenchmarkVerifyStream measures verifyStream from genesis over the whole chain on one core (records/s).
func BenchmarkVerifyStream(b *testing.B) {
	dsn, n := benchDB(b)
	r, err := OpenReader(bg, dsn, quiet)
	if err != nil {
		b.Fatal(err)
	}
	defer r.Close()
	perCore(func() {
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			cp, err := verifyStream(context.Background(), r.pool, evidence.Start, r.opt, nil)
			if err != nil {
				b.Fatal(err)
			}
			if cp.Count < n {
				b.Fatalf("verified %d records, want at least %d", cp.Count, n)
			}
		}
		b.StopTimer()
		b.ReportMetric(float64(n)*float64(b.N)/b.Elapsed().Seconds(), "records/s")
	})
}

// BenchmarkOpen measures a full Open (lock, migrate, verify from genesis, head) on one core. The background index
// build that follows Open is waited for outside the timer.
func BenchmarkOpen(b *testing.B) {
	dsn, n := benchDB(b)
	perCore(func() {
		// The setup above (benchDB's fill runs an Open of its own) is not part of the measurement.
		b.ResetTimer()
		b.StopTimer()
		for i := 0; i < b.N; i++ {
			b.StartTimer()
			s, err := Open(bg, dsn, quiet)
			b.StopTimer()
			if err != nil {
				b.Fatal(err)
			}
			<-s.build.done
			s.Close()
		}
		b.ReportMetric(float64(n)*float64(b.N)/b.Elapsed().Seconds(), "records/s")
		b.ReportMetric(b.Elapsed().Seconds()/float64(b.N), "s/open")
	})
}
