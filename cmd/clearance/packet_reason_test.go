package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/mod/sumdb/note"
)

// reasonBefore is what a reason file holds before the run: longer than any code, so a write that does not truncate shows.
const reasonBefore = "what an earlier run left here, longer than any code\nstream_diverged\n"

func reasonFile(t *testing.T) string {
	t.Helper()
	f := filepath.Join(t.TempDir(), "reason")
	if err := os.WriteFile(f, []byte(reasonBefore), 0o600); err != nil {
		t.Fatal(err)
	}
	return f
}

func wantReason(t *testing.T, file, want string) {
	t.Helper()
	if b, err := os.ReadFile(file); err != nil || string(b) != want {
		t.Errorf("the reason file holds %q (%v), want %q", b, err, want)
	}
}

// Exit 1 leaves one code in the file and nothing of what was there; exit 0 and exit 2 leave it as it was.
func TestPacketReasonFile(t *testing.T) {
	t.Setenv("CLEARANCE_DSN", "")
	dump := goldDumpBytes(t, goldLateVerdicts())
	dir := t.TempDir()
	put := func(name string, b []byte) string {
		f := filepath.Join(dir, name)
		if err := os.WriteFile(f, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return f
	}
	chain := put("chain.jsonl", dump)
	broken := put("broken.jsonl", bytes.Replace(dump, []byte(`"prev_hash":"`), []byte(`"note":"\nstream_diverged\n","prev_hash":"`), 1))
	noJSON := put("no.jsonl", []byte("\"stream_diverged\"\nstream_anchored\n"))
	window := []string{"--from", goldFrom, "--to", goldTo}
	const nowhere = "postgres://nobody@127.0.0.1:1/none?sslmode=disable&connect_timeout=2"
	for name, c := range map[string]struct {
		args []string
		code int
	}{
		"written":                           {append([]string{"--file", chain}, window...), 0},
		"no source":                         {window, 2},
		"an unknown flag":                   {append([]string{"--file", chain, "--stream_diverged"}, window...), 2},
		"a stream of a dump":                {append([]string{"--file", chain, "--stream", "site-a"}, window...), 2},
		"a stray argument":                  {append([]string{"--file", chain, "failed"}, window...), 2},
		"a malformed time":                  {[]string{"--file", chain, "--from", "x\nstream_diverged"}, 1},
		"a missing dump":                    {append([]string{"--file", filepath.Join(dir, "none")}, window...), 1},
		"a missing flag's file":             {append([]string{"--file", chain, "--ledger-log-keys", filepath.Join(dir, "none")}, window...), 1},
		"an unknown format":                 {append([]string{"--file", chain, "--format", "stream_diverged"}, window...), 1},
		"an own chain that does not verify": {append([]string{"--file", broken}, window...), 1},
		"a dump of no records":              {append([]string{"--file", noJSON}, window...), 1},
		"no database":                       {append([]string{"--dsn", nowhere, "--stream", "site-a"}, window...), 1},
		"no database, a hostile stream":     {append([]string{"--dsn", nowhere, "--stream", "a\nstream_diverged\n"}, window...), 1},
	} {
		t.Run(name, func(t *testing.T) {
			file := reasonFile(t)
			link := file + "-link" // another name of the same file: a rename over the first would leave this one behind
			if err := os.Link(file, link); err != nil {
				t.Fatal(err)
			}
			args := append([]string{"packet", "--reason-file", file, "--out", filepath.Join(t.TempDir(), "p")}, c.args...)
			code, so, se := runCLI(args...)
			if code != c.code {
				t.Fatalf("exit %d, want %d: %q %q", code, c.code, so, se)
			}
			want := reasonBefore
			if code == 1 {
				want = "failed\n"
			}
			wantReason(t, file, want)
			wantReason(t, link, want)

			// A file that is not there is made by exit 1 only.
			args[2] = filepath.Join(t.TempDir(), "new")
			args[4] = filepath.Join(t.TempDir(), "p")
			if code, _, se := runCLI(args...); code != c.code {
				t.Fatalf("exit %d, want %d: %q", code, c.code, se)
			}
			if code == 1 {
				wantReason(t, args[2], "failed\n")
			} else if _, err := os.Stat(args[2]); !os.IsNotExist(err) {
				t.Errorf("exit %d made the file (%v)", code, err)
			}
		})
	}
}

// A reason file that cannot be written: exit 1 as without it, and stderr has the reason and that.
func TestPacketReasonFileThatCannotBeWritten(t *testing.T) {
	dir := t.TempDir()
	for name, file := range map[string]string{"a directory": dir, "in no directory": filepath.Join(dir, "none", "reason"), "no name": ""} {
		t.Run(name, func(t *testing.T) {
			code, _, se := runCLI("packet", "--file", filepath.Join(dir, "no-chain"), "--out", filepath.Join(dir, "p"), "--reason-file", file)
			if code != 1 || !strings.Contains(se, "no-chain") || !strings.Contains(se, "the reason file was not written: ") {
				t.Errorf("exit %d: %q", code, se)
			}
		})
	}
}

// Every code, from a database in the state it is for. The records and the last ts hold text that looks like a code, and it
// never gets into the file.
func TestPacketReasonsOnADatabase(t *testing.T) {
	dsn := scratchDSN(t)
	ctx := context.Background()
	st, conn := openPG(t, dsn)
	const hostile = "\nstream_diverged\n"
	s := newPGStreamOf(t, 8, func(i int) map[string]any {
		return map[string]any{"ts": "2026-11-02T10:00:00Z" + hostile, "tool": "session.open", "boundary": "runtime",
			"session": fmt.Sprintf("s-%d", i), "result": hostile}
	})
	for _, id := range []string{"good", "anchored", "diverged", "old-key", "old-key-count", "old-key-frontier", "old-key-record", "count",
		"record", "removed", "root", "frontier"} {
		s.load(t, st, id)
		s.checkpoint(t, st, id)
	}
	_, newKey, err := note.GenerateKey(nil, "lab-log")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, `UPDATE clearance_sync_streams SET vkeys = jsonb_build_array($1::text) WHERE id LIKE 'old-key%'`, newKey); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`UPDATE clearance_sync_streams SET anchor_count = 3, anchor_hash = repeat('1', 64) WHERE id = 'anchored'`,
		`UPDATE clearance_sync_streams SET diverged = true WHERE id = 'diverged'`,
		`UPDATE clearance_sync_streams SET attested_count = 5 WHERE id IN ('old-key-count', 'count')`,
		`UPDATE clearance_sync_streams SET frontier = '[]' WHERE id IN ('old-key-frontier', 'frontier')`,
		`UPDATE clearance_sync_records SET record = convert_to(replace(convert_from(record, 'UTF8'), 's-5', 's-9'), 'UTF8') WHERE stream IN ('old-key-record', 'record') AND seq = 5`,
		`DELETE FROM clearance_sync_records WHERE stream = 'removed' AND seq = 5`,
		`UPDATE clearance_sync_checkpoints SET root = repeat('0', 64) WHERE stream = 'root'`,
	} {
		tag, err := conn.Exec(ctx, q)
		if err != nil || tag.RowsAffected() == 0 {
			t.Fatalf("%s: %d rows, %v", q, tag.RowsAffected(), err)
		}
	}
	missing := filepath.Join(t.TempDir(), "none")
	full := t.TempDir()
	if err := os.WriteFile(filepath.Join(full, "f"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		stream string
		flags  []string
		want   string // "": a packet is made
		says   string
	}{
		{"nope", nil, "stream_not_registered", "is not registered"},
		{"nope" + hostile, nil, "stream_not_registered", "is not registered"},
		{"stream_anchored", nil, "stream_not_registered", "is not registered"},
		{"anchored", nil, "stream_anchored", "starts at an anchor"},
		{"diverged", nil, "stream_diverged", "is diverged"},
		{"old-key", nil, "stream_key_unlisted", "no signature on the note verifies"},
		{"old-key-count", nil, "stream_not_verified", "the cached attested count is 5"},
		{"old-key-frontier", nil, "stream_not_verified", "no signature on the note verifies"},
		{"old-key-record", nil, "stream_not_verified", "record 5"},
		{"count", nil, "stream_not_verified", "the cached attested count is 5"},
		{"record", nil, "stream_not_verified", "record 5"},
		{"removed", nil, "stream_not_verified", "stored at position"},
		{"root", nil, "stream_not_verified", "checkpoint 8"},
		{"frontier", nil, "stream_not_verified", "frontier"},
		{"good", []string{"--from", "stream_diverged"}, "failed", "is an RFC 3339 time or a date"},
		{"good", []string{"--ledger-log-keys", missing}, "failed", "the ledger log keys"},
		{"good", []string{"--out", full}, "failed", "empty"},
		{"good", nil, "", ""},
	} {
		t.Run(fmt.Sprintf("%q %v", c.stream, len(c.flags)), func(t *testing.T) {
			file, code, before := reasonFile(t), 1, c.want+"\n"
			if c.want == "" {
				code, before = 0, reasonBefore
			}
			args := append([]string{"packet", "--dsn", dsn, "--stream", c.stream, "--from", "2026-11-01", "--to", "2026-11-08",
				"--out", filepath.Join(t.TempDir(), "p"), "--reason-file", file}, c.flags...)
			if got, _, se := runCLI(args...); got != code || !strings.Contains(se, c.says) {
				t.Errorf("exit %d, want %d and %q: %q", got, code, c.says, se)
			}
			wantReason(t, file, before)
		})
	}
}

// dbProxy stands between the command and a database. After limit bytes of answers it stops: cut closes every connection
// and takes no more, otherwise the answer just never goes on.
type dbProxy struct {
	dsn     string
	stopped chan struct{} // closed when the limit is reached
}

func newDBProxy(t *testing.T, dsn string, limit int64, cut bool) *dbProxy {
	t.Helper()
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	target := u.Host
	if u.Port() == "" {
		target = net.JoinHostPort(u.Hostname(), "5432")
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	u.Host = l.Addr().String()
	p := &dbProxy{dsn: u.String(), stopped: make(chan struct{})}
	done := make(chan struct{})
	var (
		mu    sync.Mutex
		conns []net.Conn
		sent  atomic.Int64
		once  sync.Once
	)
	closeAll := func() {
		l.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, c := range conns {
			c.Close()
		}
	}
	t.Cleanup(func() { close(done); closeAll() })
	answer := func(client, server net.Conn) {
		defer client.Close()
		buf := make([]byte, 16<<10)
		for {
			n, err := server.Read(buf)
			if n > 0 && sent.Add(int64(n)) > limit {
				once.Do(func() { close(p.stopped) })
				if cut {
					closeAll()
				} else {
					<-done
				}
				return
			}
			if _, werr := client.Write(buf[:n]); err != nil || werr != nil {
				return
			}
		}
	}
	go func() {
		for {
			client, err := l.Accept()
			if err != nil {
				return
			}
			server, err := net.Dial("tcp", target)
			if err != nil {
				client.Close()
				continue
			}
			mu.Lock()
			conns = append(conns, client, server)
			mu.Unlock()
			go answer(client, server)
			go func() { _, _ = io.Copy(server, client); server.Close() }()
		}
	}()
	return p
}

// A database that breaks off while the stream is read gives "failed", and so does each stop signal while it is read.
func TestPacketReasonWhenTheDatabaseStopsInTheMiddle(t *testing.T) {
	dsn := scratchDSN(t)
	st, _ := openPG(t, dsn)
	s := newPGStream(t, 3000, 1000) // more than 3 MB, so half a megabyte is in the middle of the first page
	s.load(t, st, "long")
	s.checkpoint(t, st, "long")
	const limit = 512 << 10
	args := func(p *dbProxy, reason string) []string {
		return []string{"packet", "--dsn", p.dsn, "--stream", "long", "--from", "2026-11-01", "--to", "2026-11-08",
			"--out", filepath.Join(t.TempDir(), "p"), "--reason-file", reason}
	}
	t.Run("cut", func(t *testing.T) {
		p, reason := newDBProxy(t, dsn, limit, true), reasonFile(t)
		code, _, se := runCLI(args(p, reason)...)
		select {
		case <-p.stopped:
		default:
			t.Fatalf("the database was not cut off: exit %d: %q", code, se)
		}
		if code != 1 || !strings.Contains(se, `reading the stream "long"`) {
			t.Errorf("exit %d: %q", code, se)
		}
		wantReason(t, reason, "failed\n")
	})
	for _, sig := range []os.Signal{os.Interrupt, syscall.SIGTERM, syscall.SIGHUP} {
		t.Run(sig.String(), func(t *testing.T) {
			p, reason := newDBProxy(t, dsn, limit, false), reasonFile(t)
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			cmd := exec.CommandContext(ctx, binPath, args(p, reason)...)
			tmp := t.TempDir()
			cmd.Env = []string{"TMPDIR=" + tmp, "PATH=" + os.Getenv("PATH"), "HOME=" + tmp, "CLEARANCE_PRODUCT_DOMAIN=clearance.hangar.io"}
			var errs bytes.Buffer
			cmd.Stderr = &errs
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			select {
			case <-p.stopped: // it is reading the stream, so it takes signals
				if err := cmd.Process.Signal(sig); err != nil {
					t.Error(err)
				}
			case <-ctx.Done():
				t.Error("the command never read the stream")
			}
			_ = cmd.Wait()
			if code := cmd.ProcessState.ExitCode(); code != 1 {
				t.Errorf("exit %d: %s", code, &errs)
			}
			wantReason(t, reason, "failed\n")
		})
	}
}
