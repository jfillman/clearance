package store

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/authn"
)

func one(from Sender, kind string, size int) Measured {
	return Measured{Sender: from, Records: []WrittenRecord{{WrittenKey{kind, "core"}, size}}}
}

func metrics(t *testing.T, w *Written) string {
	t.Helper()
	var b strings.Builder
	if err := w.WriteMetrics(&b); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

func has(t *testing.T, text string, lines ...string) {
	t.Helper()
	for _, l := range lines {
		if !strings.Contains(text, l+"\n") {
			t.Errorf("no line %q in\n%s", l, text)
		}
	}
}

func TestSenderOf(t *testing.T) {
	bg := context.Background()
	caller := authn.WithPrincipal(FromRequest(bg), authn.Principal{ID: "ops/slack"})
	for want, ctx := range map[Sender]context.Context{
		{Group: SenderCore}:         bg,
		{Group: SenderNoSignIn}:     FromRequest(bg),
		{SenderCaller, "ops/slack"}: context.WithoutCancel(caller),
	} {
		if got := SenderOf(ctx); got != want {
			t.Errorf("got %v, want %v", got, want)
		}
	}
	a, b := strings.Repeat("x", 5000)+"a", strings.Repeat("x", 5000)+"b"
	if na, nb := senderName(a), senderName(b); na == nb || len(na) > 400 {
		t.Errorf("two long names must stay two short ones: %q %q", na, nb)
	}
}

// The boundaries: a size equal to a bound is in it, and a caller's hour is one value once the hour has ended.
func TestSizesByGroupAndHour(t *testing.T) {
	now := time.Unix(3600*100, 0)
	var w Written
	w.Watch(SizeWatch{Now: func() time.Time { return now }})
	a, b := Sender{SenderCaller, "a"}, Sender{SenderCaller, "b"}
	w.Add(one(a, "tool.call", 1024))
	w.Add(one(a, "tool.call", 1025))
	w.Add(one(b, "tool.call", 2<<20))
	w.Add(one(Sender{Group: SenderNoSignIn}, "packet.fetch", 10))
	w.Add(one(Sender{Group: SenderCore}, "deploy.expire", 10))
	w.Add(Measured{Sender: a, Changes: []int{5000}})
	text := metrics(t, &w)
	has(t, text, `clearance_record_size_bytes_bucket{sender="caller",le="1024"} 1`, `clearance_record_size_bytes_bucket{sender="caller",le="4096"} 2`,
		`clearance_record_size_bytes_count{sender="caller"} 3`, `clearance_record_size_bytes_count{sender="no_sign_in"} 1`,
		`clearance_record_size_bytes_sum{sender="core"} 10`, `clearance_change_size_bytes_bucket{le="16384"} 1`, `clearance_change_size_bytes_sum 5000`,
		`clearance_sender_hour_size_bytes_count 0`)
	now = now.Add(time.Hour)
	has(t, metrics(t, &w), `clearance_sender_hour_size_bytes_count 2`, `clearance_sender_hour_size_bytes_bucket{le="65536"} 1`, `clearance_sender_hour_size_bytes_bucket{le="4194304"} 2`)
}

func TestSizeWarnings(t *testing.T) {
	now := time.Unix(3600*100, 0)
	var logs bytes.Buffer
	var w Written
	w.Watch(SizeWatch{RecordBytes: 100, SenderHourBytes: 250, Now: func() time.Time { return now }, Log: slog.New(slog.NewTextHandler(&logs, nil))})
	lines := func() int { n := strings.Count(logs.String(), "\n"); logs.Reset(); return n }
	a := Sender{SenderCaller, "ops/a"}
	w.Add(one(a, "tool.call", 100))
	if n := lines(); n != 0 {
		t.Fatalf("a record of exactly the size: %d lines", n)
	}
	w.Add(one(a, "tool.call", 101))
	if s := logs.String(); !strings.Contains(s, "sender=ops/a") || !strings.Contains(s, "kind=tool.call") || !strings.Contains(s, "bytes=101") {
		t.Errorf("the line: %s", s)
	}
	w.Add(one(a, "tool.call", 500))
	if n := lines(); n != 1 {
		t.Fatalf("one line an hour for a sender and a kind, got %d", n)
	}
	w.Add(one(a, "session.open", 1)) // small, but the hour is over its size
	w.Add(one(Sender{Group: SenderNoSignIn}, "packet.fetch", 101))
	if n := lines(); n != 2 {
		t.Fatalf("another kind and another sender: %d lines", n)
	}
	now = now.Add(time.Hour)
	w.Add(one(a, "tool.call", 101))
	if n := lines(); n != 1 {
		t.Fatalf("a new hour: %d lines", n)
	}
	w.Watch(SizeWatch{Now: func() time.Time { return now }, Log: slog.New(slog.NewTextHandler(&logs, nil))})
	w.Add(one(a, "deploy.clear", 1<<30))
	if n := lines(); n != 0 {
		t.Fatalf("both checks off: %d lines", n)
	}
}

// 10,000 callers neither add a series nor keep more than maxSenders names.
func TestManySendersStayBounded(t *testing.T) {
	now := time.Unix(3600*100, 0)
	var w Written
	w.Watch(SizeWatch{RecordBytes: 1, Now: func() time.Time { return now }})
	w.Add(one(Sender{Group: SenderCore}, "tool.call", 10))
	before := strings.Count(metrics(t, &w), "\n")
	for i := range 10000 {
		w.Add(one(Sender{SenderCaller, fmt.Sprint("sender-", i)}, "tool.call", 10))
	}
	text := metrics(t, &w)
	if after := strings.Count(text, "\n"); after != before || strings.Contains(text, "sender-") {
		t.Errorf("%d lines before, %d after", before, after)
	}
	if len(w.sizes.sums) != maxSenders || len(w.sizes.said) > maxSenders {
		t.Errorf("kept %d sums and %d lines, want %d", len(w.sizes.sums), len(w.sizes.said), maxSenders)
	}
	first := w.sizes.sums["sender-0"]
	w.Add(one(Sender{SenderCaller, "sender-0"}, "tool.call", 7))
	if w.sizes.sums["sender-0"] != first+7 {
		t.Error("a caller that has a sum lost it to a new one")
	}
	w.Add(one(Sender{Group: SenderNoSignIn}, "packet.fetch", 10))
	w.Add(one(Sender{Group: SenderCore}, "deploy.expire", 10))
	if !w.sizes.said[saidKey{Sender{Group: SenderNoSignIn}, "packet.fetch"}] || !w.sizes.said[saidKey{Sender{Group: SenderCore}, "deploy.expire"}] {
		t.Error("many callers took the place of the groups without a name")
	}
	has(t, text, fmt.Sprintf("clearance_sender_hour_untracked_total %d", 10000-maxSenders))
	now = now.Add(time.Hour)
	if metrics(t, &w); len(w.sizes.sums)+len(w.sizes.said) != 0 {
		t.Error("an ended hour is still kept")
	}
}

func TestParseSizeWatch(t *testing.T) {
	if w, err := ParseSizeWatch("", ""); err != nil || w.RecordBytes != 1<<20 || w.SenderHourBytes != 64<<20 {
		t.Errorf("defaults: %+v %v", w, err)
	}
	if w, err := ParseSizeWatch("0", "5"); err != nil || w.RecordBytes != 0 || w.SenderHourBytes != 5 {
		t.Errorf("set: %+v %v", w, err)
	}
	for _, bad := range []string{"-1", "1MiB", "1.5"} {
		if _, err := ParseSizeWatch(bad, ""); err == nil {
			t.Errorf("%q was taken", bad)
		}
	}
}

func BenchmarkAdd(b *testing.B) {
	var w Written
	w.Watch(SizeWatch{RecordBytes: DefaultWarnRecordBytes, SenderHourBytes: DefaultWarnSenderHourBytes})
	m := one(Sender{SenderCaller, "ops/a"}, "tool.call", 2000)
	for b.Loop() {
		w.Add(m)
	}
}
