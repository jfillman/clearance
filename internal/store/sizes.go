package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"github.com/jfillman/clearance/internal/authn"
)

// How much evidence each sender writes (CF-49). It is measured and nothing is refused: a record over a threshold is
// stored as any other, with one log line.

// The defaults of SizeWatch's two thresholds.
const (
	DefaultWarnRecordBytes     = 1 << 20
	DefaultWarnSenderHourBytes = 64 << 20
)

// The values of the sender label: a closed list. Who the sender is, is in the log line only: a label for each caller
// would have no limit.
const (
	SenderCaller   = "caller"     // a signed-in caller; a delegate (Slack) is one sender, whoever is behind it
	SenderNoSignIn = "no_sign_in" // a request from outside without a sign-in: a packet read, a receipt, a webhook, a run task
	SenderCore     = "core"       // the core itself
)

// maxSenders bounds what is kept for one hour: the callers with a sum, and the log lines already written for callers. A
// caller that has a sum keeps it until the hour ends; a new one never takes its place.
const maxSenders = 4096

// maxSenderName is the longest sender name kept and logged whole.
const maxSenderName = 256

type requestKey struct{}

// FromRequest returns ctx marked as work that a request from outside caused. A caller that signs in on it counts as that
// caller. Work that goes on after the request (a webhook's queue) marks its own context.
func FromRequest(ctx context.Context) context.Context {
	return context.WithValue(ctx, requestKey{}, true)
}

// Sender is who caused a transaction: its group (Sender...), and the caller's name in SenderCaller.
type Sender struct{ Group, Name string }

// SenderOf reads the sender from the context a transaction was started with.
func SenderOf(ctx context.Context) Sender {
	if p, ok := authn.From(ctx); ok {
		return Sender{SenderCaller, senderName(p.ID)}
	}
	if ctx.Value(requestKey{}) != nil {
		return Sender{Group: SenderNoSignIn}
	}
	return Sender{Group: SenderCore}
}

func senderName(id string) string {
	if len(id) <= maxSenderName {
		return id
	}
	sum := sha256.Sum256([]byte(id))
	return strings.ToValidUTF8(id[:maxSenderName], "") + "... sha256:" + hex.EncodeToString(sum[:])
}

// SizeWatch is the two thresholds and where the log lines go. A threshold of 0 is off.
type SizeWatch struct {
	RecordBytes     int64 // one record
	SenderHourBytes int64 // all records of one signed-in caller in one hour of the clock
	Now             func() time.Time
	Log             *slog.Logger
}

// ParseSizeWatch reads CLEARANCE_EVIDENCE_WARN_RECORD_BYTES and CLEARANCE_EVIDENCE_WARN_SENDER_HOUR_BYTES: "" is the
// default of each, 0 turns it off.
func ParseSizeWatch(record, senderHour string) (SizeWatch, error) {
	w := SizeWatch{RecordBytes: DefaultWarnRecordBytes, SenderHourBytes: DefaultWarnSenderHourBytes}
	for _, s := range []struct {
		name, value string
		to          *int64
	}{{"CLEARANCE_EVIDENCE_WARN_RECORD_BYTES", record, &w.RecordBytes}, {"CLEARANCE_EVIDENCE_WARN_SENDER_HOUR_BYTES", senderHour, &w.SenderHourBytes}} {
		if s.value == "" {
			continue
		}
		n, err := strconv.ParseInt(s.value, 10, 64)
		if err != nil || n < 0 {
			return w, fmt.Errorf("%s %q is not a whole number of bytes (0 turns the check off)", s.name, s.value)
		}
		*s.to = n
	}
	return w, nil
}

// WrittenRecord is what is counted of one appended record.
type WrittenRecord struct {
	Key   WrittenKey
	Bytes int // the sealed record, as stored
}

// Measured is what one transaction wrote. A store fills it and hands it to Written.Add once the transaction commits.
type Measured struct {
	Sender  Sender
	Records []WrittenRecord
	Changes []int // the bytes of each change row it stored (its description and serving objects are not in a record)
}

type histogram struct {
	bounds []int64
	n      []int64 // one more than bounds: the last is over every bound
	sum    int64
}

func newHistogram(bounds ...int64) *histogram {
	return &histogram{bounds: bounds, n: make([]int64, len(bounds)+1)}
}

func (h *histogram) observe(v int64) {
	i := 0
	for i < len(h.bounds) && v > h.bounds[i] {
		i++
	}
	h.n[i]++
	h.sum += v
}

func (h *histogram) write(b *strings.Builder, name, label string) {
	le, plain := "", ""
	if label != "" {
		le, plain = label+",", "{"+label+"}"
	}
	var n int64
	for i, bound := range h.bounds {
		n += h.n[i]
		fmt.Fprintf(b, "%s_bucket{%sle=\"%d\"} %d\n", name, le, bound, n)
	}
	n += h.n[len(h.bounds)]
	fmt.Fprintf(b, "%s_bucket{%sle=\"+Inf\"} %d\n%s_sum%s %d\n%s_count%s %d\n", name, le, n, name, plain, h.sum, name, plain, n)
}

type saidKey struct {
	sender Sender
	kind   string
}

// sizes is the measured part of Written, under its lock.
type sizes struct {
	watch     SizeWatch
	records   map[string]*histogram // by sender group
	changes   *histogram
	hours     *histogram // one value for each caller and hour that ended
	hour      int64      // the hour of sums and said, in hours since 1970
	sums      map[string]int64
	said      map[saidKey]bool
	untracked int64
}

func (s *sizes) init() {
	if s.records != nil {
		return
	}
	s.records = map[string]*histogram{}
	for _, g := range []string{SenderCaller, SenderNoSignIn, SenderCore} {
		s.records[g] = newHistogram(1<<10, 4<<10, 16<<10, 64<<10, 256<<10, 1<<20, 4<<20, 16<<20)
	}
	s.changes = newHistogram(1<<10, 4<<10, 16<<10, 64<<10, 256<<10, 1<<20, 4<<20, 16<<20)
	s.hours = newHistogram(64<<10, 1<<20, 4<<20, 16<<20, 64<<20, 256<<20, 1<<30, 4<<30)
	s.sums, s.said = map[string]int64{}, map[saidKey]bool{}
}

// roll ends the hour: each caller's sum becomes one value of the hours histogram, and what was kept for it goes.
func (s *sizes) roll() {
	now := time.Now
	if s.watch.Now != nil {
		now = s.watch.Now
	}
	hour := now().Unix() / 3600
	if hour == s.hour {
		return
	}
	for _, n := range s.sums {
		s.hours.observe(n)
	}
	s.hour, s.sums, s.said = hour, map[string]int64{}, map[saidKey]bool{}
}

// notice is one log line, written after the lock is released. It holds no value from the record.
type notice struct {
	sender      Sender
	kind        string
	bytes, hour int64
}

func (s *sizes) add(m Measured) []notice {
	s.init()
	s.roll()
	for _, n := range m.Changes {
		s.changes.observe(int64(n))
	}
	var out []notice
	for _, r := range m.Records {
		size, sum := int64(r.Bytes), int64(0)
		s.records[m.Sender.Group].observe(size)
		if m.Sender.Group == SenderCaller {
			if _, ok := s.sums[m.Sender.Name]; ok || len(s.sums) < maxSenders {
				s.sums[m.Sender.Name] += size
				sum = s.sums[m.Sender.Name]
			} else {
				s.untracked++
			}
		}
		over := s.watch.RecordBytes > 0 && size > s.watch.RecordBytes || s.watch.SenderHourBytes > 0 && sum > s.watch.SenderHourBytes
		key := saidKey{m.Sender, r.Key.Kind}
		// The kinds are a closed list, so the two groups without a name are few keys: many callers never use up their place.
		if over && !s.said[key] && (m.Sender.Group != SenderCaller || len(s.said) < maxSenders) {
			s.said[key] = true
			out = append(out, notice{m.Sender, r.Key.Kind, size, sum})
		}
	}
	return out
}

func (w SizeWatch) log(ns []notice) {
	if w.Log == nil {
		return
	}
	for _, n := range ns {
		attrs := []any{"sender_group", n.sender.Group, "kind", n.kind, "bytes", n.bytes}
		if n.sender.Group == SenderCaller {
			attrs = append(attrs, "sender", n.sender.Name, "sender_hour_bytes", n.hour)
		}
		w.Log.Warn("evidence size: a record, or its sender's records of this hour, are over the size to warn at; the record is stored and nothing is refused", attrs...)
	}
}

// writeMetrics writes the sizes as Prometheus text.
//
//	clearance_record_size_bytes{sender}     histogram  the size of each record, by sender group
//	clearance_sender_hour_size_bytes        histogram  the size of all records of one signed-in caller in one hour, once it ended
//	clearance_sender_hour_untracked_total   counter    records that no hour's sum holds: over maxSenders callers in the hour
//	clearance_change_size_bytes             histogram  the size of a change's own row, each time it is stored
func (s *sizes) writeMetrics(w io.Writer) error {
	s.init()
	s.roll()
	var b strings.Builder
	b.WriteString("# HELP clearance_record_size_bytes Size of the records appended to the evidence chain since the core started, by group of sender.\n# TYPE clearance_record_size_bytes histogram\n")
	for _, g := range []string{SenderCaller, SenderCore, SenderNoSignIn} {
		s.records[g].write(&b, "clearance_record_size_bytes", fmt.Sprintf("sender=%q", g))
	}
	b.WriteString("# HELP clearance_sender_hour_size_bytes Size of all records of one signed-in caller in one hour, for each hour that ended.\n# TYPE clearance_sender_hour_size_bytes histogram\n")
	s.hours.write(&b, "clearance_sender_hour_size_bytes", "")
	fmt.Fprintf(&b, "# HELP clearance_sender_hour_untracked_total Records left out of clearance_sender_hour_size_bytes: more than %d callers wrote in that hour.\n# TYPE clearance_sender_hour_untracked_total counter\nclearance_sender_hour_untracked_total %d\n", maxSenders, s.untracked)
	b.WriteString("# HELP clearance_change_size_bytes Size of a change's own row, each time it is stored.\n# TYPE clearance_change_size_bytes histogram\n")
	s.changes.write(&b, "clearance_change_size_bytes", "")
	_, err := io.WriteString(w, b.String())
	return err
}
