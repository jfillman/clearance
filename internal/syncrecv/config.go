// Package syncrecv is the receiving side's settings, limits and counters for the sync protocol (docs/sync.md, C-24): the
// switch, the size and rate limits, the writer queue and the refusal interval. It touches no store and no network; the
// handler of POST /v1/sync/entries is in internal/server and takes a Config from here.
package syncrecv

import (
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"clearancehq.dev/clearance/pkg/syncverify"
)

// The defaults and ceilings of docs/sync.md (Limits, Back-pressure).
const (
	DefaultMaxBody = 1 << 20
	CeilingMaxBody = 4 << 20
	// The body of a mirror request (records and checkpoints), larger than an entries request's because it holds records.
	DefaultMaxStreamBody = 4 << 20
	CeilingMaxStreamBody = 16 << 20
	// DefaultRequestsPerSecond and DefaultBytesPerSecond are the rate one authenticated principal may sustain.
	DefaultRequestsPerSecond = 20
	DefaultBytesPerSecond    = 4 << 20
	// CeilingRate bounds both rates, so a typo cannot turn the limit off.
	CeilingRate     = 1_000_000_000
	DefaultMaxQueue = 32
	CeilingMaxQueue = 1024
	// DefaultRefusalInterval is how often one (provider, code) may write a sync.refused record.
	DefaultRefusalInterval = time.Hour
	MinRefusalInterval     = time.Minute
	MaxRefusalInterval     = 24 * time.Hour
	// EnvelopeSlack is what a request's envelope, an entry's key, ts and punctuation add to its record: the receiver
	// refuses to start when one maximal entry and this are larger than the body limit, so a single valid entry always fits.
	EnvelopeSlack = 1 << 10
)

// Config is the receiver's settings. A zero field means its default (Resolved).
type Config struct {
	MaxEntries        int           // entries per batch (default 100, at most 500)
	MaxBody           int           // bytes per entries request (default 1 MiB, at most 4 MiB)
	MaxRecords        int           // records per mirror batch (default 500, at most 2000)
	MaxStreamBody     int           // bytes per mirror request, records or checkpoints (default 4 MiB, at most 16 MiB)
	RequestsPerSecond int           // per authenticated principal (default 20)
	BytesPerSecond    int           // per authenticated principal (default 4 MiB)
	MaxQueue          int           // entries requests in the receiver at once (default 32)
	RefusalInterval   time.Duration // one sync.refused record per (provider, code) per interval (default 1h)
	// Witnesses are the witness keys cosignatures on a mirrored checkpoint are verified against (C-25a). nil: none
	// configured, a note's cosignatures are kept as sent and nothing is checked (the behaviour before C-25a).
	Witnesses *Witnesses
	// Registrars are principal globs that may register mirrored streams (PUT /v1/sync/streams/{id}) beside the admins, and get
	// no other route by it (SC-24). None by default. An entry that names nobody in particular is refused (Resolved).
	Registrars []string
}

// anybody matches a glob made of `*`, `?` and [sets] only: it names nobody in particular. The chart has the same expression
// (clearance.syncReceiveGuards).
var anybody = regexp.MustCompile(`^([*?]|\[!?\]?[^\]]*\])*$`)

// Resolved returns c with every zero field replaced by its default, or the reason it cannot run.
func (c Config) Resolved() (Config, error) {
	def := func(v *int, d int) {
		if *v == 0 {
			*v = d
		}
	}
	def(&c.MaxEntries, syncverify.DefaultMaxEntries)
	def(&c.MaxBody, DefaultMaxBody)
	def(&c.MaxRecords, syncverify.DefaultMaxRecords)
	def(&c.MaxStreamBody, DefaultMaxStreamBody)
	def(&c.RequestsPerSecond, DefaultRequestsPerSecond)
	def(&c.BytesPerSecond, DefaultBytesPerSecond)
	def(&c.MaxQueue, DefaultMaxQueue)
	if c.RefusalInterval == 0 {
		c.RefusalInterval = DefaultRefusalInterval
	}
	for _, x := range []struct {
		name    string
		v, ceil int
	}{{"entries per batch", c.MaxEntries, syncverify.CeilingMaxEntries}, {"the body of an entries request", c.MaxBody, CeilingMaxBody},
		{"records per mirror batch", c.MaxRecords, syncverify.CeilingMaxRecords}, {"the body of a mirror request", c.MaxStreamBody, CeilingMaxStreamBody},
		{"requests per second", c.RequestsPerSecond, CeilingRate}, {"bytes per second", c.BytesPerSecond, CeilingRate},
		{"the writer queue", c.MaxQueue, CeilingMaxQueue}} {
		if x.v < 1 || x.v > x.ceil {
			return c, fmt.Errorf("sync receive: %s is 1 to %d, got %d", x.name, x.ceil, x.v)
		}
	}
	for _, g := range c.Registrars {
		if anybody.MatchString(g) {
			return c, fmt.Errorf("sync receive: the registrar %q is wildcards only: name who may register streams", g)
		}
	}
	if c.RefusalInterval < MinRefusalInterval || c.RefusalInterval > MaxRefusalInterval {
		return c, fmt.Errorf("sync receive: the refusal interval is %s to %s, got %s", MinRefusalInterval, MaxRefusalInterval, c.RefusalInterval)
	}
	if syncverify.DefaultMaxEntryBytes+EnvelopeSlack > c.MaxBody {
		return c, fmt.Errorf("sync receive: the body limit %d is under one entry (%d bytes) and its envelope (%d): a valid entry would not fit",
			c.MaxBody, syncverify.DefaultMaxEntryBytes, EnvelopeSlack)
	}
	if MaxRecordBytes+EnvelopeSlack > c.MaxStreamBody {
		return c, fmt.Errorf("sync receive: the mirror body limit %d is under one record (%d bytes) and its envelope (%d): a valid record would not fit",
			c.MaxStreamBody, MaxRecordBytes, EnvelopeSlack)
	}
	return c, nil
}

// MaxRecordBytes is the largest mirrored record the receiver takes: the protocol ceiling, which is also the sender's default
// (syncsend), so a record the sender may send is a record the receiver accepts. One definition, syncverify's.
const MaxRecordBytes = syncverify.CeilingMaxRecordBytes

// Limits are the verifier's limits for an entries batch and a mirror batch.
func (c Config) Limits() syncverify.Limits {
	return syncverify.Limits{MaxEntries: c.MaxEntries, MaxRecords: c.MaxRecords, MaxRecordBytes: MaxRecordBytes}.Defaulted()
}

// The receiver's environment. CLEARANCE_SYNC_RECEIVE is the switch; every other setting below with the switch off is
// refused, because it would silently do nothing.
//
//	CLEARANCE_SYNC_RECEIVE           true to turn the receiver on (default off)
//	CLEARANCE_SYNC_MAX_ENTRIES       entries per batch (default 100, at most 500)
//	CLEARANCE_SYNC_MAX_BODY          bytes per entries request (default 1048576, at most 4194304)
//	CLEARANCE_SYNC_MAX_RECORDS       records per mirror batch (default 500, at most 2000)
//	CLEARANCE_SYNC_MAX_STREAM_BODY   bytes per mirror request, records or a checkpoint (default 4194304, at most 16777216)
//	CLEARANCE_SYNC_RATE              "<requests>,<bytes>" per second per authenticated principal (default 20,4194304)
//	CLEARANCE_SYNC_MAX_QUEUE         entries requests in the receiver at once (default 32, at most 1024)
//	CLEARANCE_SYNC_REFUSAL_INTERVAL  a Go duration, 1m to 24h: one sync.refused record per (provider, code) per interval (default 1h)
//	CLEARANCE_SYNC_WITNESS_KEYS_FILE a file of witness cosignature verifier keys, one per line: a mirrored checkpoint must then carry
//	                                 valid cosignatures (default unset: cosignatures are kept as sent and not checked)
//	CLEARANCE_SYNC_WITNESS_MIN       how many distinct witnesses must have cosigned (default 1; needs the keys file)
//	CLEARANCE_SYNC_REGISTRARS        comma-separated principal globs that may register streams, beside CLEARANCE_ADMINS (default none)
var envNames = []string{"CLEARANCE_SYNC_MAX_ENTRIES", "CLEARANCE_SYNC_MAX_BODY", "CLEARANCE_SYNC_MAX_RECORDS", "CLEARANCE_SYNC_MAX_STREAM_BODY", "CLEARANCE_SYNC_RATE", "CLEARANCE_SYNC_MAX_QUEUE",
	"CLEARANCE_SYNC_REFUSAL_INTERVAL", "CLEARANCE_SYNC_WITNESS_KEYS_FILE", "CLEARANCE_SYNC_WITNESS_MIN", "CLEARANCE_SYNC_REGISTRARS"}

// FromEnv reads the receiver's Config. It returns nil, nil when the receiver is off.
func FromEnv(getenv func(string) string) (*Config, error) {
	switch getenv("CLEARANCE_SYNC_RECEIVE") {
	case "", "false":
		for _, k := range envNames {
			if getenv(k) != "" {
				return nil, fmt.Errorf("%s is set and CLEARANCE_SYNC_RECEIVE is not true: the setting would silently do nothing", k)
			}
		}
		return nil, nil
	case "true":
	default:
		return nil, fmt.Errorf("CLEARANCE_SYNC_RECEIVE is true or false, not %q", getenv("CLEARANCE_SYNC_RECEIVE"))
	}
	var c Config
	num := func(k string, dst *int) error {
		if v := getenv(k); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 {
				return fmt.Errorf("%s is a whole number of at least 1, not %q", k, v)
			}
			*dst = n
		}
		return nil
	}
	for _, f := range []func() error{
		func() error { return num("CLEARANCE_SYNC_MAX_ENTRIES", &c.MaxEntries) },
		func() error { return num("CLEARANCE_SYNC_MAX_BODY", &c.MaxBody) },
		func() error { return num("CLEARANCE_SYNC_MAX_RECORDS", &c.MaxRecords) },
		func() error { return num("CLEARANCE_SYNC_MAX_STREAM_BODY", &c.MaxStreamBody) },
		func() error { return num("CLEARANCE_SYNC_MAX_QUEUE", &c.MaxQueue) },
	} {
		if err := f(); err != nil {
			return nil, err
		}
	}
	if v := getenv("CLEARANCE_SYNC_RATE"); v != "" {
		req, by, ok := strings.Cut(v, ",")
		r, err1 := strconv.Atoi(strings.TrimSpace(req))
		b, err2 := strconv.Atoi(strings.TrimSpace(by))
		if !ok || err1 != nil || err2 != nil || r < 1 || b < 1 {
			return nil, fmt.Errorf("CLEARANCE_SYNC_RATE is \"<requests>,<bytes>\" per second, whole numbers of at least 1, not %q", v)
		}
		c.RequestsPerSecond, c.BytesPerSecond = r, b
	}
	if v := getenv("CLEARANCE_SYNC_REFUSAL_INTERVAL"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			return nil, fmt.Errorf("CLEARANCE_SYNC_REFUSAL_INTERVAL is a Go duration, not %q", v)
		}
		if d < MinRefusalInterval || d > MaxRefusalInterval {
			return nil, fmt.Errorf("CLEARANCE_SYNC_REFUSAL_INTERVAL is %s to %s, not %q", MinRefusalInterval, MaxRefusalInterval, v)
		}
		c.RefusalInterval = d
	}
	for _, g := range strings.Split(getenv("CLEARANCE_SYNC_REGISTRARS"), ",") {
		if g = strings.TrimSpace(g); g != "" {
			c.Registrars = append(c.Registrars, g)
		}
	}
	min := 1
	if v := getenv("CLEARANCE_SYNC_WITNESS_MIN"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 {
			return nil, fmt.Errorf("CLEARANCE_SYNC_WITNESS_MIN is a whole number of at least 1, not %q", v)
		}
		min = n
		if getenv("CLEARANCE_SYNC_WITNESS_KEYS_FILE") == "" {
			return nil, errors.New("CLEARANCE_SYNC_WITNESS_MIN is set without CLEARANCE_SYNC_WITNESS_KEYS_FILE: the setting would silently do nothing")
		}
	}
	if f := getenv("CLEARANCE_SYNC_WITNESS_KEYS_FILE"); f != "" {
		w, err := LoadWitnessKeys(f, min)
		if err != nil {
			return nil, fmt.Errorf("CLEARANCE_SYNC_WITNESS_KEYS_FILE: %w", err)
		}
		c.Witnesses = w
	}
	r, err := c.Resolved()
	if err != nil {
		return nil, fmt.Errorf("CLEARANCE_SYNC_RECEIVE: %w", err)
	}
	return &r, nil
}
