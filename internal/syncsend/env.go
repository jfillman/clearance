package syncsend

import (
	"fmt"
	"strconv"
	"time"
)

// The sender's environment. CLEARANCE_SYNC_SEND is the switch; every other CLEARANCE_SYNC_SEND_* setting with the switch
// off is refused, because it would silently do nothing.
//
//	CLEARANCE_SYNC_SEND              true to turn the sender on (default off)
//	CLEARANCE_SYNC_SEND_URL          the receiver's base URL (required)
//	CLEARANCE_SYNC_SEND_STREAM       the stream id the receiver registered this chain under (required)
//	CLEARANCE_SYNC_SEND_BINDING      checkpoint (default; needs the evidence ledger) or none
//	CLEARANCE_SYNC_SEND_TOKEN_FILE   the audience-bound token, read on every request (default DefaultTokenFile)
//	CLEARANCE_SYNC_SEND_CURSOR_FILE  where to keep the receiver's head between runs (default: none; the receiver is asked)
//	CLEARANCE_SYNC_SEND_MAX_RECORDS  records per batch (default 500, at most 2000)
//	CLEARANCE_SYNC_SEND_MAX_RECORD_BYTES  the largest record sent (default and ceiling 256 KiB)
//	CLEARANCE_SYNC_SEND_MAX_BODY     bytes per request (default 4 MiB, at most 16 MiB)
//	CLEARANCE_SYNC_SEND_INTERVAL     how often an idle sender looks for new records (a Go duration, default 5s)
//	CLEARANCE_SYNC_SEND_MAX_BACKOFF  the longest wait between failed attempts (a Go duration, default 15m)
var envNames = []string{"CLEARANCE_SYNC_SEND_URL", "CLEARANCE_SYNC_SEND_STREAM", "CLEARANCE_SYNC_SEND_BINDING",
	"CLEARANCE_SYNC_SEND_TOKEN_FILE", "CLEARANCE_SYNC_SEND_CURSOR_FILE", "CLEARANCE_SYNC_SEND_MAX_RECORDS",
	"CLEARANCE_SYNC_SEND_MAX_RECORD_BYTES", "CLEARANCE_SYNC_SEND_MAX_BODY", "CLEARANCE_SYNC_SEND_INTERVAL", "CLEARANCE_SYNC_SEND_MAX_BACKOFF"}

// FromEnv reads the sender's Config. It returns nil, nil when the sender is off.
func FromEnv(getenv func(string) string) (*Config, error) {
	switch getenv("CLEARANCE_SYNC_SEND") {
	case "", "false":
		for _, k := range envNames {
			if getenv(k) != "" {
				return nil, fmt.Errorf("%s is set and CLEARANCE_SYNC_SEND is not true: the setting would silently do nothing", k)
			}
		}
		return nil, nil
	case "true":
	default:
		return nil, fmt.Errorf("CLEARANCE_SYNC_SEND is true or false, not %q", getenv("CLEARANCE_SYNC_SEND"))
	}
	c := Config{URL: getenv("CLEARANCE_SYNC_SEND_URL"), Stream: getenv("CLEARANCE_SYNC_SEND_STREAM"),
		Binding: getenv("CLEARANCE_SYNC_SEND_BINDING"), TokenFile: getenv("CLEARANCE_SYNC_SEND_TOKEN_FILE"),
		CursorFile: getenv("CLEARANCE_SYNC_SEND_CURSOR_FILE")}
	num := func(k string, dst *int) error {
		if v := getenv(k); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 {
				return fmt.Errorf("%s is a whole number, not %q", k, v)
			}
			*dst = n
		}
		return nil
	}
	dur := func(k string, dst *time.Duration) error {
		if v := getenv(k); v != "" {
			d, err := time.ParseDuration(v)
			if err != nil {
				return fmt.Errorf("%s is a Go duration, not %q", k, v)
			}
			*dst = d
		}
		return nil
	}
	for _, f := range []func() error{
		func() error { return num("CLEARANCE_SYNC_SEND_MAX_RECORDS", &c.MaxRecords) },
		func() error { return num("CLEARANCE_SYNC_SEND_MAX_RECORD_BYTES", &c.MaxRecordBytes) },
		func() error { return num("CLEARANCE_SYNC_SEND_MAX_BODY", &c.MaxBody) },
		func() error { return dur("CLEARANCE_SYNC_SEND_INTERVAL", &c.Interval) },
		func() error { return dur("CLEARANCE_SYNC_SEND_MAX_BACKOFF", &c.MaxBackoff) },
	} {
		if err := f(); err != nil {
			return nil, err
		}
	}
	if c.URL == "" || c.Stream == "" {
		return nil, fmt.Errorf("CLEARANCE_SYNC_SEND needs CLEARANCE_SYNC_SEND_URL and CLEARANCE_SYNC_SEND_STREAM")
	}
	if _, err := c.Resolved(); err != nil {
		return nil, fmt.Errorf("CLEARANCE_SYNC_SEND: %w", err)
	}
	return &c, nil
}
