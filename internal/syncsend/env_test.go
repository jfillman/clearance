package syncsend_test

import (
	"strings"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/syncsend"
)

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

// Off by default: nothing set is no sender, and a sender's setting with the switch off is refused rather than ignored.
func TestFromEnvIsOffUnlessSwitchedOn(t *testing.T) {
	for _, m := range []map[string]string{nil, {"CLEARANCE_SYNC_SEND": "false"}} {
		if cfg, err := syncsend.FromEnv(env(m)); cfg != nil || err != nil {
			t.Fatalf("%v: %+v, %v", m, cfg, err)
		}
	}
	for _, k := range []string{"URL", "STREAM", "BINDING", "TOKEN_FILE", "CURSOR_FILE", "MAX_RECORDS", "MAX_RECORD_BYTES", "MAX_BODY", "INTERVAL", "MAX_BACKOFF"} {
		_, err := syncsend.FromEnv(env(map[string]string{"CLEARANCE_SYNC_SEND_" + k: "x"}))
		if err == nil || !strings.Contains(err.Error(), "CLEARANCE_SYNC_SEND_"+k) {
			t.Errorf("%s with the switch off: %v", k, err)
		}
	}
	if _, err := syncsend.FromEnv(env(map[string]string{"CLEARANCE_SYNC_SEND": "yes"})); err == nil {
		t.Error("a switch that is not true or false was accepted")
	}
}

func TestFromEnvReadsTheSettings(t *testing.T) {
	cfg, err := syncsend.FromEnv(env(map[string]string{"CLEARANCE_SYNC_SEND": "true", "CLEARANCE_SYNC_SEND_URL": "https://receiver.example.invalid/",
		"CLEARANCE_SYNC_SEND_STREAM": "site-a", "CLEARANCE_SYNC_SEND_BINDING": "none", "CLEARANCE_SYNC_SEND_TOKEN_FILE": "/tmp/t",
		"CLEARANCE_SYNC_SEND_MAX_RECORDS": "100", "CLEARANCE_SYNC_SEND_MAX_BODY": "1048576", "CLEARANCE_SYNC_SEND_INTERVAL": "10s",
		"CLEARANCE_SYNC_SEND_MAX_BACKOFF": "1m", "CLEARANCE_SYNC_SEND_CURSOR_FILE": "/tmp/c"}))
	if err != nil {
		t.Fatal(err)
	}
	want := syncsend.Config{URL: "https://receiver.example.invalid/", Stream: "site-a", Binding: "none", TokenFile: "/tmp/t", CursorFile: "/tmp/c",
		MaxRecords: 100, MaxBody: 1 << 20, Interval: 10 * time.Second, MaxBackoff: time.Minute}
	if *cfg != want {
		t.Fatalf("%+v", *cfg)
	}
	for name, m := range map[string]map[string]string{
		"no url":         {"CLEARANCE_SYNC_SEND": "true", "CLEARANCE_SYNC_SEND_STREAM": "s"},
		"no stream":      {"CLEARANCE_SYNC_SEND": "true", "CLEARANCE_SYNC_SEND_URL": "https://r.example.invalid"},
		"plain http":     {"CLEARANCE_SYNC_SEND": "true", "CLEARANCE_SYNC_SEND_URL": "http://r.example.invalid", "CLEARANCE_SYNC_SEND_STREAM": "s"},
		"a bad number":   {"CLEARANCE_SYNC_SEND": "true", "CLEARANCE_SYNC_SEND_URL": "https://r.example.invalid", "CLEARANCE_SYNC_SEND_STREAM": "s", "CLEARANCE_SYNC_SEND_MAX_RECORDS": "many"},
		"a bad duration": {"CLEARANCE_SYNC_SEND": "true", "CLEARANCE_SYNC_SEND_URL": "https://r.example.invalid", "CLEARANCE_SYNC_SEND_STREAM": "s", "CLEARANCE_SYNC_SEND_INTERVAL": "soon"},
		"over a ceiling": {"CLEARANCE_SYNC_SEND": "true", "CLEARANCE_SYNC_SEND_URL": "https://r.example.invalid", "CLEARANCE_SYNC_SEND_STREAM": "s", "CLEARANCE_SYNC_SEND_MAX_BODY": "99999999"},
	} {
		if _, err := syncsend.FromEnv(env(m)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
