package statusurl

import (
	"strings"
	"testing"
)

func TestCheck(t *testing.T) {
	for _, bad := range []string{"", "core.example.test", "ftp://core.example.test", "http://", "://x", "http://u:p@core.example.test",
		"http://core.example.test?x=1", "http://core.example.test?", "http://core.example.test/?", "http://core.example.test#f",
		"http://core.example.test#", "http://core.example.test/#"} {
		if Check(bad) == nil {
			t.Errorf("%q was accepted", bad)
		}
	}
	for _, ok := range []string{"http://core-status.ns.svc:8080", "https://core-status.ns.svc:8443", "http://core-status.ns.svc:8080/"} {
		if err := Check(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
}

// A rejected URL's password never reaches the error, which the wait prints to stderr and the plugin to its log.
func TestCheckErrorsDoNotRepeatTheValue(t *testing.T) {
	for _, bad := range []string{"http://u:s3cret-pw@core.example.test", "ftp://u:s3cret-pw@core.example.test", "http://u:s3cret-pw@core.example.test?x=1"} {
		err := Check(bad)
		if err == nil || strings.Contains(err.Error(), "s3cret-pw") {
			t.Errorf("%q: %v", bad, err)
		}
	}
}
