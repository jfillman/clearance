package statusurl

import "testing"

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
