package main

import (
	"strings"
	"testing"
)

// SEP-5: the core and the api stop at start when no product domain is named, with the two lines to add (exit 2, before
// they read their settings or reach a database). With one named, the legacy domain included, they go on and stop only
// at the unreachable database (exit 1).
func TestBinaryServicesStopWhenNoProductDomainIsNamed(t *testing.T) {
	const dsn = "postgres://clr@127.0.0.1:1/clr?sslmode=disable"
	for _, c := range []struct {
		cmd string
		env []string
	}{
		{"core", []string{"CLEARANCE_DSN=" + dsn, "CLEARANCE_LISTEN=127.0.0.1:0"}},
		{"api", []string{"CLEARANCE_API_DSN=" + dsn, "CLEARANCE_LISTEN=127.0.0.1:0"}},
	} {
		for domain, want := range map[string]int{"": 2, " ": 2, "clearance.hangar.io": 1, "clearancehq.dev": 1, "clearance.example": 1} {
			env := append(c.env[:len(c.env):len(c.env)], "CLEARANCE_PRODUCT_DOMAIN="+domain)
			code, _, errs := runBin(t, env, c.cmd)
			if code != want {
				t.Fatalf("%s with domain %q: exit %d, want %d\n%s", c.cmd, domain, code, want, errs)
			}
			stopped := strings.Contains(errs, "no product domain is named")
			if stopped != (want == 2) {
				t.Errorf("%s with domain %q: stopped for the domain %v\n%s", c.cmd, domain, stopped, errs)
			}
			if want == 2 {
				for _, line := range []string{c.cmd + ": no product domain is named", "A new install sets CLEARANCE_PRODUCT_DOMAIN=clearancehq.dev;",
					"an existing install keeps its names with CLEARANCE_PRODUCT_DOMAIN=clearance.hangar.io"} {
					if !strings.Contains(errs, line) {
						t.Errorf("%s: the message lacks %q:\n%s", c.cmd, line, errs)
					}
				}
			}
		}
	}
}
