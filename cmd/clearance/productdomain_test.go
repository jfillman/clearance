package main

import (
	"strings"
	"testing"
)

// The core and the api warn once at start when no product domain is set, with the line that keeps today's names, and not
// when one is, the legacy domain by name included. Neither reaches its database here: the warning comes first.
func TestBinaryServicesWarnOnceWhenNoProductDomainIsSet(t *testing.T) {
	const dsn = "postgres://clr@127.0.0.1:1/clr?sslmode=disable"
	for _, c := range []struct {
		cmd string
		env []string
	}{
		{"core", []string{"CLEARANCE_DSN=" + dsn, "CLEARANCE_LISTEN=127.0.0.1:0"}},
		{"api", []string{"CLEARANCE_API_DSN=" + dsn, "CLEARANCE_LISTEN=127.0.0.1:0"}},
	} {
		for domain, want := range map[string]int{"": 1, "clearance.hangar.io": 0, "clearance.example": 0} {
			env := c.env
			if domain != "" {
				env = append(env[:len(env):len(env)], "CLEARANCE_PRODUCT_DOMAIN="+domain)
			}
			code, _, errs := runBin(t, env, c.cmd)
			if code != 1 {
				t.Fatalf("%s with domain %q: exit %d, want 1 (an unreachable database, after the settings are read)\n%s", c.cmd, domain, code, errs)
			}
			if got := strings.Count(errs, "the product domain is not set"); got != want {
				t.Errorf("%s with domain %q: %d warning(s), want %d\n%s", c.cmd, domain, got, want, errs)
			}
			if want == 1 && (!strings.Contains(errs, "set productDomain: clearance.hangar.io before") || !strings.Contains(errs, `"level":"WARN"`)) {
				t.Errorf("%s: the warning does not give the line:\n%s", c.cmd, errs)
			}
		}
	}
}
