// Package statusurl validates the base URL of the core's readiness-only status Service (CF-13). The plugin
// (CLEARANCE_STATUS_URL) and clearance-wait (--status-url) share this one check, so a value the plugin accepts is a value the
// wait accepts.
package statusurl

import (
	"fmt"
	"net/url"
	"strings"
)

// Check accepts an http(s) URL with a host and no credentials, query or fragment. A bare trailing "?" or "#" is refused too:
// url.Parse drops an empty fragment, and the wait appends "/readyz" to the raw string, so either would put the path in the
// query or fragment instead of the path.
func Check(s string) error {
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("%q is not an http(s) URL", s)
	}
	if u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || strings.Contains(s, "#") {
		return fmt.Errorf("%q carries credentials, a query or a fragment", s)
	}
	return nil
}
