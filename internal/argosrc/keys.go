package argosrc

import (
	"regexp"
	"strings"
)

var (
	keyPrefix = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`)
	keyName   = regexp.MustCompile(`^[A-Za-z0-9]([-A-Za-z0-9_.]*[A-Za-z0-9])?$`)
)

// ValidKey is whether k is empty (a vocabulary setting left to its built-in fallback) or a Kubernetes qualified name:
// an optional DNS-subdomain prefix (at most 253 characters) and a slash, then a name (at most 63). It is what the agent
// and the plugin accept for the app label, the environment label and the release-id annotation.
func ValidKey(k string) bool {
	if k == "" {
		return true
	}
	prefix, name := "", k
	if i := strings.IndexByte(k, '/'); i >= 0 {
		prefix, name = k[:i], k[i+1:]
		if len(prefix) == 0 || len(prefix) > 253 || !keyPrefix.MatchString(prefix) {
			return false
		}
	}
	return len(name) <= 63 && keyName.MatchString(name)
}
