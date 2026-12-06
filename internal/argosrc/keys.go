package argosrc

import "regexp"

// qualifiedName is a Kubernetes label or annotation key: an optional DNS-subdomain prefix and a slash, then a name.
var qualifiedName = regexp.MustCompile(`^([a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*/)?[A-Za-z0-9]([-A-Za-z0-9_.]*[A-Za-z0-9])?$`)

// ValidKey is whether k is empty (a vocabulary setting left to its built-in fallback) or a Kubernetes qualified name:
// what the agent and the plugin accept for the app label, the environment label and the release-id annotation.
func ValidKey(k string) bool { return k == "" || (len(k) <= 317 && qualifiedName.MatchString(k)) }
