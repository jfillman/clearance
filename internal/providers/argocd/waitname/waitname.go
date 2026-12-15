// Package waitname is the name of the PreSync wait Job the Argo CD plugin injects while a change is held for people,
// and the one matcher for it: the plugin (providers/argocd/cmp) names the Job with For, and the agent's out-of-band
// scan and the grant-expiry webhook's replay (internal/providers/argocd/agent) recognise it with Is.
//
// The name carries a hash of the Application's app, environment and cluster because the hook's delete policy is
// BeforeHookCreation: with one fixed name, two gated Applications deploying into the same namespace deleted each
// other's wait Job, and one release lost its wait.
package waitname

import (
	"crypto/sha256"
	"encoding/hex"
)

const (
	// Prefix starts every wait Job's name; the observe-k8s rule job-controller-wait-job accepts it too.
	Prefix = "clearance-awaiting-approval-"
	// Legacy is the one fixed name the plugin gave the wait Job before 0.71.0, when it got a hash. Is accepts it in 0.71.0
	// and 0.72.0, so a wait Job still running during the upgrade is not reported as out-of-band; it is removed in 0.73.0.
	Legacy = "clearance-awaiting-approval"
	// hashLen is how many hex characters of the hash the name carries: 38 characters in all, well under 63.
	hashLen = 10
)

// For is the wait Job's name for one Application: Prefix and the first 10 hex characters of the SHA-256 of its app,
// environment and cluster joined with a NUL byte, the same three values the change id covers. The same Application
// gets the same name on every render, so BeforeHookCreation still replaces its own earlier wait Job.
func For(app, env, cluster string) string {
	sum := sha256.Sum256([]byte(app + "\x00" + env + "\x00" + cluster))
	return Prefix + hex.EncodeToString(sum[:])[:hashLen]
}

// Is reports whether name is a wait Job's name: Prefix followed by exactly 10 lower-case hex characters, or Legacy.
func Is(name string) bool {
	if name == Legacy {
		return true
	}
	if len(name) != len(Prefix)+hashLen || name[:len(Prefix)] != Prefix {
		return false
	}
	for _, c := range name[len(Prefix):] {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}
