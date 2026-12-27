// Package waitname is the names of the two wait Jobs the Argo CD plugin injects while a change is held for people, and
// the one matcher for each: the plugin (providers/argocd/cmp) names them with For and ForSync, and the agent's out-of-band
// scan and the grant-expiry webhook's replay (internal/providers/argocd/agent) recognise them with Is and IsSync.
//
// The first is a PreSync hook. The second is an ordinary object in the first wave of the Sync phase, for the syncs that run no
// hooks. The two are in one render, so they need two names.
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
	// SyncPrefix starts the name of the Job that is not a hook. Is refuses it: the two forms are recognised apart.
	SyncPrefix = Prefix + "sync-"
	// Wave is the sync wave of both Jobs, before any the application is likely to use. The plugin's WaitWave
	// says why it is this number, and the agent's admission policy names it too.
	Wave = "-1000000000"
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

// ForSync is For's name for the Job that is not a hook. It is the same on every render of the Application, whatever the change: a sync of
// chosen objects keeps its list of names while it retries, and a Job under a new name would not be on it.
func ForSync(app, env, cluster string) string {
	return SyncPrefix + For(app, env, cluster)[len(Prefix):]
}

// Is reports whether name is a wait Job's name: Prefix followed by exactly 10 lower-case hex characters. The fixed name of
// releases before 0.71.0, without the hash, is not one.
func Is(name string) bool { return prefixed(name, Prefix) }

// IsSync is Is for ForSync's names. The admission policy has the same test (charts/clearance-argocd-agent, waitpod).
func IsSync(name string) bool { return prefixed(name, SyncPrefix) }

func prefixed(name, prefix string) bool {
	if len(name) != len(prefix)+hashLen || name[:len(prefix)] != prefix {
		return false
	}
	for _, c := range name[len(prefix):] {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}
