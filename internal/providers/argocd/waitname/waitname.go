// Package waitname is the names of the two wait Jobs the Argo CD plugin injects while a change is held for people, and of the
// ConfigMap the second one reads, and the matchers for them: the plugin (providers/argocd/cmp) names them with For, ForSyncJob and
// ForSync, and the agent's out-of-band scan and the grant-expiry webhook's replay (internal/providers/argocd/agent) recognise them
// with Is and IsSync.
//
// The first Job is a PreSync hook. The second is an ordinary object in the first waves of the Sync phase, for the syncs that run no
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
	// SyncPrefix starts the name of the Job that is not a hook, and of its ConfigMap. Is refuses it: the two forms are recognised apart.
	SyncPrefix = Prefix + "sync-"
	// Wave is the sync wave of both Jobs, before any the application is likely to use. The plugin's WaitWave
	// says why it is this number, and the agent's admission policy names it too.
	Wave = "-1000000000"
	// DataWave is the sync wave of the ConfigMap, one before the Job's: Argo CD pauses between two waves, and the kubelet must not
	// start the Job's pod with the values of the change before.
	DataWave = "-1000000001"
	// DataChange and DataTree are the ConfigMap's two keys.
	DataChange, DataTree = "change", "tree"
	// ChangeEnv and TreeEnv are the Job's variables with those two values, and what its arguments name.
	ChangeEnv, TreeEnv = "CLEARANCE_WAIT_CHANGE", "CLEARANCE_WAIT_TREE"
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

// ForSync is the name of the ConfigMap that the Job that is not a hook reads. It is the same on every render of the Application.
func ForSync(app, env, cluster string) string {
	return SyncPrefix + For(app, env, cluster)[len(Prefix):]
}

// ForSyncJob is the name of the Job that is not a hook. spec is its spec as JSON, which names no change and no tree. So the name is the same
// for every change of the Application, which it must be: a sync of chosen objects keeps its list of names while it retries, and a Job under a
// new name would not be on it. And it is another name when the spec is another, which it must be too: a pod template cannot change, and
// where Argo CD compares by a server-side dry run (3.6 with ServerSideApply=true), a Job with the old name would fail the comparison.
func ForSyncJob(app, env, cluster string, spec []byte) string {
	sum := sha256.Sum256([]byte(app + "\x00" + env + "\x00" + cluster + "\x00" + string(spec)))
	return SyncPrefix + hex.EncodeToString(sum[:])[:hashLen]
}

// Is reports whether name is a wait Job's name: Prefix followed by exactly 10 lower-case hex characters. The fixed name of
// releases before 0.71.0, without the hash, is not one.
func Is(name string) bool { return prefixed(name, Prefix) }

// IsSync is Is for the names of ForSync and ForSyncJob. The admission policy has the same test (charts/clearance-argocd-agent, waitpod).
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
