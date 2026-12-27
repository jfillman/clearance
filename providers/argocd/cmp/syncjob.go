package main

import (
	"fmt"
	"strings"

	"github.com/jfillman/clearance/internal/providers/argocd/waitname"
	"github.com/jfillman/clearance/internal/token/trust"
)

// Some syncs run no hooks: self-heal at a revision that Argo CD has already synced, and `argocd app sync --strategy apply`. So a held
// render carries the wait a second time, as an ordinary Job in a wave before every object of the application. A Job is healthy only when it
// has completed, and Argo CD applies the next wave only after that.
//
// The PreSync hook stays: without it the application's own PreSync hooks would run before the approval.

// SyncJobEnv is the setting: on (the default) or off, which leaves the PreSync hook alone, for an agent chart older than syncJobAgentChart.
const SyncJobEnv = "CLEARANCE_WAIT_SYNC_JOB"

// syncJobAgentChart is the first release of the agent chart whose policy, webhook and exception scan know the second Job.
const syncJobAgentChart = "0.81.0"

// ParseSyncJob reads CLEARANCE_WAIT_SYNC_JOB: "on" (the default, also unset) or "off"; anything else stops the plugin.
func ParseSyncJob(v string) (bool, error) {
	switch strings.TrimSpace(v) {
	case "", "on":
		return true, nil
	case "off":
		return false, nil
	}
	return false, fmt.Errorf("%s is %q or %q, got %q", SyncJobEnv, "on", "off", v)
}

// waitJobsFor are the wait Jobs of a held change: the PreSync hook and, unless the setting is off, the ordinary Job.
func waitJobsFor(cfg Config, changeID, root string) ([]map[string]any, error) {
	hook, err := waitJobFor(cfg, changeID, root)
	if err != nil || !cfg.WaitSyncJob {
		return []map[string]any{hook}, err
	}
	job, err := waitJobFor(cfg, changeID, root) // built again: the two share no map
	if err != nil {
		return nil, err
	}
	md := job["metadata"].(map[string]any)
	// The name says nothing of the change or its tree: a sync of chosen objects keeps its list of names while it retries, but renders again.
	// A Job with a new name would not be on that list, and the retry would apply the objects without a wait.
	md["name"] = waitname.ForSync(cfg.App, cfg.Env, cfg.Cluster)
	ann := md["annotations"].(map[string]any)
	delete(ann, "argocd.argoproj.io/hook")
	delete(ann, "argocd.argoproj.io/hook-delete-policy")
	// A Job's pod template cannot change, so the next held change deletes the Job and creates it again. Once a cleared render leaves it
	// out, the finished Job is no difference, and it never counts for the Application's health.
	ann["argocd.argoproj.io/sync-options"] = "Force=true,Replace=true"
	ann["argocd.argoproj.io/compare-options"] = "IgnoreExtraneous"
	ann["argocd.argoproj.io/ignore-healthcheck"] = "true"
	for _, n := range cfg.Product.WriteNames() {
		ann[n.Key("injected")] = "Sync wait: clearance awaiting approval"
		// The same change with another tree is another Job, so self-heal sees a difference, also without a trusted key in the arguments.
		// Not the key "tree", which says of a live object what was deployed.
		ann[n.Key("wait-tree")] = trust.Bare(root)
	}
	return []map[string]any{hook, job}, nil
}
