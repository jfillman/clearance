package main

import (
	"encoding/json"
	"fmt"
	"maps"
	"slices"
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

// waitObjectsFor are the wait of a held change: the PreSync hook and, unless the setting is off, the ordinary Job and the ConfigMap it reads.
func waitObjectsFor(cfg Config, changeID, root string) ([]map[string]any, error) {
	hook, err := waitJobFor(cfg, changeID, root)
	if err != nil || !cfg.WaitSyncJob {
		return []map[string]any{hook}, err
	}
	job, err := waitJobFor(cfg, changeID, root) // built again: the two share no map
	if err != nil {
		return nil, err
	}
	data := waitname.ForSync(cfg.App, cfg.Env, cfg.Cluster)
	readsItsChange(job, data)
	spec, err := json.Marshal(job["spec"])
	if err != nil {
		return nil, err
	}
	md := job["metadata"].(map[string]any)
	md["name"] = waitname.ForSyncJob(cfg.App, cfg.Env, cfg.Cluster, spec)
	ann := syncAnnotations(cfg, changeID, root, waitname.Wave)
	// The same spec is still another wait, which must run again: Argo CD deletes the Job and creates it.
	ann["argocd.argoproj.io/sync-options"] = "Force=true,Replace=true"
	md["annotations"] = ann
	cm := map[string]any{
		"apiVersion": "v1", "kind": "ConfigMap",
		"metadata": map[string]any{"name": data, "namespace": cfg.Destination, "labels": maps.Clone(md["labels"].(map[string]any)),
			"annotations": syncAnnotations(cfg, changeID, root, waitname.DataWave)},
		"data": map[string]any{waitname.DataChange: changeID, waitname.DataTree: trust.Bare(root)},
	}
	return []map[string]any{hook, cm, job}, nil
}

// readsItsChange takes the change and the tree out of the Job's pod template: its arguments name two variables, which the kubelet reads from
// the ConfigMap when the pod starts. A pod template cannot change. Argo CD 3.6 compares an Application with ServerSideApply=true by a
// server-side dry run, and a Job with the finished one's name and another template would fail that, and with it the whole comparison.
// Neither reference is optional: without the ConfigMap the pod does not start.
func readsItsChange(job map[string]any, configMap string) {
	pod := job["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)
	ctr := pod["containers"].([]any)[0].(map[string]any)
	args := ctr["args"].([]any)
	args[1] = "$(" + waitname.ChangeEnv + ")"
	if len(args) > 4 { // with a pinned key: --tree
		args[5] = "$(" + waitname.TreeEnv + ")"
	}
	from := func(name, key string) any {
		return map[string]any{"name": name, "valueFrom": map[string]any{"configMapKeyRef": map[string]any{"name": configMap, "key": key}}}
	}
	// After the first two, in this order: what the admission policy and the agent accept.
	ctr["env"] = slices.Insert(ctr["env"].([]any), 2, from(waitname.ChangeEnv, waitname.DataChange), from(waitname.TreeEnv, waitname.DataTree))
}

// syncAnnotations are what the ConfigMap and the Job share. Both name the change and its tree, so the two always differ from the live ones
// together, and a sync of chosen objects has both or neither.
func syncAnnotations(cfg Config, changeID, root, wave string) map[string]any {
	ann := map[string]any{
		"argocd.argoproj.io/sync-wave": wave,
		// Once a cleared render leaves the two out they are no difference, and they never count for the Application's health.
		"argocd.argoproj.io/compare-options":    "IgnoreExtraneous",
		"argocd.argoproj.io/ignore-healthcheck": "true",
	}
	for _, n := range cfg.Product.WriteNames() {
		ann[n.Key("change")] = changeID
		ann[n.Key("injected")] = "Sync wait: clearance awaiting approval"
		// Not the key "tree", which says of a live object what was deployed.
		ann[n.Key("wait-tree")] = trust.Bare(root)
	}
	return ann
}
