package main

import (
	"fmt"
	"strings"

	"github.com/jfillman/clearance/internal/providers/argocd/waitname"
	"github.com/jfillman/clearance/internal/token/trust"
)

// WaitCAVolume is the name of the wait Job's optional CA volume and mount.
const WaitCAVolume = "clearance-ca"

// PodIDsEnv is the setting that decides the wait Job's user and group IDs, the same two values as the charts'
// podSecurity.ids. fixed (the default) pins uid and gid 65532. platform omits runAsUser, runAsGroup and fsGroup so the
// platform assigns them (OpenShift's restricted-v2 SCC gives each namespace its own range and refuses a fixed ID outside it).
const (
	PodIDsEnv      = "CLEARANCE_POD_IDS"
	PodIDsFixed    = "fixed"
	PodIDsPlatform = "platform"
)

// WaitWave is the sync wave of the wait Job. Argo CD starts the PreSync hooks wave by wave and waits for each wave to end, so the
// Job must be in a wave before every hook of the application itself (a Helm hook's weight is its wave): those then start only after
// the change is cleared. Without a wave the Job is in wave 0, together with theirs. The value fits an int of 32 bits, and so does its
// difference to any usual wave: Argo CD parses it with strconv.Atoi and sorts by subtracting one wave from another, so the smallest
// int would overflow there.
const WaitWave = waitname.Wave

// WaitJob is the PreSync hook injected while a change is held for people (providers/argocd/wait). Argo CD's UI and
// history show it as clearance-awaiting-approval-<10 hex> (waitname.For): the hash is of the Application's app,
// environment and cluster, so two Applications in one namespace each keep their own wait Job. It polls the
// core until the change is cleared (exit 0) or denied, expired or timed out (non-zero), so the sync reads
// "PreSync: clearance awaiting approval" until a person clears it. For a while after the clear a render still carries it
// (heldclear.go). The pod sets no serviceAccountName (it runs as the
// destination namespace's default account and only mounts the projected token, audience clearance): the admission
// policy's exempt expression allowlists exactly these fields and refuses a serviceAccountName. It is not a control: a sync
// of chosen objects can leave it out, and admission (the ClearanceGrant policy) refuses the objects without a grant. A sync that runs no
// hooks meets the second Job (syncjob.go).
func WaitJob(cfg Config, changeID string) (map[string]any, error) {
	if cfg.WaitImage == "" {
		return nil, fmt.Errorf("a change is held for people but CLEARANCE_WAIT_IMAGE is not set: the PreSync wait Job cannot be injected")
	}
	podSC := map[string]any{"runAsNonRoot": true, "runAsUser": 65532, "runAsGroup": 65532,
		"seccompProfile": map[string]any{"type": "RuntimeDefault"}}
	if cfg.PodIDs == PodIDsPlatform {
		delete(podSC, "runAsUser")
		delete(podSC, "runAsGroup")
		delete(podSC, "fsGroup")
	}
	pod := map[string]any{
		"restartPolicy":                "Never",
		"automountServiceAccountToken": false,
		"securityContext":              podSC,
		"containers": []any{map[string]any{
			"name": "wait", "image": cfg.WaitImage, "imagePullPolicy": "IfNotPresent",
			"args": []any{"--change", changeID, "--timeout", cfg.WaitTimeout.String()},
			"env": []any{
				map[string]any{"name": "CLEARANCE_URL", "value": cfg.CoreURL},
				map[string]any{"name": "CLEARANCE_TOKEN_FILE", "value": "/var/run/secrets/tokens/clearance"},
			},
			"securityContext": map[string]any{"allowPrivilegeEscalation": false, "readOnlyRootFilesystem": true,
				"capabilities": map[string]any{"drop": []any{"ALL"}}},
			"resources": map[string]any{"requests": map[string]any{"cpu": "5m", "memory": "16Mi"},
				"limits": map[string]any{"memory": "64Mi"}},
			"terminationMessagePolicy": "FallbackToLogsOnError",
			"volumeMounts":             []any{map[string]any{"name": "clearance-token", "mountPath": "/var/run/secrets/tokens", "readOnly": true}},
		}},
		"volumes": []any{map[string]any{"name": "clearance-token", "projected": map[string]any{"sources": []any{
			map[string]any{"serviceAccountToken": map[string]any{"audience": "clearance", "expirationSeconds": 3600, "path": "clearance"}}}}}},
	}
	if cfg.WaitCAConfigMap != "" {
		// The CA the core's certificate chains to (a private in-cluster CA), from a ConfigMap in the destination namespace.
		// The wait binary reads /etc/clearance-ca/ca.crt when it is there, so no environment variable changes.
		ctr := pod["containers"].([]any)[0].(map[string]any)
		ctr["volumeMounts"] = append(ctr["volumeMounts"].([]any), map[string]any{"name": WaitCAVolume, "mountPath": "/etc/clearance-ca", "readOnly": true})
		pod["volumes"] = append(pod["volumes"].([]any), map[string]any{"name": WaitCAVolume,
			"configMap": map[string]any{"name": cfg.WaitCAConfigMap, "items": []any{map[string]any{"key": "ca.crt", "path": "ca.crt"}}}})
	}
	if ip, hosts, ok := strings.Cut(cfg.WaitHost, "="); ok {
		var hs []any
		for _, h := range strings.Split(hosts, ",") {
			hs = append(hs, h)
		}
		pod["hostAliases"] = []any{map[string]any{"ip": ip, "hostnames": hs}}
	}
	if cfg.StatusURL != "" {
		// Where the wait reads /readyz (the core's readiness-only Service); every other request still goes to CLEARANCE_URL.
		ctr := pod["containers"].([]any)[0].(map[string]any)
		ctr["env"] = append(ctr["env"].([]any), map[string]any{"name": "CLEARANCE_STATUS_URL", "value": cfg.StatusURL})
	}
	// SEP-18: the injected label (what the admission policy's exemption and the agent's scan recognise the Job by) and
	// the Job's own annotations follow the step: the legacy keys at step 1, both at step 2, the domain's at step 3.
	labels := map[string]any{"app.kubernetes.io/managed-by": "clearance-cmp"}
	ann := map[string]any{"argocd.argoproj.io/hook": "PreSync", "argocd.argoproj.io/hook-delete-policy": "BeforeHookCreation,HookSucceeded",
		"argocd.argoproj.io/sync-wave": WaitWave}
	for _, n := range cfg.Product.WriteNames() {
		labels[n.Key("injected")] = "wait"
		ann[n.Key("change")] = changeID
		ann[n.Key("injected")] = "PreSync wait: clearance awaiting approval"
	}
	return map[string]any{
		"apiVersion": "batch/v1", "kind": "Job",
		"metadata": map[string]any{
			"name": waitname.For(cfg.App, cfg.Env, cfg.Cluster), "namespace": cfg.Destination, "labels": labels,
			"annotations": ann,
		},
		"spec": map[string]any{
			"backoffLimit":          0,
			"activeDeadlineSeconds": int64(cfg.WaitTimeout.Seconds()) + 300,
			"template":              map[string]any{"metadata": map[string]any{"labels": labels}, "spec": pod},
		},
	}, nil
}

// waitJobFor is WaitJob for the held change of the tree with this root. With a pinned key the Job is given what the change's
// clearance token must be for and signed by, so it does not take the word of whoever answers it: the plugin has the change id
// from an answer nobody signed, and a real token of another change must not let this one through. The values are arguments in
// a fixed order after the first four, which is what the admission policy and the agent accept (agent.waitArgs). Without a
// pin the Job is what it was, so an older wait image still runs it.
func waitJobFor(cfg Config, changeID, root string) (map[string]any, error) {
	job, err := WaitJob(cfg, changeID)
	if err != nil || cfg.Trust.Pin == nil {
		return job, err
	}
	repo, err := cfg.RepoName()
	if err != nil {
		return nil, err
	}
	pod := job["spec"].(map[string]any)["template"].(map[string]any)["spec"].(map[string]any)
	ctr := pod["containers"].([]any)[0].(map[string]any)
	ctr["args"] = append(ctr["args"].([]any), "--tree", trust.Bare(root), "--app", cfg.App, "--env", cfg.Env, "--cluster", cfg.Cluster, "--repo", repo,
		"--issuer", cfg.Trust.Issuer, "--trusted-key-thumbprints", strings.Join(cfg.Trust.Pin.Thumbprints(), ","))
	return job, nil
}
