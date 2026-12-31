package agent

import (
	"encoding/json"
	"regexp"
	"slices"
	"strings"

	"github.com/jfillman/clearance/internal/product"
	"github.com/jfillman/clearance/internal/providers/argocd/waitname"
)

// WaitPin is what the gate's own wait Jobs must run: the same three values the admission policy's exemption
// is rendered with. An empty Image is no exemption, so the Job is reported as any other unstamped object.
type WaitPin struct {
	Image string // the pinned wait image, a digest reference
	// PreviousImage is the image the pin had before its last change, accepted too for one release so a held wait Job
	// still running it during a rollover is not reported as out-of-band; "" accepts the one image only.
	PreviousImage string
	URL           string // the core URL the waiter polls
	// PreviousURL is the core URL the pin had before its last change, accepted too for one release so a held wait Job
	// still carrying it during a URL rollover is not reported as out-of-band; "" accepts the one URL only.
	PreviousURL string
	// StatusURL is the base URL the waiter reads /readyz from (CLEARANCE_STATUS_URL, the core's readiness-only Service). When
	// set, the Job may carry that one variable after the other two, with exactly this value; "" is a Job with the two
	// variables only, as before.
	StatusURL string
	HostAlias string // "ip=host[,host]", empty when the waiter has no host alias
	// CAConfigMap is the ConfigMap (key ca.crt) the waiter mounts at /etc/clearance-ca as its CA for an https core; "" is
	// no such mount. The admission policy's exemption must carry the same optional volume and mount (the deployment tooling renders it).
	CAConfigMap string
	// PlatformIDs is podSecurity.ids=platform: the Job sets no runAsUser, runAsGroup or fsGroup (the platform assigns
	// them), and a Job that sets one is not the gate's. False (the default) is the fixed form, uid and gid 65532.
	PlatformIDs bool
	// Product is the migration the Job's injected label is read under (SEP-18): either prefix at every step. The zero
	// value is the legacy label only.
	Product product.Migration
}

var (
	waitChangeID = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,80}$`)
	waitTimeout  = regexp.MustCompile(`^[0-9hms.]{1,20}$`)
)

// isWaitObject reports whether a live object is one of the wait Jobs the CMP injects, or the ConfigMap the second one reads.
func isWaitObject(o ObjectDetail, pin WaitPin) bool { return isWaitJob(o, pin) || isWaitData(o, pin) }

// waitDataTree is what the ConfigMap's tree may be: what the --tree argument may be.
var waitDataTree = regexp.MustCompile(`^[0-9a-f]{64}$`)

// isWaitData reports whether o is exactly the ConfigMap of the ordinary Job (cmp/syncjob.go): the policy's waitdata. An immutable one is
// not: the kubelet stops watching an immutable ConfigMap and keeps its copy while a pod refers to it, so the next change's pod could start
// with the change before.
func isWaitData(o ObjectDetail, pin WaitPin) bool {
	c := o.Content
	return pin.Image != "" && o.APIVersion == "v1" && o.Kind == "ConfigMap" && injectedWait(o.Labels, pin.Product) &&
		waitname.IsSync(o.Name) && noHookInWave(o, waitname.DataWave) &&
		len(c.Data) == 2 && waitChangeID.MatchString(c.Data[waitname.DataChange]) && waitDataTree.MatchString(c.Data[waitname.DataTree]) &&
		len(c.BinaryData) == 0 && (c.Immutable == nil || !*c.Immutable)
}

// noHookInWave reports whether o is an ordinary object of this sync wave: no hook of Argo CD or Helm.
func noHookInWave(o ObjectDetail, wave string) bool {
	_, hook := o.Annotations["argocd.argoproj.io/hook"]
	_, helmHook := o.Annotations["helm.sh/hook"]
	return !hook && !helmHook && o.Annotations["argocd.argoproj.io/sync-wave"] == wave
}

// isWaitJob reports whether a live object is exactly one of the wait Jobs the CMP injects (waitForm). The Job carries no stamp and no
// grant lists it, so without this every held release would report it as out-of-band. The name and label are free for
// anyone to copy and the job mounts a Clearance token, so this checks the same field allowlist as the admission
// policy's exemption (the waitjob, waitpod and exempt expressions of the clearance-protected-writes policy): keep the
// two in step. The scan exists to catch writes admission did not stop, so it cannot rely on admission having checked.
func isWaitJob(o ObjectDetail, pin WaitPin) bool {
	if pin.Image == "" || o.APIVersion != "batch/v1" || o.Kind != "Job" ||
		!injectedWait(o.Labels, pin.Product) || !waitForm(o) {
		return false
	}
	var job map[string]any
	if err := json.Unmarshal(o.Spec, &job); err != nil {
		return false
	}
	pod := child(child(job, "template"), "spec")
	ctrs := items(pod, "containers")
	if len(ctrs) != 1 {
		return false
	}
	ctr, _ := ctrs[0].(map[string]any)
	return waitJobFields(job) && waitPodFields(pod, pin.PlatformIDs) && waitContainer(ctr, pin, waitname.IsSync(o.Name)) && waitHostAlias(pod, pin.HostAlias) && waitVolume(pod, pin.CAConfigMap)
}

// waitForm reports whether o is marked as one of the two Jobs of a held render: the PreSync hook, or the ordinary Job in the first wave of
// the Sync phase, which is no hook at all. A Job between the two is neither. The two run the same; only where the change and the tree come from differs (waitArgs, waitDataEnv).
func waitForm(o ObjectDetail) bool {
	if hook, ok := o.Annotations["argocd.argoproj.io/hook"]; ok {
		return hook == "PreSync" && waitname.Is(o.Name)
	}
	return noHookInWave(o, waitname.Wave) && waitname.IsSync(o.Name)
}

// IsWaitObject is isWaitObject for a caller outside the package (the grant-expiry webhook, which exempts the same objects the
// admission policy does). Of o it reads the apiVersion, kind, name, labels, annotations, spec and content, as admitted.
func IsWaitObject(o ObjectDetail, pin WaitPin) bool { return isWaitObject(o, pin) }

func waitJobFields(job map[string]any) bool {
	return only(job, "backoffLimit", "activeDeadlineSeconds", "template", "completions", "parallelism", "completionMode",
		"suspend", "podReplacementPolicy", "selector", "manualSelector") &&
		absentOr(job, "completions", float64(1)) && absentOr(job, "parallelism", float64(1)) &&
		absentOr(job, "suspend", false) && absentOr(job, "manualSelector", false) &&
		absentOr(job, "completionMode", "NonIndexed")
}

func waitPodFields(pod map[string]any, platformIDs bool) bool {
	sc := child(pod, "securityContext")
	sec := child(sc, "seccompProfile")
	return only(pod, "restartPolicy", "automountServiceAccountToken", "securityContext", "containers", "volumes",
		"hostAliases", "dnsPolicy", "schedulerName", "terminationGracePeriodSeconds") &&
		absentOr(pod, "dnsPolicy", "ClusterFirst") && absentOr(pod, "schedulerName", "default-scheduler") &&
		pod["restartPolicy"] == "Never" && pod["automountServiceAccountToken"] == false &&
		waitPodIDs(sc, platformIDs) &&
		only(sec, "type") && sec["type"] == "RuntimeDefault"
}

// waitPodIDs is the pod securityContext's user and group IDs: uid and gid 65532 in the fixed form; in the platform form
// none at all (the platform assigns them), so a Job that names one, whatever the value, is refused.
func waitPodIDs(sc map[string]any, platformIDs bool) bool {
	if platformIDs {
		return only(sc, "runAsNonRoot", "seccompProfile") && sc["runAsNonRoot"] == true
	}
	return only(sc, "runAsNonRoot", "runAsUser", "runAsGroup", "seccompProfile") &&
		sc["runAsNonRoot"] == true && sc["runAsUser"] == float64(65532) && sc["runAsGroup"] == float64(65532)
}

// waitContainer checks the container. reads is the ordinary Job: its change and tree come from its ConfigMap, the hook's are written out.
func waitContainer(ctr map[string]any, pin WaitPin, reads bool) bool {
	sc := child(ctr, "securityContext")
	caps := child(sc, "capabilities")
	drop := items(caps, "drop")
	args := strs(items(ctr, "args"))
	env := items(ctr, "env")
	if reads {
		if !waitDataEnv(env) {
			return false
		}
		env = slices.Delete(slices.Clone(env), 2, 4)
	}
	if !only(ctr, "name", "image", "imagePullPolicy", "args", "env", "securityContext", "resources",
		"terminationMessagePolicy", "terminationMessagePath", "volumeMounts") ||
		!absentOr(ctr, "terminationMessagePath", "/dev/termination-log") || !absentOr(ctr, "imagePullPolicy", "IfNotPresent") ||
		!(ctr["image"] == pin.Image || (pin.PreviousImage != "" && ctr["image"] == pin.PreviousImage)) ||
		!waitArgs(args, reads) ||
		!(waitEnv(env, 0, "CLEARANCE_URL", pin.URL) || (pin.PreviousURL != "" && waitEnv(env, 0, "CLEARANCE_URL", pin.PreviousURL))) || !waitEnv(env, 1, "CLEARANCE_TOKEN_FILE", "/var/run/secrets/tokens/clearance") ||
		!waitStatusEnv(env, pin.StatusURL) ||
		!only(sc, "allowPrivilegeEscalation", "readOnlyRootFilesystem", "capabilities") ||
		sc["allowPrivilegeEscalation"] != false || sc["readOnlyRootFilesystem"] != true ||
		!only(caps, "drop") || len(drop) != 1 || drop[0] != "ALL" {
		return false
	}
	if _, ok := ctr["volumeMounts"]; !ok {
		return true
	}
	mounts := items(ctr, "volumeMounts")
	want := 1
	if pin.CAConfigMap != "" {
		want = 2
	}
	if len(mounts) != want {
		return false
	}
	m, _ := mounts[0].(map[string]any)
	if !(only(m, "name", "mountPath", "readOnly") && m["name"] == "clearance-token" &&
		m["mountPath"] == "/var/run/secrets/tokens" && m["readOnly"] == true) {
		return false
	}
	if want == 1 {
		return true
	}
	c, _ := mounts[1].(map[string]any)
	return only(c, "name", "mountPath", "readOnly") && c["name"] == "clearance-ca" &&
		c["mountPath"] == "/etc/clearance-ca" && c["readOnly"] == true
}

// waitTrustArgs are the arguments the plugin adds when it has a pinned key (cmp/job.go), in this order after the first
// four, each with what its value may be.
var waitTrustArgs = []struct {
	name  string
	value *regexp.Regexp
}{
	{"--tree", regexp.MustCompile(`^[0-9a-f]{64}$`)},
	{"--app", waitName}, {"--env", waitName}, {"--cluster", waitName},
	{"--repo", regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]{0,199}$`)},
	{"--issuer", regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._~:/-]{0,199}$`)},
	{"--trusted-key-thumbprints", regexp.MustCompile(`^[A-Za-z0-9_-]{43}(,[A-Za-z0-9_-]{43}){0,15}$`)},
}

var waitName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// waitArgs is the argument list: --change and --timeout, then either nothing or all of waitTrustArgs. When the Job reads its change, the
// change and the tree are exactly the names of its two variables; otherwise neither is a variable.
func waitArgs(args []string, reads bool) bool {
	if len(args) != 4 && len(args) != 4+2*len(waitTrustArgs) || args[0] != "--change" || args[2] != "--timeout" || !waitTimeout.MatchString(args[3]) {
		return false
	}
	if reads {
		if args[1] != "$("+waitname.ChangeEnv+")" || len(args) > 4 && args[5] != "$("+waitname.TreeEnv+")" {
			return false
		}
		args = slices.Clone(args)
		args[1] = "read"
		if len(args) > 4 {
			args[5] = strings.Repeat("0", 64) // the two are checked: what follows is the hook's list
		}
	}
	if !waitChangeID.MatchString(args[1]) {
		return false
	}
	for i, a := range waitTrustArgs {
		if j := 4 + 2*i; j < len(args) && (args[j] != a.name || !a.value.MatchString(args[j+1])) {
			return false
		}
	}
	return true
}

func waitEnv(env []any, i int, name, value string) bool {
	if i >= len(env) {
		return false
	}
	e, _ := env[i].(map[string]any)
	return only(e, "name", "value") && e["name"] == name && e["value"] == value
}

// waitDataEnv reports whether the third and fourth variable are the change and the tree, each from its key of a ConfigMap with the name
// that isWaitData asks for, the same one, and neither optional.
func waitDataEnv(env []any) bool {
	if len(env) < 4 {
		return false
	}
	from := func(i int, name, key string) string {
		e, _ := env[i].(map[string]any)
		src := child(e, "valueFrom")
		ref := child(src, "configMapKeyRef")
		cm, _ := ref["name"].(string)
		if !only(e, "name", "valueFrom") || e["name"] != name || !only(src, "configMapKeyRef") || !only(ref, "name", "key") || ref["key"] != key ||
			!waitname.IsSync(cm) {
			return ""
		}
		return cm
	}
	change := from(2, waitname.ChangeEnv, waitname.DataChange)
	return change != "" && change == from(3, waitname.TreeEnv, waitname.DataTree)
}

// waitStatusEnv is the variable list's length and its optional third entry: exactly two variables, or with a pinned status
// URL also CLEARANCE_STATUS_URL=<that URL>.
func waitStatusEnv(env []any, statusURL string) bool {
	if len(env) == 2 {
		return true
	}
	return statusURL != "" && len(env) == 3 && waitEnv(env, 2, "CLEARANCE_STATUS_URL", statusURL)
}

func waitHostAlias(pod map[string]any, pin string) bool {
	_, has := pod["hostAliases"]
	if pin == "" {
		return !has
	}
	aliases := items(pod, "hostAliases")
	if len(aliases) != 1 {
		return false
	}
	a, _ := aliases[0].(map[string]any)
	ip, _ := a["ip"].(string)
	return only(a, "ip", "hostnames") && ip+"="+strings.Join(strs(items(a, "hostnames")), ",") == pin
}

func waitVolume(pod map[string]any, caConfigMap string) bool {
	if _, ok := pod["volumes"]; !ok {
		return true
	}
	vols := items(pod, "volumes")
	want := 1
	if caConfigMap != "" {
		want = 2
	}
	if len(vols) != want {
		return false
	}
	if want == 2 {
		cv, _ := vols[1].(map[string]any)
		cmv := child(cv, "configMap")
		its := items(cmv, "items")
		if !only(cv, "name", "configMap") || cv["name"] != "clearance-ca" || cmv == nil || !only(cmv, "name", "items", "defaultMode") ||
			cmv["name"] != caConfigMap || !absentOr(cmv, "defaultMode", float64(420)) || len(its) != 1 {
			return false
		}
		it, _ := its[0].(map[string]any)
		if !only(it, "key", "path") || it["key"] != "ca.crt" || it["path"] != "ca.crt" {
			return false
		}
	}
	v, _ := vols[0].(map[string]any)
	proj := child(v, "projected")
	sources := items(proj, "sources")
	if !only(v, "name", "projected") || v["name"] != "clearance-token" || proj == nil ||
		!only(proj, "sources", "defaultMode") || !absentOr(proj, "defaultMode", float64(420)) || len(sources) != 1 {
		return false
	}
	s, _ := sources[0].(map[string]any)
	tok := child(s, "serviceAccountToken")
	return only(s, "serviceAccountToken") && tok != nil && only(tok, "audience", "expirationSeconds", "path") &&
		tok["audience"] == "clearance" && absentOr(tok, "path", "clearance")
}

// only reports that m has no key outside allowed.
func only(m map[string]any, allowed ...string) bool {
	for k := range m {
		found := false
		for _, a := range allowed {
			found = found || a == k
		}
		if !found {
			return false
		}
	}
	return true
}

// absentOr reports that key k is absent from m or holds want.
func absentOr(m map[string]any, k string, want any) bool {
	v, ok := m[k]
	return !ok || v == want
}

func child(m map[string]any, k string) map[string]any {
	c, _ := m[k].(map[string]any)
	return c
}

func items(m map[string]any, k string) []any {
	l, _ := m[k].([]any)
	return l
}

// strs is l as strings; a non-string element becomes "", which no check accepts.
func strs(l []any) []string {
	out := make([]string, len(l))
	for i, v := range l {
		out[i], _ = v.(string)
	}
	return out
}
