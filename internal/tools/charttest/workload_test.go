package charttest

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/authn"
)

// jwksSet are the settings that turn jwks workload authentication on, for a values file that does not already.
var jwksSet = []string{"--set", "auth.workload.mode=jwks", "--set", "auth.workload.issuer=https://kubernetes.default.svc.cluster.local"}

// namespacedKinds is every kind the chart renders in any ci values file (and these tests' combinations); each lives in a
// namespace. A kind outside it, cluster-scoped or not, fails the no-cluster-scoped-object test until it is looked at.
var namespacedKinds = []string{"Certificate", "CiliumNetworkPolicy", "Cluster", "ConfigMap", "Deployment", "ExternalSecret", "HTTPRoute",
	"Issuer", "NetworkPolicy", "PersistentVolumeClaim", "Pod", "PodDisruptionBudget", "Role", "RoleBinding", "Secret", "Service",
	"ServiceAccount", "ServiceMonitor", "PodMonitor", "PrometheusRule", "Job", "CronJob", "StatefulSet", "Ingress"}

// clusterScoped are kinds that need a ClusterRole to create and live outside any namespace: none may be rendered with jwks.
var clusterScoped = []string{"ClusterRole", "ClusterRoleBinding", "Namespace", "CustomResourceDefinition", "ClusterIssuer",
	"ValidatingWebhookConfiguration", "MutatingWebhookConfiguration", "ValidatingAdmissionPolicy", "ValidatingAdmissionPolicyBinding",
	"PersistentVolume", "StorageClass", "PriorityClass", "IngressClass", "GatewayClass", "APIService", "CertificateSigningRequest",
	"ClusterPolicy", "ClusterSecretStore", "ClusterExternalSecret", "Node", "RuntimeClass", "CiliumClusterwideNetworkPolicy"}

func kindsOf(objs []obj) []string {
	var out []string
	for _, o := range objs {
		k, _ := o["kind"].(string)
		if !slices.Contains(out, k) {
			out = append(out, k)
		}
	}
	slices.Sort(out)
	return out
}

func assertNoClusterScopedObject(t *testing.T, objs []obj) {
	t.Helper()
	if len(objs) < 5 {
		t.Fatalf("rendered %d objects: the check is vacuous", len(objs))
	}
	for _, o := range objs {
		k, _ := o["kind"].(string)
		if slices.Contains(clusterScoped, k) {
			t.Errorf("a cluster-scoped %s is rendered: %v", k, get(o, "metadata", "name"))
		}
		if !slices.Contains(namespacedKinds, k) {
			t.Errorf("kind %s is not one the chart is known to render in a namespace", k)
		}
		if ns, ok := get(o, "metadata", "namespace").(string); ok && ns != "clearance" && k != "Pod" {
			t.Errorf("%s %v is in namespace %q, not the release's", k, get(o, "metadata", "name"), ns)
		}
	}
}

// The default render binds system:auth-delegator (so the check below is not vacuous); jwks does not, for any values file.
func TestJWKSRendersNoClusterScopedObject(t *testing.T) {
	def := render(t, "-f", valuesFile("minimal-values.yaml"))
	if find(def, "ClusterRoleBinding", "clearance-t-clearance-auth-delegator") == nil {
		t.Fatalf("the default render has no auth-delegator binding (kinds %v)", kindsOf(def))
	}
	files, err := filepath.Glob(filepath.Join(chartDir, "ci", "*-values.yaml"))
	if err != nil || len(files) < 10 {
		t.Fatalf("ci values files: %v (%d)", err, len(files))
	}
	for _, f := range files {
		name := filepath.Base(f)
		t.Run(name, func(t *testing.T) {
			args := []string{"-f", f}
			if name != "jwks-values.yaml" {
				args = append(args, jwksSet...)
			}
			// the full and the install files turn the binding on by hand, as an operator who also sets jwks would be told to turn off
			if b, _ := os.ReadFile(f); regexp.MustCompile(`(?m)^\s*authDelegator:\s*true`).Match(b) {
				args = append(args, "--set", "auth.workload.authDelegator=null")
			}
			objs := render(t, args...)
			assertNoClusterScopedObject(t, objs)
			for _, o := range objs {
				if o["kind"] == "RoleBinding" || o["kind"] == "Role" {
					if strings.Contains(get(o, "metadata", "name").(string), "auth-delegator") {
						t.Errorf("%v renders an auth-delegator grant", get(o, "metadata", "name"))
					}
				}
			}
		})
	}
}

// Every feature on at once: the cell-minted ledger key, database IAM and jwks, the three that avoid cluster-scoped objects.
func TestTheThreeNamespaceScopedFeaturesTogetherRenderNoClusterScopedObject(t *testing.T) {
	objs := render(t, "-f", valuesFile("iam-values.yaml"), "-f", valuesFile("minted-values.yaml"), "-f", valuesFile("jwks-values.yaml"),
		"--set", "database.existingSecret=")
	assertHardened(t, objs)
	assertNoClusterScopedObject(t, objs)
	e := env(container(t, find(objs, "Deployment", "t-clearance-core")))
	if e["CLEARANCE_DB_AUTH"] != "iam" || e["CLEARANCE_WORKLOAD_AUTH"] != "jwks" || e["CLEARANCE_LEDGER_KEY_SOURCE"] == "" && e["CLEARANCE_LEDGER_KEY_ORIGIN"] == "" {
		t.Errorf("the three features are not all on: %v", e)
	}
}

func TestJWKSEnvironment(t *testing.T) {
	objs := render(t, "-f", valuesFile("jwks-values.yaml"))
	assertHardened(t, objs)
	for _, d := range []string{"t-clearance-core", "t-clearance-api"} {
		e := env(container(t, find(objs, "Deployment", d)))
		for k, v := range map[string]string{"CLEARANCE_WORKLOAD_AUTH": "jwks", "CLEARANCE_WORKLOAD_ISSUER": "https://kubernetes.default.svc.cluster.local",
			"CLEARANCE_WORKLOAD_MAX_TOKEN_AGE": "45m", "CLEARANCE_WORKLOAD_KEY_REFRESH": "2m",
			"CLEARANCE_WORKLOAD_KEY_MAX_STALE": "30m", "CLEARANCE_AUDIENCE": "clearance"} {
			if e[k] != v {
				t.Errorf("%s: %s = %q, want %q", d, k, e[k], v)
			}
		}
		// the pod's own token still reaches the API server's discovery endpoints
		if get(find(objs, "Deployment", d), "spec", "template", "spec", "automountServiceAccountToken") != true {
			t.Errorf("%s does not mount its service-account token: it cannot read the issuer's keys", d)
		}
	}
	// the egress rule to the API server stays, now for discovery too
	np := render(t, "-f", valuesFile("jwks-values.yaml"))
	if find(np, "NetworkPolicy", "t-clearance-core") == nil {
		t.Error("no NetworkPolicy for the core")
	}
	text, err := helm(t, "-f", valuesFile("jwks-values.yaml"))
	if err != nil || !strings.Contains(text, "The Kubernetes API server: TokenReview or issuer discovery of callers' tokens") ||
		!strings.Contains(text, "ports:") {
		t.Errorf("the API server egress rule is missing or not renamed (%v)", err)
	}
	// without maxTokenAge the core's default (1h) applies: the variable is not set
	objs = render(t, "-f", valuesFile("jwks-values.yaml"), "--set", "auth.workload.maxTokenAge=")
	if _, ok := env(container(t, find(objs, "Deployment", "t-clearance-core")))["CLEARANCE_WORKLOAD_MAX_TOKEN_AGE"]; ok {
		t.Error("an empty maxTokenAge still sets CLEARANCE_WORKLOAD_MAX_TOKEN_AGE")
	}
}

// Default settings render no workload variable, and jwks turns the binding off while leaving every other object alone.
func TestTokenReviewIsTheDefaultAndKeepsItsBinding(t *testing.T) {
	objs := render(t, "-f", valuesFile("minimal-values.yaml"))
	for _, d := range []string{"t-clearance-core", "t-clearance-api"} {
		for k := range env(container(t, find(objs, "Deployment", d))) {
			if strings.HasPrefix(k, "CLEARANCE_WORKLOAD_") {
				t.Errorf("%s: the default render sets %s", d, k)
			}
		}
	}
	b := find(objs, "ClusterRoleBinding", "clearance-t-clearance-auth-delegator")
	if b == nil || get(b, "roleRef", "name") != "system:auth-delegator" || len(get(b, "subjects").([]any)) != 2 {
		t.Fatalf("binding %v", b)
	}
	// an explicit tokenreview with true, and false, behave as before
	if find(render(t, "-f", valuesFile("minimal-values.yaml"), "--set", "auth.workload.mode=tokenreview", "--set", "auth.workload.authDelegator=true"),
		"ClusterRoleBinding", "clearance-t-clearance-auth-delegator") == nil {
		t.Error("auth.workload.authDelegator=true does not bind")
	}
	off := render(t, "-f", valuesFile("minimal-values.yaml"), "--set", "auth.workload.authDelegator=false")
	if find(off, "ClusterRoleBinding", "clearance-t-clearance-auth-delegator") != nil {
		t.Error("auth.workload.authDelegator=false still binds")
	}
	// jwks is the default render minus the binding: the same kinds, none of them the ClusterRoleBinding
	jw := render(t, append([]string{"-f", valuesFile("minimal-values.yaml")}, jwksSet...)...)
	want := slices.DeleteFunc(kindsOf(objs), func(k string) bool { return k == "ClusterRoleBinding" })
	if got := kindsOf(jw); !slices.Equal(got, want) {
		t.Errorf("default kinds without the binding %v, jwks kinds %v", want, got)
	}
}

func TestJWKSRefusals(t *testing.T) {
	base := []string{"-f", valuesFile("jwks-values.yaml")}
	for name, c := range map[string]struct {
		args []string
		want string
	}{
		"no issuer":             {[]string{"--set", "auth.workload.issuer="}, "auth.workload.issuer is required"},
		"an http issuer":        {[]string{"--set", "auth.workload.issuer=http://k.example"}, "must be an https URL"},
		"a bad mode":            {[]string{"--set", "auth.workload.mode=jwt"}, "tokenreview or jwks"},
		"the binding asked for": {[]string{"--set", "auth.workload.authDelegator=true"}, "auth.workload.authDelegator=true with auth.workload.mode=jwks"},
	} {
		t.Run(name, func(t *testing.T) {
			out, err := helm(t, append(append([]string{}, base...), c.args...)...)
			if err == nil {
				t.Fatalf("rendered:\n%.300s", out)
			}
			if !strings.Contains(out, c.want) {
				t.Fatalf("error does not mention %q:\n%s", c.want, out)
			}
		})
	}
	for name, args := range map[string][]string{"an issuer": {"--set", "auth.workload.issuer=https://k.example"}, "an age": {"--set", "auth.workload.maxTokenAge=1h"}} {
		t.Run("tokenreview with "+name, func(t *testing.T) {
			out, err := helm(t, append([]string{"-f", valuesFile("minimal-values.yaml")}, args...)...)
			if err == nil || !strings.Contains(out, "need auth.workload.mode=jwks") {
				t.Fatalf("%v\n%.300s", err, out)
			}
		})
	}
	// an explicit false is fine with jwks
	if _, err := helm(t, append(append([]string{}, base...), "--set", "auth.workload.authDelegator=false")...); err != nil {
		t.Errorf("auth.workload.authDelegator=false with jwks: %v", err)
	}
}

// jwksFullEnv is the CLEARANCE_WORKLOAD_* variables a Deployment gets when full-values.yaml also selects jwks: they are off by
// default, so the coverage tests look for them in this second render.
func jwksFullEnv(t *testing.T, deployment string) map[string]bool {
	t.Helper()
	objs := render(t, "-f", valuesFile("full-values.yaml"), "-f", valuesFile("jwks-values.yaml"), "--set", "auth.workload.authDelegator=null")
	out := map[string]bool{}
	for k := range env(container(t, find(objs, "Deployment", deployment))) {
		if strings.HasPrefix(k, "CLEARANCE_WORKLOAD_") {
			out[k] = true
		}
	}
	return out
}

// Every variable authn reads for workloads is a chart value the jwks render sets.
func TestEveryWorkloadVariableIsAChartValue(t *testing.T) {
	var names []string
	for _, n := range authn.EnvVars {
		if strings.HasPrefix(n, "CLEARANCE_WORKLOAD_") {
			names = append(names, n)
		}
	}
	if len(names) != 5 {
		t.Fatalf("authn.EnvVars has %v", names)
	}
	for _, d := range []string{"t-clearance-core", "t-clearance-api"} {
		got := jwksFullEnv(t, d)
		for _, n := range names {
			if !got[n] {
				t.Errorf("%s: %s has no chart value", d, n)
			}
		}
	}
}

// The chart's own callers (grc, slack, extauthz) project 3600-second tokens: a lower age limit would refuse them at run time, so the
// render refuses it. 1h and above, any other caller set, and any format of the age the core accepts stay fine.
func TestMaxTokenAgeAgainstTheChartsOwnCallers(t *testing.T) {
	for _, c := range []string{"grc-values.yaml", "slack-values.yaml", "extauthz-values.yaml"} {
		for age, ok := range map[string]bool{"45m": false, "59m59s": false, "3599s": false, "1h": true, "3600s": true, "90m": true, "1h30m": true, "24h": true, "": true} {
			args := []string{"-f", valuesFile(c), "--set", "auth.workload.mode=jwks", "--set", "auth.workload.issuer=https://kubernetes.default.svc.cluster.local",
				"--set", "auth.workload.maxTokenAge=" + age}
			out, err := helm(t, args...)
			if ok && err != nil {
				t.Errorf("%s with %q: %v\n%.300s", c, age, err, out)
			}
			if !ok && (err == nil || !strings.Contains(out, "below 1h")) {
				t.Errorf("%s with %q rendered or failed for another reason: %v\n%.300s", c, age, err, out)
			}
		}
	}
	// no chart-managed caller: a lower limit is the operator's call
	if _, err := helm(t, "-f", valuesFile("jwks-values.yaml"), "--set", "auth.workload.maxTokenAge=10m"); err != nil {
		t.Errorf("10m without grc or slack: %v", err)
	}
	// the age is read as hours, minutes and seconds, above 0 and up to 24h
	for _, age := range []string{"0s", "25h", "1.5h", "soon", "-1h", "1m1h", "24h1s"} {
		out, err := helm(t, "-f", valuesFile("jwks-values.yaml"), "--set", "auth.workload.maxTokenAge="+age)
		if err == nil || !strings.Contains(out, "auth.workload.maxTokenAge") {
			t.Errorf("%q accepted: %v\n%.200s", age, err, out)
		}
	}
	// and the callers' tokens are exactly what the limit is checked against
	objs := render(t, "-f", valuesFile("grc-values.yaml"))
	text, _ := helm(t, "-f", valuesFile("grc-values.yaml"))
	if !strings.Contains(text, "expirationSeconds: 3600") || len(objs) == 0 {
		t.Error("the grc caller does not project 3600-second tokens any more: the 1h floor above is stale")
	}
}

// Numeric and out-of-range ages are refused, not defaulted or wrapped: Sprig's default treats a numeric 0 as empty and its
// arithmetic wraps, so the chart checks the type and the size of each part before it multiplies.
func TestMaxTokenAgeIsNotDefaultedOrWrapped(t *testing.T) {
	base := []string{"-f", valuesFile("jwks-values.yaml")}
	for _, set := range [][]string{
		{"--set", "auth.workload.maxTokenAge=0"}, {"--set", "auth.workload.maxTokenAge=3600"}, {"--set", "auth.workload.maxTokenAge=false"},
		{"--set-string", "auth.workload.maxTokenAge=0"}, {"--set", "auth.workload.maxTokenAge=5124095576030433h"},
		{"--set", "auth.workload.maxTokenAge=999999h"}, {"--set", "auth.workload.maxTokenAge=100000m"}, {"--set", "auth.workload.maxTokenAge=1h1000000s"},
	} {
		out, err := helm(t, append(append([]string{}, base...), set...)...)
		if err == nil || !strings.Contains(out, "auth.workload.maxTokenAge") {
			t.Errorf("%v accepted: %v\n%.200s", set, err, out)
		}
	}
	// without jwks the age and a numeric zero are refused too, not ignored
	for _, set := range [][]string{{"--set", "auth.workload.maxTokenAge=0"}, {"--set", "auth.workload.maxTokenAge=1h"}} {
		out, err := helm(t, append([]string{"-f", valuesFile("minimal-values.yaml")}, set...)...)
		if err == nil || !strings.Contains(out, "need auth.workload.mode=jwks") {
			t.Errorf("tokenreview with %v: %v\n%.200s", set, err, out)
		}
	}
	// large but valid spellings are fine, and null and "" are the default
	for _, age := range []string{"24h", "1440m", "86400s", "23h59m59s", "00001h"} {
		if _, err := helm(t, append(append([]string{}, base...), "--set", "auth.workload.maxTokenAge="+age)...); err != nil {
			t.Errorf("%s refused: %v", age, err)
		}
	}
	for _, set := range [][]string{{"--set", "auth.workload.maxTokenAge=null"}, {"--set-string", "auth.workload.maxTokenAge="}} {
		if _, err := helm(t, append(append([]string{}, base...), set...)...); err != nil {
			t.Errorf("%v refused: %v", set, err)
		}
	}
}

// The signing key settings are checked like maxTokenAge: type, size of each part, bounds, and against each other.
func TestKeyCacheSettings(t *testing.T) {
	base := []string{"-f", valuesFile("jwks-values.yaml")}
	set := func(kv ...string) []string {
		out := append([]string{}, base...)
		for i := 0; i < len(kv); i += 2 {
			out = append(out, kv[i], kv[i+1])
		}
		return out
	}
	// defaults: nothing is emitted, the core's 5m and 1h apply
	objs := render(t, "-f", valuesFile("jwks-values.yaml"), "--set", "auth.workload.keyRefresh=", "--set", "auth.workload.keyMaxStale=")
	for _, d := range []string{"t-clearance-core", "t-clearance-api"} {
		e := env(container(t, find(objs, "Deployment", d)))
		if _, ok := e["CLEARANCE_WORKLOAD_KEY_REFRESH"]; ok {
			t.Errorf("%s: an empty keyRefresh is set", d)
		}
		if _, ok := e["CLEARANCE_WORKLOAD_KEY_MAX_STALE"]; ok {
			t.Errorf("%s: an empty keyMaxStale is set", d)
		}
	}
	for name, c := range map[string]struct {
		args []string
		want string
	}{
		"numeric zero":                    {set("--set", "auth.workload.keyRefresh=0"), "auth.workload.keyRefresh"},
		"numeric":                         {set("--set", "auth.workload.keyMaxStale=3600"), "auth.workload.keyMaxStale"},
		"wrapping hours":                  {set("--set", "auth.workload.keyMaxStale=5124095576030433h"), "auth.workload.keyMaxStale"},
		"a refresh under a minute":        {set("--set", "auth.workload.keyRefresh=59s"), "auth.workload.keyRefresh"},
		"a refresh over an hour":          {set("--set", "auth.workload.keyRefresh=61m", "--set", "auth.workload.keyMaxStale=2h"), "auth.workload.keyRefresh"},
		"a max stale over a day":          {set("--set", "auth.workload.keyMaxStale=25h"), "auth.workload.keyMaxStale"},
		"a max stale under a minute":      {set("--set", "auth.workload.keyMaxStale=30s", "--set", "auth.workload.keyRefresh=1m"), "auth.workload.keyMaxStale"},
		"not a duration":                  {set("--set", "auth.workload.keyRefresh=often"), "auth.workload.keyRefresh"},
		"stale below refresh":             {set("--set", "auth.workload.keyRefresh=10m", "--set", "auth.workload.keyMaxStale=5m"), "shorter than"},
		"stale below the default refresh": {set("--set", "auth.workload.keyRefresh=", "--set", "auth.workload.keyMaxStale=2m"), "shorter than"},
	} {
		t.Run(name, func(t *testing.T) {
			out, err := helm(t, c.args...)
			if err == nil || !strings.Contains(out, c.want) {
				t.Fatalf("%v\n%.300s", err, out)
			}
		})
	}
	for _, kv := range [][2]string{{"1m", "1m"}, {"1h", "1h"}, {"1h", "24h"}, {"5m", "1440m"}, {"90s", "1h30m"}} {
		if _, err := helm(t, set("--set", "auth.workload.keyRefresh="+kv[0], "--set", "auth.workload.keyMaxStale="+kv[1])...); err != nil {
			t.Errorf("%v refused: %v", kv, err)
		}
	}
	// without jwks they are refused, not ignored
	for _, a := range []string{"auth.workload.keyRefresh=5m", "auth.workload.keyMaxStale=1h", "auth.workload.keyRefresh=0"} {
		out, err := helm(t, "-f", valuesFile("minimal-values.yaml"), "--set", a)
		if err == nil || !strings.Contains(out, "need auth.workload.mode=jwks") {
			t.Errorf("tokenreview with %s: %v\n%.200s", a, err, out)
		}
	}
}

// Every other key set (people's OIDC, GitHub Actions, another cluster, each entry of a list) has the same two settings,
// checked the same way, and the same refusal when its issuer is not set.
func TestOtherKeySetSettings(t *testing.T) {
	people := []string{"--set", "oidc.issuer=https://dex.example.test", "--set", "oidc.audience=clearance", "--set", "oidc.allowedUsers={*@example.test}"}
	foreign := []string{"--set", "foreignCluster.issuer=https://c.example.test", "--set", "foreignCluster.cluster=c", "--set", "foreignCluster.serviceAccounts={a/b}"}
	github := []string{"--set", "githubActions.audience=clearance"}
	entry := func(extra string) []string {
		return []string{"--set-json", `foreignClusters=[{"cluster":"x","issuer":"https://x.example.test","serviceAccounts":["a/b"]` + extra + `}]`}
	}
	base := func(more ...string) []string {
		return append([]string{"-f", valuesFile("minimal-values.yaml")}, more...)
	}
	// set: the variables reach both Deployments
	objs := render(t, base(append(append(append(append([]string{}, people...), foreign...), github...),
		"--set", "oidc.keyRefresh=2m", "--set", "oidc.keyMaxStale=20m", "--set", "foreignCluster.keyRefresh=3m", "--set", "foreignCluster.keyMaxStale=30m",
		"--set", "githubActions.keyRefresh=4m", "--set", "githubActions.keyMaxStale=40m")...)...)
	for _, d := range []string{"t-clearance-core", "t-clearance-api"} {
		e := env(container(t, find(objs, "Deployment", d)))
		for k, v := range map[string]string{"CLEARANCE_OIDC_KEY_REFRESH": "2m", "CLEARANCE_OIDC_KEY_MAX_STALE": "20m", "CLEARANCE_FOREIGN_KEY_REFRESH": "3m",
			"CLEARANCE_FOREIGN_KEY_MAX_STALE": "30m", "CLEARANCE_GITHUB_OIDC_KEY_REFRESH": "4m", "CLEARANCE_GITHUB_OIDC_KEY_MAX_STALE": "40m"} {
			if e[k] != v {
				t.Errorf("%s: %s = %q, want %q", d, k, e[k], v)
			}
		}
	}
	// unset: nothing is emitted, the core's 5m and 1h apply
	objs = render(t, base(append(append(append([]string{}, people...), foreign...), github...)...)...)
	for k := range env(container(t, find(objs, "Deployment", "t-clearance-core"))) {
		if strings.Contains(k, "_KEY_REFRESH") || strings.Contains(k, "_KEY_MAX_STALE") {
			t.Errorf("an unset setting renders %s", k)
		}
	}
	// the list form passes each entry's settings through
	objs = render(t, base(entry(`,"keyRefresh":"7m","keyMaxStale":"70m"`)...)...)
	if got := env(container(t, find(objs, "Deployment", "t-clearance-core")))["CLEARANCE_FOREIGN_CLUSTERS"]; !strings.Contains(got, `"keyRefresh":"7m"`) || !strings.Contains(got, `"keyMaxStale":"70m"`) {
		t.Errorf("CLEARANCE_FOREIGN_CLUSTERS = %s", got)
	}
	for name, c := range map[string]struct {
		args []string
		want string
	}{
		"people numeric zero":                    {append(append([]string{}, people...), "--set", "oidc.keyRefresh=0"), "oidc.keyRefresh"},
		"people numeric":                         {append(append([]string{}, people...), "--set", "oidc.keyMaxStale=3600"), "oidc.keyMaxStale"},
		"people wrapping hours":                  {append(append([]string{}, people...), "--set", "oidc.keyMaxStale=5124095576030433h"), "oidc.keyMaxStale"},
		"people refresh under 1m":                {append(append([]string{}, people...), "--set", "oidc.keyRefresh=59s"), "oidc.keyRefresh"},
		"people refresh over 1h":                 {append(append([]string{}, people...), "--set", "oidc.keyRefresh=61m", "--set", "oidc.keyMaxStale=2h"), "oidc.keyRefresh"},
		"people stale over a day":                {append(append([]string{}, people...), "--set", "oidc.keyMaxStale=25h"), "oidc.keyMaxStale"},
		"people stale below refresh":             {append(append([]string{}, people...), "--set", "oidc.keyRefresh=10m", "--set", "oidc.keyMaxStale=5m"), "shorter than"},
		"foreign not a duration":                 {append(append([]string{}, foreign...), "--set", "foreignCluster.keyRefresh=often"), "foreignCluster.keyRefresh"},
		"github stale below the default refresh": {append(append([]string{}, github...), "--set", "githubActions.keyMaxStale=2m"), "shorter than"},
		"people without an issuer":               {[]string{"--set", "oidc.keyRefresh=5m"}, "need oidc.issuer"},
		"foreign without an issuer":              {[]string{"--set", "foreignCluster.keyMaxStale=1h"}, "need foreignCluster.issuer"},
		"github without an audience":             {[]string{"--set", "githubActions.keyRefresh=5m"}, "need githubActions.audience"},
		"an entry's refresh under 1m":            {entry(`,"keyRefresh":"10s"`), "foreignClusters[0].keyRefresh"},
		"an entry's numeric stale":               {entry(`,"keyMaxStale":3600`), "foreignClusters[0].keyMaxStale"},
		"an entry's stale below its refresh":     {entry(`,"keyRefresh":"10m","keyMaxStale":"5m"`), "shorter than"},
	} {
		t.Run(name, func(t *testing.T) {
			out, err := helm(t, base(c.args...)...)
			if err == nil || !strings.Contains(out, c.want) {
				t.Fatalf("%v\n%.300s", err, out)
			}
		})
	}
	for _, kv := range [][2]string{{"1m", "1m"}, {"1h", "24h"}, {"90s", "1h30m"}} {
		if _, err := helm(t, base(append(append([]string{}, people...), "--set", "oidc.keyRefresh="+kv[0], "--set", "oidc.keyMaxStale="+kv[1])...)...); err != nil {
			t.Errorf("%v refused: %v", kv, err)
		}
	}
}

// keySetsFullEnv is the key set variables of the other issuers a Deployment gets from ci/keysets-values.yaml: off by default, so
// the coverage tests look for them in this second render.
func keySetsFullEnv(t *testing.T, deployment string) map[string]bool {
	t.Helper()
	objs := render(t, "-f", valuesFile("keysets-values.yaml"))
	out := map[string]bool{}
	for k := range env(container(t, find(objs, "Deployment", deployment))) {
		if strings.HasSuffix(k, "_KEY_REFRESH") || strings.HasSuffix(k, "_KEY_MAX_STALE") {
			out[k] = true
		}
	}
	// The foreignCluster block's two are in the old-names fixture only.
	for k := range oldNamesEnv(t, deployment) {
		if strings.HasSuffix(k, "_KEY_REFRESH") || strings.HasSuffix(k, "_KEY_MAX_STALE") {
			out[k] = true
		}
	}
	return out
}

// ciIssuersEnv is the variables a Deployment gets from ci/ciissuers-values.yaml (OS-9), which the coverage test looks for, and
// the list it renders: the entry as JSON, with the key settings of its own.
func ciIssuersEnv(t *testing.T, deployment string) map[string]bool {
	t.Helper()
	objs := render(t, "-f", valuesFile("ciissuers-values.yaml"))
	e := env(container(t, find(objs, "Deployment", deployment)))
	want := `[{"allowed":["repo:gitlab.example.test/acme/*"],"audience":"clearance","issuer":"https://gitlab.example.test","keyMaxStale":"2h","keyRefresh":"10m","name":"gitlab"}]`
	if e["CLEARANCE_CI_ISSUERS"] != want {
		t.Errorf("CLEARANCE_CI_ISSUERS %s", e["CLEARANCE_CI_ISSUERS"])
	}
	return map[string]bool{"CLEARANCE_CI_ISSUERS": e["CLEARANCE_CI_ISSUERS"] != ""}
}

func TestEveryKeySetVariableIsAChartValue(t *testing.T) {
	var names []string
	for _, n := range authn.EnvVars {
		if (strings.HasSuffix(n, "_KEY_REFRESH") || strings.HasSuffix(n, "_KEY_MAX_STALE")) && !strings.HasPrefix(n, "CLEARANCE_WORKLOAD_") {
			names = append(names, n)
		}
	}
	if len(names) != 6 {
		t.Fatalf("authn.EnvVars has %v", names)
	}
	for _, d := range []string{"t-clearance-core", "t-clearance-api"} {
		got := keySetsFullEnv(t, d)
		for _, n := range names {
			if !got[n] {
				t.Errorf("%s: %s has no chart value", d, n)
			}
		}
	}
}
