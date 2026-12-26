// The setting names that changed before 1.0 (docs/deprecations.md): each old name keeps working. One table drives it, held
// to the rows of that page and to each chart's own list (templates/_values.tpl). testdata/old-names holds, per chart, a
// values file with every old name set away from its default.
package charttest

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

type settingName struct {
	chart, old, new string
	// member is the key of the old block that moves, when the old name is the block and the new one a single setting.
	member string
	// except says why the old name alone and the new one alone do not render the same objects; such a name has its own test.
	except string
}

const nameList = "setting names changed"

var renamedSettings = []settingName{
	{chart: "clearance", old: "audience", new: "auth.workload.audience"},
	{chart: "clearance", old: "signing", new: "token.signingKey"},
	{chart: "clearance", old: "agents", new: "agentDefinitions"},
	{chart: "clearance", old: "foreignCluster", new: "foreignClusters", except: "the two forms set different variables"},
	{chart: "clearance", old: "backstage", new: "directory.backstage", except: "the old form keeps the BACKSTAGE_ variables"},
	{chart: "clearance", old: "authzen", new: "core.authzen"},
	{chart: "clearance", old: "rbac", new: "auth.workload.authDelegator", member: "authDelegator"},
	{chart: "clearance", old: "route", new: "openshiftRoutes"},
	{chart: "clearance", old: "vocabulary.gateOutsideGroups", new: "gate.outsideGroups"},
	{chart: "clearance", old: "vocabulary.gateOwnerFallback", new: "gate.ownerFallback"},
	{chart: "clearance", old: "vocabulary.gateReleaseStamps", new: "gate.releaseStamps"},
	{chart: "clearance", old: "vocabulary.approverAliases", new: "gate.approverAliases"},
	{chart: "clearance", old: "vocabulary.automationSubjects", new: "gate.automationSubjects"},
	{chart: "clearance", old: "vocabulary.automationIssuers", new: "gate.automationIssuers"},
	{chart: "clearance", old: "slack.publicUrl", new: "slack.publicURL"},
	{chart: "clearance", old: "slack.webUrl", new: "slack.webURL"},
	{chart: "clearance", old: "attestation.rekorUrl", new: "attestation.rekorURL"},
	{chart: "clearance", old: "api.attest.rekorUrl", new: "api.attest.rekorURL"},
	{chart: "clearance", old: "attestation.keyless.fulcioUrl", new: "attestation.keyless.fulcioURL"},
	{chart: "clearance", old: "grc.vanta.baseUrl", new: "grc.vanta.baseURL"},
	{chart: "clearance", old: "web.clientID", new: "web.clientId"},
	{chart: "clearance", old: "api.definitionsInterval", new: "api.definitionsSeconds"},
	{chart: "clearance", old: "verifyPage.networkPolicy.from", new: "networkPolicy.verifyPage.from"},
	{chart: "clearance", old: "verifyPage.route", new: "verifyPage.openshiftRoute"},
	{chart: "clearance", old: "sync.send.maxBody", new: "sync.send.maxBodyBytes"},
	{chart: "clearance", old: "sync.receive.limits.maxBody", new: "sync.receive.limits.maxBodyBytes"},
	{chart: "clearance", old: "sync.receive.limits.maxStreamBody", new: "sync.receive.limits.maxStreamBodyBytes"},
	{chart: "clearance", old: "extauthz.tls.secretName", new: "extauthz.tls.existingSecret"},
	{chart: "clearance-argocd-agent", old: "labels", new: "applicationLabels"},
	{chart: "clearance-argocd-agent", old: "annotations", new: "applicationAnnotations"},
	{chart: "clearance-argocd-agent", old: "issuer", new: "tokenIssuer"},
	{chart: "clearance-argocd-agent", old: "cmpImage", new: "notes.cmpImage"},
	{chart: "clearance-argocd-agent", old: "waitImage", new: "notes.waitImage"},
	{chart: "clearance-observe-k8s", old: "webhook.tlsSecret", new: "webhook.tls.existingSecret"},
	{chart: "clearance-observe-aws", old: "rules", new: "eventRules"},
	{chart: "clearance-observe-aws", old: "ruleRegions", new: "eventRuleRegions"},
	{chart: "clearance-observe-aws", old: "rules_bundle", new: "ruleset.override"},
}

var renamedCharts = []string{"clearance", "clearance-argocd-agent", "clearance-observe-k8s", "clearance-observe-aws"}

func (r settingName) oldPath() string {
	if r.member != "" {
		return r.old + "." + r.member
	}
	return r.old
}

func lookup(m obj, path string) (any, bool) {
	keys := strings.Split(path, ".")
	for _, k := range keys[:len(keys)-1] {
		next, ok := m[k].(obj)
		if !ok {
			return nil, false
		}
		m = next
	}
	v, ok := m[keys[len(keys)-1]]
	return v, ok
}

// put sets path in a copy of m; unset removes it, with any map left empty.
func put(m obj, path string, v any) obj {
	out := deepCopy(m).(obj)
	at := out
	keys := strings.Split(path, ".")
	for _, k := range keys[:len(keys)-1] {
		next, ok := at[k].(obj)
		if !ok {
			next = obj{}
			at[k] = next
		}
		at = next
	}
	at[keys[len(keys)-1]] = v
	return out
}

func unset(m obj, path string) obj {
	out := deepCopy(m).(obj)
	var drop func(obj, []string)
	drop = func(at obj, keys []string) {
		if len(keys) == 1 {
			delete(at, keys[0])
			return
		}
		if next, ok := at[keys[0]].(obj); ok {
			drop(next, keys[1:])
			if len(next) == 0 {
				delete(at, keys[0])
			}
		}
	}
	drop(out, strings.Split(path, "."))
	return out
}

// another is a value of v's shape that differs from it: what the old name says when the new one says v.
func another(v any) any {
	switch x := v.(type) {
	case string:
		return x + "x"
	case int:
		return x + 1
	case bool:
		return !x
	case []any:
		return append(append([]any{}, x...), x...)
	case obj:
		out := obj{}
		for k, e := range x {
			out[k] = another(e)
		}
		return out
	}
	return v
}

// probeChart is a copy of a chart with one more template that renders NOTES.txt, which `helm template` does not print.
func probeChart(t *testing.T, chart string, edit func(path, text string) string) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), chart)
	if err := os.CopyFS(dir, os.DirFS(filepath.Join(repoRoot, "charts", chart))); err != nil {
		t.Fatal(err)
	}
	probe := "notes: |\n{{ include (print $.Template.BasePath \"/NOTES.txt\") . | indent 2 }}\n"
	if err := os.WriteFile(filepath.Join(dir, "templates", "zz-notes.yaml"), []byte(probe), 0o644); err != nil {
		t.Fatal(err)
	}
	if edit != nil {
		err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			b, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			return os.WriteFile(path, []byte(edit(path, string(b))), 0o644)
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// renderNames renders a probe chart over its minimal CI values and then each of values: the objects as text, and the
// names the notes list as "old -> new" lines, which are taken out of the notes kept with the objects.
func renderNames(t *testing.T, dir string, values ...obj) (string, []string, error) {
	t.Helper()
	bin, err := exec.LookPath("helm")
	if err != nil {
		t.Skip("helm is not on PATH")
	}
	args := []string{"template", "t", dir, "--namespace", "clearance", "-f", filepath.Join(dir, "ci", "minimal-values.yaml")}
	for i, v := range values {
		b, err := yaml.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		f := filepath.Join(t.TempDir(), "values-"+string(rune('a'+i))+".yaml")
		if err := os.WriteFile(f, b, 0o644); err != nil {
			t.Fatal(err)
		}
		args = append(args, "-f", f)
	}
	out, err := exec.Command(bin, args...).CombinedOutput()
	if err != nil {
		return string(out), nil, err
	}
	var kept, list []string
	inList := false
	for _, line := range strings.Split(string(out), "\n") {
		switch {
		case strings.Contains(line, nameList):
			inList = true
			continue
		case inList && strings.Contains(line, " -> "):
			list = append(list, strings.TrimSpace(line))
			continue
		}
		inList = false
		if strings.TrimSpace(line) != "" {
			kept = append(kept, line)
		}
	}
	return strings.Join(kept, "\n"), list, nil
}

func mustRenderNames(t *testing.T, dir string, values ...obj) (string, []string) {
	t.Helper()
	out, list, err := renderNames(t, dir, values...)
	if err != nil {
		t.Fatalf("%v\n%.800s", err, out)
	}
	return out, list
}

func oldNames(t *testing.T, chart string) obj {
	t.Helper()
	return readYAML(t, filepath.Join("testdata", "old-names", chart+".yaml"))
}

func switches(t *testing.T, chart string) obj {
	t.Helper()
	if chart != "clearance" {
		return obj{}
	}
	return readYAML(t, filepath.Join("testdata", "old-names", "clearance-switches.yaml"))
}

// underNewNames is the old-names fixture with every renamed setting under its new name. The two excepted names are left out.
func underNewNames(t *testing.T, chart string) obj {
	t.Helper()
	fixture, out := oldNames(t, chart), obj{}
	for _, r := range renamedSettings {
		if r.chart != chart {
			continue
		}
		v, ok := lookup(fixture, r.oldPath())
		if !ok {
			t.Fatalf("testdata/old-names/%s.yaml does not set %s", chart, r.oldPath())
		}
		if r.except == "" {
			out = put(out, r.new, v)
		}
	}
	return out
}

// Each old name alone renders what the new name alone renders, the notes list exactly that name, and with both set the
// new one wins (signing stops instead: TestSigningNeverChangesTheKeySilently).
func TestEveryOldSettingNameStillWorks(t *testing.T) {
	for _, chart := range renamedCharts {
		dir, sw, all := probeChart(t, chart, nil), switches(t, chart), underNewNames(t, chart)
		want, list := mustRenderNames(t, dir, sw, all)
		if len(list) != 0 {
			t.Fatalf("%s: the new names are listed as old: %v", chart, list)
		}
		for _, r := range renamedSettings {
			if r.chart != chart || r.except != "" {
				continue
			}
			t.Run(chart+"/"+r.old, func(t *testing.T) {
				v, _ := lookup(all, r.new)
				without := unset(all, r.new)
				if got, _, err := renderNames(t, dir, sw, without); err == nil && got == want {
					t.Fatalf("leaving %s out renders the same: the comparison would be vacuous", r.new)
				}
				got, list := mustRenderNames(t, dir, sw, put(without, r.oldPath(), v))
				if got != want {
					t.Errorf("%s alone renders differently from %s alone", r.oldPath(), r.new)
				}
				if line := r.old + " -> " + r.new; !slices.Equal(list, []string{line}) {
					t.Errorf("the notes list %v, want only %q", list, line)
				}
				if r.old == "signing" {
					return
				}
				got, _ = mustRenderNames(t, dir, sw, put(all, r.oldPath(), another(v)))
				if got != want {
					t.Errorf("with both set, %s does not win over %s", r.new, r.oldPath())
				}
			})
		}
	}
}

// The whole old-names file at once: one list, every name in it once. foreignCluster and backstage render as they always have.
func TestTheOldNamesFileIsListedOnce(t *testing.T) {
	for _, chart := range renamedCharts {
		t.Run(chart, func(t *testing.T) {
			dir := probeChart(t, chart, nil)
			old := oldNames(t, chart)
			_, list := mustRenderNames(t, dir, switches(t, chart), old)
			var want []string
			for _, r := range renamedSettings {
				if r.chart == chart {
					want = append(want, r.old+" -> "+r.new)
				}
			}
			slices.Sort(want)
			slices.Sort(list)
			if !slices.Equal(list, want) {
				t.Errorf("the notes list\n%s\nwant\n%s", strings.Join(list, "\n"), strings.Join(want, "\n"))
			}
		})
	}
}

// A block goes member by member.
func TestOldAndNewMembersOfABlockMerge(t *testing.T) {
	objs := render(t, "-f", valuesFile("minimal-values.yaml"), "--set", "route.core.host=a.apps.example.test",
		"--set", "openshiftRoutes.core.enabled=true")
	if got := get(find(objs, "Route", "t-clearance-core"), "spec", "host"); got != "a.apps.example.test" {
		t.Errorf("the Route's host is %v", got)
	}
}

func signingKey(t *testing.T, values obj) (secret, key, path, file string, err error) {
	t.Helper()
	b, merr := yaml.Marshal(values)
	if merr != nil {
		t.Fatal(merr)
	}
	f := filepath.Join(t.TempDir(), "signing.yaml")
	if werr := os.WriteFile(f, b, 0o644); werr != nil {
		t.Fatal(werr)
	}
	args := []string{"-f", valuesFile("minimal-values.yaml"), "-f", f}
	if text, herr := helm(t, args...); herr != nil {
		return "", "", "", text, herr
	}
	core := find(render(t, args...), "Deployment", "t-clearance-core")
	volumes, _ := get(core, "spec", "template", "spec", "volumes").([]any)
	for _, v := range volumes {
		if get(v, "name") == "signing-key" {
			secret, _ = get(v, "secret", "secretName").(string)
			key, _ = get(v, "secret", "items", 0, "key").(string)
			path, _ = get(v, "secret", "items", 0, "path").(string)
		}
	}
	return secret, key, path, env(container(t, core))["CLEARANCE_SIGNING_KEY_FILE"], nil
}

var signingMixes = map[string]struct{ old, new obj }{
	"a different Secret":                     {obj{"existingSecret": "a"}, obj{"existingSecret": "b"}},
	"a different key":                        {obj{"existingSecret": "a", "key": "one.pem"}, obj{"existingSecret": "a", "key": "two.pem"}},
	"the Secret old and the key new":         {obj{"existingSecret": "a"}, obj{"key": "two.pem"}},
	"the key old and the Secret new":         {obj{"key": "one.pem"}, obj{"existingSecret": "a"}},
	"the new name without the old one's key": {obj{"existingSecret": "a", "key": "one.pem"}, obj{"existingSecret": "a"}},
}

// signing and token.signingKey never sign with another key, or with none, without saying so.
func TestSigningNeverChangesTheKeySilently(t *testing.T) {
	both := func(old, new obj) obj {
		v := obj{}
		if old != nil {
			v["signing"] = old
		}
		if new != nil {
			v["token"] = obj{"signingKey": new}
		}
		return v
	}
	k := obj{"existingSecret": "a", "key": "one.pem"}
	for name, c := range map[string]obj{"only the old name": both(k, nil), "only the new name": both(nil, k), "both equal": both(k, k)} {
		secret, key, path, file, err := signingKey(t, c)
		if err != nil || secret != "a" || key != "one.pem" || path != "one.pem" || file != "/etc/clearance/signing/one.pem" {
			t.Errorf("%s: secret %q key %q path %q file %q, %v", name, secret, key, path, file, err)
		}
	}
	if secret, key, path, file, err := signingKey(t, obj{}); err != nil || secret+key+path+file != "" {
		t.Errorf("neither: secret %q key %q path %q file %q, %v", secret, key, path, file, err)
	}
	for name, c := range signingMixes {
		t.Run(name, func(t *testing.T) {
			_, _, _, out, err := signingKey(t, both(c.old, c.new))
			if err == nil || !strings.Contains(out, "signing and token.signingKey are both set and differ") {
				t.Errorf("want a refusal that names both, got %v\n%.400s", err, out)
			}
		})
	}
}

// Without the check, every one of those mixes renders: the refusals above are the check's.
func TestTheSigningRefusalsNeedTheirCheck(t *testing.T) {
	const call = `{{- include "clearance.signingNames" . -}}`
	found := 0
	dir := probeChart(t, "clearance", func(path, text string) string {
		found += strings.Count(text, call)
		return strings.ReplaceAll(text, call, "")
	})
	if found != 1 {
		t.Fatalf("the check is called %d times in the chart, want 1", found)
	}
	for name, c := range signingMixes {
		if out, _, err := renderNames(t, dir, obj{"signing": c.old, "token": obj{"signingKey": c.new}}); err != nil {
			t.Errorf("%s: still refused without the check: %v\n%.400s", name, err, out)
		}
	}
}

// foreignCluster is read as it was: the old block and the list together render both forms.
func TestForeignClusterAndTheListRenderBothForms(t *testing.T) {
	objs := render(t, "-f", valuesFile("minimal-values.yaml"),
		"--set", "foreignCluster.issuer=https://one.example.test", "--set", "foreignCluster.cluster=one", "--set", "foreignCluster.serviceAccounts={a/b}",
		"--set-json", `foreignClusters=[{"cluster":"two","issuer":"https://two.example.test","serviceAccounts":["a/b"]}]`)
	for _, d := range []string{"t-clearance-core", "t-clearance-api"} {
		e := env(container(t, find(objs, "Deployment", d)))
		if e["CLEARANCE_FOREIGN_CLUSTER"] != "one" || e["CLEARANCE_FOREIGN_ISSUER"] != "https://one.example.test" ||
			!strings.Contains(e["CLEARANCE_FOREIGN_CLUSTERS"], `"cluster":"two"`) {
			t.Errorf("%s: %v", d, e)
		}
	}
}

// oldNamesEnv is the variables a Deployment gets from the old-names fixture, for the coverage tests: the variables of the
// foreignCluster block have no other value in ci/.
func oldNamesEnv(t *testing.T, deployment string) map[string]bool {
	t.Helper()
	objs := render(t, "-f", valuesFile("minimal-values.yaml"), "-f", "testdata/old-names/clearance-switches.yaml",
		"-f", "testdata/old-names/clearance.yaml")
	out := map[string]bool{}
	for k := range env(container(t, find(objs, "Deployment", deployment))) {
		out[k] = true
	}
	return out
}

// chartList is a chart's own list of names, in templates/_values.tpl.
func chartList(t *testing.T, chart string) []obj {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(repoRoot, "charts", chart, "templates", "_values.tpl"))
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?s)\.renames" -\}\}\n(.*?)\n\{\{- end -\}\}`).FindSubmatch(b)
	if m == nil {
		t.Fatalf("%s: no list of names in _values.tpl", chart)
	}
	var out []obj
	if err := yaml.Unmarshal(m[1], &out); err != nil || len(out) == 0 {
		t.Fatalf("%s: %v (%d names)", chart, err, len(out))
	}
	return out
}

// An old name at its old default, as `helm upgrade --reuse-values` brings it, changes nothing and is not listed.
func TestOldDefaultsChangeAndListNothing(t *testing.T) {
	for _, chart := range renamedCharts {
		t.Run(chart, func(t *testing.T) {
			defaults := obj{}
			for _, e := range chartList(t, chart) {
				path := e["old"].(string)
				if m, ok := e["member"].(string); ok {
					defaults = put(defaults, path+"."+m, e["default"])
					continue
				}
				defaults = put(defaults, path, e["default"])
			}
			dir := probeChart(t, chart, nil)
			want, _ := mustRenderNames(t, dir)
			got, list := mustRenderNames(t, dir, defaults)
			if got != want || len(list) != 0 {
				t.Errorf("the old defaults change the render (%v) or are listed: %v", got != want, list)
			}
		})
	}
}

// An old block set to null counts as not set: also foreignCluster and backstage, which the templates still read.
func TestAnOldBlockSetToNullChangesNothing(t *testing.T) {
	dir := probeChart(t, "clearance", nil)
	want, _ := mustRenderNames(t, dir)
	for _, name := range []string{"foreignCluster", "backstage", "signing", "agents", "authzen", "rbac", "route"} {
		t.Run(name, func(t *testing.T) {
			got, list := mustRenderNames(t, dir, obj{name: nil})
			if got != want || len(list) != 0 {
				t.Errorf("%s: null changes the render (%v) or is listed: %v", name, got != want, list)
			}
		})
	}
}

// The table, each chart's list and docs/deprecations.md name the same settings.
func TestTheNameTableEqualsTheChartsAndTheDocs(t *testing.T) {
	line := func(chart, old, new string) string { return chart + ": " + old + " -> " + new }
	var table, charts, docs []string
	for _, r := range renamedSettings {
		table = append(table, line(r.chart, r.old, r.new))
	}
	for _, chart := range renamedCharts {
		for _, e := range chartList(t, chart) {
			charts = append(charts, line(chart, e["old"].(string), e["new"].(string)))
		}
	}
	page, err := os.ReadFile(filepath.Join(repoRoot, "docs", "deprecations.md"))
	if err != nil {
		t.Fatal(err)
	}
	row := regexp.MustCompile("(?m)^\\| `D-values-[a-z0-9-]+` \\| The `([a-z0-9-]+)` chart value `([A-Za-z_.]+)` \\| [^`|]*`([A-Za-z.]+)`")
	for _, m := range row.FindAllStringSubmatch(string(page), -1) {
		docs = append(docs, line(m[1], m[2], m[3]))
	}
	// The one name deprecated before the others has a row of its own shape.
	if strings.Contains(string(page), "| `D-backstage-values` |") {
		docs = append(docs, line("clearance", "backstage", "directory.backstage"))
	}
	slices.Sort(table)
	slices.Sort(charts)
	slices.Sort(docs)
	if !slices.Equal(table, charts) {
		t.Errorf("the table\n%s\ndiffers from the charts' lists\n%s", strings.Join(table, "\n"), strings.Join(charts, "\n"))
	}
	if !slices.Equal(table, docs) {
		t.Errorf("the table\n%s\ndiffers from docs/deprecations.md\n%s", strings.Join(table, "\n"), strings.Join(docs, "\n"))
	}
}

// A name that is neither old nor new is refused, also beside the old ones.
func TestANameThatIsNeitherOldNorNewIsRefused(t *testing.T) {
	for _, c := range []struct{ chart, set, want string }{
		{"clearance", "vocabulary.gateOutsideGroup=x", "additional properties 'gateOutsideGroup' not allowed"},
		{"clearance", "gate.gateOutsideGroups=x", "additional properties 'gateOutsideGroups' not allowed"},
		{"clearance", "token.signingKey.secretName=x", "additional properties 'secretName' not allowed"},
		{"clearance", "signing.secretName=x", "additional properties 'secretName' not allowed"},
		{"clearance", "openshiftRoute.core.enabled=true", "additional properties 'openshiftRoute' not allowed"},
		{"clearance-argocd-agent", "applicationLabel.app=x", "additional properties 'applicationLabel' not allowed"},
		{"clearance-observe-k8s", "webhook.tls.secretName=x", "additional properties 'secretName' not allowed"},
		{"clearance-observe-aws", "eventRule={x}", "additional properties 'eventRule' not allowed"},
	} {
		if out, err := chartHelm(t, c.chart, "--set", c.set); err == nil || !strings.Contains(out, c.want) {
			t.Errorf("%s %s: want %q, got %v\n%.400s", c.chart, c.set, c.want, err, out)
		}
	}
}

// The agent and the observers take image.digest as the main chart does; a digest in image.tag still works.
func TestTheOtherChartsPinTheImageByDigest(t *testing.T) {
	digest := "sha256:" + strings.Repeat("a", 64)
	for _, chart := range []string{"clearance-argocd-agent", "clearance-observe-k8s", "clearance-observe-aws"} {
		for set, want := range map[string]string{
			"image.digest=" + digest:     "image: ghcr.io/jfillman/" + chart + "@" + digest,
			"image.tag=v1.2.3@" + digest: "image: ghcr.io/jfillman/" + chart + ":v1.2.3@" + digest,
		} {
			out, err := chartHelm(t, chart, "--set", set)
			if err != nil || !strings.Contains(out, want) {
				t.Errorf("%s %s: want %q, got %v\n%.600s", chart, set, want, err, out)
			}
		}
		if out, err := chartHelm(t, chart, "--set", "image.digest=sha256:12"); err == nil || !strings.Contains(out, "image.digest is sha256:<64 hex>") {
			t.Errorf("%s: a short digest: %v\n%.400s", chart, err, out)
		}
	}
}
