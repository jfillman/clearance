package charttest

import (
	"fmt"
	"os"
	"os/exec"
	"reflect"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/directory/settings"
)

// backstageDeprecation is the comment a render on the deprecated backstage.url carries in each env list (SEP-3).
const backstageDeprecation = "# DEPRECATED (D-backstage-values): backstage.url and backstage.tokenAudience; use directory.backstage.url and directory.backstage.tokenAudience"

// withoutBackstageDeprecation drops the deprecation comment lines from a render: the comparisons with a previous chart
// hold everything else to the byte.
func withoutBackstageDeprecation(render string) string {
	s, _ := dropBackstageDeprecation(render)
	return s
}

func dropBackstageDeprecation(render string) (string, int) {
	lines := strings.SplitAfter(render, "\n")
	keep, n := lines[:0], 0
	for _, l := range lines {
		if strings.TrimSpace(l) == backstageDeprecation {
			n++
			continue
		}
		keep = append(keep, l)
	}
	return strings.Join(keep, ""), n
}

// SEP-3: with only the deprecated backstage values set, the render is main's before directory.backstage existed (the
// golden, Helm v3.21.3) byte for byte, apart from one deprecation comment in each of the core's and the api's env.
func TestBackstageOldValuesRenderAsBefore(t *testing.T) {
	got, err := helm(t, "-f", "testdata/backstage-old-values.yaml")
	if err != nil {
		t.Fatalf("%v\n%s", err, got)
	}
	golden, err := os.ReadFile("testdata/backstage-old-main.golden.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(golden), "BACKSTAGE_URL") || !strings.Contains(string(golden), "audience: \"example-audience\"") {
		t.Fatal("the golden does not carry the Backstage settings: the comparison is vacuous")
	}
	stripped, n := dropBackstageDeprecation(got)
	if n != 2 {
		t.Errorf("%d deprecation comments, want 2 (the core and the api)", n)
	}
	stripped, n = dropDomainEnvText(stripped) // the legacy domain by name: the setting itself, which the golden predates
	if n != 2 {
		t.Errorf("%d product-domain settings, want 2 (the core and the api)", n)
	}
	// The golden is Helm v3.21.3's text (the chart workflow's helm): byte for byte under it. Another helm (the go workflow
	// runs the CMP image's) formats the same manifests differently, so there the decoded documents are compared.
	same := func(render string) bool { return render == string(golden) }
	if v := helmVersion(t); v != goldenHelm {
		t.Logf("helm %s, not %s: comparing the decoded documents", v, goldenHelm)
		want := decodeDocs(t, string(golden))
		same = func(render string) bool { return reflect.DeepEqual(decodeDocs(t, render), want) }
	}
	if !same(stripped) {
		t.Fatalf("the render on the old values differs from main's (%d bytes against %d)", len(stripped), len(golden))
	}
	// The comparison can fail: the same values with the audience changed do not render as the golden.
	other, _ := helm(t, "-f", "testdata/backstage-old-values.yaml", "--set", "backstage.tokenAudience=other")
	other, _ = dropDomainEnvText(withoutBackstageDeprecation(other)) // normalised as the render above, so only the audience differs
	if same(other) {
		t.Fatal("a different audience rendered as the golden")
	}
}

// goldenHelm is the helm that rendered backstage-old-main.golden.yaml.
const goldenHelm = "v3.21.3"

func helmVersion(t *testing.T) string {
	t.Helper()
	bin, err := exec.LookPath("helm")
	if err != nil {
		t.Skip("helm is not on PATH")
	}
	out, err := exec.Command(bin, "version", "--template", "{{.Version}}").Output()
	if err != nil {
		t.Fatalf("helm version: %v", err)
	}
	return strings.TrimSpace(string(out))
}

// neutralDirectoryEnv is the variables a Deployment gets from the neutral directory values with directory.kind set
// (SEP-3); full-values.yaml stays on the deprecated backstage.url, so the coverage tests look for these here.
func neutralDirectoryEnv(t *testing.T, deployment string) map[string]bool {
	t.Helper()
	objs := render(t, "-f", "testdata/backstage-new-values.yaml", "--set", "directory.kind=backstage")
	out := map[string]bool{}
	for k := range env(container(t, find(objs, "Deployment", deployment))) {
		if strings.HasPrefix(k, "CLEARANCE_DIRECTORY_") {
			out[k] = true
		}
	}
	return out
}

// renamed is the env the old render gives, under the new names: what the new values must render.
var renamed = map[string]string{"BACKSTAGE_URL": settings.EnvURL, "BACKSTAGE_TOKEN_FILE": settings.EnvTokenFile}

// SEP-3: the same install on directory.backstage renders the same env under the new names (and the token's audience),
// the same token volume and mount, and nothing else different; the process reads both envs to the same settings.
func TestBackstageNewValuesRenderTheSameEnv(t *testing.T) {
	oldObjs := render(t, "-f", "testdata/backstage-old-values.yaml")
	newObjs := render(t, "-f", "testdata/backstage-new-values.yaml")
	if len(oldObjs) != len(newObjs) || len(oldObjs) < 5 {
		t.Fatalf("%d objects against %d", len(newObjs), len(oldObjs))
	}
	for _, name := range []string{"t-clearance-core", "t-clearance-api"} {
		od, nd := find(oldObjs, "Deployment", name), find(newObjs, "Deployment", name)
		oe, ne := env(container(t, od)), env(container(t, nd))
		want := map[string]string{}
		for k, v := range oe {
			if n, ok := renamed[k]; ok {
				k = n
			}
			want[k] = v
		}
		want[settings.EnvTokenAudience] = "example-audience"
		if oe["BACKSTAGE_URL"] == "" || !reflect.DeepEqual(ne, want) {
			t.Errorf("%s env:\n new %v\nwant %v", name, ne, want)
		}
		oldS, err := settings.FromEnv(func(k string) string { return oe[k] })
		if err != nil {
			t.Fatal(err)
		}
		newS, err := settings.FromEnv(func(k string) string { return ne[k] })
		if err != nil {
			t.Fatal(err)
		}
		if oldS.URL != newS.URL || oldS.TokenFile != newS.TokenFile || oldS.Kind != newS.Kind || oldS.Kind != settings.KindBackstage ||
			len(oldS.Deprecated) != 1 || len(newS.Deprecated) != 0 {
			t.Errorf("%s: the process reads old %+v, new %+v", name, oldS, newS)
		}
		for _, p := range [][]any{{"spec", "template", "spec", "volumes"}, {"spec", "template", "spec", "containers", 0, "volumeMounts"}} {
			if !reflect.DeepEqual(get(od, p...), get(nd, p...)) {
				t.Errorf("%s %v differ:\n%v\n%v", name, p, get(od, p...), get(nd, p...))
			}
		}
	}
	// Every other object is the same.
	for i := range oldObjs {
		if oldObjs[i]["kind"] == "Deployment" {
			continue
		}
		if !reflect.DeepEqual(oldObjs[i], newObjs[i]) {
			t.Errorf("%v/%v differs", oldObjs[i]["kind"], get(oldObjs[i], "metadata", "name"))
		}
	}
}

// Each deprecated value alone carries the deprecation comment, also beside directory.backstage.url; the chart's defaults do not.
func TestEachOldBackstageValueIsMarkedDeprecated(t *testing.T) {
	for name, tc := range map[string]struct {
		set  string
		want bool
	}{
		"only the new url":       {"", false},
		"the old default values": {"backstage.tokenAudience=backstage,backstage.tokenExpirationSeconds=3600", false},
		"the old audience":       {"backstage.tokenAudience=other", true},
		"the old token's life":   {"backstage.tokenExpirationSeconds=1200", true},
		"the old url as well":    {"backstage.url=https://old.example.com", true},
	} {
		args := []string{"--set", "database.existingSecret=db,directory.backstage.url=https://new.example.com"}
		if tc.set != "" {
			args = append(args, "--set", tc.set)
		}
		text, err := helm(t, args...)
		if err != nil {
			t.Fatalf("%s: %v\n%s", name, err, text)
		}
		if got := strings.Contains(text, backstageDeprecation); got != tc.want {
			t.Errorf("%s: deprecation comment = %v, want %v", name, got, tc.want)
		}
	}
}

// Both names set: the directory.backstage value wins, and the render still carries the deprecation comment.
func TestBackstageNewValuesWin(t *testing.T) {
	text, err := helm(t, "-f", "testdata/backstage-old-values.yaml", "--set", "directory.backstage.url=https://new.example.com",
		"--set", "directory.backstage.tokenAudience=new-audience")
	if err != nil {
		t.Fatalf("%v\n%s", err, text)
	}
	if !strings.Contains(text, backstageDeprecation) {
		t.Error("no deprecation comment with backstage.url set")
	}
	objs := render(t, "-f", "testdata/backstage-old-values.yaml", "--set", "directory.backstage.url=https://new.example.com",
		"--set", "directory.backstage.tokenAudience=new-audience")
	d := find(objs, "Deployment", "t-clearance-core")
	e := env(container(t, d))
	if e[settings.EnvURL] != "https://new.example.com" || e[settings.EnvTokenAudience] != "new-audience" {
		t.Errorf("env %v", e)
	}
	if _, ok := e["BACKSTAGE_URL"]; ok {
		t.Error("BACKSTAGE_URL rendered beside CLEARANCE_DIRECTORY_URL")
	}
	var aud any
	for _, v := range get(d, "spec", "template", "spec", "volumes").([]any) {
		if get(v, "name") == "backstage-token" {
			aud = get(v, "projected", "sources", 0, "serviceAccountToken", "audience")
		}
	}
	if aud != "new-audience" {
		t.Errorf("projected audience %v", aud)
	}
}

// directory.backstage.tokenFile: the token is a file the install mounts; none is projected. directory.kind is rendered
// and checked against the settings.
func TestDirectoryKindAndTokenFile(t *testing.T) {
	objs := render(t, "-f", valuesFile("minimal-values.yaml"), "--set", "directory.kind=backstage",
		"--set", "directory.backstage.url=https://catalog.example.com", "--set", "directory.backstage.tokenFile=/etc/catalog/token")
	for _, name := range []string{"t-clearance-core", "t-clearance-api"} {
		d := find(objs, "Deployment", name)
		e := env(container(t, d))
		if e[settings.EnvKind] != "backstage" || e[settings.EnvTokenFile] != "/etc/catalog/token" || e[settings.EnvURL] == "" {
			t.Errorf("%s env %v", name, e)
		}
		if _, ok := e[settings.EnvTokenAudience]; ok {
			t.Errorf("%s: a token audience with no projected token", name)
		}
		vols, _ := get(d, "spec", "template", "spec", "volumes").([]any)
		for _, v := range vols {
			if get(v, "name") == "backstage-token" {
				t.Errorf("%s projects a token beside tokenFile", name)
			}
		}
	}
	file := render(t, "-f", valuesFile("directory-values.yaml"), "--set", "directory.kind=file")
	if e := env(container(t, find(file, "Deployment", "t-clearance-core"))); e[settings.EnvKind] != "file" || e[settings.EnvFile] == "" {
		t.Errorf("kind file env %v", e)
	}
	for name, args := range map[string][]string{
		"backstage, no url": {"--set", "directory.kind=backstage"},
		"file, no file":     {"--set", "directory.kind=file"},
		"unknown":           {"--set", "directory.kind=ldap"},
		"new url and file":  {"--set", "directory.backstage.url=https://catalog.example.com", "--set", "directory.existingConfigMap=d"},
		"kind file and url": {"--set", "directory.kind=file", "--set", "directory.backstage.url=https://catalog.example.com", "--set", "directory.existingConfigMap=d"},
	} {
		if out, err := helm(t, append([]string{"-f", valuesFile("minimal-values.yaml")}, args...)...); err == nil {
			t.Errorf("%s rendered", name)
		} else if !strings.Contains(out, "directory") {
			t.Errorf("%s: %s", name, out)
		}
	}
}

// backstageTokenLife is the projected Backstage token's expirationSeconds in a Deployment's pod ("" with none).
func backstageTokenLife(t *testing.T, objs []map[string]any, deployment string) string {
	t.Helper()
	vols, _ := get(find(objs, "Deployment", deployment), "spec", "template", "spec", "volumes").([]any)
	for _, v := range vols {
		if get(v, "name") == "backstage-token" {
			return fmt.Sprint(get(v, "projected", "sources", 0, "serviceAccountToken", "expirationSeconds"))
		}
	}
	return ""
}

// directory.backstage.tokenExpirationSeconds (SEP-3): neither name, the old name alone, the new name alone, and both
// (the new one wins), in the core's pod and the api's.
func TestBackstageTokenExpirationNames(t *testing.T) {
	for name, c := range map[string]struct {
		args []string
		want string
	}{
		"neither":   {nil, "3600"},
		"old only":  {[]string{"--set", "backstage.tokenExpirationSeconds=1800"}, "1800"},
		"new only":  {[]string{"--set", "directory.backstage.tokenExpirationSeconds=2400"}, "2400"},
		"both, new": {[]string{"--set", "backstage.tokenExpirationSeconds=1800", "--set", "directory.backstage.tokenExpirationSeconds=2400"}, "2400"},
	} {
		args := append([]string{"-f", valuesFile("minimal-values.yaml"), "--set", "directory.backstage.url=https://catalog.example.com"}, c.args...)
		objs := render(t, args...)
		for _, d := range []string{"t-clearance-core", "t-clearance-api"} {
			if got := backstageTokenLife(t, objs, d); got != c.want {
				t.Errorf("%s, %s: expirationSeconds %q, want %q", name, d, got, c.want)
			}
		}
	}
}
