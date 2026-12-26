package charttest

import (
	"bytes"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// helmDir is helm template of any chart directory, with the same release name and namespace as helm().
// intendedDefaultChanges are the chart default changes made since the frozen last release, applied to its render as
// explicit overrides so every other difference still fails the comparison. FS-3: the core's start re-hashes the whole
// chain, so its CPU request is half a core and its memory is 128Mi with a 512Mi limit (was 50m, 64Mi, 256Mi).
var intendedDefaultChanges = []string{
	"--set", "core.resources.requests.cpu=500m",
	"--set", "core.resources.requests.memory=128Mi",
	"--set", "core.resources.limits.memory=512Mi",
}

// withoutStatusService is a render of this chart minus what CF-13 added since the frozen last release: the core's
// readiness-only Service (always rendered, no value) and, when the chart issues the core certificate, its four -status
// dnsNames. They are removed from the render, not from the comparison: exactly one document goes, it must be that Service,
// the names go only from the core Certificate (none or exactly four), and every other byte still has to match.
func withoutStatusService(t *testing.T, render string) string {
	t.Helper()
	docs := strings.Split(render, "---\n")
	var keep []string
	dropped := 0
	for _, d := range docs {
		if strings.Contains(d, "\nkind: Service\n") && strings.Contains(d, "\n  name: t-clearance-core-status\n") {
			dropped++
			continue
		}
		if strings.Contains(d, "\nkind: Certificate\n") && strings.Contains(d, "\n  name: t-clearance-core-tls\n") {
			var lines []string
			names := 0
			for _, l := range strings.Split(d, "\n") {
				if strings.HasPrefix(l, "    - t-clearance-core-status") {
					names++
					continue
				}
				lines = append(lines, l)
			}
			if names != 0 && names != 4 {
				t.Fatalf("the core Certificate has %d status dnsNames, want 4 (or none without TLS)", names)
			}
			d = strings.Join(lines, "\n")
		}
		keep = append(keep, d)
	}
	if dropped != 1 {
		t.Fatalf("the render has %d core status Services, want exactly 1", dropped)
	}
	return strings.Join(keep, "---\n")
}

// databaseKeep is what keeps Helm and Argo CD from deleting the database (issue 682), as the render has it.
const databaseKeep = "  annotations:\n" +
	"    # This database is the evidence chain and cannot be rebuilt. Neither tool deletes it: not on an uninstall, not when\n" +
	"    # cnpg.enabled goes back to false, not with the Argo CD Application. Delete it by name (docs/install/chart.md).\n" +
	"    helm.sh/resource-policy: keep\n" +
	"    argocd.argoproj.io/sync-options: Prune=false,Delete=false\n"

// claimKeep and its comment are what the ledger's claim has beside the Helm annotation it always had.
const (
	claimKeep        = "    argocd.argoproj.io/sync-options: Prune=false,Delete=false\n"
	claimKeepComment = "    # A prune by Argo CD does not look at Helm's annotation, only at its own.\n"
)

// withoutDatabaseKeep is a render minus the annotations its CloudNativePG Cluster and its ledger claim have since the frozen
// last release. They go only from those objects, once each, and must be there when the object is.
func withoutDatabaseKeep(t *testing.T, render string) string {
	t.Helper()
	docs := strings.Split(render, "---\n")
	for i, d := range docs {
		if strings.Contains(d, "\nkind: PersistentVolumeClaim\n") {
			if strings.Count(d, claimKeep) != 1 {
				t.Fatalf("a claim does not have Argo CD's keep annotation once:\n%s", d)
			}
			docs[i] = strings.Replace(d, claimKeep, "", 1)
			docs[i] = strings.Replace(docs[i], claimKeepComment, "", 1)
			continue
		}
		if !strings.Contains(d, "\nkind: Cluster\n") {
			continue
		}
		if strings.Count(d, databaseKeep) != 1 {
			t.Fatalf("the database Cluster does not have the keep annotations once:\n%s", d)
		}
		docs[i] = strings.Replace(d, databaseKeep, "", 1)
	}
	return strings.Join(docs, "---\n")
}

func helmDir(t *testing.T, dir string, args ...string) (string, error) {
	t.Helper()
	if dir == lastRelease {
		args = append(append([]string{}, args...), intendedDefaultChanges...)
	}
	bin, err := exec.LookPath("helm")
	if err != nil {
		t.Skip("helm is not on PATH")
	}
	var out, errb bytes.Buffer
	cmd := exec.Command(bin, withLegacyDomain(append([]string{"template", "t", dir, "--namespace", "clearance"}, args...))...)
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return errb.String(), err
	}
	return out.String(), nil
}

// lastRelease is the chart of the previous release (v0.59.0), frozen under testdata, before database.auth existed.
const lastRelease = "testdata/lastrelease/clearance"

// lastReleaseForeignClusters goes over this chart's ci/full-values.yaml when its render is compared with the last release's:
// the single foreignCluster block, which the last release's file has and the chart's own file no longer uses.
const lastReleaseForeignClusters = "testdata/lastrelease-foreign-cluster-values.yaml"

// The default render is byte-identical to the previous release's. Both charts are rendered here, by the same helm, so a
// difference between helm versions (CI's helm is not the one on a developer's PATH) cannot show up as a chart change. A chart
// that adds a setting must not change what an install that does not set it renders.
func TestDefaultRenderIsByteIdenticalToTheLastRelease(t *testing.T) {
	files, err := filepath.Glob(filepath.Join(lastRelease, "ci", "*-values.yaml"))
	if err != nil || len(files) < 8 {
		t.Fatalf("last release's values files: %v (%d): the check is vacuous", err, len(files))
	}
	for _, f := range files {
		name := strings.TrimSuffix(filepath.Base(f), "-values.yaml")
		t.Run(name, func(t *testing.T) {
			// The last release's full values set signing.kms, which this chart no longer has.
			old, err := helmDir(t, lastRelease, "-f", f, "--set", "signing.kms=")
			if err != nil {
				t.Fatalf("%v\n%s", err, old)
			}
			if len(old) < 1000 {
				t.Fatalf("the last release rendered %d bytes", len(old))
			}
			args := []string{"-f", valuesFile(name + "-values.yaml")}
			if name == "full" {
				args = append(args, "-f", lastReleaseForeignClusters)
			}
			got, err := helm(t, args...)
			if err != nil {
				t.Fatalf("%v\n%s", err, got)
			}
			got = withoutDatabaseKeep(t, withoutBackstageDeprecation(withoutStatusService(t, got)))
			if got != old {
				t.Fatalf("the default render of %s-values.yaml changed (%d bytes, was %d)", name, len(got), len(old))
			}
		})
	}
}

// The comparison above can fail: the same two charts, one with database.auth=iam, do not render alike.
func TestTheLastReleaseComparisonCanFail(t *testing.T) {
	old, err := helmDir(t, lastRelease, "-f", filepath.Join(lastRelease, "ci", "minimal-values.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	iam, err := helm(t, "-f", valuesFile("iam-values.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if iam == old {
		t.Fatal("an iam render equals the last release's: the comparison cannot fail")
	}
}

func TestIAMRendersNoPasswordAndPinsTheCA(t *testing.T) {
	objs := render(t, "-f", valuesFile("iam-values.yaml"))
	assertHardened(t, objs)
	core, api := find(objs, "Deployment", "t-clearance-core"), find(objs, "Deployment", "t-clearance-api")
	for _, c := range []struct {
		d    obj
		name string
		env  string
		user string
	}{{core, "core", "CLEARANCE_DSN", "clearance_app"}, {api, "api", "CLEARANCE_API_DSN", "clearance_reader"}} {
		e := env(container(t, c.d))
		wantDSN := "postgresql://" + c.user + "@db.example.invalid:5432/clearance?sslmode=verify-full"
		if e[c.env] != wantDSN {
			t.Errorf("%s: %s = %q, want %q", c.name, c.env, e[c.env], wantDSN)
		}
		for k, v := range map[string]string{"CLEARANCE_DB_AUTH": "iam", "CLEARANCE_DB_IAM_PROVIDER": "aws-rds",
			"CLEARANCE_DB_IAM_REGION": "region-a", "CLEARANCE_DB_SSL_ROOT_CERT_FILE": "/etc/clearance/db-ca/ca.pem"} {
			if e[k] != v {
				t.Errorf("%s: %s = %q, want %q", c.name, k, e[k], v)
			}
		}
		// no password anywhere in the pod spec: not in the env, not in a Secret reference for the DSN
		for k, v := range e {
			if strings.HasPrefix(v, "secret:") && strings.Contains(k, "DSN") {
				t.Errorf("%s: %s reads a Secret (%s)", c.name, k, v)
			}
		}
		var mounted, vol bool
		for _, m := range get(container(t, c.d), "volumeMounts").([]any) {
			if get(m, "name") == "db-ca" && get(m, "mountPath") == "/etc/clearance/db-ca" && get(m, "readOnly") == true {
				mounted = true
			}
		}
		for _, v := range get(c.d, "spec", "template", "spec", "volumes").([]any) {
			if get(v, "name") == "db-ca" && get(v, "configMap", "name") == "clearance-db-ca" && get(v, "configMap", "items", 0, "key") == "ca.pem" && get(v, "configMap", "items", 0, "path") == "ca.pem" {
				vol = true
			}
		}
		if !mounted || !vol {
			t.Errorf("%s: the CA is not mounted from the ConfigMap (mount %v, volume %v)", c.name, mounted, vol)
		}
	}
	for _, o := range objs {
		if o["kind"] == "Secret" && strings.Contains(get(o, "metadata", "name").(string), "db") {
			t.Errorf("iam renders a database Secret: %v", get(o, "metadata", "name"))
		}
	}
}

func TestIAMWithoutARegionReadsItFromTheHost(t *testing.T) {
	objs := render(t, "-f", valuesFile("iam-values.yaml"), "--set", "database.iam.region=")
	if _, ok := env(container(t, find(objs, "Deployment", "t-clearance-core")))["CLEARANCE_DB_IAM_REGION"]; ok {
		t.Error("an empty region still sets CLEARANCE_DB_IAM_REGION")
	}
}

func TestIAMReachesTheSlackServiceToo(t *testing.T) {
	objs := render(t, "-f", valuesFile("slack-values.yaml"), "-f", valuesFile("iam-values.yaml"), "--set", "database.existingSecret=")
	d := find(objs, "Deployment", "t-clearance-slack")
	e := env(container(t, d))
	if e["CLEARANCE_DB_AUTH"] != "iam" || e["CLEARANCE_DB_SSL_ROOT_CERT_FILE"] != "/etc/clearance/db-ca/ca.pem" {
		t.Errorf("slack env: %v", e)
	}
	var vol bool
	for _, v := range get(d, "spec", "template", "spec", "volumes").([]any) {
		if get(v, "name") == "db-ca" {
			vol = true
		}
	}
	var mounted bool
	for _, m := range get(container(t, d), "volumeMounts").([]any) {
		if get(m, "name") == "db-ca" && get(m, "mountPath") == "/etc/clearance/db-ca" && get(m, "readOnly") == true {
			mounted = true
		}
	}
	if !vol || !mounted {
		t.Errorf("slack does not mount the CA (volume %v, container mount %v)", vol, mounted)
	}
}

func TestIAMRefusals(t *testing.T) {
	base := []string{"-f", valuesFile("iam-values.yaml")}
	for name, c := range map[string]struct {
		args []string
		want string
	}{
		"existingSecret":  {[]string{"--set", "database.existingSecret=clearance-db"}, "database.existingSecret"},
		"cnpg":            {[]string{"--set", "cnpg.enabled=true"}, "cnpg.enabled"},
		"externalSecrets": {[]string{"--set", "externalSecrets.enabled=true", "--set", "externalSecrets.secretStoreRef.name=s", "--set", "externalSecrets.database.dsn.key=k"}, "externalSecrets.database.dsn"},
		"reader secret":   {[]string{"--set", "database.reader.existingSecret=r"}, "database.reader.existingSecret"},
		"no host":         {[]string{"--set", "database.connection.host="}, "database.connection.host"},
		"no name":         {[]string{"--set", "database.connection.name="}, "database.connection.name"},
		"no user":         {[]string{"--set", "database.connection.user="}, "database.connection.user"},
		"no reader user":  {[]string{"--set", "database.connection.readerUser="}, "database.connection.readerUser"},
		"no CA":           {[]string{"--set", "database.tls.caConfigMap="}, "database.tls.caConfigMap"},
		"bad mode":        {[]string{"--set", "database.auth=token"}, "database.auth is password or iam"},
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
	// With the api off, no reader role is needed.
	if _, err := helm(t, append(append([]string{}, base...), "--set", "api.enabled=false", "--set", "database.connection.readerUser=")...); err != nil {
		t.Errorf("api.enabled=false still needs a reader role: %v", err)
	}
}

func TestIAMEncodesSpacesAndPlusesInTheDSN(t *testing.T) {
	objs := render(t, "-f", valuesFile("iam-values.yaml"), "--set", "database.connection.name=clearance prod+x", "--set", "database.connection.user=app user")
	got := env(container(t, find(objs, "Deployment", "t-clearance-core")))["CLEARANCE_DSN"]
	if want := "postgresql://app%20user@db.example.invalid:5432/clearance%20prod%2Bx?sslmode=verify-full"; got != want {
		t.Fatalf("CLEARANCE_DSN = %q, want %q", got, want)
	}
}
