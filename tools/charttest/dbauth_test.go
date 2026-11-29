package charttest

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The default render is byte-identical to the previous release's: testdata/dbauth-default holds `helm template` of every
// ci values file as rendered by the chart before database.auth existed (v0.59.0). A chart that adds a setting must not
// change what an install that does not set it renders.
func TestDefaultRenderIsByteIdenticalToTheLastRelease(t *testing.T) {
	goldens, err := filepath.Glob("testdata/dbauth-default/*.golden.yaml")
	if err != nil || len(goldens) < 8 {
		t.Fatalf("goldens: %v (%d): the check is vacuous", err, len(goldens))
	}
	for _, g := range goldens {
		name := strings.TrimSuffix(filepath.Base(g), ".golden.yaml")
		t.Run(name, func(t *testing.T) {
			want, err := os.ReadFile(g)
			if err != nil {
				t.Fatal(err)
			}
			if len(want) < 1000 {
				t.Fatalf("golden is %d bytes", len(want))
			}
			got, err := helm(t, "-f", valuesFile(name+"-values.yaml"))
			if err != nil {
				t.Fatalf("%v\n%s", err, got)
			}
			if got != string(want) {
				t.Fatalf("the default render of %s-values.yaml changed (%d bytes, was %d); diff it against %s", name, len(got), len(want), g)
			}
		})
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
			if get(v, "name") == "db-ca" && get(v, "configMap", "name") == "clearance-db-ca" && get(v, "configMap", "items", 0, "key") == "ca.pem" {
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
	if !vol {
		t.Error("slack does not mount the CA")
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
