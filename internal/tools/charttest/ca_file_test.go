package charttest

import (
	"os"
	"reflect"
	"strings"
	"testing"
)

// The optional CA file (tls.caConfigMap, slack.tls.caConfigMap) for the three charts that had none: with it empty
// (the default) nothing renders, and the render is the one main's chart made (the golden files were rendered by main's
// charts before the values existed). The comparison is of decoded documents; both sides are non-empty.
type caChart struct {
	name, golden, prefix string // the golden file, and the value prefix of the CA settings
	helm                 func(t *testing.T, args ...string) (string, error)
	deployment           string
}

func caCharts() []caChart {
	return []caChart{
		{"observe-k8s", "testdata/observe-k8s-main.golden.yaml", "tls", helmObserve, "Deployment/<nil>/clearance-observe-k8s"},
		{"observe-aws", "testdata/observe-aws-main.golden.yaml", "tls", func(t *testing.T, a ...string) (string, error) {
			return observeHelm(t, append([]string{"-f", "../../../charts/clearance-observe-aws/ci/minimal-values.yaml"}, a...)...)
		}, "Deployment/<nil>/clearance-observe-aws"},
		{"slack", "testdata/slack-main.golden.yaml", "slack.tls", func(t *testing.T, a ...string) (string, error) {
			return helm(t, append([]string{"-f", valuesFile("slack-values.yaml")}, a...)...)
		}, "Deployment/<nil>/t-clearance-slack"},
	}
}

func TestDefaultRendersAreUnchangedByTheCAFileValues(t *testing.T) {
	for _, c := range caCharts() {
		t.Run(c.name, func(t *testing.T) {
			golden, err := os.ReadFile(c.golden)
			if err != nil {
				t.Fatal(err)
			}
			got, err := c.helm(t)
			if err != nil {
				t.Fatalf("%v\n%s", err, got)
			}
			want, have := decodeDocs(t, string(golden)), decodeDocs(t, got)
			if len(want) < 4 || len(have) < 4 || want[c.deployment] == nil || have[c.deployment] == nil {
				t.Fatalf("a render is empty or not the chart's: golden %d documents, got %d (%s)", len(want), len(have), c.deployment)
			}
			for k, w := range want {
				if h, ok := have[k]; !ok {
					t.Errorf("%s is in main's render and not in the default one", k)
				} else if !reflect.DeepEqual(w, h) {
					t.Errorf("%s differs from main's", k)
				}
			}
			for k := range have {
				if _, ok := want[k]; !ok {
					t.Errorf("%s is in the default render and not in main's", k)
				}
			}
			// An empty value is the same as unset.
			off, err := c.helm(t, "--set", c.prefix+".caConfigMap=")
			if err != nil || !reflect.DeepEqual(decodeDocs(t, off), have) {
				t.Fatalf("an empty caConfigMap renders differently from the default: %v", err)
			}
		})
	}
}

func TestTheCAFileRendersAsEnvMountAndVolume(t *testing.T) {
	for _, c := range caCharts() {
		for _, key := range []string{"", "root.pem", "1234"} {
			t.Run(c.name+"/"+key, func(t *testing.T) {
				args := []string{"--set", c.prefix + ".caConfigMap=private-ca"}
				file := "ca.crt"
				if key != "" {
					args, file = append(args, "--set-string", c.prefix+".caKey="+key), key
				}
				text, err := c.helm(t, args...)
				if err != nil {
					t.Fatalf("%v\n%s", err, text)
				}
				d := decodeDocs(t, text)[c.deployment]
				if d == nil {
					t.Fatalf("no %s", c.deployment)
				}
				ctr, _ := get(d, "spec", "template", "spec", "containers", 0).(obj)
				if env(ctr)["CLEARANCE_CA_FILE"] != "/etc/clearance-ca/"+file {
					t.Errorf("CLEARANCE_CA_FILE = %q", env(ctr)["CLEARANCE_CA_FILE"])
				}
				var mounted bool
				for _, m := range ctr["volumeMounts"].([]any) {
					if mm := m.(obj); mm["name"] == "clearance-ca" {
						mounted = mm["mountPath"] == "/etc/clearance-ca" && mm["readOnly"] == true
					}
				}
				if !mounted {
					t.Error("no read-only mount of clearance-ca at /etc/clearance-ca")
				}
				var vol obj
				for _, v := range get(d, "spec", "template", "spec", "volumes").([]any) {
					if vv := v.(obj); vv["name"] == "clearance-ca" {
						vol = vv
					}
				}
				if vol == nil || get(vol, "configMap", "name") != "private-ca" || get(vol, "configMap", "items", 0, "key") != file || get(vol, "configMap", "items", 0, "path") != file {
					t.Errorf("volume = %v", vol)
				}
			})
		}
	}
}

// helm upgrade --reuse-values from a release made before these values existed leaves the map out altogether (a null value
// deletes the chart's default), and an empty key with a ConfigMap set is the default key. Neither may fail the render.
func TestAMissingOrEmptyCAMapStillRenders(t *testing.T) {
	for _, c := range caCharts() {
		t.Run(c.name, func(t *testing.T) {
			golden, err := os.ReadFile(c.golden)
			if err != nil {
				t.Fatal(err)
			}
			text, err := c.helm(t, "--set", c.prefix+"=null")
			if err != nil {
				t.Fatalf("the map missing: %v\n%s", err, text)
			}
			want, have := decodeDocs(t, string(golden)), decodeDocs(t, text)
			if want[c.deployment] == nil || !reflect.DeepEqual(want[c.deployment], have[c.deployment]) {
				t.Error("with the map missing the Deployment differs from main's")
			}
			text, err = c.helm(t, "--set", c.prefix+".caConfigMap=private-ca", "--set-string", c.prefix+".caKey=")
			if err != nil {
				// The observe charts' schemas refuse an empty key at install; any other error, and any Slack error, fails.
				if c.name == "slack" || !strings.Contains(text+err.Error(), "/tls/caKey") || !strings.Contains(text+err.Error(), "minLength") {
					t.Fatalf("an empty key: %v\n%s", err, text)
				}
				return
			}
			d := decodeDocs(t, text)[c.deployment]
			ctr, _ := get(d, "spec", "template", "spec", "containers", 0).(obj)
			if env(ctr)["CLEARANCE_CA_FILE"] != "/etc/clearance-ca/ca.crt" {
				t.Errorf("an empty key: CLEARANCE_CA_FILE = %q", env(ctr)["CLEARANCE_CA_FILE"])
			}
			for _, v := range get(d, "spec", "template", "spec", "volumes").([]any) {
				if vv := v.(obj); vv["name"] == "clearance-ca" && (get(vv, "configMap", "items", 0, "key") != "ca.crt" || get(vv, "configMap", "items", 0, "path") != "ca.crt") {
					t.Errorf("an empty key: volume = %v", vv)
				}
			}
		})
	}
}
