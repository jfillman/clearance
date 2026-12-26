package charttest

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"reflect"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/jfillman/clearance/internal/observe/pipeline"
)

// charts/clearance-observe-aws (O-4): the collector's chart renders a read-only, no-stored-credential Deployment.
func observeHelm(t *testing.T, args ...string) (string, error) {
	t.Helper()
	bin, err := exec.LookPath("helm")
	if err != nil {
		t.Skip("helm is not on PATH")
	}
	var out, errb bytes.Buffer
	cmd := exec.Command(bin, append([]string{"template", "t", "../../../charts/clearance-observe-aws", "--namespace", "clearance"}, args...)...)
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return errb.String(), err
	}
	return out.String(), nil
}

func TestObserveAWSChartRendersWithNoStoredCredential(t *testing.T) {
	text, err := observeHelm(t, "-f", "../../../charts/clearance-observe-aws/ci/minimal-values.yaml")
	if err != nil {
		t.Fatal(text)
	}
	dec := yaml.NewDecoder(strings.NewReader(text))
	var dep obj
	kinds := map[string]bool{}
	for {
		var o obj
		if err := dec.Decode(&o); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			t.Fatal(err)
		}
		kinds[o["kind"].(string)] = true
		if o["kind"] == "Deployment" {
			dep = o
		}
	}
	for _, k := range []string{"Deployment", "ServiceAccount", "ConfigMap", "NetworkPolicy"} {
		if !kinds[k] {
			t.Errorf("no %s rendered", k)
		}
	}
	for _, k := range []string{"Role", "ClusterRole", "Secret"} {
		if kinds[k] {
			t.Errorf("the collector needs no %s", k)
		}
	}
	if get(dep, "spec", "replicas") != 1 || get(dep, "spec", "template", "spec", "automountServiceAccountToken") != false {
		t.Errorf("one replica, no Kubernetes API token")
	}
	vols := get(dep, "spec", "template", "spec", "volumes").([]any)
	var aud []string
	for _, v := range vols {
		for _, s := range asSlice(get(v.(obj), "projected", "sources")) {
			aud = append(aud, get(s.(obj), "serviceAccountToken", "audience").(string))
		}
	}
	if strings.Join(aud, ",") != "clearance,sts.amazonaws.com" {
		t.Errorf("projected token audiences %v", aud)
	}
	env := get(dep, "spec", "template", "spec", "containers", 0, "env").([]any)
	for _, e := range env {
		if n := e.(obj)["name"].(string); strings.Contains(n, "SECRET") || strings.Contains(n, "ACCESS_KEY") {
			t.Errorf("a credential in the environment: %s", n)
		}
	}
}

func asSlice(v any) []any { s, _ := v.([]any); return s }

func TestObserveAWSChartRefusesWhatItCannotRun(t *testing.T) {
	base := []string{"--set", "account=1", "--set", "apiURL=a", "--set", "coreURL=c", "--set", "queueURL=q", "--set", "aws.roleARN=r", "--set", "ruleset.applyRoles={a}"}
	for name, tc := range map[string]struct {
		args []string
		want string
	}{
		"no account":      {[]string{"--set", "apiURL=a"}, "account is required"},
		"trail no role":   {append(append([]string{}, base...), "--set", "trail.bucket=b", "--set", "trail.prefix=p/"), "aws.trailRoleARN is required"},
		"trail no prefix": {append(append([]string{}, base...), "--set", "trail.bucket=b", "--set", "aws.trailRoleARN=x"), "trail.prefix is required"},
	} {
		t.Run(name, func(t *testing.T) {
			out, err := observeHelm(t, tc.args...)
			if err == nil || !strings.Contains(out, tc.want) {
				t.Fatalf("want a refusal mentioning %q, got %v %s", tc.want, err, out)
			}
		})
	}
	if out, err := observeHelm(t, base...); err != nil {
		t.Fatalf("the minimal chart without a trail renders: %s", out)
	}
}

// The rule set the AWS chart renders loads in the pipeline, names the values' apply roles, SSO admin roles and accounts,
// and is the pipeline's default everywhere else: its attribute, classify, correlate and monitoring sections cannot drift.
func TestObserveAWSChartRulesAreTheDefaultsPlusTheValues(t *testing.T) {
	const chart = "../../../charts/clearance-observe-aws/ci/minimal-values.yaml"
	rulesOfRender := func(args ...string) map[string]any {
		t.Helper()
		text, err := observeHelm(t, append([]string{"-f", chart}, args...)...)
		if err != nil {
			t.Fatal(text)
		}
		dec := yaml.NewDecoder(strings.NewReader(text))
		for {
			var o obj
			if err := dec.Decode(&o); errors.Is(err, io.EOF) {
				t.Fatal("no clearance-observe-aws-rules ConfigMap rendered")
			} else if err != nil {
				t.Fatal(err)
			}
			if o["kind"] == "ConfigMap" && get(o, "metadata", "name") == "clearance-observe-aws-rules" {
				doc, _ := get(o, "data", "rules.yaml").(string)
				if _, err := pipeline.Load([]byte(doc)); err != nil {
					t.Fatalf("the rendered rule set does not load: %v\n%s", err, doc)
				}
				var m map[string]any
				if err := yaml.Unmarshal([]byte(doc), &m); err != nil {
					t.Fatal(err)
				}
				return m
			}
		}
	}
	var def map[string]any
	if err := yaml.Unmarshal(pipeline.DefaultRules(), &def); err != nil {
		t.Fatal(err)
	}
	got := rulesOfRender()
	for _, k := range []string{"attribute", "classify", "correlate", "monitoring", "cost_limit", "schema", "annotations"} {
		if !reflect.DeepEqual(got[k], def[k]) || got[k] == nil {
			t.Errorf("%s has drifted from internal/observe/pipeline/default.yaml:\n got %v\nwant %v", k, got[k], def[k])
		}
	}
	ids, _ := got["identities"].(map[string]any)
	defIDs, _ := def["identities"].(map[string]any)
	for k, v := range defIDs {
		if k == "apply_roles" || k == "sso_admin_roles" {
			continue
		}
		if !reflect.DeepEqual(ids[k], v) {
			t.Errorf("identities.%s = %v, want the default %v", k, ids[k], v)
		}
	}
	if !reflect.DeepEqual(ids["apply_roles"], []any{"arn:aws:iam::111122223333:role/hangar-lab-apply"}) ||
		!reflect.DeepEqual(ids["sso_admin_roles"], []any{"arn:aws:iam::111122223333:role/aws-reserved/sso.amazonaws.com/*AWSReservedSSO_Admin_*"}) {
		t.Errorf("identities: %v", ids)
	}
	if got["name"] != "observe-aws" || got["version"] != "2026.11.6" {
		t.Errorf("name/version %v %v", got["name"], got["version"])
	}
	if n, _ := got["noise"].([]any); len(n) != 0 {
		t.Errorf("noise: %v, want none for AWS yet", n)
	}
	want := map[string]any{"governed": []any{map[string]any{"provider": "aws", "scopes": []any{"111122223333"}}}}
	if !reflect.DeepEqual(got["scope"], want) {
		t.Errorf("scope %v, want the observed account only", got["scope"])
	}
	// governedAccounts overrides the observed account
	got = rulesOfRender("--set", "ruleset.governedAccounts={111122223333,444455556666}")
	want = map[string]any{"governed": []any{map[string]any{"provider": "aws", "scopes": []any{"111122223333", "444455556666"}}}}
	if !reflect.DeepEqual(got["scope"], want) {
		t.Errorf("scope %v", got["scope"])
	}
	// ruleset.override replaces the rendered set whole
	got = rulesOfRender("--set-file", "ruleset.override=../../../internal/observe/pipeline/default.yaml")
	if got["name"] != "observe-default" {
		t.Errorf("ruleset.override did not replace the rendered set: %v", got["name"])
	}
}

func TestObserveAWSChartRequiresApplyRoles(t *testing.T) {
	out, err := observeHelm(t, "-f", "../../../charts/clearance-observe-aws/ci/minimal-values.yaml", "--set", "ruleset.applyRoles=null")
	if err == nil || !strings.Contains(out, "ruleset.applyRoles is required") {
		t.Fatalf("got %v %q, want a refusal naming ruleset.applyRoles", err, out)
	}
	if out, err := observeHelm(t, "-f", "../../../charts/clearance-observe-aws/ci/minimal-values.yaml", "--set", "ruleset.applyRoles=null",
		"--set", "ruleset.override=x"); err != nil {
		t.Errorf("a ruleset.override needs no applyRoles: %v %s", err, out)
	}
}

const observeAWSMinimal = "../../../charts/clearance-observe-aws/ci/minimal-values.yaml"

// withoutBlankLines drops the lines of a render that hold nothing but spaces: Helm 3 and Helm 4 write different ones.
func withoutBlankLines(s string) string {
	return strings.Join(slices.DeleteFunc(strings.Split(s, "\n"), func(l string) bool { return strings.TrimSpace(l) == "" }), "\n")
}

// With no reader the render is main's, every line but the blank ones (the golden file is the render of main's chart before
// aws.reader, aws.trailReader and ruleRegions existed), and naming the empty values changes nothing.
func TestObserveAWSReaderDefaultsRenderAsBefore(t *testing.T) {
	golden, err := os.ReadFile("testdata/observe-aws-no-reader.golden.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for name, args := range map[string][]string{
		"default": nil,
		"empty": {"--set", "aws.reader.roleARN=", "--set", "aws.reader.externalId=", "--set", "aws.trailReader.roleARN=",
			"--set", "aws.trailReader.externalId=", "--set", "eventRuleRegions=null"},
	} {
		got, err := observeHelm(t, append([]string{"-f", observeAWSMinimal}, args...)...)
		if err != nil {
			t.Fatal(got)
		}
		if len(golden) < 4000 || withoutBlankLines(got) != withoutBlankLines(string(golden)) {
			t.Errorf("%s: the render (%d bytes) differs from main's (%d bytes)", name, len(got), len(golden))
		}
	}
}

func TestObserveAWSReaderRendersInTheConfigMapAndNoSecret(t *testing.T) {
	text, err := observeHelm(t, "-f", observeAWSMinimal, "--set", "aws.trailRoleARN=",
		"--set", "aws.reader.roleARN=arn:aws:iam::111122223333:role/observe-reader", "--set", "aws.reader.externalId=reader-ext-id",
		"--set", "aws.trailReader.roleARN=arn:aws:iam::444455556666:role/observe-trail", "--set", "aws.trailReader.externalId=trail-ext-id",
		"--set", "eventRuleRegions={us-east-1,eu-west-1}")
	if err != nil {
		t.Fatal(text)
	}
	var cfg map[string]any
	dec := yaml.NewDecoder(strings.NewReader(text))
	for {
		var o obj
		if err := dec.Decode(&o); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			t.Fatal(err)
		}
		if o["kind"] == "Secret" {
			t.Error("a Secret is rendered")
		}
		if o["kind"] == "ConfigMap" && get(o, "metadata", "name") == "clearance-observe-aws" {
			if err := json.Unmarshal([]byte(get(o, "data", "config.json").(string)), &cfg); err != nil {
				t.Fatal(err)
			}
		}
	}
	for k, want := range map[string]any{
		"reader":      map[string]any{"roleARN": "arn:aws:iam::111122223333:role/observe-reader", "externalId": "reader-ext-id"},
		"trailReader": map[string]any{"roleARN": "arn:aws:iam::444455556666:role/observe-trail", "externalId": "trail-ext-id"},
		"ruleRegions": []any{"us-east-1", "eu-west-1"},
	} {
		if !reflect.DeepEqual(cfg[k], want) {
			t.Errorf("config.json %s = %v, want %v", k, cfg[k], want)
		}
	}
	if strings.Count(text, "reader-ext-id") != 1 || strings.Count(text, "trail-ext-id") != 1 || strings.Contains(text, "OBSERVE_TRAIL_ROLE_ARN") {
		t.Error("the external ids belong in the ConfigMap only, and trailReader replaces OBSERVE_TRAIL_ROLE_ARN")
	}
}

func TestObserveAWSReaderRefusals(t *testing.T) {
	const reader, trail = "aws.reader.roleARN=arn:aws:iam::111122223333:role/r", "aws.trailReader.roleARN=arn:aws:iam::444455556666:role/t"
	for name, tc := range map[string]struct {
		set  []string
		want string
	}{
		"role without external id":  {[]string{reader}, "aws.reader.externalId is required"},
		"external id without role":  {[]string{"aws.reader.externalId=ext-id-value"}, "aws.reader.externalId is set without aws.reader.roleARN"},
		"external id too short":     {[]string{reader, "aws.reader.externalId=x"}, "aws.reader.externalId must be"},
		"external id too long":      {[]string{reader, "aws.reader.externalId=" + strings.Repeat("x", 1225)}, "aws.reader.externalId must be"},
		"external id bad character": {[]string{reader, "aws.reader.externalId=ext-id-value!"}, "aws.reader.externalId must be"},
		"not a role":                {[]string{"aws.reader.roleARN=arn:aws:iam::111122223333:user/r", "aws.reader.externalId=ext-id-value"}, "aws.reader.roleARN is not an IAM role ARN"},
		"another account": {[]string{"aws.reader.roleARN=arn:aws:iam::444455556666:role/r", "aws.reader.externalId=ext-id-value"},
			"aws.reader.roleARN is in account 444455556666, not in account 111122223333"},
		"trail: no external id": {[]string{trail, "aws.trailRoleARN="}, "aws.trailReader.externalId is required"},
		"trail: no role":        {[]string{"aws.trailReader.externalId=ext-id-value", "aws.trailRoleARN="}, "aws.trailReader.externalId is set without"},
		"trail: not a role":     {[]string{"aws.trailReader.roleARN=t", "aws.trailReader.externalId=ext-id-value", "aws.trailRoleARN="}, "aws.trailReader.roleARN is not an IAM role ARN"},
		"both trail roles":      {[]string{trail, "aws.trailReader.externalId=ext-id-value"}, "aws.trailReader and aws.trailRoleARN are both set"},
		"China": {[]string{"aws.reader.roleARN=arn:aws-cn:iam::111122223333:role/r", "aws.reader.externalId=ext-id-value"},
			"aws.reader.roleARN is in the AWS partition aws-cn, which the collector does not support"},
		"GovCloud": {[]string{"aws.reader.roleARN=arn:aws-us-gov:iam::111122223333:role/r", "aws.reader.externalId=ext-id-value"},
			"aws.reader.roleARN is in the AWS partition aws-us-gov, which the collector does not support"},
		"trail: China": {[]string{"aws.trailReader.roleARN=arn:aws-cn:iam::444455556666:role/t", "aws.trailReader.externalId=ext-id-value", "aws.trailRoleARN="},
			"aws.trailReader.roleARN is in the AWS partition aws-cn"},
		"external id is the account":        {[]string{reader, "aws.reader.externalId=111122223333"}, "aws.reader.externalId is the account's own id"},
		"trail: external id is the account": {[]string{trail, "aws.trailReader.externalId=444455556666", "aws.trailRoleARN="}, "aws.trailReader.externalId is the account's own id"},
		"trail: no bucket": {[]string{trail, "aws.trailReader.externalId=ext-id-value", "aws.trailRoleARN=", "trail.bucket="},
			"aws.trailReader is set without trail.bucket"},
		"misspelt reader":         {[]string{"aws.readers.roleARN=x"}, "additional properties 'readers' not allowed"},
		"misspelt reader case":    {[]string{"aws.Reader.roleARN=x"}, "additional properties 'Reader' not allowed"},
		"misspelt trail reader":   {[]string{"aws.trailReaders.roleARN=x"}, "additional properties 'trailReaders' not allowed"},
		"misspelt trail role ARN": {[]string{"aws.trailReaderRoleARN=x"}, "additional properties 'trailReaderRoleARN' not allowed"},
	} {
		t.Run(name, func(t *testing.T) {
			args := []string{"-f", observeAWSMinimal}
			for _, s := range tc.set {
				args = append(args, "--set-string", s)
			}
			out, err := observeHelm(t, args...)
			if err == nil || !strings.Contains(out, tc.want) || strings.Contains(out, "ext-id-value") {
				t.Fatalf("want a refusal mentioning %q and not the external id, got %v %s", tc.want, err, out)
			}
		})
	}
	longest := strings.Repeat("x", 1224)
	if out, err := observeHelm(t, "-f", observeAWSMinimal, "--set-string", reader, "--set-string", "aws.reader.externalId="+longest); err != nil {
		t.Errorf("the longest external id is refused: %s", out)
	}
	// The template's own guard for a misspelt reader still holds with the values schema skipped.
	for _, key := range []string{"readers", "Reader", "trailReaders", "trailReaderRoleARN"} {
		out, err := observeHelm(t, "-f", observeAWSMinimal, "--skip-schema-validation", "--set-string", "aws."+key+".roleARN=x")
		if err == nil || !strings.Contains(out, "aws."+key+" is not a value of this chart") {
			t.Errorf("aws.%s without the schema: want the template's refusal, got %v %s", key, err, out)
		}
	}
}
