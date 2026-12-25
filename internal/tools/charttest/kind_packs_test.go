package charttest

import (
	"strings"
	"testing"
)

// SDK-2: gate.kindPacks, gate.kindSigners and gate.kindTrustedRoot are CLEARANCE_KIND_PACKS, CLEARANCE_KIND_SIGNERS (JSON) and
// CLEARANCE_KIND_TRUSTED_ROOT on the core alone; the default render sets none of them.
var kindPackEnvNames = []string{"CLEARANCE_KIND_PACKS", "CLEARANCE_KIND_SIGNERS", "CLEARANCE_KIND_TRUSTED_ROOT"}

var kindPackArgs = []string{"--set", "database.existingSecret=x",
	"--set-json", `gate.kindPacks=["/etc/clearance/kinds/db.json","source:kinds"]`,
	"--set-json", `gate.kindSigners=[{"publicKeyFile":"/etc/clearance/kinds/signer.pem"},{"identity":"https://github.com/example/kinds/.github/workflows/release.yml@refs/heads/main","issuer":"https://token.actions.githubusercontent.com"}]`,
	"--set", "gate.kindTrustedRoot=/etc/clearance/kinds/trusted-root.json"}

func TestKindPacksUnsetByDefault(t *testing.T) {
	for _, args := range [][]string{{"--set", "database.existingSecret=x"}, {"-f", valuesFile("minimal-values.yaml")}} {
		objs := render(t, args...)
		for _, d := range []string{"t-clearance-core", "t-clearance-api"} {
			e := env(container(t, find(objs, "Deployment", d)))
			for _, n := range kindPackEnvNames {
				if _, ok := e[n]; ok {
					t.Errorf("%s: %s is set by default", d, n)
				}
			}
		}
	}
}

func TestKindPacksRenderOnTheCoreAlone(t *testing.T) {
	objs := render(t, kindPackArgs...)
	e := env(container(t, find(objs, "Deployment", "t-clearance-core")))
	want := map[string]string{
		"CLEARANCE_KIND_PACKS": "/etc/clearance/kinds/db.json,source:kinds",
		"CLEARANCE_KIND_SIGNERS": `[{"publicKeyFile":"/etc/clearance/kinds/signer.pem"},` +
			`{"identity":"https://github.com/example/kinds/.github/workflows/release.yml@refs/heads/main","issuer":"https://token.actions.githubusercontent.com"}]`,
		"CLEARANCE_KIND_TRUSTED_ROOT": "/etc/clearance/kinds/trusted-root.json",
	}
	for k, v := range want {
		if e[k] != v {
			t.Errorf("core: %s = %q, want %q", k, e[k], v)
		}
	}
	api := env(container(t, find(objs, "Deployment", "t-clearance-api")))
	for _, n := range kindPackEnvNames {
		if _, ok := api[n]; ok {
			t.Errorf("api: %s is set; kind packs are the core's alone", n)
		}
	}
	// Signers alone, without packs, set only the signers; the packs and root stay unset.
	only := env(container(t, find(render(t, "--set", "database.existingSecret=x", "--set-json", `gate.kindSigners=[{"publicKeyFile":"/k.pem"}]`), "Deployment", "t-clearance-core")))
	if only["CLEARANCE_KIND_SIGNERS"] != `[{"publicKeyFile":"/k.pem"}]` {
		t.Errorf("signers only: %q", only["CLEARANCE_KIND_SIGNERS"])
	}
	for _, n := range []string{"CLEARANCE_KIND_PACKS", "CLEARANCE_KIND_TRUSTED_ROOT"} {
		if _, ok := only[n]; ok {
			t.Errorf("signers only: %s is set", n)
		}
	}
}

func TestKindPacksRefused(t *testing.T) {
	for name, tc := range map[string]struct {
		args []string
		want string
	}{
		"packs without signers": {[]string{"--set", "database.existingSecret=x", "--set", "gate.kindPacks[0]=/etc/clearance/kinds/db.json"},
			"gate.kindPacks needs gate.kindSigners: an unsigned or unlisted pack never loads"},
		"signer with no field":    {[]string{"--set", "database.existingSecret=x", "--set-json", `gate.kindSigners=[{}]`}, "gate.kindSigners[0]"},
		"identity without issuer": {[]string{"--set", "database.existingSecret=x", "--set-json", `gate.kindSigners=[{"identity":"https://example.com/w"}]`}, "gate.kindSigners[0]"},
		"key and identity":        {[]string{"--set", "database.existingSecret=x", "--set-json", `gate.kindSigners=[{"publicKeyFile":"/k.pem","identity":"i","issuer":"https://example.com"}]`}, "gate.kindSigners[0]"},
		"unknown field":           {[]string{"--set", "database.existingSecret=x", "--set-json", `gate.kindSigners=[{"publicKeyFile":"/k.pem","extra":"x"}]`}, "at '/gate/kindSigners/0': additional properties 'extra' not allowed"},
	} {
		t.Run(name, func(t *testing.T) {
			out, err := helm(t, tc.args...)
			if err == nil {
				t.Fatalf("rendered; want a refusal mentioning %q", tc.want)
			}
			if !strings.Contains(out, tc.want) {
				t.Errorf("refusal %q does not mention %q", out, tc.want)
			}
		})
	}
}

// kindPacksEnv is the core's env with the kind-pack values set, for TestFullCoversEveryCoreVariable.
func kindPacksEnv(t *testing.T) map[string]bool {
	t.Helper()
	on := render(t, append([]string{"-f", valuesFile("full-values.yaml")}, kindPackArgs[2:]...)...)
	out := map[string]bool{}
	for k := range env(container(t, find(on, "Deployment", "t-clearance-core"))) {
		out[k] = true
	}
	return out
}
