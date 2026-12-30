package main

import (
	"strings"
	"testing"

	"github.com/jfillman/clearance/client"
)

// adoptEnv is the environment of an Application in the adoption form: adopt and sources, and none of the agent's values.
func adoptEnv(extra map[string]string) map[string]string {
	m := baseEnv()
	for _, k := range []string{"PARAM_APP", "PARAM_ENV", "PARAM_CLUSTER", "PARAM_CHARTREPO", "PARAM_CHARTREVISION"} {
		delete(m, k)
	}
	m["PARAM_ADOPT"] = "true"
	m["PARAM_SOURCES"] = `[{"repoURL":"https://github.com/jfillman/gitops-gate-api.git","targetRevision":"main","path":"."}]`
	for k, v := range extra {
		m[k] = v
	}
	return m
}

// An Application in the adoption form says what it waits for, with a code of its own that never falls back, whatever state
// the sidecar's settings are in.
func TestTheAdoptionFormSaysWhatItWaitsFor(t *testing.T) {
	for name, extra := range map[string]map[string]string{
		"enforce":                   nil,
		"record-only":               {ModeEnv: ModeRecordOnly},
		"last-known-good on":        {LKGEnv: "true"},
		"spaces around the value":   {"PARAM_ADOPT": " true "},
		"a sidecar setting missing": {"CLEARANCE_URL": ""},
		"a sidecar setting broken":  {ModeEnv: "nonsense", "CLEARANCE_CMP_CACHE_TTL": "x"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := ParseConfig(getter(adoptEnv(extra)))
			if err == nil {
				t.Fatal("the adoption form was taken")
			}
			ce := classifyConfig(err)
			if ce.Code != CodeRefusedNotAdopted || ce.Class != ClassRefusal || ce.FallsBack() {
				t.Fatalf("code %s, class %s", ce.Code, ce.Class)
			}
			if want := "CMP-REFUSED-NOT-ADOPTED: waiting for the Clearance agent to adopt this Application"; ce.FirstLine() != want {
				t.Fatalf("first line %q", ce.FirstLine())
			}
			if strings.Contains(ce.Error(), "is required") {
				t.Fatalf("the old message is still there: %s", ce.Error())
			}
		})
	}
}

// adopt beside a value that only the agent writes is refused: with the three values there, the plugin would register the
// render before the core holds the pair.
func TestAdoptBesideTheAgentsValuesIsRefused(t *testing.T) {
	all := map[string]string{"PARAM_APP": "gate-api", "PARAM_ENV": "prod", "PARAM_CLUSTER": "hangar-prod"}
	cases := map[string]map[string]string{"all three": all}
	for k, v := range map[string]string{"PARAM_APP": "gate-api", "PARAM_ENV": "prod", "PARAM_CLUSTER": "hangar-prod", "PARAM_SWITCHED": "source"} {
		cases[k] = map[string]string{k: v}
	}
	for name, extra := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := ParseConfig(getter(adoptEnv(extra)))
			if err == nil {
				t.Fatal("taken")
			}
			ce := classifyConfig(err)
			if ce.Code != CodeRenderParams || ce.FallsBack() || !strings.Contains(ce.Error(), "PARAM_ADOPT") {
				t.Fatalf("%v", ce)
			}
			for k := range extra {
				if !strings.Contains(ce.Error(), k) {
					t.Errorf("%s is not named: %v", k, ce)
				}
			}
		})
	}
	// Any other value is refused too: it is neither the form nor an ordinary plugin Application.
	for _, v := range []string{"false", "yes", "True"} {
		_, err := ParseConfig(getter(adoptEnv(map[string]string{"PARAM_ADOPT": v})))
		if err == nil || classifyConfig(err).Code != CodeRenderParams {
			t.Errorf("adopt %q: %v", v, err)
		}
	}
	// Without the parameter nothing changes, the agent's own mark included.
	m := baseEnv()
	m["PARAM_SWITCHED"] = "source"
	if _, err := ParseConfig(getter(m)); err != nil {
		t.Errorf("a switched Application is refused: %v", err)
	}
}

// While an Application waits, nothing is rendered or registered, and no earlier render is served: not from the pre-render
// cache, not as last-known-good, and not in record-only mode.
func TestTheAdoptionFormRendersRegistersAndServesNothing(t *testing.T) {
	for name, set := range map[string]func(*Config){
		"pre-render cache": func(*Config) {},
		"last-known-good":  func(c *Config) { c.LKG, c.RenderCacheTTL = true, 0 },
		"record-only":      func(c *Config) { c.Mode = ModeRecordOnly },
	} {
		for _, form := range []struct {
			name string
			edit func(*Config)
			code string
		}{
			{"the form", func(c *Config) { c.Adopt, c.App, c.Env, c.Cluster = "true", "", "", "" }, CodeRefusedNotAdopted},
			{"adopt beside the values", func(c *Config) { c.Adopt = "true" }, CodeRenderParams},
		} {
			t.Run(name+", "+form.name, func(t *testing.T) {
				e := cachedEnv(t)
				set(&e.cfg)
				if e.cfg.Mode == ModeRecordOnly {
					e.core.answer = &client.Change{ID: "ch-rec", State: "holding", Tier: 2, Enforcement: "record-only"}
				}
				if out, err := e.run(t); err != nil || out == "" { // an earlier render of the same inputs, kept where the mode keeps one
					t.Fatalf("setup: %v", err)
				}
				reqs, calls := len(e.core.reqs), len(e.exec.calls)
				form.edit(&e.cfg)
				e.exec.fail = map[string]error{"helm": toolMissing} // a fault, had anything been rendered
				_, err := e.run(t)                                  // run fails the test on an error with output
				if ce := wantCode(t, err, form.code); ce.FallsBack() {
					t.Fatalf("class %s may serve an earlier render", ce.Class)
				}
				if len(e.core.reqs) != reqs || len(e.exec.calls) != calls {
					t.Fatalf("%d registrations and %d commands while it waits", len(e.core.reqs)-reqs, len(e.exec.calls)-calls)
				}
			})
		}
	}
}
