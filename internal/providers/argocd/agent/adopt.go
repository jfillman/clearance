package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"sync/atomic"
)

// The adoption form (docs/gate/annotation-opt-in.md, "A new application held from its first version").
//
// An Application may be created on the plugin source, with adopt: "true" and its real sources in the `sources` parameter,
// and without the app, the environment and the cluster. The plugin refuses to render that, so Argo CD has nothing to apply:
// the Application is held from its first version. The agent ends the hold: once the core holds the Application's pair, it
// writes the source that a normal switch writes. The agent is the one that fills the three values in, because a core that
// protects only listed environments clears an unknown one at tier 0: with the values there from the start, the first
// version could be registered before its pair is protected.

// waitingForCore is the status of an Application whose pair the core has not taken yet.
const waitingForCore = "waiting for the core to take its pair"

// adoption is what the Application's spec says about the adoption form.
type adoption struct {
	present bool              // a source is this agent's plugin with the adopt parameter set
	why     string            // why the agent cannot adopt it as it stands ("" when it can)
	sources []json.RawMessage // the real sources, when it can
}

var paramNameRx = regexp.MustCompile(`[^A-Z0-9_]`)

// paramName is a plugin parameter's name as Argo CD hands it to the plugin (after PARAM_): upper case, any other character
// as "_". Two names that are the same here are one parameter to the plugin.
func paramName(name string) string { return paramNameRx.ReplaceAllString(strings.ToUpper(name), "_") }

// adoptionOf reads the adoption form from an Application's sources. It looks at every source, so that a form in a place
// where it cannot be adopted is still seen and gets its reason. It is the one check of the form: classifyAs keeps the
// answer, and switchBlocked reads it.
func (a *Agent) adoptionOf(app Application) adoption {
	var srcs []json.RawMessage
	if len(app.Source) > 0 {
		srcs = append(srcs, app.Source)
	}
	srcs = append(srcs, app.Sources...)
	for _, raw := range srcs {
		var s struct {
			RepoURL        string `json:"repoURL"`
			TargetRevision string `json:"targetRevision"`
			Path           string `json:"path"`
			Plugin         *struct {
				Name       string        `json:"name"`
				Parameters []pluginParam `json:"parameters"`
			} `json:"plugin"`
		}
		if json.Unmarshal(raw, &s) != nil || s.Plugin == nil || s.Plugin.Name != a.cfg.OptIn.PluginName {
			continue
		}
		set := false
		for _, p := range s.Plugin.Parameters {
			set = set || (paramName(p.Name) == "ADOPT" && strings.TrimSpace(p.String) != "")
		}
		if !set {
			continue
		}
		f := adoption{present: true}
		switch {
		case len(app.Source) > 0 && len(app.Sources) > 0:
			f.why = "it has both spec.source and spec.sources: the adoption form must be its only source"
			return f
		case len(srcs) > 1:
			f.why = fmt.Sprintf("the adoption form must be the only item of spec.sources, which has %d: name the real sources in its sources parameter", len(srcs))
			return f
		}
		seen, real := map[string]bool{}, ""
		for _, p := range s.Plugin.Parameters {
			n := paramName(p.Name)
			switch n {
			case "APP", "ENV", "CLUSTER", "SWITCHED":
				f.why = fmt.Sprintf("the adoption form has the parameter %q, which only the agent writes: remove it", p.Name)
			case "ADOPT":
				if strings.TrimSpace(p.String) != "true" {
					f.why = fmt.Sprintf("the adopt parameter is %q: only \"true\" asks for the adoption", p.String)
				}
			case "SOURCES":
				real = p.String
			default:
				f.why = fmt.Sprintf("the adoption form has the parameter %q, which the adoption would drop: it takes adopt and sources only", p.Name)
			}
			if f.why == "" && seen[n] {
				f.why = fmt.Sprintf("the adoption form has the parameter %q more than once", strings.ToLower(n))
			}
			if f.why != "" {
				return f
			}
			seen[n] = true
		}
		originals, err := parseSources(real)
		if err != nil {
			f.why = "the adoption form's sources parameter cannot be used: " + err.Error()
			return f
		}
		if len(app.Source) > 0 && len(originals) != 1 {
			f.why = fmt.Sprintf("the adoption form stands in spec.source and its sources parameter names %d sources: more than one needs spec.sources, with the form as its only item", len(originals))
			return f
		}
		repo, rev, path, err := carrier(originals)
		if err != nil {
			f.why = err.Error()
			return f
		}
		for _, d := range []struct{ field, form, real string }{{"repoURL", s.RepoURL, repo}, {"targetRevision", s.TargetRevision, rev}, {"path", s.Path, path}} {
			if d.form != d.real {
				f.why = fmt.Sprintf("the %s of the adoption form is %q and that of the first git source in its sources parameter is %q: they must be the same", d.field, d.form, d.real)
				return f
			}
		}
		f.sources = originals
		return f
	}
	return adoption{}
}

// notAdopted is why an Application in the adoption form that does not ask for protection, or may not have it, is left as
// it is. It renders nothing, so its status says what to do.
func (c appClass) notAdopted() string {
	var why string
	switch {
	case c.denied:
		why = "the deny list names it: give it its real sources"
	case c.exempted:
		why = "an exemption lifts the gate rule from it: give it its real sources"
	case c.left:
		why = fmt.Sprintf("its project %q is not one of the agent's", c.app.Project)
	default:
		why = "neither the annotation nor the gate rule selects it: add the annotation, or give it its real sources"
	}
	if c.adopt.why != "" {
		why += "; and " + c.adopt.why
	}
	return "not adopted, so it renders nothing: " + why
}

// The reasons an Application in the adoption form is not adopted yet, as the metric names them.
const (
	unadoptedWaiting = iota // the core has not taken its pair
	unadoptedBlocked        // anything else: its status says what
	unadoptedReasons
)

var unadoptedReasonNames = [unadoptedReasons]string{"waiting_for_core", "blocked"}

// unadoptedStats is how many Applications in the adoption form the last pass left as they are, by reason.
type unadoptedStats [unadoptedReasons]atomic.Int64

// countUnadopted sets the metric from the statuses the pass has just given.
func (a *Agent) countUnadopted(classes []appClass) {
	var n [unadoptedReasons]int64
	for _, c := range classes {
		if !c.adopt.present {
			continue
		}
		switch st := a.opt().status[c.key()]; {
		case st == waitingForCore:
			n[unadoptedWaiting]++
		case c.wantsSwitch() && strings.HasPrefix(st, StatusSwitched): // adopted in this pass
		default:
			n[unadoptedBlocked]++
		}
	}
	for i := range n {
		a.unadopted[i].Store(n[i])
	}
}

// unadoptedStopped sets the metric, and writes why to the status, for a pass that cannot adopt anything (an old CRD, no good gate
// rule): every Application in the form is blocked. When the Applications cannot be read, the last count and statuses stay.
func (a *Agent) unadoptedStopped(ctx context.Context, why string) {
	apps, _, err := a.kube.ListApplications(ctx)
	if err != nil {
		return
	}
	var forms []string
	for _, app := range apps {
		if a.adoptionOf(app).present {
			forms = append(forms, appClass{app: app}.key())
		}
	}
	a.unadopted[unadoptedWaiting].Store(0)
	a.unadopted[unadoptedBlocked].Store(int64(len(forms)))
	if err := a.writeStopped(ctx, forms, "blocked: "+why); err != nil {
		a.log.Warn("the status of the Applications in the adoption form could not be written", "err", err)
	}
}

// writeStopped gives the Applications of keys the status st in what was last written, and keeps every other entry: the pass has not
// looked at those Applications.
func (a *Agent) writeStopped(ctx context.Context, keys []string, st string) error {
	if len(keys) == 0 {
		return nil
	}
	s := a.opt()
	if !s.loaded {
		data, err := a.kube.GetData(ctx, a.cfg.StateNS, a.cfg.StateName)
		if err != nil {
			return err // without the other entries nothing is written
		}
		s.written, s.loaded = data[optInStateKey], true
	}
	cur := map[string]string{}
	if s.written != "" {
		if err := json.Unmarshal([]byte(s.written), &cur); err != nil {
			return fmt.Errorf("reading the last status: %w", err)
		}
	}
	for _, k := range keys {
		cur[k] = st
	}
	raw, err := json.Marshal(cur)
	if err != nil || string(raw) == s.written {
		return err
	}
	if err := a.kube.PutData(ctx, a.cfg.StateNS, a.cfg.StateName, map[string]string{optInStateKey: string(raw)}); err != nil {
		return err
	}
	s.written = string(raw)
	return nil
}
