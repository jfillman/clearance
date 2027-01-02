package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/jfillman/clearance/client"
	"github.com/jfillman/clearance/internal/gate/render"
)

// The reasons an object is an exception (the result of the record; docs/gate.md, The Argo CD agent).
const (
	ReasonNoStamp  = "no grant annotation"
	ReasonNotListd = "hash listed by no grant"
	ReasonContent  = "content differs from its stamp"
	ReasonRefused  = "sync refused by the admission policy"
)

type finding struct {
	obj    ObjectDetail
	reason string
	detail string
}

// ScanExceptions is one pass of the exception loop: it compares the objects of every protected namespace (and, with the
// opt-in on, of every namespace an Application opts into, labelled yet or not) with that namespace's grants and posts a deploy.exception for each object no grant covers, once per finding (the state keeps
// what was reported; a finding that goes away is forgotten, so it is reported again if it comes back). A scan that
// could not read everything forgets nothing.
func (a *Agent) ScanExceptions(ctx context.Context) error {
	nss, err := a.kube.ProtectedNamespaces(ctx)
	if err != nil {
		return fmt.Errorf("listing the protected namespaces: %w", err)
	}
	grants, err := a.kube.ListGrants(ctx)
	if err != nil {
		return fmt.Errorf("listing the grants: %w", err)
	}
	windows, werr := a.core.Breakglass(ctx, a.cfg.Cluster)
	if werr != nil { // the core tags a report in a window itself; this only adds the window to the detail
		a.log.Warn("break-glass windows not read", "err", werr)
	}
	complete := true
	// With the opt-in on, a namespace an Application opts into is watched from the opt-in, not from its first clear: the
	// label (and so admission) still waits for the merged grant, only the report starts earlier. A failed read leaves the
	// scan to the labelled namespaces and forgets nothing.
	var optedIn map[string]appClass
	if a.cfg.OptIn.Enabled {
		var oerr error
		if optedIn, oerr = a.optedInNamespaces(ctx); oerr != nil {
			a.log.Warn("the opted-in namespaces not read: only the labelled ones are scanned this pass", "err", oerr)
			complete = false
		}
	}
	names := make([]string, 0, len(nss)+len(optedIn))
	for ns := range nss {
		names = append(names, ns)
	}
	for ns := range optedIn {
		if _, labelled := nss[ns]; !labelled {
			names = append(names, ns)
		}
	}
	sort.Strings(names)
	seen := map[string]bool{}
	held := map[string]bool{}   // opted-in namespaces left unscanned this pass (environment unknown): their findings are kept
	ignored := map[string]int{} // objects skipped because their newest write is by an ignored field manager
	var errs []error
	for _, ns := range names {
		idx, app := grantIndex(grants, ns, a.now())
		labels, labelled := nss[ns]
		env := labels[LabelEnvironment]
		note := ""
		if !labelled { // opted in, not labelled yet: the intent's Application says who it is for
			c := optedIn[ns]
			if !c.envKnown() {
				// Never the agent's default in place of an environment that cannot be read or is disputed: the
				// namespace waits, and what was found there is kept.
				a.log.Warn("an opted-in namespace is not scanned this pass: its environment is unknown", "namespace", ns,
					"application", c.key(), "err", c.envErr, "why", c.blockedWhy)
				held[ns] = true
				continue
			}
			app, env = c.gateApp, c.env
			note = "; namespace " + ns + " is opted in and has no clear yet (it is not labelled protected, so the write was not refused)"
		}
		if app == "" {
			app = labels[LabelApp]
		}
		if app == "" {
			app = ns
		}
		if env == "" {
			env = a.cfg.Environment
		}
		var found []finding
		for _, r := range a.cfg.Resources {
			objs, err := a.listObjects(ctx, r, ns)
			if err != nil {
				complete = false
				errs = append(errs, fmt.Errorf("listing %s in %s: %w", r.Plural, ns, err))
				continue
			}
			for _, o := range objs {
				if o.Owned || slices.Contains(a.cfg.Ignore, o.Kind+"/"+o.Name) || isWaitObject(o, a.cfg.Wait) {
					continue
				}
				f := judge(o, idx, a.extraGateKeys()...)
				// Only an unstamped object is skipped for a listed manager: a stamped object still has to match
				// its grant, whoever wrote it (a field manager name is client-set).
				if f != nil && f.reason == ReasonNoStamp && o.Manager != "" && slices.Contains(a.cfg.IgnoreManagers, o.Manager) {
					ignored[o.Manager]++
					continue
				}
				if f != nil {
					f.detail += note
					found = append(found, *f)
				}
			}
		}
		groups := map[[2]string][]finding{}
		for _, f := range found {
			fp := fingerprint(f)
			seen[fp] = true
			a.mu.Lock()
			_, posted := a.st.Exceptions[fp]
			a.mu.Unlock()
			if !posted {
				k := [2]string{f.reason, f.obj.Manager}
				groups[k] = append(groups[k], f)
			}
		}
		keys := make([][2]string, 0, len(groups))
		for k := range groups {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool { return keys[i][0]+keys[i][1] < keys[j][0]+keys[j][1] })
		for _, k := range keys {
			if err := a.postFindings(ctx, ns, app, env, windows, groups[k]); err != nil {
				errs = append(errs, err)
			}
		}
	}
	if len(ignored) > 0 { // an ignored write is not silent: the scan counts it
		total := 0
		for _, n := range ignored {
			total += n
		}
		a.log.Info("exception scan skipped objects written by ignored field managers", "objects", total, "managers", ignored)
	}
	if complete {
		a.mu.Lock()
		changed := false
		for fp := range a.st.Exceptions {
			if !seen[fp] && !strings.HasPrefix(fp, "refused|") && !held[fingerprintNamespace(fp)] {
				delete(a.st.Exceptions, fp)
				changed = true
			}
		}
		if changed {
			errs = append(errs, a.saveLocked(ctx))
		}
		a.mu.Unlock()
	}
	return errors.Join(errs...)
}

// optedInNamespaces is the destination namespaces of the Applications that ask for protection (the annotation or the
// gate rule) and may have it, limited to the in-cluster ones the agent is configured for: each with the Application a
// finding there is attributed to (the smallest key whose environment is known; else the smallest key, and the scan waits). With a gate rule configured and none
// loaded, a rule-gated Application would read as ungated and its namespace would drop out: that is a failed read.
func (a *Agent) optedInNamespaces(ctx context.Context) (map[string]appClass, error) {
	if a.cfg.OptIn.Rule.File != "" && a.currentRule() == nil {
		return nil, errors.New("the gate rule is configured and not loaded")
	}
	v, err := a.optInView(ctx)
	if err != nil {
		return nil, fmt.Errorf("listing the Applications: %w", err)
	}
	out := map[string]appClass{}
	for ns, cs := range v.intent {
		if !a.configured(ns) {
			continue
		}
		for _, c := range cs {
			if !inCluster(c.app) {
				continue
			}
			prev, ok := out[ns]
			// Prefer an Application whose environment is resolved, then the smaller key, so the pick does not
			// depend on the order ListApplications returned.
			if !ok || (!prev.envKnown() && c.envKnown()) || (prev.envKnown() == c.envKnown() && c.key() < prev.key()) {
				out[ns] = c
			}
		}
	}
	return out, nil
}

// envKnown is whether the Application's environment is resolved: its namespace was read and the two labels agree.
func (c appClass) envKnown() bool { return c.envErr == nil && c.blockedWhy == "" }

// fingerprintNamespace is the namespace an object finding's fingerprint is for ("" for any other).
func fingerprintNamespace(fp string) string {
	if p := strings.SplitN(fp, "|", 5); len(p) == 5 && p[0] == "obj" {
		return p[3]
	}
	return ""
}

func fingerprint(f finding) string {
	o := f.obj
	return strings.Join([]string{"obj", o.APIVersion, o.Kind, o.Namespace, o.Name, o.UID, f.reason,
		o.Annotations[AnnRendered]}, "|")
}

// grantIndex is, per object key, the hashes the grants of namespace ns that are valid and unexpired list; and the app
// they are for (the newest one's label). Inactive grants count: the object may belong to an older cleared change
// that is still live.
func grantIndex(grants []Grant, ns string, now time.Time) (map[string]map[string]bool, string) {
	idx := map[string]map[string]bool{}
	app := ""
	for _, g := range grants {
		if g.Namespace != ns || g.Valid == nil || !*g.Valid || !expiryAfter(g.Spec.ExpiresAt, now) {
			continue
		}
		if app == "" || g.Active() {
			app = g.Labels[LabelApp]
		}
		for k, o := range g.Spec.Objects {
			if idx[k] == nil {
				idx[k] = map[string]bool{}
			}
			idx[k][trimSHA(o.Rendered)] = true
		}
		// The other live cleared trees the grant carries are as cleared as its own objects (the merged grant has no
		// per-change grants beside it that would list them); the agent drops an entry at its own expiry.
		for _, c := range g.Spec.Carried {
			if !expiryAfter(c.ExpiresAt, now) {
				continue
			}
			for k, o := range c.Objects {
				if idx[k] == nil {
					idx[k] = map[string]bool{}
				}
				idx[k][trimSHA(o.Rendered)] = true
			}
		}
	}
	return idx, app
}

// judge decides whether a live object is an exception: no stamp, a stamp no grant lists for it, or (when Argo CD's
// client-side apply left its last-applied configuration) content that does not hash to its stamp. The stamp is what
// admission matches; the last-applied content is the only evidence of what was written that survives API-server
// defaulting (docs/gate.md, (b) Grant matching on the stamped annotation).
func judge(o ObjectDetail, idx map[string]map[string]bool, strip ...string) *finding {
	stamp := trimSHA(o.Annotations[AnnRendered])
	if stamp == "" {
		return &finding{o, ReasonNoStamp, "the object carries no " + AnnRendered + " annotation"}
	}
	if !idx[GrantKey(o.Group(), o.Kind, o.Name)][stamp] {
		return &finding{o, ReasonNotListd, fmt.Sprintf("stamp %s is listed by no valid grant of %s", short(stamp), o.Namespace)}
	}
	if o.LastApplied != "" {
		h, err := ContentHash(o.LastApplied, strip...)
		if err != nil { // unreadable last-applied evidence is not evidence of a match
			return &finding{o, ReasonContent, "the last-applied configuration cannot be read: " + truncate(err.Error(), 200)}
		}
		if h != stamp {
			return &finding{o, ReasonContent, fmt.Sprintf("the last-applied configuration hashes to %s, the stamp says %s",
				short(h), short(stamp))}
		}
	}
	return nil
}

func short(h string) string {
	if len(h) > 12 {
		return h[:12]
	}
	return h
}

// ContentHash is the rendered-object hash of a last-applied configuration: the object without Argo CD's tracking id
// and without the gate's own annotations, hashed as the manifest-tree digest hashes an object (render.ObjectDigest).
// strip are more annotation keys to remove: the gate's annotations under a product domain (N-7), which the plugin
// strips before hashing exactly as it strips the legacy ones.
func ContentHash(lastApplied string, strip ...string) (string, error) {
	dec := json.NewDecoder(strings.NewReader(lastApplied))
	dec.UseNumber()
	var o map[string]any
	if err := dec.Decode(&o); err != nil {
		return "", err
	}
	if md, ok := o["metadata"].(map[string]any); ok {
		if ann, ok := md["annotations"].(map[string]any); ok {
			for _, k := range append([]string{AnnTracking, AnnRendered, AnnGrant, AnnTree, AnnStampRelease}, strip...) {
				delete(ann, k)
			}
			if len(ann) == 0 {
				delete(md, "annotations")
			}
		}
	}
	raw, err := json.Marshal(o)
	if err != nil {
		return "", err
	}
	set := render.Set{}
	if err := render.Add(set, bytes.TrimSpace(raw)); err != nil {
		return "", err
	}
	if len(set) != 1 {
		return "", errors.New("the last-applied configuration is not one object")
	}
	for _, d := range set {
		return render.ObjectDigest(d), nil
	}
	return "", nil
}

// soleClearancePluginParams are the parameters of the one source of the Application that is this agent's plugin, for attribution
// only: ref-only and other sources are ignored, so spec.sources=[plugin, ref] is read as the plugin source. With none, or more
// than one, it is nil (the fallback is the agent's own resolution). Classification and the switch still use pluginSource.
func (a *Agent) soleClearancePluginParams(app Application) map[string]string {
	srcs := app.Sources
	if len(srcs) == 0 && len(app.Source) > 0 {
		srcs = []json.RawMessage{app.Source}
	}
	sets := a.pluginParamSets(srcs)
	if len(sets) != 1 {
		return nil // none, or more than one generating source: not attributable to one
	}
	return sets[0]
}

// pluginParamSets are the parameters of every source that is this agent's plugin, in source order. Each renders under its own.
func (a *Agent) pluginParamSets(srcs []json.RawMessage) []map[string]string {
	var out []map[string]string
	for _, raw := range srcs {
		var w struct {
			Plugin *struct {
				Name       string `json:"name"`
				Parameters []struct {
					Name   string `json:"name"`
					String string `json:"string"`
				} `json:"parameters"`
			} `json:"plugin"`
		}
		if json.Unmarshal(raw, &w) != nil || w.Plugin == nil || w.Plugin.Name != a.cfg.OptIn.PluginName {
			continue
		}
		found := map[string]string{}
		for _, p := range w.Plugin.Parameters {
			found[p.Name] = p.String
		}
		out = append(out, found)
	}
	return out
}

// attributedApp is the app a refusal record or an outcome is attributed to, and a break-glass window is looked up under. For
// an Application on the plugin it is the plugin's own app parameter (trimmed, as the plugin reads it): the identity the
// change was registered under, which differs from the Application's labels between a relabel and the rewrite that follows
// it. Otherwise it is the agent's gateApp. This is attribution in a record only: it is never used to
// match a grant, to report a protected pair, or to decide what is cleared.
func (a *Agent) attributedApp(app Application) string {
	if v := strings.TrimSpace(a.soleClearancePluginParams(app)["app"]); v != "" {
		return v
	}
	return a.gateApp(app)
}

// attributedEnv is the environment a record is attributed to: for an Application on the plugin, its own env
// parameter (trimmed) when it has one, otherwise appEnvironment. Attribution only, like attributedApp.
func (a *Agent) attributedEnv(ctx context.Context, app Application) string {
	if v := strings.TrimSpace(a.soleClearancePluginParams(app)["env"]); v != "" {
		return v
	}
	return a.appEnvironment(ctx, app)
}

func (a *Agent) breakglassFor(windows []Window, env, app string) string {
	for _, w := range windows {
		if (w.Env == env || w.Env == "*") && (w.App == nil || *w.App == app) {
			return w.ID
		}
	}
	return ""
}

// postFindings posts one deploy.exception (out-of-band) for the findings of one namespace, one reason and one writer.
func (a *Agent) postFindings(ctx context.Context, ns, app, env string, windows []Window, fs []finding) error {
	objs := make([]map[string]any, 0, len(fs))
	for _, f := range fs {
		o := map[string]any{"apiVersion": f.obj.APIVersion, "kind": f.obj.Kind, "namespace": f.obj.Namespace, "name": f.obj.Name}
		if r := f.obj.Annotations[AnnRendered]; r != "" {
			o["rendered"] = r
		}
		if g := f.obj.Annotations[AnnGrant]; g != "" {
			o["grant"] = g
		}
		objs = append(objs, o)
	}
	first := fs[0].obj
	principal := "unknown writer"
	if first.Manager != "" {
		principal = "field manager " + first.Manager
	}
	target := fmt.Sprintf("%s/%s/%s/%s", first.APIVersion, first.Kind, first.Namespace, first.Name)
	if len(fs) > 1 {
		target = fmt.Sprintf("%d objects in %s", len(fs), ns)
	}
	detail := fs[0].detail
	if len(fs) > 1 {
		detail = fmt.Sprintf("%d objects; first: %s", len(fs), detail)
	}
	if w := a.breakglassFor(windows, env, app); w != "" {
		detail += "; break-glass window " + w + " is open here"
	}
	req := &client.RecordRequest{Kind: "deploy.exception", Record: client.ProviderEvent{
		Principal:   client.String(principal),
		Target:      client.String(target),
		App:         client.String(app),
		Result:      client.String(fs[0].reason),
		Destination: map[string]any{"cluster": a.cfg.Cluster, "environment": env, "namespace": ns},
		Source:      map[string]any{"provider": a.Provider()},
		Exception: map[string]any{"kind": "out-of-band", "objects": objs, "detected_at": a.now().UTC().Format(time.RFC3339),
			"detail": truncate(detail, 1000)}}}
	ref, err := a.core.Record(ctx, req)
	if err != nil {
		return fmt.Errorf("posting deploy.exception for %s: %w", ns, err)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now().UTC().Format(time.RFC3339)
	for _, f := range fs {
		a.st.Exceptions[fingerprint(f)] = now
	}
	a.log.Warn("exception reported", "namespace", ns, "reason", fs[0].reason, "objects", len(fs), "seq", ref.Seq)
	return a.saveLocked(ctx)
}

// reportRefusedSync posts a deploy.exception for a failed sync whose message is the admission policy's refusal.
func (a *Agent) reportRefusedSync(ctx context.Context, app Application) error {
	op := app.Op
	if op.Phase != "Failed" && op.Phase != "Error" {
		return nil
	}
	refusal := func(s string) bool {
		return slices.ContainsFunc(a.cfg.PolicyMarkers, func(m string) bool { return strings.Contains(s, m) })
	}
	var objs []map[string]any
	var why string
	for _, r := range op.Resources {
		if refusal(r.Message) {
			o := map[string]any{"kind": r.Kind, "name": r.Name}
			switch {
			case r.Version == "":
			case r.Group == "":
				o["apiVersion"] = r.Version
			default:
				o["apiVersion"] = r.Group + "/" + r.Version
			}
			if r.Namespace != "" {
				o["namespace"] = r.Namespace
			}
			objs = append(objs, o)
			if why == "" {
				why = r.Message
			}
		}
	}
	if len(objs) == 0 {
		if !refusal(op.Message) {
			return nil
		}
		objs = []map[string]any{{"apiVersion": "argoproj.io/v1alpha1", "kind": "Application", "namespace": app.Namespace, "name": app.Name}}
		why = op.Message
	}
	ofApp, opKey := "refused|"+app.Namespace+"/"+app.Name+"|", OperationKey(app)
	// Two entries for one refusal: byKey is the form before 0.82.0, so that an agent that is rolled back does not report it again. It
	// counts here only when it stands alone: beside a full one it can be of another operation that started in the same second.
	byKey, full := ofApp+opKey, ofApp+OperationName(app)
	a.mu.Lock()
	_, done := a.st.Exceptions[full]
	if _, old := a.st.Exceptions[byKey]; old && !done {
		done = true
		for k := range a.st.Exceptions {
			if strings.HasPrefix(k, byKey+"@") {
				done = false
			}
		}
	}
	a.mu.Unlock()
	if done {
		return nil
	}
	env := a.attributedEnv(ctx, app)
	req := &client.RecordRequest{Kind: "deploy.exception", Record: client.ProviderEvent{
		Principal:   client.String("argocd-application-controller"),
		Target:      client.String(fmt.Sprintf("%s/%s", app.DestNS, app.Name)),
		App:         client.String(a.attributedApp(app)),
		Result:      client.String(ReasonRefused),
		Destination: map[string]any{"cluster": a.cfg.Cluster, "environment": env, "application": app.Name, "namespace": app.DestNS},
		Source:      map[string]any{"provider": a.Provider(), "operation": opKey},
		Exception: map[string]any{"kind": "out-of-band", "objects": objs, "detected_at": a.now().UTC().Format(time.RFC3339),
			"detail": truncate(why, 1000)}}}
	if w, err := a.core.Breakglass(ctx, a.cfg.Cluster); err == nil {
		if id := a.breakglassFor(w, env, a.attributedApp(app)); id != "" {
			req.Record.Exception["detail"] = truncate(why, 900) + "; break-glass window " + id + " is open here"
		}
	}
	ref, err := a.core.Record(ctx, req)
	if err != nil {
		return fmt.Errorf("posting deploy.exception for the refused sync of %s: %w", app.Name, err)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	for k := range a.st.Exceptions { // only the newest operation's refusal is kept
		if strings.HasPrefix(k, ofApp) {
			delete(a.st.Exceptions, k)
		}
	}
	at := a.now().UTC().Format(time.RFC3339)
	a.st.Exceptions[byKey], a.st.Exceptions[full] = at, at
	a.log.Warn("refused sync reported", "app", app.Namespace+"/"+app.Name, "seq", ref.Seq)
	return a.saveLocked(ctx)
}
