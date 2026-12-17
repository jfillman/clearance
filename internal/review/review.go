// Package review answers two questions a CI check asks about an agent definition before it is live, ported from
// review.py: would Clearance load it and could its agent use what it lists (Validate, DF-* rules), and how much
// more or less may the agent do after a change (Classify, tiers 0-3, every reason naming the field and the change).
package review

import (
	"cmp"
	"fmt"
	"github.com/jfillman/clearance/internal/vocab"
	"maps"
	"math/big"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/jfillman/clearance/internal/canon"
	"github.com/jfillman/clearance/internal/definitions"
	"github.com/jfillman/clearance/internal/pycompat"
)

var (
	digestRx      = regexp.MustCompile(`@sha256:[0-9a-f]{64}\z`)
	placeholderRx = regexp.MustCompile(`@sha256:0{64}\z`) // profile.PLACEHOLDER_DIGEST
	tierOf        = map[string]int{"T0": 0, "T1": 1, "T2": 2, "T3": 3}
	limitKeys     = []string{"ttlMinutes", "toolCalls", "githubCalls", "openPrs", "modelTokens", "children"}
)

// ToolSpec is what review reads of a registered tool (tiers.ToolSpec).
type ToolSpec struct {
	Tier        int
	ProposeOnly bool
	WritesFiles bool
	ReadsRepo   bool
}

// Registry is the deployment's tool registry (core plus its policy bundles') and the T3 tripwire names.
type Registry struct {
	Tools     map[string]ToolSpec
	Tripwires map[string]bool
}

// Problem is one reason a definition would not load or could not be used.
type Problem struct {
	Rule    string `json:"rule"`
	Path    string `json:"path"`
	Message string `json:"message"`
	Hint    string `json:"hint"`
}

// Change is one reason for a definition change's tier.
type Change struct {
	Field  string `json:"field"`
	Change string `json:"change"`
	Tier   int    `json:"tier"`
}

// Options are validate()'s keyword arguments. Name, Owner and Path are checked when set; Models nil means the
// deployment's model routes are not checked; ImageAllow empty means any digest-pinned image.
type Options struct {
	Name, Owner, Path *string
	Models            []string
	ImageAllow        []string
}

// Validate is review.validate: every problem with the document, empty when Clearance would load it and its agent
// could use every tool it lists.
func Validate(doc any, reg Registry, parse definitions.Parser, o Options) []Problem {
	m, ok := doc.(map[string]any)
	if !ok {
		return []Problem{{"DF-SCHEMA", "", "the file is not a YAML mapping (an agent definition)", ""}}
	}
	if desc, ok := m["description"].(string); !ok || strings.TrimSpace(desc) == "" {
		return []Problem{{"DF-DESCRIPTION", "description", "the definition has no description",
			"Add one line saying what the agent is for: `description: Explains why a CI run failed.`"}}
	}
	if rt, ok := m["runtime"].(map[string]any); ok {
		if img, ok := rt["image"].(string); ok && placeholderRx.MatchString(img) {
			return []Problem{{"DF-IMAGE", "runtime.image", img + " is a placeholder digest",
				"Pick a runtime from the catalog (GET /v1/runtimes), or leave runtime.image out: the agent then runs in a person's MCP client."}}
		}
	}
	d, err := parse(m)
	if err != nil {
		return []Problem{{"DF-SCHEMA", "", err.Error(), "Fix the field the message names (clearance schemas/agent-definition.schema.json)."}}
	}
	var out []Problem
	if o.Path != nil && *o.Path != "" {
		p := *o.Path
		stem := p[strings.LastIndex(p, "/")+1:]
		if i := strings.LastIndex(stem, "."); i >= 0 {
			stem = stem[:i]
		}
		if stem != d.Name {
			out = append(out, Problem{"DF-NAME", "name", fmt.Sprintf("the file is %s but the agent is named %s", p, pycompat.Repr(d.Name)),
				fmt.Sprintf("Name the file %s.yaml.", d.Name)})
		}
	}
	if o.Name != nil && d.Name != *o.Name {
		out = append(out, Problem{"DF-NAME", "name", fmt.Sprintf("the pin is named %s but the file's name is %s", pycompat.Repr(*o.Name), pycompat.Repr(d.Name)), ""})
	}
	if o.Owner != nil && (!d.HasOwner || d.Owner != *o.Owner) {
		fileOwner := "None"
		if d.HasOwner {
			fileOwner = pycompat.Repr(d.Owner)
		}
		out = append(out, Problem{"DF-OWNER", "owner", fmt.Sprintf("the pin's owner is %s but the file's is %s", pycompat.Repr(*o.Owner), fileOwner), "They must agree."})
	}
	if d.IdentityType == "workload" && d.ServiceAccount != vocab.Get().RunIdentityNamespace+"/"+d.Name {
		sa := "None"
		if d.ServiceAccount != "" {
			sa = pycompat.Repr(d.ServiceAccount)
		}
		out = append(out, Problem{"DF-IDENTITY", "identity.serviceAccount", fmt.Sprintf("a workload agent runs as %s/%s, not %s", vocab.Get().RunIdentityNamespace, d.Name, sa), ""})
	}
	ceiling := d.TierCeiling
	var repoTools []string
	for _, t := range sortedStrings(get(m, "profile", "tools")) {
		if reg.Tripwires[t] {
			out = append(out, Problem{"DF-TRIPWIRE", "profile.tools", t + " is a tripwire: calling it trips the session's breaker", "Remove it."})
			continue
		}
		spec, ok := reg.Tools[t]
		if !ok {
			out = append(out, Problem{"DF-TOOL", "profile.tools", t + " is not a tool this Clearance registers", "Pick a tool from GET /v1/policy."})
			continue
		}
		if spec.Tier > ceiling && !(spec.ProposeOnly && ceiling >= 1) {
			out = append(out, Problem{"DF-CEILING", "profile.tools", fmt.Sprintf("%s is %s above the ceiling %s (R007: every call would be denied)", t, tierName(spec.Tier), tierName(ceiling)),
				fmt.Sprintf("Raise tierCeiling to %s, or drop the tool.", tierName(spec.Tier))})
		}
		if spec.WritesFiles || spec.ReadsRepo {
			repoTools = append(repoTools, t)
		}
	}
	if len(repoTools) > 0 && len(d.ReposAllow) == 0 {
		out = append(out, Problem{"DF-REPOS", "profile.repos.allow", strings.Join(repoTools, ", ") + " name a repo, and repos.allow is empty (R014: every call would be denied)",
			"List the repos the agent may use."})
	}
	if o.Models != nil {
		routed := map[string]bool{}
		for _, x := range o.Models {
			routed[x] = true
		}
		sortedRoutes := append([]string(nil), o.Models...)
		sort.Strings(sortedRoutes)
		use := strings.Join(sortedRoutes, ", ")
		if use == "" {
			use = "none"
		}
		var missing []string
		for _, x := range uniq(d.Models) {
			if !routed[x] {
				missing = append(missing, x)
			}
		}
		sort.Strings(missing)
		for _, x := range missing {
			out = append(out, Problem{"DF-MODEL", "profile.models", x + " is not a model this deployment routes", "Use one of: " + use + "."})
		}
	}
	if img := d.Image; img != "" {
		if !digestRx.MatchString(img) {
			out = append(out, Problem{"DF-IMAGE", "runtime.image", img + " is not pinned by digest", "Pin it: <registry>/<repo>@sha256:<64 hex>."})
		} else if len(o.ImageAllow) > 0 && !pycompat.MatchAny(img, o.ImageAllow) {
			out = append(out, Problem{"DF-IMAGE", "runtime.image", img + " is not from an allowed runtime source",
				"Use an image from the runtime catalog, or one your CI built for this agent's own repository."})
		}
	}
	return out
}

func tierName(t int) string {
	if t >= 0 && t < len(definitions.TierNames) {
		return definitions.TierNames[t]
	}
	return fmt.Sprintf("T%d", t)
}

func uniq(xs []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, x := range xs {
		if !seen[x] {
			seen[x] = true
			out = append(out, x)
		}
	}
	return out
}

func sortedStrings(v any) []string {
	var out []string
	if l, ok := v.([]any); ok {
		for _, x := range l {
			out = append(out, pycompat.Str(x))
		}
	}
	sort.Strings(out)
	return out
}

// get is review._get: walk mapping keys; a missing key, a non-mapping or None gives nil.
func get(doc any, keys ...string) any {
	cur := doc
	for _, k := range keys {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = m[k]
	}
	return cur
}

func getOr(doc any, def any, keys ...string) any {
	if v := get(doc, keys...); v != nil {
		return v
	}
	return def
}

// set is review._set: a mapping's "k=v" items, else the list's items (as str).
func set(doc any, keys ...string) map[string]bool {
	out := map[string]bool{}
	switch x := get(doc, keys...).(type) {
	case map[string]any:
		for k, v := range x {
			out[k+"="+pycompat.Str(v)] = true
		}
	case []any:
		for _, v := range x {
			out[pycompat.Str(v)] = true
		}
	case string:
		for _, r := range x { // set("abc"): Python iterates the characters
			out[string(r)] = true
		}
	}
	return out
}

func minus(a, b map[string]bool) []string {
	var out []string
	for k := range a {
		if !b[k] {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

func listOf(v any) []any {
	if l, ok := v.([]any); ok {
		return l
	}
	return nil
}

func (r Registry) tierOf(t string) int {
	if s, ok := r.Tools[t]; ok {
		return s.Tier
	}
	return 3
}

// Classify is review.classify: the tier of going from old to new (either may be nil: a new agent, a removed one)
// and every reason. Both documents are assumed valid.
func Classify(old, new map[string]any, reg Registry) (int, []Change) {
	var changes []Change
	add := func(f, c string, t int) { changes = append(changes, Change{f, c, t}) }
	if new == nil {
		add("agent", "removed", 1)
		return 1, changes
	}
	if old == nil {
		var writers []string
		for _, t := range sortedStrings(get(new, "profile", "tools")) {
			if reg.tierOf(t) >= 1 {
				writers = append(writers, t)
			}
		}
		if len(writers) > 0 {
			add("agent", "new agent with writing tools "+strings.Join(writers, ", "), 3)
		} else {
			add("agent", "new agent (read tools only)", 2)
		}
		return maxTier(changes), changes
	}
	str := func(v any) string { return pycompat.Str(v) }
	if !pycompat.Equal(get(old, "identity"), get(new, "identity")) {
		add("identity", str(get(old, "identity"))+" -> "+str(get(new, "identity")), 3)
	}
	if !pycompat.Equal(get(old, "owner"), get(new, "owner")) {
		add("owner", str(get(old, "owner"))+" -> "+str(get(new, "owner")), 3)
	}
	if !pycompat.Equal(get(old, "kind"), get(new, "kind")) {
		add("kind", str(get(old, "kind"))+" -> "+str(get(new, "kind")), 2)
	}
	oc, nc := ceilingOf(old), ceilingOf(new)
	if nc > oc {
		add("profile.tierCeiling", fmt.Sprintf("T%d -> T%d", oc, nc), 3)
	} else if nc < oc {
		add("profile.tierCeiling", fmt.Sprintf("T%d -> T%d", oc, nc), 1)
	}
	ot, nt := set(old, "profile", "tools"), set(new, "profile", "tools")
	for _, t := range minus(nt, ot) {
		tier := reg.tierOf(t)
		w := 2
		if tier >= 1 {
			w = 3
		}
		add("profile.tools", fmt.Sprintf("added %s (T%d)", t, tier), w)
	}
	for _, t := range minus(ot, nt) {
		add("profile.tools", "removed "+t, 1)
	}
	os, ns := scopeSets(old), scopeSets(new)
	for _, f := range scopeFields() {
		for _, v := range minus(ns[f], os[f]) {
			add(f, "added "+v, 3)
		}
		for _, v := range minus(os[f], ns[f]) {
			add(f, "removed "+v, 1)
		}
	}
	for _, f := range []string{"denyPaths", "fieldDeny"} {
		o, n := set(old, "profile", "repos", f), set(new, "profile", "repos", f)
		for _, v := range minus(o, n) {
			add("profile.repos."+f, "removed "+v, 3)
		}
		for _, v := range minus(n, o) {
			add("profile.repos."+f, "added "+v, 1)
		}
	}
	o, n := set(old, "profile", "repos", "fieldAllow"), set(new, "profile", "repos", "fieldAllow")
	for _, v := range minus(n, o) {
		add("profile.repos.fieldAllow", "added "+v, 3)
	}
	for _, v := range minus(o, n) {
		add("profile.repos.fieldAllow", "removed "+v, 1)
	}
	om, nm := set(old, "profile", "models"), set(new, "profile", "models")
	for _, v := range minus(nm, om) {
		add("profile.models", "added "+v, 2)
	}
	for _, v := range minus(om, nm) {
		add("profile.models", "removed "+v, 1)
	}
	// A launcher runs the agent on the first model listed, so a new first one counts as much as an added one, however it
	// got there (a reorder, an add in front, the first one removed). With no model on one side there is no such change: the first of
	// a list that was empty is an added model, and an emptied list only narrows, since every model call is then denied.
	if was, is := listOf(get(old, "profile", "models")), listOf(get(new, "profile", "models")); len(was) > 0 && len(is) > 0 && !pycompat.Equal(was[0], is[0]) {
		add("profile.models", "first model changed from "+str(was[0])+" to "+str(is[0]), 2)
	}
	if on, ok1 := parseEnum(getOr(old, "clearance", "profile", "network"), networks); ok1 {
		if nn, ok2 := parseEnum(getOr(new, "clearance", "profile", "network"), networks); ok2 {
			if nn > on {
				add("profile.network", networkNames[on]+" -> "+networkNames[nn], 3)
			} else if nn < on {
				add("profile.network", networkNames[on]+" -> "+networkNames[nn], 1)
			}
		}
	}
	if oc2, ok1 := parseEnum(getOr(old, "small", "profile", "compute"), computes); ok1 {
		if nc2, ok2 := parseEnum(getOr(new, "small", "profile", "compute"), computes); ok2 {
			if nc2 > oc2 {
				add("profile.compute", computeNames[oc2]+" -> "+computeNames[nc2], 2)
			} else if nc2 < oc2 {
				add("profile.compute", computeNames[oc2]+" -> "+computeNames[nc2], 1)
			}
		}
	}
	for _, k := range limitKeys {
		a, b := get(old, "profile", "limits", k), get(new, "profile", "limits", k)
		if a != nil && b != nil && !pycompat.Equal(a, b) {
			fa, okA := pycompat.Number(a)
			fb, okB := pycompat.Number(b)
			w := 1
			if okA && okB && fb.Cmp(fa) > 0 {
				w = 2
			}
			add("profile.limits."+k, str(a)+" -> "+str(b), w)
		}
	}
	if !pycompat.Equal(get(old, "runtime", "image"), get(new, "runtime", "image")) {
		add("runtime.image", str(get(old, "runtime", "image"))+" -> "+str(get(new, "runtime", "image")), 2)
	}
	osb, nsb := getOr(old, "standard", "runtime", "sandbox"), getOr(new, "standard", "runtime", "sandbox")
	if !pycompat.Equal(osb, nsb) {
		w := 3
		if pycompat.Equal(get(new, "runtime", "sandbox"), "hardened") {
			w = 1
		}
		add("runtime.sandbox", str(osb)+" -> "+str(nsb), w)
	}
	osc, nsc := listOf(get(old, "runtime", "sidecars")), listOf(get(new, "runtime", "sidecars"))
	if !pycompat.Equal(anyList(osc), anyList(nsc)) {
		w := 1
		for _, s := range nsc {
			if !inList(s, osc) {
				w = 3
				break
			}
		}
		add("runtime.sidecars", fmt.Sprintf("%d -> %d", len(osc), len(nsc)), w)
	}
	if !pycompat.Equal(get(old, "runtime", "instructions"), get(new, "runtime", "instructions")) {
		add("runtime.instructions", "changed", 0)
	}
	if !pycompat.Equal(get(old, "runtime", "framework"), get(new, "runtime", "framework")) {
		add("runtime.framework", str(get(old, "runtime", "framework"))+" -> "+str(get(new, "runtime", "framework")), 0)
	}
	for _, c := range knownTriggerChanges(triggers(old), triggers(new)) {
		add("triggers", c.Change, c.Tier)
	}
	// A trigger of a type Clearance does not know is unread, so nothing about it can be called narrower: a changed one
	// is the old one removed and the new one added, which is tier 2 whatever field changed (maxPerHour included).
	ou, nu := unknownTriggers(old), unknownTriggers(new)
	for _, k := range extra(nu, ou) {
		add("triggers", "added "+k, 2)
	}
	for _, k := range extra(ou, nu) {
		add("triggers", "removed "+k, 1)
	}
	for _, c := range missingLimits(old, new) {
		add(c.Field, c.Change, c.Tier)
	}
	for _, c := range unreadChanges(unreadSections(old), unreadSections(new)) {
		add(c.Field, c.Change, c.Tier)
	}
	if len(changes) == 0 {
		add("definition", "no change in authority", 0)
	}
	return maxTier(changes), changes
}

func anyList(l []any) any {
	if l == nil {
		return []any{}
	}
	return l
}

func inList(x any, l []any) bool {
	for _, y := range l {
		if pycompat.Equal(x, y) {
			return true
		}
	}
	return false
}

func maxTier(cs []Change) int {
	m := 0
	for _, c := range cs {
		if c.Tier > m {
			m = c.Tier
		}
	}
	return m
}

func ceilingOf(doc map[string]any) int {
	if s, ok := getOr(doc, "T0", "profile", "tierCeiling").(string); ok {
		return tierOf[s]
	}
	return 0
}

func scopeSets(doc map[string]any) map[string]map[string]bool {
	p := getOr(doc, map[string]any{}, "profile")
	list := func(keys ...string) map[string]bool {
		out := map[string]bool{}
		for _, v := range listOf(get(p, keys...)) {
			out[pycompat.Str(v)] = true
		}
		return out
	}
	out := map[string]map[string]bool{"profile.repos.allow": list("repos", "allow"), "profile.apis.allow": list("apis", "allow")}
	for _, k := range vocab.Get().ProfileSections {
		out["profile."+k+".apps"] = list(k, "apps")
	}
	return out
}

func scopeFields() []string {
	f := []string{"profile.repos.allow", "profile.apis.allow"}
	for _, k := range vocab.Get().ProfileSections {
		f = append(f, "profile."+k+".apps")
	}
	return f
}

// readSections are the profile keys the agent-definition schema names, each compared above. A test holds the two equal,
// and a key missing here is compared whole, so one added to the schema only is never passed over.
var readSections = map[string]bool{"tierCeiling": true, "tools": true, "repos": true, "models": true, "network": true,
	"compute": true, "limits": true, "apis": true}

// unread names a part of a profile Clearance does not read: a whole section, or one field of a section whose apps list
// it does read (field holds the field's name then, which may be empty).
type unread struct {
	section string
	isField bool
	field   string
}

// unreadSections are the parts of a profile Clearance does not read, as canonical JSON. A key the schema does not name
// is a platform's own section, unread whole, unless a policy bundle names it in profile_sections: then its apps list is
// read (scopeSets) and every other field is not. An apps that is not a list of strings is one of those other fields.
func unreadSections(doc map[string]any) map[unread]string {
	out := map[unread]string{}
	p, _ := get(doc, "profile").(map[string]any)
	for k, v := range p {
		if readSections[k] {
			continue
		}
		section, ok := v.(map[string]any)
		if !ok || !slices.Contains(vocab.Get().ProfileSections, k) {
			out[unread{section: k}] = canonical(v)
			continue
		}
		for f, x := range section {
			if f != "apps" || !stringList(x) {
				out[unread{k, true, f}] = canonical(x)
			}
		}
	}
	return out
}

// missingLimits are the changes that leave a section a policy bundle names with no app listed, or turn one way of listing
// none into another, all tier 2: the bundle decides what a missing section, a missing apps and an empty one mean, and any
// of them may be no limit at all. Adding or removing one app of a list that stays non-empty is scopeSets' business.
func missingLimits(old, new map[string]any) []Change {
	const listed, why = "listed", "; a policy bundle may read that as no limit"
	apps := func(section any) string {
		s, ok := section.(map[string]any)
		if !ok {
			return "missing"
		}
		v, ok := s["apps"]
		if !ok {
			return "missing"
		}
		if l, ok := v.([]any); ok && len(l) == 0 {
			return "empty"
		}
		return listed // or not a list of strings: then any change to it is in unreadChanges too
	}
	op, _ := get(old, "profile").(map[string]any)
	np, _ := get(new, "profile").(map[string]any)
	var out []Change
	for _, k := range vocab.Get().ProfileSections {
		if readSections[k] {
			continue
		}
		ov, had := op[k]
		nv, has := np[k]
		was, is := apps(ov), apps(nv)
		switch {
		case had && !has:
			out = append(out, Change{"profile." + k, "section removed" + why, 2})
		case !had && has && is == "missing":
			out = append(out, Change{"profile." + k, "section added with no apps" + why, 2})
		case was != is && is != listed:
			out = append(out, Change{"profile." + k + ".apps", was + " -> " + is + why, 2})
		}
	}
	return out
}

func stringList(v any) bool {
	l, ok := v.([]any)
	return ok && !slices.ContainsFunc(l, func(x any) bool { _, s := x.(string); return !s })
}

// unreadChanges are the differences between two profiles' unread parts, all tier 2: nobody here can say what a part
// meant, so a person does. A removed one counts as much as an added one, since it may have been a restriction.
func unreadChanges(old, new map[unread]string) []Change {
	parts := maps.Clone(old)
	maps.Copy(parts, new)
	var out []Change
	for _, u := range slices.SortedFunc(maps.Keys(parts), func(a, b unread) int {
		return cmp.Or(strings.Compare(a.section, b.section), strings.Compare(a.field, b.field), strings.Compare(old[a], old[b]))
	}) {
		was, had := old[u]
		is, has := new[u]
		how := "changed"
		switch {
		case had && has && was == is:
			continue
		case !had:
			how = "added"
		case !has:
			how = "removed"
		}
		c := Change{"profile." + u.section, how + "; Clearance does not read this section", 2}
		if u.isField {
			c = Change{"profile." + u.section + "." + u.field, how + "; Clearance does not read this field of the section " + u.section, 2}
		}
		out = append(out, c)
	}
	return out
}

// knownTriggers are the trigger types the agent-definition schema names and closes. Any other type is a platform's own.
var knownTriggers = map[string]bool{"manual": true, "interval": true, "alert": true, "event": true}

func knownTrigger(t map[string]any) bool {
	s, ok := t["type"].(string)
	return ok && knownTriggers[s]
}

// triggerKey is review._trigger_key: every field but maxPerHour, sorted, "k=v" joined by "|". It is only the text a
// reason shows for a trigger of a known type: two different triggers can share one, so nothing is compared by it, and
// knownTriggerChanges shows their JSON instead when an added and a removed one do.
func triggerKey(t map[string]any) string {
	keys := make([]string, 0, len(t))
	for k := range t {
		if k != "maxPerHour" {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = k + "=" + pycompat.Str(t[k])
	}
	return strings.Join(parts, "|")
}

func triggerList(doc map[string]any) []any {
	if raw := get(doc, "triggers"); raw != nil {
		return listOf(raw)
	}
	return []any{map[string]any{"type": "manual"}}
}

// sameTriggers are the triggers of a known type that differ in maxPerHour at most: the text a reason shows for them
// (triggerKey), their fields but maxPerHour, and each one's maxPerHour (nil when it has none).
type sameTriggers struct {
	text   string
	fields map[string]any
	caps   []any
}

// json is the canonical JSON of the one of them with this maxPerHour.
func (s sameTriggers) json(maxPerHour any) string {
	t := maps.Clone(s.fields)
	if maxPerHour != nil {
		t["maxPerHour"] = maxPerHour
	}
	return canonical(t)
}

// triggers are the triggers of a known type, by the canonical JSON of every field but maxPerHour.
func triggers(doc map[string]any) map[string]sameTriggers {
	out := map[string]sameTriggers{}
	for _, t := range triggerList(doc) {
		m, ok := t.(map[string]any)
		if !ok || !knownTrigger(m) {
			continue
		}
		rest := maps.Clone(m)
		delete(rest, "maxPerHour")
		id := canonical(rest)
		out[id] = sameTriggers{triggerKey(m), rest, append(out[id].caps, m["maxPerHour"])}
	}
	return out
}

// knownTriggerChanges are the changes between two definitions' triggers of a known type: those added (tier 2), those
// removed (tier 1), then each changed maxPerHour (higher or none is tier 2, lower is tier 1). Repeated triggers are
// paired by cap, the equal ones first and then from the highest down; one left over was added or removed. Where an added
// and a removed one would show the same text, both show their canonical JSON, so a reader can tell them apart.
func knownTriggerChanges(old, new map[string]sameTriggers) []Change {
	ids := map[string]string{}
	for _, side := range []map[string]sameTriggers{old, new} {
		for id, t := range side {
			ids[id] = t.text
		}
	}
	order := slices.SortedFunc(maps.Keys(ids), func(a, b string) int {
		return cmp.Or(strings.Compare(ids[a], ids[b]), strings.Compare(a, b))
	})
	type one struct{ text, json string }
	var added, removed []one
	var capped []Change
	for _, id := range order {
		text := ids[id]
		was, is := unmatched(old[id].caps, new[id].caps), unmatched(new[id].caps, old[id].caps)
		n := min(len(was), len(is))
		for i := range n {
			w := 1
			if is[i] == nil || numOr0(is[i]).Cmp(numOr0(was[i])) > 0 {
				w = 2
			}
			capped = append(capped, Change{"triggers", fmt.Sprintf("%s maxPerHour %s -> %s", text, pycompat.Str(was[i]), pycompat.Str(is[i])), w})
		}
		for _, c := range is[n:] {
			added = append(added, one{text, new[id].json(c)})
		}
		for _, c := range was[n:] {
			removed = append(removed, one{text, old[id].json(c)})
		}
	}
	changes := func(how string, tier int, these, others []one) []Change {
		var out []Change
		for _, t := range these {
			show := t.text
			if slices.ContainsFunc(others, func(o one) bool { return o.text == t.text }) {
				show = t.json
			}
			out = append(out, Change{"triggers", how + " " + show, tier})
		}
		return out
	}
	return slices.Concat(changes("added", 2, added, removed), changes("removed", 1, removed, added), capped)
}

// unmatched are the caps of a left when each equal one of b is taken away once, the highest first.
func unmatched(a, b []any) []any {
	b = slices.Clone(b)
	var out []any
	for _, x := range a {
		if i := slices.IndexFunc(b, func(y any) bool { return pycompat.Equal(x, y) }); i >= 0 {
			b = slices.Delete(b, i, i+1)
		} else {
			out = append(out, x)
		}
	}
	slices.SortStableFunc(out, func(x, y any) int { return numOr0(y).Cmp(numOr0(x)) })
	return out
}

// unknownTriggers counts the triggers of a type Clearance does not know by their whole canonical JSON, so nested
// values, a number's kind (1 is not 1.0) and every digit of an integer count, and so does a repeated trigger. The
// order of the list does not, as for the known types. Two float literals that are the same float64 are the same value.
func unknownTriggers(doc map[string]any) map[string]int {
	out := map[string]int{}
	for _, t := range triggerList(doc) {
		if m, ok := t.(map[string]any); ok && !knownTrigger(m) {
			out[canonical(m)]++
		}
	}
	return out
}

// canonical is v's canonical JSON, for comparing only.
func canonical(v any) string {
	b, err := canon.Canonical(v)
	if err != nil {
		// No canonical form (nested too deep, say). Go's syntax for the value is as exact, and sorts keys too.
		return fmt.Sprintf("%#v", v)
	}
	return string(b)
}

// extra are the keys a holds more of than b, each once per extra one, sorted.
func extra(a, b map[string]int) []string {
	var out []string
	for k, n := range a {
		for range n - b[k] {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

func numOr0(v any) *big.Float {
	if f, ok := pycompat.Number(v); ok {
		return f
	}
	return new(big.Float)
}

// -- limits.Network and limits.ComputeClass, ordered by reach ---------------------------------------------------------

var (
	networks     = map[string]int{"NONE": 0, "CLEARANCE": 1, "CLEARANCE_MODEL": 2, "ALLOWLIST": 3}
	networkNames = []string{"none", "clearance", "clearance_model", "allowlist"}
	computes     = map[string]int{"SMALL": 0, "MEDIUM": 1, "LARGE": 2, "GPU": 3}
	computeNames = []string{"small", "medium", "large", "gpu"}
)

// parseEnum is Network.parse (upper-cased, "+" and "-" read as "_") and ComputeClass.parse (upper-cased).
func parseEnum(v any, table map[string]int) (int, bool) {
	s, ok := v.(string)
	if !ok {
		return 0, false
	}
	s = strings.ToUpper(s)
	if _, isNetwork := table["CLEARANCE_MODEL"]; isNetwork {
		s = strings.NewReplacer("+", "_", "-", "_").Replace(s)
	}
	n, ok := table[s]
	return n, ok
}
