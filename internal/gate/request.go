package gate

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/jfillman/clearance/internal/applypath"
	"github.com/jfillman/clearance/internal/describe"
	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/kinds"
	"github.com/jfillman/clearance/internal/pycompat"
)

// ObjectChange is one Kubernetes object the change touches, as the verifier describes it.
type ObjectChange struct {
	APIVersion string   `json:"apiVersion"`
	Kind       string   `json:"kind"`
	Namespace  string   `json:"namespace"`
	Name       string   `json:"name"`
	Op         string   `json:"op"`     // added | changed | removed
	Fields     []string `json:"fields"` // JSON pointers of the fields that changed; empty = the whole object
	Images     []string `json:"images"`
	Digest     string   `json:"digest"`
	// Values are the old and new value of a model field (storageUri, runtime, modelFormat) of a serving object the
	// change updated, so the reason a person reads can say "model changed from X to Y". Optional; the verifier fills it.
	Values []FieldValue `json:"values,omitempty"`
}

// FieldValue is one field's value before and after a change: Field is its JSON pointer. A side that is absent is "".
type FieldValue struct {
	Field string `json:"field"`
	From  string `json:"from"`
	To    string `json:"to"`
}

// MaxFieldValues and MaxValueLen bound an object's Values; a longer value is refused.
const (
	MaxFieldValues = 8
	MaxValueLen    = 512
)

// Group is the object's API group: apiVersion's part before the "/", empty for the core group (v1).
func (o ObjectChange) Group() string {
	g, _, found := strings.Cut(o.APIVersion, "/")
	if !found {
		return ""
	}
	return g
}

// Subject is "Kind ns/name" (or "Kind name").
func (o ObjectChange) Subject() string {
	if o.Namespace != "" {
		return o.Kind + " " + o.Namespace + "/" + o.Name
	}
	return o.Kind + " " + o.Name
}

// Checks is what each check says now (ci, provenance, render, admission). JSON output is in key order; gate.py
// kept the order the verifier sent until the row went through Postgres jsonb, which reorders it anyway.
type Checks = map[string]string

// ChangeRequest is what the verifier registers (gate.ChangeRequest).
type ChangeRequest struct {
	App, Env, Cluster, Repo string
	PR                      int64
	Head, Base              string
	Proposer, ProposerKind  string
	// ProvenanceReason is why the proposer is unknown, as the verifier found it (only with ProposerKind "unknown"):
	// ProvenanceUnvouchedCommits holds the change for two people, anything else (or nothing) denies it (DG-PROVENANCE).
	// UnvouchedCommits are the commits it names, with ProvenanceUnvouchedCommits only.
	ProvenanceReason string
	UnvouchedCommits []string
	// Source is the people behind the change (source pull request authors and mergers, the promoter); nil = none sent.
	Source    *SourcePeople
	Owner     string // the app's owner group; "" = the core looks it up
	Protected bool
	// Enforcement is how the provider applies the decision: "" or EnforcementEnforce (the default: the change is
	// opened, held or cleared) or EnforcementRecordOnly (the change is classified and recorded with what it would have
	// decided, and never opened, held, cleared or counted as cleared).
	Enforcement  string
	TreeDigest   string
	Paths        []string
	LinesChanged int64
	Objects      []ObjectChange
	Checks       Checks
	Policy       map[string]any // the repo's clearance.yaml at head, if any (nil = none)
	PolicyCommit string         // the commit that last changed that clearance.yaml ("" = not said)
	Admission    *Admission     // the verifier's offline admission result (nil = none sent)
	Agent        *string
	// TaskID is the run's task, when an agent's run proposed the change (Autopilot's task_id), for correlation.
	TaskID *string
	// Definition is an agent definition's release: {name, path, old, new}; old nil = a new agent, new nil = removed.
	Definition map[string]any
	// Subject is a saved Terraform plan (kind terraform-plan); nil for a manifest tree or a definition release,
	// which treeDigest and objects (or definition) describe.
	Subject *Subject
	// Description is the change of a kind loaded from a pack (SDK-2): a clearance.change-description/v1 whose
	// target and source are the request's app, env, cluster, repo, pr, head and base. nil for every other change.
	Description *describe.Description
	// ApplyPath is the apply path the provider declares (SDK-10, D-8): github-environment, role-trust, admission or
	// none; "" when it declares none (the Terraform gate, `clearance register`, an older SDK).
	ApplyPath string
	// loaded is the description's kind, set by Register from the kinds in force before it classifies.
	loaded *kinds.Loaded
	// applyPath is the declared apply path as the core found it, set by Register before it classifies (nil when none
	// is declared).
	applyPath *applypath.Result
	// modelFrom is where Register filled the From of a plugin's added model values from (CF-43, fillLastModel),
	// keyed by modelKey; the reason names it. nil when nothing was filled.
	modelFrom map[string]modelSource
}

// treeKind says whether the change binds to a manifest tree (a manifest-tree change or a definition release), so
// its treeDigest may be a placeholder.
func (r ChangeRequest) treeKind() bool {
	k := r.Kind()
	return k == KindManifestTree || k == KindDefinition
}

// Kind is the subject's kind: terraform-plan, definition or manifest-tree.
func (r ChangeRequest) Kind() string {
	switch {
	case r.Description != nil:
		return r.Description.Subject.Kind
	case r.Subject != nil:
		return r.Subject.Kind
	case r.Definition != nil:
		return KindDefinition
	}
	return KindManifestTree
}

// ID is "ch-" + the first 16 hex of sha256 over the JSON array ["change", repo, pr, head, app, env, cluster], pr as a
// JSON number (json.Marshal of a []any): a change is one commit of one repository for one application, environment
// and cluster, so two Applications (or environments, or clusters) rendered from one commit are two changes. A change
// registered by a release before 0.69.1 keeps the id it was stored under, sha256("repo#pr@head").
//
// A saved Terraform plan is registered once per repository, workspace and plan (G-TF-2): its id is of sha256 over the
// JSON array ["terraform-plan", repo, backend, key, name, planDigest], so the same plan registered again (from another
// job, PR or commit) is the same change, and two workspaces planned at one commit are two changes. A terraform-plan
// subject without a workspace keeps sha256("repo#pr@head").
func (r ChangeRequest) ID() string {
	var key []byte
	switch s := r.Subject; {
	case s != nil && s.Kind == KindTerraformPlan && s.Workspace != nil:
		key, _ = json.Marshal([]string{KindTerraformPlan, r.Repo, s.Workspace.Backend, s.Workspace.Key, s.Workspace.Name, s.PlanDigest})
	case s != nil && s.Kind == KindTerraformPlan:
		key = []byte(fmt.Sprintf("%s#%d@%s", r.Repo, r.PR, r.Head))
	case r.Description != nil:
		// A kind's change is one description of one commit for one target: its kind and root are in its id, so a
		// change described again with other items is another change.
		ds := r.Description.Subject
		key, _ = json.Marshal([]any{"change-description", ds.Kind, ds.Version, r.Repo, r.PR, r.Head, r.App, r.Env, r.Cluster, ds.Root})
	default:
		key, _ = json.Marshal([]any{"change", r.Repo, r.PR, r.Head, r.App, r.Env, r.Cluster})
	}
	h := sha256.Sum256(key)
	return "ch-" + hex.EncodeToString(h[:])[:16]
}

// The enforcement values a registration may carry.
const (
	EnforcementEnforce    = "enforce"
	EnforcementRecordOnly = "record-only"
)

var requestKeys = setOf("enforcement", "app", "env", "cluster", "repo", "pr", "head", "base", "proposer", "proposerKind", "provenanceReason", "unvouchedCommits", "source", "owner",
	"protected", "treeDigest", "paths", "linesChanged", "objects", "checks", "policy", "policyCommit", "admission", "agent", "taskId", "definition", "subject",
	"description", "applyPath")
var objectKeys = setOf("apiVersion", "kind", "namespace", "name", "op", "fields", "images", "digest", "values")
var definitionKeys = setOf("name", "path", "old", "new")

func setOf(xs ...string) map[string]bool {
	m := map[string]bool{}
	for _, x := range xs {
		m[x] = true
	}
	return m
}

func unknownKey(m map[string]any, allowed map[string]bool) string {
	var unknown []string
	for k := range m {
		if !allowed[k] {
			unknown = append(unknown, k)
		}
	}
	if len(unknown) == 0 {
		return ""
	}
	sort.Strings(unknown)
	return unknown[0]
}

// ParseRequest is ChangeRequest.from_dict, with one deliberate tightening: an unknown field is refused (strict
// decoding), where gate.py ignored it. A terraform-plan subject (G-TF-1) needs no cluster and no treeDigest (the
// change's tree digest is the plan's digest; a treeDigest that is not it is refused), and has no objects or
// definition. A definition release has no objects either. schemas/change-request.schema.json is the same shape.
func ParseRequest(v any) (ChangeRequest, error) {
	d, ok := v.(map[string]any)
	if !ok {
		return ChangeRequest{}, bad("the body is a JSON object")
	}
	if k := unknownKey(d, requestKeys); k != "" {
		return ChangeRequest{}, bad("unknown field %s", pycompat.Repr(k))
	}
	var desc *describe.Description
	if v := d["description"]; v != nil {
		dd, err := parseDescription(d, v)
		if err != nil {
			return ChangeRequest{}, err
		}
		desc, d = dd.desc, dd.body
	}
	var plan *Subject
	if v := d["subject"]; v != nil {
		p, err := parsePlanSubject(v)
		if err != nil {
			return ChangeRequest{}, err
		}
		plan = p
	}
	var err error
	s := func(k string, rx interface{ MatchString(string) bool }, required bool, def string) string {
		if err != nil {
			return ""
		}
		val, present := d[k]
		if !present {
			val = def
		}
		if (val == nil || val == "") && !required {
			return def
		}
		str, isStr := val.(string)
		if !isStr || str == "" || (rx != nil && !rx.MatchString(str)) {
			err = bad("%s is missing or malformed", k)
			return ""
		}
		return str
	}
	for _, c := range []struct {
		k   string
		max int
	}{{"repo", MaxRepo}, {"owner", MaxOwner}} {
		v, _ := d[c.k].(string)
		if lerr := evidence.CheckIdentifier(c.k, v, c.max); lerr != nil {
			return ChangeRequest{}, bad("%s", lerr)
		}
	}
	r := ChangeRequest{Subject: plan, Description: desc}
	r.App, r.Env, r.Cluster = s("app", nameRx, true, ""), s("env", nameRx, true, ""), s("cluster", nameRx, plan == nil && desc == nil, "")
	r.Repo, r.Head = strings.ToLower(s("repo", repoRx, true, "")), s("head", shaRx, true, "")
	r.Base = s("base", shaRx, false, "")
	if err != nil {
		return r, err
	}
	pr, isInt := pycompat.AsInt(d["pr"])
	if !isInt || pr < 0 {
		return r, bad("pr is a non-negative integer (0: no pull request)")
	}
	r.PR = pr
	r.Proposer = s("proposer", principalRx, true, "")
	r.ProposerKind = s("proposerKind", nil, false, "person")
	if err != nil {
		return r, err
	}
	if !slices.Contains(ProposerKinds, r.ProposerKind) {
		return r, bad("proposerKind is person, agent, system or unknown")
	}
	if perr := parseProvenanceReason(d, &r); perr != nil {
		return r, perr
	}
	if v := d["source"]; v != nil {
		src, serr := parseSource(v)
		if serr != nil {
			return r, serr
		}
		r.Source = src
	}
	r.Owner = s("owner", groupRx, false, "")
	if err != nil {
		return r, err
	}
	r.Protected = true
	if v, present := d["protected"]; present {
		b, isBool := v.(bool)
		if !isBool {
			return r, bad("protected is a boolean")
		}
		r.Protected = b
	}
	if v, present := d["enforcement"]; present && v != nil {
		str, isStr := v.(string)
		if !isStr || (str != EnforcementEnforce && str != EnforcementRecordOnly) {
			return r, bad("enforcement is %s or %s", EnforcementEnforce, EnforcementRecordOnly)
		}
		r.Enforcement = str
	}
	if v, present := d["applyPath"]; present && v != nil {
		str, isStr := v.(string)
		if !isStr || !applypath.Valid(str) {
			return r, bad("applyPath is one of %s", strings.Join(applypath.Declared, ", "))
		}
		r.ApplyPath = str
	}
	r.TreeDigest = s("treeDigest", nil, plan == nil && desc == nil, "")
	if err != nil {
		return r, err
	}
	if plan != nil {
		if r.TreeDigest != "" && bareHex(r.TreeDigest) != plan.PlanDigest {
			return r, bad("treeDigest is the plan's digest (subject.planDigest) or absent")
		}
		r.TreeDigest = plan.PlanDigest
	}
	if desc != nil {
		if _, present := d["treeDigest"]; present { // the key, as the schema refuses it: "" and null too
			return r, bad("a described change binds to description.subject.root: send no treeDigest")
		}
		r.TreeDigest = desc.Subject.Root
	}
	if !treeRx.MatchString(r.TreeDigest) {
		return r, bad("treeDigest is a sha256")
	}
	paths, okp := listOfStrings(d, "paths", func(s string) bool { return s != "" })
	if !okp || len(paths) > MaxPaths {
		return r, bad("paths is a list of at most %d strings", MaxPaths)
	}
	r.Paths = paths
	if v, present := d["linesChanged"]; present {
		n, isInt := pycompat.AsInt(v)
		if !isInt || n < 0 {
			return r, bad("linesChanged is a non-negative integer")
		}
		r.LinesChanged = n
	}
	rawObjects := []any{}
	if v, present := d["objects"]; present {
		l, isList := v.([]any)
		if !isList {
			return r, bad("objects is a list of at most %d", MaxObjects)
		}
		rawObjects = l
	}
	if len(rawObjects) > MaxObjects {
		return r, bad("objects is a list of at most %d", MaxObjects)
	}
	r.Objects = []ObjectChange{}
	for _, raw := range rawObjects {
		o, isMap := raw.(map[string]any)
		if !isMap {
			return r, bad("objects[] are objects")
		}
		if k := unknownKey(o, objectKeys); k != "" {
			return r, bad("objects[] has an unknown field %s", pycompat.Repr(k))
		}
		op := any("changed")
		if v, present := o["op"]; present {
			op = v
		}
		opS, _ := op.(string)
		if !slices.Contains(ops, opS) {
			return r, bad("objects[].op is added, changed, removed or unchanged")
		}
		fields, okf := listOfStrings(o, "fields", func(s string) bool { return strings.HasPrefix(s, "/") })
		if !okf || len(fields) > MaxFields {
			return r, bad("objects[].fields is a list of at most %d JSON pointers", MaxFields)
		}
		images, oki := listOfStrings(o, "images", func(string) bool { return true })
		if !oki {
			return r, bad("objects[].images is a list of strings")
		}
		for _, k := range []string{"apiVersion", "kind", "name"} {
			if str, isStr := o[k].(string); !isStr || str == "" {
				return r, bad("objects[].%s is required", k)
			}
		}
		ns := ""
		if v, present := o["namespace"]; present {
			str, isStr := v.(string)
			if !isStr {
				return r, bad("objects[].namespace is a string")
			}
			ns = str
		}
		digest := ""
		if v, present := o["digest"]; present {
			str, isStr := v.(string)
			if !isStr {
				return r, bad("objects[].digest is a string")
			}
			digest = str
		}
		values, okv := parseValues(o["values"])
		if !okv {
			return r, bad("objects[].values is a list of at most %d {field, from, to} strings", MaxFieldValues)
		}
		r.Objects = append(r.Objects, ObjectChange{o["apiVersion"].(string), o["kind"].(string), ns, o["name"].(string), opS, fields, images, digest, values})
	}
	r.Checks = Checks{}
	if v, present := d["checks"]; present {
		m, isMap := v.(map[string]any)
		if !isMap {
			return r, bad("checks is an object of strings")
		}
		for k, x := range m {
			str, isStr := x.(string)
			if !isStr {
				return r, bad("checks is an object of strings")
			}
			r.Checks[k] = str
		}
	}
	if v := d["policy"]; v != nil {
		m, isMap := v.(map[string]any)
		if !isMap {
			return r, bad("policy (clearance.yaml) is an object")
		}
		r.Policy = m
	}
	if v := d["policyCommit"]; v != nil && v != "" {
		str, isStr := v.(string)
		if !isStr || !shaRx.MatchString(str) {
			return r, bad("policyCommit is the 40-hex commit that last changed clearance.yaml")
		}
		if r.Policy == nil {
			return r, bad("policyCommit names the commit of the clearance.yaml sent as policy; there is none")
		}
		r.PolicyCommit = str
	}
	if v := d["admission"]; v != nil {
		a, aerr := parseAdmission(v)
		if aerr != nil {
			return r, aerr
		}
		// The admission result is a check result: checks.admission, when sent, is its verdict.
		if cur, present := r.Checks["admission"]; present && cur != a.Verdict {
			return r, bad("checks.admission (%s) is not admission.verdict (%s)", pycompat.Repr(cur), pycompat.Repr(a.Verdict))
		}
		r.Checks["admission"] = a.Verdict
		r.Admission = a
	}
	if v := d["agent"]; v != nil {
		str, isStr := v.(string)
		if !isStr || !nameRx.MatchString(str) {
			return r, bad("agent is an agent name")
		}
		r.Agent = &str
	}
	if v := d["taskId"]; v != nil {
		str, isStr := v.(string)
		if !isStr || !taskRx.MatchString(str) {
			return r, bad("taskId is a task id (1 to 128 of A-Z a-z 0-9 . _ : -)")
		}
		r.TaskID = &str
	}
	if v := d["definition"]; v != nil {
		m, isMap := v.(map[string]any)
		name, isStr := m["name"].(string)
		if !isMap || !isStr || !nameRx.MatchString(name) {
			return r, bad("definition is {name, path, old, new}")
		}
		if k := unknownKey(m, definitionKeys); k != "" {
			return r, bad("definition has an unknown field %s", pycompat.Repr(k))
		}
		for _, k := range []string{"old", "new"} {
			if x := m[k]; x != nil {
				if _, isMap := x.(map[string]any); !isMap {
					return r, bad("definition.%s is the definition document or null", k)
				}
			}
		}
		if m["old"] == nil && m["new"] == nil {
			return r, bad("definition needs old or new")
		}
		r.Definition = m
	}
	if plan != nil && (len(r.Objects) > 0 || r.Definition != nil) {
		return r, bad("a terraform-plan change lists its resources in subject.resources, not objects or definition")
	}
	if r.Definition != nil && len(r.Objects) > 0 {
		return r, bad("a definition release is described by its old and new documents, not objects")
	}
	if desc != nil && (plan != nil || len(r.Objects) > 0 || r.Definition != nil) {
		return r, bad("a described change lists its items in description.items, not subject, objects or definition")
	}
	return r, nil
}

type parsedDescription struct {
	desc *describe.Description
	body map[string]any
}

// parseDescription reads a request's description (SDK-2): a clearance.change-description/v1 of a kind loaded from a
// pack. The request's app, env, cluster, repo, pr, head and base are the description's target and source: each may
// be left out of the request (it is taken from the description) and, when sent, must be the description's. The
// built-in kinds register in their own shapes (treeDigest and objects, or subject), never as a description.
func parseDescription(d map[string]any, v any) (parsedDescription, error) {
	desc, err := describe.Parse(v)
	if err != nil {
		return parsedDescription{}, gerr("DG-DESCRIPTION", "description: "+err.Error(), "send one clearance.change-description/v1 document", 400)
	}
	if _, builtin := kinds.BuiltinNames[desc.Subject.Kind]; builtin {
		return parsedDescription{}, bad("description: a %s change registers in its own request shape, not as a description", desc.Subject.Kind)
	}
	body := make(map[string]any, len(d)+7)
	for k, x := range d {
		body[k] = x
	}
	from := map[string]any{"app": desc.Target.App, "env": desc.Target.Environment, "cluster": desc.Target.Scope,
		"repo": desc.Source.Repo, "head": desc.Source.Commit, "base": desc.Source.Base}
	for _, k := range sortedKeys(from) {
		want := from[k].(string)
		got, sent := body[k]
		if !sent || got == nil {
			if want != "" {
				body[k] = want
			}
			continue
		}
		if g, isStr := got.(string); !isStr || (g != want && !(k == "repo" && strings.EqualFold(g, want))) {
			return parsedDescription{}, bad("%s is the description's (%s): send it once, or the same", k, pycompat.Repr(want))
		}
	}
	if got, sent := body["pr"]; sent && got != nil {
		if n, isInt := pycompat.AsInt(got); !isInt || n != desc.Source.PR {
			return parsedDescription{}, bad("pr is the description's source.pr (%d)", desc.Source.PR)
		}
	} else {
		body["pr"] = json.Number(fmt.Sprint(desc.Source.PR))
	}
	return parsedDescription{desc, body}, nil
}

// parseProvenanceReason reads provenanceReason and unvouchedCommits (docs/gate.md, Unvouched commits). Each is
// absent when missing, null or empty. provenanceReason is one of ProvenanceReasons and is sent only with proposerKind
// "unknown" (it says why the proposer is unknown); unvouched-commits needs unvouchedCommits (1 to MaxUnvouchedCommits
// distinct 40-hex commits), and unvouchedCommits needs unvouched-commits.
func parseProvenanceReason(d map[string]any, r *ChangeRequest) error {
	if v := d["provenanceReason"]; v != nil && v != "" {
		str, isStr := v.(string)
		if !isStr || !slices.Contains(ProvenanceReasons, str) {
			return bad("provenanceReason is %s", strings.Join(ProvenanceReasons, " or "))
		}
		if r.ProposerKind != "unknown" {
			return bad("provenanceReason says why the proposer is unknown: it is sent only with proposerKind unknown")
		}
		r.ProvenanceReason = str
	}
	commits, ok := listOfStrings(d, "unvouchedCommits", shaRx.MatchString)
	if d["unvouchedCommits"] == nil {
		commits, ok = nil, true
	}
	if !ok || len(commits) > MaxUnvouchedCommits {
		return bad("unvouchedCommits is a list of at most %d 40-hex commits", MaxUnvouchedCommits)
	}
	seen := map[string]bool{}
	for _, c := range commits {
		if seen[c] {
			return bad("unvouchedCommits lists %s twice", c)
		}
		seen[c] = true
	}
	switch {
	case r.ProvenanceReason == ProvenanceUnvouchedCommits && len(commits) == 0:
		return bad("provenanceReason unvouched-commits names its commits in unvouchedCommits (at least one)")
	case r.ProvenanceReason != ProvenanceUnvouchedCommits && len(commits) > 0:
		return bad("unvouchedCommits is sent only with provenanceReason unvouched-commits")
	}
	if len(commits) > 0 {
		r.UnvouchedCommits = commits
	}
	return nil
}

// listOfStrings reads an optional list of strings (default empty); ok is false when it is not one, or an item
// fails want.
func listOfStrings(d map[string]any, k string, want func(string) bool) ([]string, bool) {
	v, present := d[k]
	if !present {
		return []string{}, true
	}
	l, isList := v.([]any)
	if !isList {
		return nil, false
	}
	out := make([]string, 0, len(l))
	for _, x := range l {
		s, isStr := x.(string)
		if !isStr || !want(s) {
			return nil, false
		}
		out = append(out, s)
	}
	return out, true
}

// parseValues reads objects[].values: absent is none; each entry is {field (a JSON pointer), from, to}, strings, with
// no other key.
func parseValues(v any) ([]FieldValue, bool) {
	if v == nil {
		return nil, true
	}
	l, isList := v.([]any)
	if !isList || len(l) > MaxFieldValues {
		return nil, false
	}
	out := make([]FieldValue, 0, len(l))
	for _, raw := range l {
		m, isMap := raw.(map[string]any)
		if !isMap || unknownKey(m, setOf("field", "from", "to")) != "" {
			return nil, false
		}
		var fv FieldValue
		for k, dst := range map[string]*string{"field": &fv.Field, "from": &fv.From, "to": &fv.To} {
			x, present := m[k]
			if !present {
				continue
			}
			str, isStr := x.(string)
			if !isStr || len(str) > MaxValueLen {
				return nil, false
			}
			*dst = str
		}
		// Whatever the client sent, no URL credential is kept: the stored change, its description and every output
		// that carries the objects hold the redacted value, as the reason does.
		fv.From, fv.To = redactURL(fv.From), redactURL(fv.To)
		if !strings.HasPrefix(fv.Field, "/") {
			return nil, false
		}
		out = append(out, fv)
	}
	return out, true
}
