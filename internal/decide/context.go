package decide

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"

	"cel.dev/cel-go/common/types"
	"cel.dev/cel-go/common/types/ref"
	"cel.dev/cel-go/interpreter"

	"github.com/jfillman/clearance/internal/pycompat"
	"github.com/jfillman/clearance/internal/pyyaml"
	"github.com/jfillman/clearance/internal/scope"
)

var errOverflow = &EvalError{Class: ErrClassValue, Err: errors.New("overflow")}

func celInt(i Int) (ref.Val, error) {
	n, ok := i.Small()
	if !ok {
		return nil, errOverflow // celpy.json_to_cel: ValueError('overflow')
	}
	return types.Int(n), nil
}

// noneOrEmpty is Python's `v in (None, "", [])`.
func noneOrEmpty(v any) bool {
	switch x := v.(type) {
	case nil:
		return true
	case string:
		return x == ""
	case []any:
		return len(x) == 0
	}
	return false
}

func asString(v any, ok bool) (string, bool) {
	if !ok {
		return "", false
	}
	s, isStr := v.(string)
	return s, isStr
}

// tierOf parses a Tier name (T0-T3).
func tierOf(name string) (int, bool) {
	switch name {
	case "T0":
		return 0, true
	case "T1":
		return 1, true
	case "T2":
		return 2, true
	case "T3":
		return 3, true
	}
	return 0, false
}

// maxCallNodes bounds what the files of one call cause together: the values of every text that is read, once for each check
// that reads it, and what a bundle's documents find in them. Past it the call is refused (R000).
const maxCallNodes = 1_000_000

// buildContext is Policy.build_context: the CEL activation for one tool call, and each bundle's document findings.
func (e *engine) buildContext(ctx context.Context, req *EvaluationRequest, args *pycompat.Map) (*activation, *CallInput, [][][]Problem, error) {
	tool := req.Resource.ID
	s := req.Context.Session
	sc := req.Context.Scope
	if sc == nil {
		sc = &Scope{AgentKind: "task"}
	}
	spec := e.b.tools[tool]
	if req.protocol {
		spec = protocolSpec(tool)
	}
	in := &CallInput{Tool: tool, Spec: spec, Args: args, Session: s, Scope: sc, Globs: e.globs}
	if len(sc.Profile) > 0 {
		p, err := pycompat.DecodeJSON(sc.Profile)
		if err != nil {
			return nil, in, nil, &EvalError{Class: ErrClassValue, Err: err}
		}
		in.Profile = p
	}

	var files []any
	if v, ok := args.GetStr("files"); ok {
		if l, isList := v.([]any); isList {
			files = l
		}
	}
	var paths []any
	for _, f := range files {
		if fm, ok := f.(*pycompat.Map); ok {
			p, found := fm.GetStr("path")
			if !found {
				p = ""
			}
			paths = append(paths, p)
		}
	}
	repo, hasRepoStr := asString(args.GetStr("repo"))
	missing := 0
	if spec != nil {
		for _, a := range spec.RequiredArgs {
			if v, ok := args.GetStr(a); !ok || noneOrEmpty(v) {
				missing++
			}
		}
		if spec.WritesFiles && len(paths) == 0 {
			missing++
		}
	}
	service, hasService := asString(args.GetStr("service"))
	rawPath, pathPresent := args.GetStr("path")
	apiPath, hasAPIPath := asString(rawPath, pathPresent)
	if tool == "repo.file.get" {
		if (pathPresent && !hasAPIPath) || (hasAPIPath && (strings.HasPrefix(apiPath, "/") ||
			slices.Contains(strings.Split(apiPath, "/"), "..") || strings.Contains(apiPath, "\\"))) {
			missing++
		}
	}
	if tool == "app.api.get" && (!hasAPIPath || !strings.HasPrefix(apiPath, "/") || strings.Contains(apiPath, "..") ||
		strings.ContainsAny(apiPath, "?#\\")) {
		missing++
	}

	ceiling, ok := tierOf(s.Limits.TierCeiling)
	if !ok {
		return nil, in, nil, &EvalError{Class: ErrClassValue, Err: errors.New("bad tier ceiling")}
	}
	effTier := min(ceiling, req.Subject.Properties.TierCeiling)
	tierVal := 0
	if spec != nil {
		tierVal = spec.Tier
	}
	acting := req.Subject.ID
	if req.Subject.Properties.ActingAs != "" {
		acting = req.Subject.Properties.ActingAs
	}

	budget := pyyaml.NewBudget(maxCallNodes)
	pathViolations, fieldViolations := 0, 0
	if len(paths) > 0 {
		pathViolations = e.globs.PathViolations(paths, sc.DenyPaths)
	}
	if len(files) > 0 {
		n, err := e.fileFieldViolations(ctx, budget, files, sc.FieldDeny, sc.FieldAllow)
		if err != nil {
			return nil, in, nil, err
		}
		fieldViolations = n
	}
	artifactBytes := 0
	if tool == "artifact.put" {
		if c, ok := asString(args.GetStr("content")); ok {
			artifactBytes = pycompat.Len(c)
		}
	}

	act := &activation{slots: e.b.slots, vals: make([]ref.Val, len(e.b.slots))}
	v := act.vals
	v[vToolName] = types.String(tool)
	v[vToolTier] = types.Int(tierVal)
	v[vToolProposeOnly] = types.Bool(spec != nil && spec.ProposeOnly)
	tools := append([]string(nil), s.Limits.Tools...)
	if req.protocol {
		tools = append(tools, tool) // every agent may make a protocol call: R006 is not what refuses it
	}
	sort.Strings(tools)
	v[vEffTools] = types.NewStringList(types.DefaultTypeAdapter, tools)
	v[vEffTier] = types.Int(effTier)
	v[vSessExpired] = types.Bool(s.expired(req.Context.Now))
	v[vSessTripped] = types.Bool(s.Tripped)
	var err error
	for _, b := range [...]struct {
		slot  int
		field string
	}{{vSessToolCallsLeft, "tool_calls"}, {vSessGithubLeft, "github_calls"}, {vSessPRsLeft, "open_prs"}} {
		if v[b.slot], err = celInt(s.remaining(b.field)); err != nil {
			return nil, in, nil, err
		}
	}
	cost := int64(0)
	if spec != nil {
		cost = spec.GithubCost
	}
	v[vCostGithub] = types.Int(cost)
	prs := 0
	if e.b.prTools[tool] {
		prs = 1
	}
	v[vCostPRs] = types.Int(prs)
	v[vOwnsSession] = types.Bool(s.Principal == acting)
	v[vTripwire] = types.Bool(e.b.tripwires[tool])
	v[vKnown] = types.Bool(spec != nil)
	v[vTargetMismatch] = types.Bool(spec != nil && spec.Target == "lower" && e.envTierOf(spec, args) == "upper")
	v[vHasRepo] = types.Bool(hasRepoStr && spec != nil && (spec.WritesFiles || spec.ReadsRepo))
	v[vRepoOK] = types.Bool(repo == "" || e.globs.RepoAllowed(repo, sc.ReposAllow))
	v[vPathViolations] = types.Int(pathViolations)
	v[vFieldViolations] = types.Int(fieldViolations)
	v[vHasService] = types.Bool(tool == "app.api.get" && hasService)
	v[vServiceOK] = types.Bool(service == "" || slices.Contains(sc.APIAllow, service))
	v[vIsChat] = types.Bool(tool == "chat.recv" || tool == "chat.send")
	v[vArtifactBytes] = types.Int(artifactBytes)
	v[vSessionKind] = types.Bool(sc.AgentKind == "session")

	states := make([][][]Problem, len(e.b.bundles))
	for i, cb := range e.b.bundles {
		bad, probs, err := e.bundleContext(ctx, budget, cb, in, files, v)
		if err != nil {
			return nil, in, nil, err
		}
		missing += bad
		states[i] = probs
	}
	v[vMissingArgs] = types.Int(missing)
	return act, in, states, nil
}

// fileFieldViolations counts what the agent's field lists (AF-9a) refuse in the files of a call. A YAML or JSON file needs
// both of its texts, `before` ("" for a new file) and `content`: one that cannot be compared counts as a violation,
// because nobody can say which fields it changes. A file of another name counts only for what can be read from it.
func (e *engine) fileFieldViolations(ctx context.Context, budget *pyyaml.Budget, files []any, deny, allow []string) (int, error) {
	if len(deny) == 0 && len(allow) == 0 {
		return 0, nil
	}
	total := 0
	room := scope.NewRoom()
	for _, f := range files {
		fm, ok := f.(*pycompat.Map)
		if !ok {
			total++
			continue
		}
		strict := structuredFile(fm)
		before, okBefore, err := documents(ctx, budget, fm, "before")
		if err != nil {
			return 0, err
		}
		content, okContent, err := documents(ctx, budget, fm, "content")
		if err != nil {
			return 0, err
		}
		if strict && (!okBefore || !okContent) {
			total++
			continue
		}
		if !strict && (!okContent || !slices.ContainsFunc(content, container)) {
			continue
		}
		for i := range max(len(before), len(content)) {
			b, a := documentAt(before, i), documentAt(content, i)
			if b == nil {
				b = emptyLike(a)
			}
			if a == nil {
				a = emptyLike(b)
			}
			n, err := e.globs.DeniedChanges(b, a, deny, room)
			if err != nil {
				return 0, &EvalError{Class: ErrClassValue, Err: err}
			}
			total += n
			if len(allow) > 0 && (strict || okBefore && container(documentAt(before, i)) && container(a)) {
				changed, err := scope.DiffPointers(b, a, room)
				if err != nil {
					return 0, &EvalError{Class: ErrClassValue, Err: err}
				}
				total += e.globs.FieldOutsideAllow(changed, allow)
			}
		}
	}
	return total, nil
}

// structuredFile says whether a file's name is that of a YAML or JSON file.
func structuredFile(f *pycompat.Map) bool {
	p, _ := asString(f.GetStr("path"))
	p = strings.ToLower(strings.TrimSpace(scope.Normal(p)))
	return strings.HasSuffix(p, ".yaml") || strings.HasSuffix(p, ".yml") || strings.HasSuffix(p, ".json")
}

// documents is the YAML documents of a file's text; ok is false when there is no text or it does not parse. An error
// is a text no answer can be given for (too large, a date that does not exist): the call is refused (R000).
func documents(ctx context.Context, budget *pyyaml.Budget, f *pycompat.Map, field string) (docs []any, ok bool, err error) {
	text, ok := asString(f.GetStr(field))
	if !ok {
		return nil, false, nil
	}
	docs, err = budget.SafeLoadStream(ctx, text)
	var ye *pyyaml.Error
	if errors.As(err, &ye) {
		return nil, false, nil
	}
	return docs, err == nil, err
}

func documentAt(docs []any, i int) any {
	if i < len(docs) {
		return docs[i]
	}
	return nil
}

// emptyLike is what a missing document is compared as: an empty map or list, so that every field of the other counts by
// its own pointer.
func emptyLike(v any) any {
	switch v.(type) {
	case *pycompat.Map:
		return pycompat.NewMap(0)
	case []any:
		return []any{}
	}
	return nil
}

func container(v any) bool {
	switch v.(type) {
	case *pycompat.Map, []any:
		return true
	}
	return false
}

// CallInput is what a bundle's context sees of one tool call.
type CallInput struct {
	Tool    string
	Spec    *ToolSpec // nil: not a registered tool
	Args    *pycompat.Map
	Session *SessionState
	Scope   *Scope
	Profile any // Scope.Profile decoded (a *pycompat.Map), nil when absent
	Globs   *scope.Globs
}

// Decision is a rule's verdict, before the engine adds spend and policy.
type Decision struct {
	Allow    bool
	Rule     string
	Name     string
	Message  string
	Hint     string
	Tier     *int
	Problems []Problem

	uncharged bool // a degraded bundle's refusal: no denial is spent
}

// ctxActivation is the context expressions' variables for one call.
type ctxActivation struct{ vals []ref.Val }

var ctxSlotOf = func() map[string]int {
	m := map[string]int{}
	for i, n := range ctxVarNames {
		m[n] = i
	}
	return m
}()

func (a *ctxActivation) ResolveName(name string) (any, bool) {
	i, ok := ctxSlotOf[name]
	if !ok {
		return nil, false
	}
	return a.vals[i], true
}

func (a *ctxActivation) Parent() interpreter.Activation { return nil }

// varActivation adds a bundle's computed vars (ctx.<name>) to the call's.
type varActivation struct {
	base  *ctxActivation
	names map[string]int
	vals  []ref.Val
}

func (a *varActivation) ResolveName(name string) (any, bool) {
	if i, ok := a.names[name]; ok && a.vals[i] != nil {
		return a.vals[i], true
	}
	return a.base.ResolveName(name)
}

func (a *varActivation) Parent() interpreter.Activation { return nil }

func evalCtx(p *ctxProgram, act interpreter.Activation) (ref.Val, error) {
	out, _, err := p.prg.Eval(act)
	if err != nil {
		return nil, &EvalError{Class: ErrClassCEL, Err: err}
	}
	if types.IsError(out) {
		return nil, &EvalError{Class: ErrClassCEL, Err: fmt.Errorf("%v", out)}
	}
	return out, nil
}

// callActivation is the context expressions' view of a call.
func callActivation(in *CallInput) *ctxActivation {
	vals := make([]ref.Val, nCtx)
	vals[cvToolName] = types.String(in.Tool)
	vals[cvToolKnown] = types.Bool(in.Spec != nil)
	tier, wf, rr := 0, false, false
	if in.Spec != nil {
		tier, wf, rr = in.Spec.Tier, in.Spec.WritesFiles, in.Spec.ReadsRepo
	}
	vals[cvToolTier] = types.Int(tier)
	vals[cvToolWritesFiles] = types.Bool(wf)
	vals[cvToolReadsRepo] = types.Bool(rr)
	vals[cvArgs] = toCEL(in.Args)
	vals[cvProfile] = toCEL(in.Profile)
	return &ctxActivation{vals: vals}
}

// bundleContext computes one bundle's vars (into the rules' activation), its bad-argument count and its
// documents' findings for a call.
func (e *engine) bundleContext(ctx context.Context, budget *pyyaml.Budget, cb *compiledBundle, in *CallInput, files []any, v []ref.Val) (int, [][]Problem, error) {
	base := callActivation(in)
	act := &varActivation{base: base, names: map[string]int{}, vals: make([]ref.Val, len(cb.vars))}
	for i, p := range cb.vars {
		out, err := evalCtx(p, act)
		if err != nil {
			return 0, nil, err
		}
		act.vals[i] = out
		act.names["ctx."+cb.b.Spec.Vars[i].Name] = i
		v[cb.varSlots[i]] = out
	}
	bad := 0
	for _, g := range cb.argChecks {
		w, err := evalCtx(g.when, act)
		if err != nil {
			return 0, nil, err
		}
		if w != types.True {
			continue
		}
		for _, c := range g.checks {
			out, err := evalCtx(c, act)
			if err != nil {
				return 0, nil, err
			}
			if out == types.True {
				bad++
			}
		}
	}
	probs := make([][]Problem, len(cb.b.docs))
	for i, d := range cb.b.docs {
		if missing := cb.b.docMissing[i]; missing != "" {
			if len(files) > 0 && in.Spec != nil && in.Spec.WritesFiles {
				for _, f := range files {
					if fm, ok := f.(*pycompat.Map); ok {
						if p, _ := fm.GetStr("path"); d.Applies(p) {
							return 0, nil, &degradedError{cb.b.unavailableMessage()}
						}
					}
				}
			}
			v[cb.docSlots[i]] = types.Int(0)
			continue
		}
		if len(files) > 0 && in.Spec != nil && in.Spec.WritesFiles {
			found, err := d.Problems(ctx, budget, files)
			if err != nil {
				return 0, nil, err
			}
			for _, q := range found {
				probs[i] = append(probs[i], Problem{Pointer: q.Pointer, Rule: q.Rule, Message: q.Message, Hint: q.Hint})
			}
		}
		v[cb.docSlots[i]] = types.Int(len(probs[i]))
	}
	return bad, probs, nil
}

// appOf is the application a call acts on, from the first bundle whose app expression names one.
func (e *engine) appOf(tool string, args *pycompat.Map) string {
	in := &CallInput{Tool: tool, Spec: e.b.tools[tool], Args: args}
	for _, cb := range e.b.bundles {
		if cb.app == nil {
			continue
		}
		out, err := evalCtx(cb.app, callActivation(in))
		if err != nil {
			continue
		}
		if s, ok := out.(types.String); ok && s != "" {
			return string(s)
		}
	}
	return ""
}
