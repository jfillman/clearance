package gate

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/jfillman/clearance/client"
	gatecore "github.com/jfillman/clearance/internal/gate"
)

// ErrKindNotRegistrable is a description of a kind the core cannot register yet: until the core loads kind packs
// (SDK-2), POST /v1/clearances takes the two built-in kinds only, manifest-tree and terraform-plan.
var ErrKindNotRegistrable = errors.New("gate: the core registers manifest-tree and terraform-plan changes only")

// changeRequest is the registration of d: the request the core takes today, built with the core's own mapping from
// items back to objects and resource changes (internal/gate ItemObject, ItemResource), so it is the inverse of how the
// core describes a request.
func changeRequest(d *Description, p Provenance) (*client.ChangeRequest, error) {
	if err := d.Validate(); err != nil {
		return nil, err
	}
	if _, err := d.VerifyRoot(); err != nil {
		return nil, err
	}
	if p.Proposer == "" {
		return nil, errors.New("gate: Provenance.Proposer is required")
	}
	// The mapping reads facts and attrs as JSON decodes them; a gate may have built them from Go types
	// (map[string]string, []string). Read them as the core will: through their JSON.
	raw, err := json.Marshal(d)
	if err != nil {
		return nil, err
	}
	var wire Description
	if err := json.Unmarshal(raw, &wire); err != nil {
		return nil, err
	}
	d = &wire
	req := &client.ChangeRequest{
		App: d.Target.App, Env: d.Target.Environment, Cluster: d.Target.Scope,
		Repo: d.Source.Repo, PR: d.Source.PR, Head: d.Source.Commit, Base: d.Source.Base,
		Proposer: p.Proposer, ProposerKind: p.ProposerKind, ProvenanceReason: p.ProvenanceReason,
		UnvouchedCommits: p.UnvouchedCommits, Source: p.Source,
		Protected: true, // the core decides what it protects; false is refused (DG-PROTECTED)
		Paths:     []string{}, Objects: []client.ObjectChange{}, Checks: map[string]string{},
	}
	for k, v := range p.Checks {
		req.Checks[k] = v
	}
	if p.Agent != "" {
		req.Agent = client.String(p.Agent)
	}
	if p.TaskID != "" {
		req.TaskID = client.String(p.TaskID)
	}
	switch d.Subject.Kind {
	case KindManifestTree:
		req.TreeDigest = d.Subject.Root
		for _, it := range d.Items {
			o := gatecore.ItemObject(it)
			oc := client.ObjectChange{APIVersion: o.APIVersion, Kind: o.Kind, Namespace: o.Namespace, Name: o.Name, Op: o.Op,
				Fields: o.Fields, Images: o.Images, Digest: o.Digest}
			for _, v := range o.Values {
				oc.Values = append(oc.Values, client.FieldValue{Field: v.Field, From: v.From, To: v.To})
			}
			req.Objects = append(req.Objects, oc)
		}
	case KindTerraformPlan:
		s, err := planSubject(d)
		if err != nil {
			return nil, err
		}
		req.Subject = s
	default:
		return nil, fmt.Errorf("%w (this is %s)", ErrKindNotRegistrable, d.Subject.Kind)
	}
	return req, nil
}

// planSubject is a terraform-plan description's request subject: its facts as the core maps them (planJsonDigest,
// variableSetDigest, workspace, versions, targeted), its items as resource changes and the summary the items give.
func planSubject(d *Description) (*client.PlanSubject, error) {
	f := d.Subject.Facts
	str := func(m map[string]any, k string) string { s, _ := m[k].(string); return s }
	ws, _ := f["workspace"].(map[string]any)
	vs, _ := f["versions"].(map[string]any)
	if ws == nil || vs == nil {
		return nil, errors.New("gate: a terraform-plan description's facts carry workspace and versions")
	}
	s := &client.PlanSubject{Kind: KindTerraformPlan, PlanDigest: d.Subject.Root,
		PlanJSONDigest: str(f, "planJsonDigest"), VariableSetDigest: str(f, "variableSetDigest"),
		Workspace: client.PlanWorkspace{Backend: str(ws, "backend"), Key: str(ws, "key"), Name: str(ws, "name")},
		Versions:  client.PlanVersions{Terraform: str(vs, "terraform"), Providers: map[string]string{}},
		Resources: []client.PlanResource{}}
	if ps, ok := vs["providers"].(map[string]any); ok {
		for k, v := range ps {
			if sv, ok := v.(string); ok {
				s.Versions.Providers[k] = sv
			}
		}
	}
	s.Targeted, _ = f["targeted"].(bool)
	for _, it := range d.Items {
		r := gatecore.ItemResource(it)
		s.Resources = append(s.Resources, client.PlanResource{Address: r.Address, Type: r.Type, Actions: r.Actions,
			Fields: r.Fields, ActionReason: r.ActionReason})
	}
	sum := d.Summarize()
	s.Summary = client.PlanSummary{Create: sum.Create, Update: sum.Update, Replace: sum.Replace, Destroy: sum.Delete,
		DestroyedAddresses: sum.Deleted}
	return s, nil
}
