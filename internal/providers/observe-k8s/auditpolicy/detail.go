package auditpolicy

import "slices"

// dropped are the kinds the shipped template records nothing of, whoever writes them: the cluster's own bookkeeping. A test
// holds the list to the template's rule. No resources: the whole group.
var dropped = []GroupResource{
	{Group: "", Resources: []string{"events", "endpoints"}},
	{Group: "events.k8s.io"},
	{Group: "discovery.k8s.io", Resources: []string{"endpointslices"}},
	{Group: "coordination.k8s.io", Resources: []string{"leases"}},
}

// Dropped: the shipped template drops writes of this resource, by group and resource; a custom resource of the same name in
// another group is not one.
func Dropped(group, resource string) bool {
	return slices.ContainsFunc(dropped, func(gr GroupResource) bool {
		return gr.Group == group && (len(gr.Resources) == 0 || slices.Contains(gr.Resources, resource))
	})
}

// detailProbes are the writes Undetailed tries: a workload, and a custom resource no policy names (so a policy that lists
// the groups it records with bodies, and not the rest, is found).
var detailProbes = []struct{ Group, Resource string }{{"apps", "deployments"}, {"example.com", "widgets"}}

// Undetailed names the namespaces, of those given, where the policy records a write without the object: a create, an
// update or a patch of a deployment or of a custom resource, by an ordinary service account, that does not come out at
// Request or RequestResponse. The order is the caller's; a namespace is named once. None means each is recorded with its
// content, as far as these probes go: a policy may still drop one kind, or one user.
func Undetailed(p *Policy, namespaces []string) []string {
	var out []string
	for _, ns := range namespaces {
		if !slices.Contains(out, ns) && !p.detailed(ns) {
			out = append(out, ns)
		}
	}
	return out
}

func (p *Policy) detailed(ns string) bool {
	for _, pr := range detailProbes {
		for _, verb := range []string{"create", "update", "patch"} {
			lvl := p.Evaluate(Request{User: "system:serviceaccount:" + ns + ":example-controller",
				Groups: []string{"system:serviceaccounts", "system:serviceaccounts:" + ns, "system:authenticated"},
				Verb:   verb, APIGroup: pr.Group, Resource: pr.Resource, Ns: ns, Name: "example"})
			if lvl != LevelRequest && lvl != LevelRequestResponse {
				return false
			}
		}
	}
	return true
}
