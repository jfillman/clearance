package auditpolicy

import (
	"reflect"
	"slices"
	"testing"
)

// The shipped template records the namespaces it was rendered with, and the one left out is named.
func TestUndetailedNamesTheNamespaceLeftOut(t *testing.T) {
	p := render(t, "shop", "payments")
	if got := Undetailed(p, []string{"shop", "payments"}); len(got) != 0 {
		t.Errorf("rendered with both, got %v", got)
	}
	if got := Undetailed(p, []string{"shop", "orders", "payments", "orders"}); !slices.Equal(got, []string{"orders"}) {
		t.Errorf("got %v, want orders, once", got)
	}
	if got := Undetailed(render(t), []string{"shop"}); !slices.Equal(got, []string{"shop"}) {
		t.Errorf("rendered with no namespace, got %v", got)
	}
}

// The Go list is the template's own rule: the None rule, for every user and verb, that names the core group's events.
func TestDroppedIsTheTemplatesRule(t *testing.T) {
	var found [][]GroupResource
	for _, r := range render(t, "shop").Rules {
		if r.Level == None && len(r.Verbs)+len(r.Users)+len(r.UserGroups)+len(r.Namespaces)+len(r.NonResourceURLs) == 0 &&
			slices.ContainsFunc(r.Resources, func(g GroupResource) bool { return g.Group == "" && slices.Contains(g.Resources, "events") }) {
			found = append(found, r.Resources)
		}
	}
	if len(found) != 1 || !reflect.DeepEqual(found[0], dropped) {
		t.Fatalf("the template drops %+v, the list is %+v", found, dropped)
	}
	for _, c := range []struct {
		group, resource string
		want            bool
	}{{"", "events", true}, {"events.k8s.io", "events", true}, {"events.k8s.io", "anything", true}, {"coordination.k8s.io", "leases", true},
		{"example.com", "leases", false}, {"example.com", "events", false}, {"", "leases", false}, {"discovery.k8s.io", "other", false}} {
		if got := Dropped(c.group, c.resource); got != c.want {
			t.Errorf("%q %q: %v", c.group, c.resource, got)
		}
	}
}

// Every probe counts: a policy that misses one verb, or the custom resources, does not record the namespace's content.
func TestUndetailedHoldsEveryProbe(t *testing.T) {
	const head = "apiVersion: audit.k8s.io/v1\nkind: Policy\nrules:\n"
	for name, c := range map[string]struct {
		rules   string
		missing bool
	}{
		"Request is enough":     {"  - level: Request\n    namespaces: [shop]\n", false},
		"patch is at Metadata":  {"  - {level: Metadata, verbs: [patch]}\n  - {level: RequestResponse, namespaces: [shop]}\n", true},
		"update is dropped":     {"  - {level: RequestResponse, namespaces: [shop], verbs: [create, patch]}\n", true},
		"only the named groups": {"  - level: RequestResponse\n    resources: [{group: apps}]\n  - level: Metadata\n", true},
		"service accounts are at Metadata": {"  - {level: Metadata, userGroups: [\"system:serviceaccounts\"]}\n" +
			"  - {level: RequestResponse, namespaces: [shop]}\n", true},
	} {
		p, err := Parse([]byte(head + c.rules))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := Undetailed(p, []string{"shop"}); (len(got) > 0) != c.missing {
			t.Errorf("%s: got %v", name, got)
		}
	}
}
