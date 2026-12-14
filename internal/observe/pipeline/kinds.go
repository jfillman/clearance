package pipeline

import (
	"slices"
	"strings"
)

// singular is a resource name with the plural ending removed: "policies" is "policy", "ingresses" "ingress",
// "rolloutwatches" "rolloutwatch", "widgets" "widget". Kubernetes does not say a custom resource's kind in every audit
// event, and the plural is all there is: this is the best guess at the kind's name, never its capitals. A name ending
// "ses" loses "es" only after a double s ("classes"), so "databases" and "releases" keep their "e".
func singular(resource string) string {
	switch r := resource; {
	case strings.HasSuffix(r, "ies") && len(r) > 3:
		return r[:len(r)-3] + "y"
	case strings.HasSuffix(r, "sses"), strings.HasSuffix(r, "xes"), strings.HasSuffix(r, "ches"), strings.HasSuffix(r, "shes"):
		return r[:len(r)-2]
	default:
		return strings.TrimSuffix(r, "s")
	}
}

// plurals are the resource names a kind's plural can take: lower case plus "s" or "es", or "y" to "ies".
func plurals(kind string) []string {
	l := strings.ToLower(kind)
	out := []string{l + "s", l + "es"}
	if strings.HasSuffix(l, "y") {
		out = append(out, l[:len(l)-1]+"ies")
	}
	return out
}

// kindIs reports whether a rule's kind names the event's object. A kind the object carried, or the pipeline knows for
// the resource, must equal the rule's kind exactly. A guessed kind (KindGuessed) matches when the event's resource is a
// plural of the rule's kind: "rolloutwatches" is a RolloutWatch, "policies" a Policy.
func (e *Event) kindIs(kind string) bool {
	if kind == e.Kind {
		return true
	}
	return e.KindGuessed && e.Resource != "" && kind != "" && slices.Contains(plurals(kind), e.Resource)
}

// kindIn reports whether any of a rule's kinds names the event's object (see kindIs).
func (e *Event) kindIn(kinds []string) bool {
	return slices.ContainsFunc(kinds, e.kindIs)
}

// identity is what revert detection groups an assessment's changes by: the object, the same whether or not an event
// said its kind (Resource differs between the two, see Event.Key).
func (a *Assessment) identity() string {
	if a.ev == nil {
		return a.Resource
	}
	return a.ev.identity()
}
