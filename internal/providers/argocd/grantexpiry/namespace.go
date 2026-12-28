package grantexpiry

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/jfillman/clearance/internal/product"
	agent "github.com/jfillman/clearance/internal/providers/argocd/agent"
)

// NamespaceMeta is what the rule for a protected Namespace compares.
type NamespaceMeta struct {
	Name            string            `json:"name"`
	Labels          map[string]string `json:"labels"`
	Annotations     map[string]string `json:"annotations"`
	Finalizers      []string          `json:"finalizers"`
	OwnerReferences []any             `json:"ownerReferences"`
}

// notCompared are the annotations that change with nearly every sync, beside the gate's own stamps.
var notCompared = []string{"argocd.argoproj.io/tracking-id", "kubectl.kubernetes.io/last-applied-configuration"}

// gateStamps are the gate's stamps, without their prefix.
var gateStamps = []string{"rendered", "tree", "grant", "release"}

func compared(ann map[string]string, m product.Migration) map[string]string {
	out := map[string]string{}
	for k, v := range ann {
		skip := slices.Contains(notCompared, k)
		for _, s := range gateStamps {
			skip = skip || k == product.LegacyDomain+"/"+s || (m.Active() && k == m.Names.Key(s))
		}
		if !skip {
			out[k] = v
		}
	}
	return out
}

func sameMap(a, b map[string]string) bool {
	return len(a) == 0 && len(b) == 0 || reflect.DeepEqual(a, b)
}

// NamespaceChecked is whether the UPDATE of a Namespace from old to obj needs a grant, as the policy clearance-protected-namespace
// says (its variable `checked`): the gate renders the Namespace, and a label, an annotation, a finalizer or an owner reference
// changes. The spec is not compared: the API server keeps the old one on this kind of write.
func NamespaceChecked(old, obj NamespaceMeta, m product.Migration) bool {
	was := stampUnderLegacyKey(old.Annotations, m)[agent.AnnRendered] != ""
	is := stampUnderLegacyKey(obj.Annotations, m)[agent.AnnRendered] != ""
	if !was && !is {
		return false
	}
	return !is || !sameMap(old.Labels, obj.Labels) || !sameMap(compared(old.Annotations, m), compared(obj.Annotations, m)) ||
		!slices.Equal(old.Finalizers, obj.Finalizers) ||
		len(old.OwnerReferences)+len(obj.OwnerReferences) > 0 && !reflect.DeepEqual(old.OwnerReferences, obj.OwnerReferences)
}

// DecideNamespace is the decision for the UPDATE of a protected Namespace that NamespaceChecked says needs a grant. It is Decide with
// one difference: with no active grant the write is allowed, as in the policy (its binding's parameterNotFoundAction is Allow).
func DecideNamespace(obj NamespaceMeta, active []agent.Grant, now time.Time, skew time.Duration, m product.Migration) Verdict {
	if len(active) == 0 {
		return Verdict{Allowed: true, Reason: "no active ClearanceGrant in the namespace"}
	}
	return Decide(Object{APIVersion: "v1", Kind: "Namespace", Name: obj.Name, Annotations: stampUnderLegacyKey(obj.Annotations, m)},
		active, now, skew, Pins{})
}

// isNamespace is whether the request is about a Namespace itself. The API server then sends its name as the namespace too.
func (r *request) isNamespace() bool {
	return r.Resource != nil && r.Resource.Group == "" && strings.EqualFold(r.Resource.Resource, "namespaces")
}

func (h *Handler) reviewNamespace(r *request) Verdict {
	var old, obj struct {
		Metadata NamespaceMeta `json:"metadata"`
	}
	if json.Unmarshal(r.OldObject, &old) != nil || json.Unmarshal(r.Object, &obj) != nil {
		return Verdict{Reason: "the request carries no readable old and new Namespace"}
	}
	if !NamespaceChecked(old.Metadata, obj.Metadata, h.cfg.Product) {
		return Verdict{Allowed: true, Reason: "nothing in the Namespace changes that needs a grant"}
	}
	grants, ok := h.lookup.Active(obj.Metadata.Name)
	if !ok {
		return Verdict{Reason: "the grant cache is not synced with the API server"}
	}
	return DecideNamespace(obj.Metadata, grants, h.cfg.Now(), h.cfg.Skew, h.cfg.Product)
}
