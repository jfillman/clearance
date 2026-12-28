package grantexpiry

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/product"
	agent "github.com/jfillman/clearance/internal/providers/argocd/agent"
)

// nsCase is one case of the table that the admission policy's test reads too (test_admission.py, run_namespace).
type nsCase struct {
	Name         string        `json:"name"`
	Checked      bool          `json:"checked"`
	StampRemoved bool          `json:"stampRemoved"`
	Domain       bool          `json:"domain"` // a migration to clearance.example, at step 2
	Old          NamespaceMeta `json:"old"`
	New          NamespaceMeta `json:"new"`
}

func nsCases(t *testing.T) []nsCase {
	t.Helper()
	b, err := os.ReadFile("../../../../providers/argocd/crd/testdata/namespace_cases.json")
	if err != nil {
		t.Fatal(err)
	}
	s := strings.NewReplacer(`"H1"`, `"`+h1+`"`, `"H2"`, `"`+h2+`"`).Replace(string(b))
	var out []nsCase
	if err := json.Unmarshal([]byte(s), &out); err != nil {
		t.Fatal(err)
	}
	if len(out) < 20 {
		t.Fatalf("%d cases", len(out))
	}
	return out
}

func nsReq(old, obj NamespaceMeta, op string) map[string]any {
	doc := func(m NamespaceMeta) map[string]any {
		m.Name = "prot"
		return map[string]any{"apiVersion": "v1", "kind": "Namespace", "metadata": m}
	}
	r := map[string]any{"uid": "u-1", "operation": op, "namespace": "prot", "name": "prot",
		"resource": map[string]any{"group": "", "version": "v1", "resource": "namespaces"},
		"userInfo": map[string]any{"username": argo}, "object": doc(obj)}
	if op == "UPDATE" {
		r["oldObject"] = doc(old)
	}
	return r
}

func nsLookup(gs ...agent.Grant) fakeLookup {
	return fakeLookup{synced: true, grants: map[string][]agent.Grant{"prot": gs}}
}

const nsKey = "/Namespace/prot"

func TestTheNamespaceRuleOverTheSharedCases(t *testing.T) {
	n, err := product.New("clearance.example")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range nsCases(t) {
		t.Run(c.Name, func(t *testing.T) {
			cfg := Config{Mode: Enforce, ArgoCDUsers: []string{argo}, Now: func() time.Time { return now }}
			if c.Domain {
				cfg.Product = product.Migration{Names: n, Step: product.Step2}
			}
			at := c.New.Annotations[agent.AnnRendered]
			unlisted := grant("g1", future, objs(cmKey, h1))
			for what, x := range map[string]struct {
				l    fakeLookup
				want bool
			}{
				"not listed":        {nsLookup(unlisted), !c.Checked},
				"listed":            {nsLookup(grant("g1", future, objs(nsKey, at))), !c.StampRemoved},
				"carried":           {nsLookup(grant("g1", future, objs(cmKey, h1), agent.CarriedTree{Change: "c", ExpiresAt: future, Objects: objs(nsKey, at)})), !c.StampRemoved},
				"listed, expired":   {nsLookup(grant("g1", past, objs(nsKey, at))), !c.Checked},
				"at another hash":   {nsLookup(grant("g1", future, objs(nsKey, h3))), !c.Checked},
				"no active grant":   {nsLookup(), true},
				"cache not synced":  {fakeLookup{}, !c.Checked},
				"one of two grants": {nsLookup(grant("g1", future, objs(nsKey, at)), unlisted), !c.Checked},
			} {
				h, err := NewHandler(cfg, x.l, nil, nil)
				if err != nil {
					t.Fatal(err)
				}
				if r := post(t, h, nsReq(c.Old, c.New, "UPDATE")); r.Allowed != x.want {
					t.Errorf("%s: allowed %v, want %v (%+v)", what, r.Allowed, x.want, r.Status)
				}
			}
		})
	}
}

func TestTheNamespaceRuleUnderAProductDomain(t *testing.T) {
	n, err := product.New("clearance.example")
	if err != nil {
		t.Fatal(err)
	}
	m := product.Migration{Names: n, Step: product.Step2}
	at := func(prefix, extra string) NamespaceMeta {
		return NamespaceMeta{Annotations: map[string]string{prefix + "/rendered": h1, prefix + "/tree": "t" + prefix, "note": extra}}
	}
	if NamespaceChecked(at(product.LegacyDomain, "x"), at("clearance.example", "x"), m) {
		t.Error("the stamps' move from one prefix to the other is not a change")
	}
	if !NamespaceChecked(at(product.LegacyDomain, "x"), at("clearance.example", "y"), m) {
		t.Error("an annotation changes with the move")
	}
	if !NamespaceChecked(at("clearance.example", "x"), NamespaceMeta{Annotations: map[string]string{"note": "x"}}, m) {
		t.Error("the stamp is removed under both prefixes")
	}
}

func TestOnlyArgoCDsUpdateOfANamespaceIsDecided(t *testing.T) {
	old := NamespaceMeta{Annotations: map[string]string{agent.AnnRendered: h1}}
	obj := NamespaceMeta{Annotations: map[string]string{agent.AnnRendered: h1}, Labels: map[string]string{"a": "b"}}
	h := handler(t, Enforce, nsLookup(grant("g1", future, objs(cmKey, h1))))
	if post(t, h, nsReq(old, obj, "UPDATE")).Allowed {
		t.Fatal("the refusal that the other cases are compared with")
	}
	if !post(t, h, nsReq(old, obj, "CREATE")).Allowed {
		t.Error("a CREATE is not decided")
	}
	for name, change := range map[string]func(r map[string]any){
		"another user":  func(r map[string]any) { r["userInfo"] = map[string]any{"username": other} },
		"a subresource": func(r map[string]any) { r["subResource"] = "status" },
	} {
		r := nsReq(old, obj, "UPDATE")
		change(r)
		if !post(t, h, r).Allowed {
			t.Errorf("%s is not decided", name)
		}
	}
	r := nsReq(old, obj, "UPDATE")
	delete(r, "oldObject")
	if post(t, h, r).Allowed {
		t.Error("without the old object there is nothing to compare, and the write is refused")
	}
	if r := post(t, handler(t, Audit, nsLookup(grant("g1", future, objs(cmKey, h1)))), nsReq(old, obj, "UPDATE")); !r.Allowed || len(r.Warnings) != 1 ||
		!strings.Contains(fmt.Sprint(r.Warnings), "does not list "+nsKey) {
		t.Errorf("audit: %+v", r)
	}
}
