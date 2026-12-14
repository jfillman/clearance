package pipeline

import (
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/vocab"
)

func TestSingular(t *testing.T) {
	for res, want := range map[string]string{
		"widgets": "widget", "rolloutwatches": "rolloutwatch", "policies": "policy", "ingresses": "ingress",
		"prometheusservicelevels": "prometheusservicelevel", "classes": "class", "boxes": "box", "meshes": "mesh",
		"databases": "database", "releases": "release", "s": "", "": "",
	} {
		if got := singular(res); got != want {
			t.Errorf("singular(%q) = %q, want %q", res, got, want)
		}
	}
}

func TestKindIs(t *testing.T) {
	guessed := func(res string) *Event {
		k, g := kindOf(res, nil)
		if !g {
			t.Fatalf("%s: the kind was not guessed", res)
		}
		return &Event{Provider: Kubernetes, Resource: res, Kind: k, KindGuessed: true}
	}
	cases := []struct {
		name string
		e    *Event
		kind string
		want bool
	}{
		{"guessed rolloutwatches is a RolloutWatch", guessed("rolloutwatches"), "RolloutWatch", true},
		{"guessed policies is a Policy", &Event{Resource: "policies", Kind: "Policy", KindGuessed: true}, "Policy", true},
		{"guessed ingresses is an Ingress", &Event{Resource: "ingresses", Kind: "Ingress", KindGuessed: true}, "Ingress", true},
		{"guessed prometheusservicelevels", guessed("prometheusservicelevels"), "PrometheusServiceLevel", true},
		{"guessed widgets is a Widget", guessed("widgets"), "Widget", true},
		{"guessed widgets is not a Gadget", guessed("widgets"), "Gadget", false},
		{"guessed rolloutwatches is not a Rollout", guessed("rolloutwatches"), "Rollout", false},
		{"an empty rule kind matches nothing", guessed("widgets"), "", false},
		{"a kind from the object: exact", &Event{Resource: "widgets", Kind: "Widget"}, "Widget", true},
		{"a kind from the object: not by its resource", &Event{Resource: "widgets", Kind: "Widgetv2"}, "Widget", false},
		{"a kind from the object: case counts", &Event{Resource: "rolloutwatches", Kind: "Rolloutwatch"}, "RolloutWatch", false},
		{"a known resource is not guessed", &Event{Resource: "ingresses", Kind: "Ingress"}, "Ingress", true},
	}
	for _, c := range cases {
		if got := c.e.kindIs(c.kind); got != c.want {
			t.Errorf("%s: kindIs(%q) = %v, want %v", c.name, c.kind, got, c.want)
		}
	}
	if k, g := kindOf("ingresses", nil); k != "Ingress" || g {
		t.Errorf("ingresses is a known resource: %q %v", k, g)
	}
	if k, g := kindOf("rolloutwatches", map[string]any{"kind": "RolloutWatch"}); k != "RolloutWatch" || g {
		t.Errorf("the object's kind is not a guess: %q %v", k, g)
	}
}

const widgetCtl = "system:serviceaccount:widget-system:widget-controller"

// A controller's patch to a custom resource names no kind in the audit event (Metadata level, a patch body): the rule
// that names the kind still matches it, by the resource. A write by the same subject to a resource the rule does not
// name stays out-of-band, and a kind the object carried is matched exactly.
func TestNoiseRuleMatchesAGuessedKind(t *testing.T) {
	src := strings.Replace(string(DefaultRules()), "  - name: hpa-scale", `  - name: widget-controller
    provider: kubernetes
    why: a fixture controller reconciling its own custom resources.
    identity: {subject: "`+widgetCtl+`"}
    shape: {kinds: [RolloutWatch, Policy, PrometheusServiceLevel], verbs: [patch, update]}
  - name: hpa-scale`, 1)
	rs, err := Load([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	p := New(rs, nil, vocab.Default())
	filtered := []fx{
		{id: "g1", user: widgetCtl, verb: "patch", resource: "rolloutwatches", name: "web", group: "widgets.example.com"},
		{id: "g2", user: widgetCtl, verb: "patch", resource: "policies", name: "web", group: "widgets.example.com"},
		{id: "g3", user: widgetCtl, verb: "update", resource: "prometheusservicelevels", name: "web", group: "widgets.example.com"},
		{id: "g4", user: widgetCtl, verb: "patch", resource: "rolloutwatches", name: "web", group: "widgets.example.com",
			obj: map[string]any{"kind": "RolloutWatch", "apiVersion": "widgets.example.com/v1", "metadata": map[string]any{"name": "web", "namespace": "shop"}}},
	}
	for _, f := range filtered {
		if _, disp, rule, err := p.Process(f.raw()); err != nil || disp != Filtered || rule != "widget-controller" {
			t.Errorf("%s %s: want filtered by widget-controller, got %v %q %v", f.id, f.resource, disp, rule, err)
		}
	}
	assessed := []fx{
		{id: "o1", user: widgetCtl, verb: "patch", resource: "gadgets", name: "web", group: "widgets.example.com"},
		// the object says its kind: it is matched as it is, not by the resource
		{id: "o2", user: widgetCtl, verb: "patch", resource: "rolloutwatches", name: "web", group: "widgets.example.com",
			obj: map[string]any{"kind": "Rolloutwatch", "apiVersion": "widgets.example.com/v1", "metadata": map[string]any{"name": "web", "namespace": "shop"}}},
	}
	for _, f := range assessed {
		a, disp := f.run(t, p)
		if disp != Assessed || a.Outcome != OutcomeOutOfBand {
			t.Errorf("%s %s: want out-of-band, got %v %+v", f.id, f.resource, disp, a)
		}
	}
}

// A child rule and a governed scope that name a kind match a guessed kind the same way.
func TestChildAndScopeRulesMatchAGuessedKind(t *testing.T) {
	src := strings.Replace(string(DefaultRules()), "  controller_children:\n",
		"  controller_children:\n    - {subject: \"system:serviceaccount:kube-system:widget-controller\", kinds: [Widget]}\n", 1)
	src = strings.Replace(src, "    - {provider: aws,", "    - {provider: kubernetes, scopes: [\"prod-*\"], kinds: [Gizmo]}\n    - {provider: aws,", 1)
	rs, err := Load([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	p := New(rs, nil, vocab.Default())
	ctl := "system:serviceaccount:kube-system:widget-controller"
	if _, disp := (fx{id: "c1", user: ctl, verb: "patch", resource: "widgets", name: "w", group: "widgets.example.com"}).run(t, p); disp != OutOfScope {
		t.Errorf("a child rule naming Widget covers a patch to widgets: %v", disp)
	}
	if _, disp := (fx{id: "c2", user: ctl, verb: "patch", resource: "gadgets", name: "w", group: "widgets.example.com"}).run(t, p); disp == OutOfScope {
		t.Errorf("a child rule naming Widget does not cover gadgets")
	}
	// outside the governed namespaces, only the kinds the second scope names are kept
	in := fx{id: "s1", user: "dana@example.com", verb: "patch", resource: "gizmos", name: "g", ns: "elsewhere", group: "widgets.example.com"}
	if _, disp := in.run(t, p); disp != Assessed {
		t.Errorf("a governed scope naming Gizmo keeps a patch to gizmos: %v", disp)
	}
	out := fx{id: "s2", user: "dana@example.com", verb: "patch", resource: "gadgets", name: "g", ns: "elsewhere", group: "widgets.example.com"}
	if _, disp := out.run(t, p); disp != OutOfScope {
		t.Errorf("gadgets are not governed there: %v", disp)
	}
}

// An exception about an object whose kind was guessed names the resource and its group, so an operator can write the
// rule; the kind is the resource made singular, not misspelt.
func TestGuessedKindInTheException(t *testing.T) {
	p := New(mustRules(t), nil, vocab.Default())
	a, disp := (fx{id: "x1", user: widgetCtl, verb: "patch", resource: "rolloutwatches", name: "web", group: "widgets.example.com"}).run(t, p)
	if disp != Assessed {
		t.Fatalf("%v", disp)
	}
	if a.Resource != "rolloutwatches.widgets.example.com/shop/web" || a.Event().Kind != "Rolloutwatch" || !a.Event().KindGuessed {
		t.Fatalf("resource %q kind %q guessed %v", a.Resource, a.Event().Kind, a.Event().KindGuessed)
	}
	_, exs := p.Flush()
	if len(exs) != 1 || len(exs[0].Resources) != 1 || exs[0].Resources[0] != "rolloutwatches.widgets.example.com/shop/web" {
		t.Fatalf("%+v", exs)
	}
}
