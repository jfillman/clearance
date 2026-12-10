package agent

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/jfillman/clearance/internal/product"
)

// The parent-source annotation (CF-19; docs/gate.md, "A switched Application follows its parent").
//
// Once an Application is on the plugin, its parent (an ApplicationSet or an app-of-apps) must ignore /spec/source and
// /spec/sources, or it would put the original back. So a later change in the parent (a new chart version, new values)
// cannot reach the child through its spec. The parent can still say what the child's sources are meant to be, in an
// annotation it renders onto the child and keeps current: the Application's intended sources as a JSON array of Argo
// CD source objects, the same format as the plugin's `sources` parameter. The agent reads it only for an Application
// it has switched and that has a parent, and when it differs from the plugin's `sources`, it writes it there through
// the usual path (the parent check, the write bound). The new sources then render through the plugin and are gated
// as any change is. The agent never writes the annotation.

// parentSourceName is the annotation's name under the product's prefix.
const parentSourceName = "parent-source"

// AnnParentSource is the parent-source annotation under the legacy prefix. With a product domain set
// (docs/product-domain.md) the agent also reads it under the domain's prefix (parentSourceKeys).
var AnnParentSource = product.Names{}.Key(parentSourceName)

// MaxParentSourceBytes bounds the annotation's value: a larger one is refused (the Application keeps its sources).
const MaxParentSourceBytes = 64 << 10

// parentSourceKeys are the keys the annotation is read from, the product domain's primary first: the first set wins.
func (a *Agent) parentSourceKeys() []string { return a.cfg.Product.StampKeys(parentSourceName) }

// parentSourceValue is the annotation's value on app, and whether it carries one.
func (a *Agent) parentSourceValue(app Application) (string, bool) {
	for _, k := range a.parentSourceKeys() {
		if v, ok := app.Annotations[k]; ok {
			return v, true
		}
	}
	return "", false
}

// ParseParentSource reads a parent-source value: a JSON array of one or more Argo CD source objects, at most
// MaxParentSourceBytes, with a git source to carry the plugin and no source that uses a plugin itself.
func ParseParentSource(v string) ([]json.RawMessage, error) {
	if len(v) > MaxParentSourceBytes {
		return nil, fmt.Errorf("it is %d bytes, over the limit of %d", len(v), MaxParentSourceBytes)
	}
	var srcs []json.RawMessage
	if err := json.Unmarshal([]byte(v), &srcs); err != nil {
		return nil, errors.New("it is not a JSON array of Argo CD source objects")
	}
	if len(srcs) == 0 {
		return nil, errors.New("it is an empty array: it names no source")
	}
	for i, raw := range srcs {
		var s map[string]json.RawMessage
		if json.Unmarshal(raw, &s) != nil || s == nil {
			return nil, fmt.Errorf("item %d is not a JSON object", i)
		}
		if p, ok := s["plugin"]; ok && string(p) != "null" {
			return nil, fmt.Errorf("item %d uses a plugin (the plugin renders helm, kustomize and directories only)", i)
		}
	}
	if _, _, _, err := carrier(srcs); err != nil {
		return nil, err
	}
	return srcs, nil
}

// hasParent is whether something owns the Application, by the same evidence parentCheck reads: an ApplicationSet or
// Application owner reference, else Argo CD's resource tracking.
func hasParent(child Application) bool {
	parent := parentName(child)
	for _, o := range child.Owners {
		switch o.Kind {
		case "ApplicationSet":
			return true
		case "Application":
			parent = o.Name
		}
	}
	return parent != "" && parent != child.Name
}

// followParent is what the parent-source annotation does to a switch: the sources to build the plugin source from
// (originals, unless the annotation is followed), whether they are the parent's, a note for the status when the
// annotation is ignored, and why it is refused ("" when it is not).
func (a *Agent) followParent(c appClass, originals []json.RawMessage) (srcs []json.RawMessage, followed bool, note, refused string) {
	v, ok := a.parentSourceValue(c.app)
	switch {
	case !ok:
		return originals, false, "", ""
	case !c.switched:
		return originals, false, "the " + parentSourceName + " annotation is not read: the Application is not switched yet, so its own spec is live", ""
	case !hasParent(c.app):
		return originals, false, "the " + parentSourceName + " annotation is ignored: no parent owns the Application", ""
	}
	want, err := ParseParentSource(v)
	if err != nil {
		return originals, false, "", "the " + parentSourceName + " annotation is refused, and the Application keeps its sources: " + err.Error()
	}
	if c.marker == "source" && len(want) != 1 {
		return originals, false, "", fmt.Sprintf("the %s annotation is refused, and the Application keeps its sources: it was switched from one source (spec.source) and the annotation names %d", parentSourceName, len(want))
	}
	cur, err := json.Marshal(originals)
	if err != nil {
		return originals, false, "", ""
	}
	next, err := json.Marshal(want)
	if err != nil || sameJSON(cur, next) {
		return originals, false, "", ""
	}
	return want, true, "", ""
}
