package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/jfillman/clearance/internal/argosrc"
	"github.com/jfillman/clearance/internal/gate/render"
	"github.com/jfillman/clearance/internal/product"
)

// Annotations the plugin stamps on every object it emits (docs/gate.md, Phase 2 design pass, (b)).
const (
	AnnRendered = "clearance.hangar.io/rendered" // the object's hash in the manifest-tree digest (bare hex)
	AnnTree     = "clearance.hangar.io/tree"     // the tree root (bare hex)
	AnnGrant    = "clearance.hangar.io/grant"    // the clearance id; only on a cleared change's objects
	// AnnRelease is the release id the tree carries (G-ARGO-6), copied to every object so the agent can put it on the
	// deploy.outcome whatever kinds the app has: from the objects' own hangar.io/release-id (the airframe chart
	// renders it onto the Rollout), else releaseTracking.releaseId of the value files. The chart's annotation is part
	// of the rendered objects, so the tree digest binds it; the value-file fallback is not rendered output, so the
	// digest does not bind it: it is only claimed, like every other field of the outcome. A gate annotation: never
	// hashed.
	AnnRelease = "clearance.hangar.io/release"
	// AnnChartRelease is what the chart writes (Hangar's vocabulary: docs/gate.md, "The release-record join").
	AnnChartRelease = "hangar.io/release-id"
)

// isClusterScoped is whether kind takes no namespace; the rules are internal/argosrc's (the agent writes the
// clusterScopedKinds parameter from the cluster's discovery with the same ones).
func isClusterScoped(kind string, extra []string) bool { return argosrc.IsClusterScoped(kind, extra) }

// Tree is a rendered tree, canonicalised: every object with its namespace set, its hash, and the root.
type Tree struct {
	Root    string
	Set     render.Set
	Hashes  map[render.Key]string
	Emitted []map[string]any // the objects to emit, parsed as Kubernetes parses them, in key order
	Keys    []render.Key     // parallel to Emitted
	Release string           // the release id the tree carries ("" = none): see SetRelease
	// Product is the product-domain migration the tree was read under (N-7): which prefixes Stamp writes.
	Product product.Migration
}

// SetRelease sets the tree's release id: the one every object that carries hangar.io/release-id agrees on, else
// fromValues (releaseTracking.releaseId, for an app with no Rollout). Two objects naming different releases are not
// one release: none is stamped.
func (t *Tree) SetRelease(fromValues string) {
	t.Release = ""
	id := ""
	for _, o := range t.Emitted {
		md := asMap(o["metadata"])
		ann, _ := md["annotations"].(map[string]any)
		v, _ := ann[AnnChartRelease].(string)
		if v == "" {
			continue
		}
		if id != "" && id != v {
			return
		}
		id = v
	}
	if id == "" {
		id = fromValues
	}
	t.Release = id
}

// Canonicalize reads helm's (or kustomize's) output and returns the tree. Hashing follows docs/gate.md (the
// manifest-tree digest): the objects are read the way Glidepath's clearance-gate check reads them (PyYAML
// SafeLoader, internal/gate/render); each gets the destination namespace first, when it is namespaced and has none,
// because Argo CD adds that namespace on apply and the agent must be able to reproduce the stamp. What is emitted
// is a second parse by a YAML 1.2 reader (what Argo CD itself uses), matched to the hashed objects by identity.
func Canonicalize(rendered []byte, destination string, extraCluster []string) (*Tree, error) {
	return CanonicalizeFor(rendered, destination, extraCluster, product.Migration{})
}

// CanonicalizeFor is Canonicalize under a product-domain migration (N-7): the gate's annotations under the product
// domain are stripped before hashing as the legacy ones are, so the hash does not depend on the prefix, and Stamp
// stamps the prefixes the step says.
func CanonicalizeFor(rendered []byte, destination string, extraCluster []string, m product.Migration) (*Tree, error) {
	set := render.Set{}
	if err := render.Add(set, rendered); err != nil {
		return nil, fmt.Errorf("the render is not YAML: %w", err)
	}
	if len(set) == 0 {
		return nil, errors.New("the render holds no objects: nothing to clear")
	}
	if len(set) > render.MaxObjects {
		return nil, fmt.Errorf("the render holds %d objects, more than the gate's %d", len(set), render.MaxObjects)
	}
	withNS := render.Set{}
	for k, d := range set {
		stripGate(asMap(d.Value), m)
		if k[2] == "" && !isClusterScoped(k[1], extraCluster) {
			k[2] = destination
			if md, ok := asMap(d.Value)["metadata"].(map[string]any); ok {
				md["namespace"] = destination
			}
		}
		withNS[k] = d
	}
	if len(withNS) != len(set) {
		return nil, errors.New("two objects of one identity once the destination namespace is set")
	}
	t := &Tree{Root: render.TreeDigest(withNS), Set: withNS, Hashes: map[render.Key]string{}, Product: m}
	for k, d := range withNS {
		t.Hashes[k] = render.ObjectDigest(d)
	}
	emitted, err := parseEmit(rendered, destination, extraCluster, m)
	if err != nil {
		return nil, err
	}
	for _, o := range emitted {
		k := keyOf(o)
		if _, ok := t.Hashes[k]; !ok {
			return nil, fmt.Errorf("%s/%s %q reads differently as YAML 1.1 (the hash) and YAML 1.2 (Argo CD): refusing to stamp it", k[0], k[1], k[3])
		}
		if !sameValue(t.Set[k].Value, o) {
			return nil, fmt.Errorf("%s/%s %q reads differently as YAML 1.1 (the hash) and YAML 1.2 (Argo CD), say `yes`, `1:30` or a date: refusing to stamp it", k[0], k[1], k[3])
		}
		t.Emitted, t.Keys = append(t.Emitted, o), append(t.Keys, k)
	}
	if len(t.Emitted) != len(t.Hashes) {
		return nil, fmt.Errorf("the two YAML readers disagree on the object count (%d to hash, %d to emit)", len(t.Hashes), len(t.Emitted))
	}
	return t, nil
}

func asMap(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

func keyOf(o map[string]any) render.Key {
	md := asMap(o["metadata"])
	s := func(v any) string { str, _ := v.(string); return str }
	return render.Key{s(o["apiVersion"]), s(o["kind"]), s(md["namespace"]), s(md["name"])}
}

// parseEmit reads the stream as Argo CD would, flattens a *List, drops what render.Add drops (no kind, apiVersion
// or name), sets the namespace and returns the objects sorted by identity (a later document of one identity
// replaces an earlier one, as render.Add does).
func parseEmit(data []byte, destination string, extraCluster []string, pm product.Migration) ([]map[string]any, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	byKey := map[render.Key]map[string]any{}
	add := func(m map[string]any) {
		md := asMap(m["metadata"])
		if m["kind"] == nil || m["apiVersion"] == nil || md == nil || md["name"] == nil || md["name"] == "" {
			return
		}
		stripGate(m, pm)
		if ns, _ := md["namespace"].(string); ns == "" {
			if kind, _ := m["kind"].(string); !isClusterScoped(kind, extraCluster) {
				md["namespace"] = destination
			}
		}
		byKey[keyOf(m)] = m
	}
	for {
		var m map[string]any
		if err := dec.Decode(&m); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, fmt.Errorf("the render is not YAML: %w", err)
		}
		if len(m) == 0 {
			continue
		}
		if kind, _ := m["kind"].(string); strings.HasSuffix(kind, "List") {
			if items, ok := m["items"].([]any); ok {
				for _, it := range items {
					if im, ok := it.(map[string]any); ok {
						add(im)
					}
				}
				continue
			}
		}
		add(m)
	}
	keys := make([]render.Key, 0, len(byKey))
	for k := range byKey {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		for x := range keys[i] {
			if keys[i][x] != keys[j][x] {
				return keys[i][x] < keys[j][x]
			}
		}
		return false
	})
	out := make([]map[string]any, 0, len(keys))
	for _, k := range keys {
		out = append(out, byKey[k])
	}
	return out, nil
}

// Stamp annotates every object: its hash and the tree root, and, for a cleared change, the clearance id. Under a
// product-domain migration (N-7) it stamps the prefixes the step says: the legacy one with no migration and at step 1,
// both at step 2 (one value, so the legacy policy and the product domain's both admit it), the product domain's only
// at step 3. A gate annotation of a prefix it does not stamp is removed: a tenant-written one is never trusted.
func (t *Tree) Stamp(grant string) {
	type prefix struct {
		n     product.Names
		stamp bool
	}
	prefixes := []prefix{{product.Names{}, t.Product.StampLegacy()}}
	if t.Product.Active() {
		prefixes = append(prefixes, prefix{t.Product.Names, t.Product.StampNew()})
	}
	for i, o := range t.Emitted {
		md := asMap(o["metadata"])
		ann, _ := md["annotations"].(map[string]any)
		if ann == nil {
			ann = map[string]any{}
			md["annotations"] = ann
		}
		for _, p := range prefixes {
			set := func(name, v string) {
				if p.stamp && v != "" {
					ann[p.n.Key(name)] = v
				} else {
					delete(ann, p.n.Key(name))
				}
			}
			set("rendered", t.Hashes[t.Keys[i]])
			set("tree", t.Root)
			set("grant", grant)
			set("release", t.Release)
		}
		if len(ann) == 0 {
			delete(md, "annotations")
		}
	}
}

// WriteStream writes objects as a stream of JSON documents (JSON is YAML; Argo CD splits it like any manifest stream).
func WriteStream(w io.Writer, objs []map[string]any) error {
	for _, o := range objs {
		b, err := json.Marshal(o)
		if err != nil {
			return err
		}
		if _, err := fmt.Fprintf(w, "---\n%s\n", b); err != nil {
			return err
		}
	}
	return nil
}

// sameValue is whether two readings of one object are the same document: through JSON, so that 1 and 1.0 agree
// (the hash and Kubernetes both see a number) but `yes` (true to PyYAML, a string to Argo CD's reader), an
// unquoted `1:30` or a date do not. The stamp is the hash of the PyYAML reading, so the emitted object must be it.
func sameValue(hashed, emitted any) bool {
	ja, err1 := json.Marshal(hashed)
	jb, err2 := json.Marshal(emitted)
	if err1 != nil || err2 != nil {
		return false
	}
	var va, vb any
	if json.Unmarshal(ja, &va) != nil || json.Unmarshal(jb, &vb) != nil {
		return false
	}
	return reflect.DeepEqual(va, vb)
}

// stripGate removes the gate's own annotations from an object before it is hashed, and an annotations map that is
// then empty. The agent hashes a live object's last-applied configuration the same way (it strips these four and
// Argo CD's tracking id, deleting an empty map), so the stamp and the agent's check agree whatever a chart wrote.
func stripGate(o map[string]any, m product.Migration) {
	md := asMap(o["metadata"])
	ann, ok := md["annotations"].(map[string]any)
	if !ok {
		return
	}
	for _, k := range []string{AnnRendered, AnnGrant, AnnTree, AnnRelease} {
		delete(ann, k)
	}
	if m.Active() {
		for _, n := range []string{"rendered", "grant", "tree", "release"} {
			delete(ann, m.Names.Key(n))
		}
	}
	if len(ann) == 0 {
		delete(md, "annotations")
	}
}
