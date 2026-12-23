package agent

import (
	"github.com/jfillman/clearance/internal/deprecation"
	"github.com/jfillman/clearance/internal/product"
)

// SEP-18 (D-1, docs/product-domain.md): the gate's namespace labels (protected, protected-by, environment), the
// Application annotations (protect, switched) and the wait Job's injected label follow the migration step as the grants
// and the stamp do. The agent's code names every one of them under the legacy prefix (LabelProtected, AnnProtect, ...);
// the REST layer (API.Domain) translates at the boundary, as it does for the grants' labels:
//
//   - a read accepts both prefixes at every step, the primary's first (product.Migration.ReadKeys); a key that turns
//     protection on (protected, protect) is "true" when either prefix says so, so a namespace or an Application is read
//     fail closed. A value that only the legacy key gave at step 3 counts as a use of deprecation.LegacyGateKeys;
//   - a write sets the legacy key at step 1, both at step 2 and the domain's alone at step 3
//     (product.Migration.WriteKeys); taking a label or annotation off takes it off under both.

// Names of the keys, without a prefix.
const (
	keyProtected   = "protected"
	keyProtectedBy = "protected-by"
	keyEnvironment = "environment"
	keyProtect     = "protect"
	keySwitched    = "switched"
	keyInjected    = "injected"
)

// labelKeysBehind is an in-memory marker on a namespace's normalised labels (never a key on the cluster: no label key
// may hold a NUL): the agent's own protected label (its marker) is missing under a key the step writes, so the opt-in
// labels the namespace again (SetNamespaceProtected adds only the keys that are missing).
const labelKeysBehind = "\x00keys-behind"

var (
	nsLabelKeys  = []string{keyProtected, keyProtectedBy, keyEnvironment}
	appAnnKeys   = []string{keyProtect, keySwitched}
	trueReadKeys = map[string]bool{keyProtected: true, keyProtect: true}
)

// normaliseKeys is kv with each of names read under m (product.Migration.Lookup, LookupTrue for trueReadKeys) and kept
// under the legacy key the agent's code reads; the product domain's key is dropped. With no migration kv is returned
// as it is. A deprecated read is counted (deprecation.LegacyGateKeys).
func normaliseKeys(kv map[string]string, m product.Migration, names []string) map[string]string {
	if !m.Active() || len(kv) == 0 {
		return kv
	}
	out := make(map[string]string, len(kv))
	for k, v := range kv {
		out[k] = v
	}
	deprecated := false
	for _, n := range names {
		var v string
		var dep bool
		if trueReadKeys[n] {
			var on bool
			if on, dep = m.LookupTrue(kv, n); on {
				v = "true"
			} else {
				v, dep = m.Lookup(kv, n)
			}
		} else {
			v, dep = m.Lookup(kv, n)
		}
		deprecated = deprecated || dep
		delete(out, m.Names.Key(n))
		if v != "" {
			out[product.Names{}.Key(n)] = v
		} else {
			delete(out, product.Names{}.Key(n))
		}
	}
	if deprecated {
		deprecation.Use(deprecation.LegacyGateKeys)
	}
	return out
}

// nsLabelsIn is a namespace's labels as the agent's code names them, with labelKeysBehind set when the agent's own
// protected label is missing under a key the step writes.
func nsLabelsIn(l map[string]string, m product.Migration) map[string]string {
	out := normaliseKeys(l, m, nsLabelKeys)
	if !m.Active() || out[LabelProtectedBy] != ProtectedByOptIn {
		return out
	}
	for _, n := range m.WriteNames() {
		if l[n.Key(keyProtected)] != "true" {
			out[labelKeysBehind] = "true"
			break
		}
	}
	return out
}

// appIn is an Application as the agent's code names its annotations, with the keys stored on it remembered for a write
// (UpdateApplicationSource removes only what is there).
func appIn(app Application, m product.Migration) Application {
	if !m.Active() {
		return app
	}
	app.stored = make(map[string]bool, len(app.Annotations))
	for k := range app.Annotations {
		app.stored[k] = true
	}
	app.Annotations = normaliseKeys(app.Annotations, m, appAnnKeys)
	return app
}

// storedAnnotation reports whether the Application carries the annotation k on the cluster.
func (app Application) storedAnnotation(k string) bool {
	if app.stored != nil {
		return app.stored[k]
	}
	_, ok := app.Annotations[k]
	return ok
}

// injectedWait reports whether labels mark the wait Job (<prefix>/injected=wait) under any of m's read keys.
func injectedWait(labels map[string]string, m product.Migration) bool {
	v, dep := m.Lookup(labels, keyInjected)
	if v == "wait" && dep {
		deprecation.Use(deprecation.LegacyGateKeys)
	}
	return v == "wait"
}

// preservesSwitched reports whether an ApplicationSet's preserved annotations keep the agent's marker: one of the keys
// the step writes it under.
func preservesSwitched(preserved []string, m product.Migration) bool {
	for _, k := range m.WriteKeys(keySwitched) {
		for _, p := range preserved {
			if p == k {
				return true
			}
		}
	}
	return false
}
