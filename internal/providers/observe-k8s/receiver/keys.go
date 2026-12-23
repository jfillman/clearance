package receiver

import (
	"sync/atomic"

	"github.com/jfillman/clearance/internal/deprecation"
	"github.com/jfillman/clearance/internal/product"
)

// Component is the prefix of observe-k8s's own annotations: observe-k8s.<group>/<name> (product.Names.ComponentKey).
const Component = "observe-k8s"

// Names of observe-k8s's own annotations, without a prefix: what the receiver did to an event's body, and the
// collector's heartbeat write.
const (
	NameStripped  = "body-stripped"
	NameOversized = "body-dropped-oversize"
	NameBeat      = "beat"
)

// domain is the process's migration for observe-k8s's own annotations (SEP-18): set once at start (SetDomain), before
// any event is read. The zero value is the legacy names only.
var domain atomic.Pointer[product.Migration]

// SetDomain sets the migration step observe-k8s's own annotations follow: written under the legacy prefix at step 1,
// under both at step 2 and under the product domain's alone at step 3; read under both at every step.
func SetDomain(m product.Migration) { domain.Store(&m) }

func current() product.Migration {
	if m := domain.Load(); m != nil {
		return *m
	}
	return product.Migration{}
}

// WriteKeys are the keys observe-k8s writes its annotation name under.
func WriteKeys(name string) []string {
	var out []string
	for _, n := range current().WriteNames() {
		out = append(out, n.ComponentKey(Component, name))
	}
	return out
}

// Marked reports whether ann carries observe-k8s's annotation name under any prefix it reads. A mark only the legacy
// key carries at step 3 counts as a deprecated read (deprecation.LegacyGateKeys).
func Marked(ann map[string]string, name string) bool {
	m := current()
	for i, n := range m.ReadNames() {
		if ann[n.ComponentKey(Component, name)] != "" {
			if i > 0 && m.LegacyReadDeprecated() {
				deprecation.Use(deprecation.LegacyGateKeys)
			}
			return true
		}
	}
	return false
}
