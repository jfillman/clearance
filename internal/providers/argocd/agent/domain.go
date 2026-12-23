package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/jfillman/clearance/internal/deprecation"
	"github.com/jfillman/clearance/internal/product"
)

// The product-domain migration (N-7, docs/product-domain.md): the agent's side of moving the gate from the legacy API
// group and annotation prefix (product.LegacyDomain) to the install's product domain, in three steps
// (product.Step). The agent
//
//   - writes every grant to both groups through step 2: the primary group (Config.Product.Primary) is the one its
//     passes read, the mirror gets the same grants from the same pass over the verified feed (reconcile), never a copy
//     of the cluster's objects;
//   - reads an object's stamp under either prefix, the primary's first (listObjects);
//   - at step 3 stops writing the legacy group and retires it: it deletes the legacy grants and then the legacy CRD
//     only when, at that moment on its own cluster, no object is stamped only with the legacy prefix and no admission
//     policy still takes its parameters from the legacy CRD, re-checking both before each delete (retireLegacy);
//   - publishes what doctor (N-3) needs, per cluster: the count of objects stamped only with the legacy prefix and
//     whether the legacy CRD is present (DomainStatus, in its state ConfigMap under domainKey).

// GrantStore is the grants of one API group: what reconcile and the expiry pass write through.
type GrantStore interface {
	ListGrants(ctx context.Context) ([]Grant, error)
	CreateGrant(ctx context.Context, g Grant) error
	UpdateGrant(ctx context.Context, g, cur Grant) error
	SetGrantValid(ctx context.Context, namespace, name string, valid bool, reason string, at time.Time) error
	DeleteGrant(ctx context.Context, namespace, name string) error
}

// RetiringGroup is the legacy group at step 3: its grants, its CRD and the admission policies that read it.
type RetiringGroup interface {
	GrantStore
	// GrantCRDPresent reports whether the group's ClearanceGrant CRD is installed.
	GrantCRDPresent(ctx context.Context) (bool, error)
	// DeleteGrantCRD deletes the group's ClearanceGrant CRD (absent: nil).
	DeleteGrantCRD(ctx context.Context) error
	// PoliciesReadingGrants are the ValidatingAdmissionPolicies whose paramKind is the group's ClearanceGrant.
	PoliciesReadingGrants(ctx context.Context) ([]string, error)
}

// GrantGroups are the other API groups of the migration, beside the primary (the agent's Kube): Mirror is written
// with the same grants (steps 1 and 2), Retiring is removed under the guard (step 3). Both nil: no migration.
type GrantGroups struct {
	Mirror   GrantStore
	Retiring RetiringGroup
}

// SetGrantGroups sets the migration's other groups. Call it before Run.
func (a *Agent) SetGrantGroups(g GrantGroups) {
	a.mirror, a.retiring = g.Mirror, g.Retiring
}

// stampNames are the gate's annotations an object carries under a prefix: what the plugin stamps.
var stampNames = []string{"rendered", "grant", "tree", "release"}

// extraGateKeys are the gate's annotation keys under the product domain, when a migration is set: what the plugin also
// strips before it hashes (so a last-applied configuration hashes the same whichever prefix it was stamped with).
func (a *Agent) extraGateKeys() []string {
	if !a.cfg.Product.Active() {
		return nil
	}
	out := make([]string, 0, len(stampNames))
	for _, n := range stampNames {
		out = append(out, a.cfg.Product.Names.Key(n))
	}
	return out
}

// listObjects is Kube.ListObjects with each object's stamp normalised: the value of each gate annotation is the first
// of its keys that is set (the primary prefix first) and is kept under the legacy key the agent's code reads; the
// product-domain key is dropped. With no migration the objects are as listed.
func (a *Agent) listObjects(ctx context.Context, r Resource, ns string) ([]ObjectDetail, error) {
	objs, err := a.kube.ListObjects(ctx, r, ns)
	if err != nil || !a.cfg.Product.Active() {
		return objs, err
	}
	for i := range objs {
		objs[i].Object = normaliseStamp(objs[i].Object, a.cfg.Product)
	}
	return objs, nil
}

func normaliseStamp(o Object, m product.Migration) Object {
	if len(o.Annotations) == 0 {
		return o
	}
	ann := make(map[string]string, len(o.Annotations))
	for k, v := range o.Annotations {
		ann[k] = v
	}
	for _, n := range stampNames {
		v := ""
		for _, k := range m.StampKeys(n) {
			if x := ann[k]; x != "" {
				v = x
				break
			}
		}
		delete(ann, m.Names.Key(n))
		if v != "" {
			ann[product.Names{}.Key(n)] = v
		} else {
			delete(ann, product.Names{}.Key(n))
		}
	}
	o.Annotations = ann
	return o
}

// legacyOnly reports whether o (as listed, not normalised) is stamped only with the legacy prefix: it carries the
// legacy rendered annotation and not the product domain's.
func legacyOnly(o Object, m product.Migration) bool {
	return o.Annotations[product.Names{}.Key("rendered")] != "" && o.Annotations[m.Names.Key("rendered")] == ""
}

// maxExamples bounds DomainStatus.LegacyOnlyExamples.
const maxExamples = 10

// LegacyScan is one count of the objects stamped only with the legacy prefix.
type LegacyScan struct {
	Count    int
	Examples []string // <namespace>/<kind>/<name>, at most maxExamples, sorted
	Scanned  int      // namespaces read
}

// ScanLegacyOnly counts the objects stamped only with the legacy prefix in every namespace the gate may hold one in:
// the protected namespaces and every namespace a grant of either group is in, over the kinds the exception scan reads
// (Config.Resources). Any read that fails fails the count: an unknown count is never zero.
func (a *Agent) ScanLegacyOnly(ctx context.Context) (LegacyScan, error) {
	var out LegacyScan
	if !a.cfg.Product.Active() {
		return out, nil
	}
	nsSet := map[string]bool{}
	prot, err := a.kube.ProtectedNamespaces(ctx)
	if err != nil {
		return out, fmt.Errorf("listing the protected namespaces: %w", err)
	}
	for ns := range prot {
		nsSet[ns] = true
	}
	stores := []GrantStore{a.kube}
	if a.retiring != nil {
		stores = append(stores, a.retiring)
	}
	if a.mirror != nil {
		stores = append(stores, a.mirror)
	}
	for _, s := range stores {
		gs, err := s.ListGrants(ctx)
		if err != nil {
			if errors.Is(err, ErrNotFound) || isNotFound(err) {
				continue // that group's CRD is not installed: it holds no grant
			}
			return out, fmt.Errorf("listing the grants: %w", err)
		}
		for _, g := range gs {
			nsSet[g.Namespace] = true
		}
	}
	names := make([]string, 0, len(nsSet))
	for ns := range nsSet {
		names = append(names, ns)
	}
	sort.Strings(names)
	for _, ns := range names {
		for _, r := range a.cfg.Resources {
			objs, err := a.kube.ListObjects(ctx, r, ns)
			if err != nil {
				return out, fmt.Errorf("listing %s in %s: %w", r.Plural, ns, err)
			}
			for _, o := range objs {
				if legacyOnly(o.Object, a.cfg.Product) {
					out.Count++
					out.Examples = append(out.Examples, ns+"/"+o.Kind+"/"+o.Name)
				}
			}
		}
		out.Scanned++
	}
	sort.Strings(out.Examples)
	if len(out.Examples) > maxExamples {
		out.Examples = out.Examples[:maxExamples]
	}
	return out, nil
}

func isNotFound(err error) bool {
	var se *StatusError
	return errors.As(err, &se) && se.Code == 404
}

// DomainStatus is what the agent publishes about the migration on its cluster (the state ConfigMap, key domainKey),
// for doctor (N-3) and for people: `kubectl get cm <state> -o jsonpath='{.data.product-domain\.json}'`.
type DomainStatus struct {
	Domain      string `json:"domain"`
	Step        int    `json:"step"`
	PrimaryGrp  string `json:"primaryGroup"`
	LegacyGroup string `json:"legacyGroup"`
	// LegacyCRDPresent: the legacy ClearanceGrant CRD is installed (nil: could not be read).
	LegacyCRDPresent *bool `json:"legacyCRDPresent"`
	// LegacyOnlyObjects is the count of objects stamped only with the legacy prefix (nil: the count failed, see Error).
	LegacyOnlyObjects  *int     `json:"legacyOnlyObjects"`
	LegacyOnlyExamples []string `json:"legacyOnlyExamples,omitempty"`
	// Retire says what step 3's removal did or why it waits: "not step 3", "waiting: ...", "removed", "done".
	Retire string `json:"retire"`
	// LegacyKeyReads is how many times this process read a gate label or annotation under the legacy prefix at step 3
	// (SEP-18, deprecation item D-legacy-gate-keys; 0 before step 3): the agent's form of the
	// clearance_deprecated_use_total counter, which it has no metrics endpoint to serve.
	LegacyKeyReads uint64 `json:"legacyKeyReads"`
	CheckedAt      string `json:"checkedAt"`
	Error          string `json:"error,omitempty"`
}

// domainKey is the state ConfigMap key DomainStatus is written under.
const domainKey = "product-domain.json"

// DomainPass is one pass of the migration loop (the exception scan's interval): it counts the legacy-only objects,
// reads whether the legacy CRD is there, runs step 3's guarded removal, and publishes the status. With no migration it
// does nothing.
func (a *Agent) DomainPass(ctx context.Context) (DomainStatus, error) {
	m := a.cfg.Product
	if !m.Active() {
		return DomainStatus{}, nil
	}
	st := DomainStatus{Domain: m.Names.Domain, Step: int(m.Step), PrimaryGrp: m.Primary().Group(),
		LegacyGroup: product.Names{}.Group(), Retire: "not step 3", CheckedAt: a.now().UTC().Format(time.RFC3339),
		LegacyKeyReads: deprecation.Default.Count(deprecation.LegacyGateKeys)}
	var errs []error
	scan, err := a.ScanLegacyOnly(ctx)
	if err != nil {
		errs = append(errs, err)
	} else {
		n := scan.Count
		st.LegacyOnlyObjects, st.LegacyOnlyExamples = &n, scan.Examples
	}
	if a.retiring != nil {
		if p, err := a.retiring.GrantCRDPresent(ctx); err != nil {
			errs = append(errs, fmt.Errorf("reading the legacy CRD: %w", err))
		} else {
			st.LegacyCRDPresent = &p
		}
	} else if a.cfg.Product.WriteLegacy() {
		t := true // steps 1 and 2 write it: the chart and the installer keep it
		st.LegacyCRDPresent = &t
	}
	if m.RemoveLegacy() {
		r, err := a.retireLegacy(ctx)
		st.Retire = r
		if err != nil {
			errs = append(errs, err)
		}
		if r == "removed" || r == "done" {
			f := false
			st.LegacyCRDPresent = &f
		}
	}
	if err := errors.Join(errs...); err != nil {
		st.Error = truncate(err.Error(), 500)
	}
	raw, _ := json.Marshal(st)
	if perr := a.kube.PutData(ctx, a.cfg.StateNS, a.cfg.StateName, map[string]string{domainKey: string(raw)}); perr != nil {
		errs = append(errs, fmt.Errorf("publishing the domain status: %w", perr))
	}
	a.log.Info("product domain", "domain", st.Domain, "step", st.Step, "legacyOnlyObjects", st.LegacyOnlyObjects,
		"legacyCRDPresent", st.LegacyCRDPresent, "retire", st.Retire)
	return st, errors.Join(errs...)
}

// retireLegacy is step 3's removal. Before EACH delete (every legacy grant, then the CRD) it checks, at that moment on
// this cluster, that no object is stamped only with the legacy prefix and that no admission policy takes its
// parameters from the legacy CRD (a policy still bound to it would refuse every write once its grants are gone). Any
// check that fails or cannot be made leaves everything in place: a rollback to step 2 or 1 (the plugin stamping the
// legacy prefix again) is what this guard catches, not the doctor run that came before.
func (a *Agent) retireLegacy(ctx context.Context) (string, error) {
	g := a.retiring
	if g == nil {
		return "done", nil
	}
	present, err := g.GrantCRDPresent(ctx)
	if err != nil {
		return "waiting: the legacy CRD could not be read", err
	}
	if !present {
		return "done", nil
	}
	// The object scan (many lists) goes first and the policy read (one list) last, so the read the delete follows is
	// the shortest it can be. Nothing closes the interval entirely: the API server has no precondition across a delete
	// and another resource. A policy bound to the legacy CRD in that moment finds no grant and refuses (fail closed),
	// and the rollback that bound it (step 2 or 1) makes the agent re-create the grants from the feed.
	guard := func() (string, error) {
		scan, err := a.ScanLegacyOnly(ctx)
		if err != nil {
			return "waiting: the legacy-only objects could not be counted", err
		}
		if scan.Count > 0 {
			return fmt.Sprintf("waiting: %d object(s) stamped only with the legacy prefix, e.g. %v", scan.Count, scan.Examples), nil
		}
		pols, err := g.PoliciesReadingGrants(ctx)
		if err != nil {
			return "waiting: the admission policies could not be read", err
		}
		if len(pols) > 0 {
			return fmt.Sprintf("waiting: admission policy %v still reads the legacy grants", pols), nil
		}
		return "", nil
	}
	grants, err := g.ListGrants(ctx)
	if err != nil {
		return "waiting: the legacy grants could not be listed", err
	}
	sort.Slice(grants, func(i, j int) bool { return gkey(grants[i]) < gkey(grants[j]) })
	for _, gr := range grants {
		if why, err := guard(); why != "" || err != nil {
			return why, err
		}
		if err := g.DeleteGrant(ctx, gr.Namespace, gr.Name); err != nil {
			return "waiting: a legacy grant could not be deleted", fmt.Errorf("deleting legacy grant %s: %w", gkey(gr), err)
		}
		a.log.Info("legacy grant removed (N-7 step 3)", "grant", gkey(gr))
	}
	if why, err := guard(); why != "" || err != nil {
		return why, err
	}
	if err := g.DeleteGrantCRD(ctx); err != nil {
		return "waiting: the legacy CRD could not be deleted", err
	}
	a.log.Info("legacy ClearanceGrant CRD removed (N-7 step 3)", "group", product.Names{}.Group())
	return "removed", nil
}
