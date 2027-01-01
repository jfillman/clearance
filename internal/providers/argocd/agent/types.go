// Package agent is the Argo CD gate's agent on a protected cluster (G-ARGO-3): one controller, three loops.
//
//   - grant sync: reads the core's signed grant feed as the agent's own identity, verifies it and every token in it,
//     and keeps a ClearanceGrant per cleared change and protected namespace (create, update, remove; expiry through
//     status.valid; exactly one active grant per namespace);
//   - outcomes: watches Argo CD Applications and posts one deploy.outcome per finished operation;
//   - exceptions: compares what runs in the protected namespaces with the grants and posts deploy.exception for what
//     no grant covers, and for a sync the admission policy refused.
//
// It holds no key and decides nothing: Clearance's core decides, the admission policy enforces, the agent carries the
// core's signed answer to the cluster and the cluster's facts back. With the core unreachable it stops updating
// grants, lets them expire on their own clock and touches nothing that runs (docs/gate.md, "The Argo CD agent").
package agent

import (
	"encoding/json"
	"strings"
)

// Names the gate's cluster vocabulary: labels and annotations on grants, namespaces and rendered objects.
const (
	AnnRendered = "clearance.hangar.io/rendered" // an object's stamped hash (the CMP)
	AnnGrant    = "clearance.hangar.io/grant"    // the grant (change id) the object was rendered for
	AnnTree     = "clearance.hangar.io/tree"     // the tree digest it was rendered in
	AnnTracking = "argocd.argoproj.io/tracking-id"
	// AnnStampRelease is the release id the CMP stamped on every object (G-ARGO-6). The agent reads it first, then the
	// annotation Config.ReleaseAnnotation names (what a chart renders onto its workload), when one is set.
	AnnStampRelease = "clearance.hangar.io/release"

	// AnnProtect is the opt-in (G-ARGO-10c): on an Application, exactly "true" asks for the Clearance plugin.
	AnnProtect = "clearance.hangar.io/protect"
	// AnnSwitched is written by the agent in the same patch that switches an Application to the plugin: the shape its
	// original sources had ("source" or "sources"), which is how an Application is restored exactly.
	AnnSwitched = "clearance.hangar.io/switched"
	// LabelProtectedBy marks a namespace the agent labelled protected from an opt-in (and only those): the agent
	// removes the label only where it put it. A namespace an operator labelled carries no marker and is never unlabelled.
	LabelProtectedBy = "clearance.hangar.io/protected-by"
	ProtectedByOptIn = "optin"
	// LabelMerged marks the merged grant of a namespace (one per namespace, built from every protected Application).
	LabelMerged = "clearance.hangar.io/merged"

	LabelProtected   = "clearance.hangar.io/protected" // namespace: the gate protects it
	LabelActive      = "clearance.hangar.io/active"    // grant: the one the admission policy reads
	LabelManagedBy   = "app.kubernetes.io/managed-by"
	LabelApp         = "clearance.hangar.io/app"
	LabelChange      = "clearance.hangar.io/change"
	LabelEnvironment = "clearance.hangar.io/environment" // namespace: the environment it belongs to
	ManagedBy        = "clearance-argocd-agent"
)

// ProviderName is the provider the core registers the agent as (CLEARANCE_PROVIDERS); every record names it with the
// agent's version in source.provider.
const ProviderName = "argocd-agent"

// GrantObject is one object a grant lists: the hash the CMP stamps on it, and whether the change touches it.
type GrantObject struct {
	Rendered string `json:"rendered"`
	Changed  bool   `json:"changed"`
	// App is the Application (<namespace>/<name>) that owns the object in a merged grant: the incumbent when two
	// Applications claim one key. Absent on per-change grants.
	App string `json:"app,omitempty"`
	// ExpiresAt is, in a merged grant, the expiry of the clearance the object came from: the agent drops the object at
	// that time on its own clock (admission has no clock). Absent: the grant's own expiry.
	ExpiresAt string `json:"expiresAt,omitempty"`
}

// GrantKey is how a grant keys an object: <group>/<kind>/<name> (the admission policy builds the same key from the
// admitted object; a core object has an empty group). The namespace is the grant's own.
func GrantKey(group, kind, name string) string { return group + "/" + kind + "/" + name }

// GrantSpec is the ClearanceGrant spec the agent writes (the CRD is G-ARGO-2's).
type GrantSpec struct {
	Subject struct {
		Commit string `json:"commit"`
		Tree   string `json:"tree"`
	} `json:"subject"`
	ExpiresAt string `json:"expiresAt"`
	Clearance struct {
		ID   string `json:"id"`
		Tier int    `json:"tier"`
	} `json:"clearance"`
	Objects map[string]GrantObject `json:"objects"`
	// Carried are the other live cleared trees of the namespace, on the active grant only: what the admission policy
	// also admits (each at its own hash) so that a tree still running, or cleared and not merged yet, is not refused
	// while a newer change is the active one. Each entry ends at its own expiresAt (the agent drops it then) and
	// when its change leaves the feed (revoked or superseded). docs/gate.md, "The running tree and the active grant".
	Carried []CarriedTree `json:"carried,omitempty"`
}

// MaxCarried bounds Grant.Carried (the CRD's maxItems): the trees that run, then the newest cleared ones; the rest are not carried.
const MaxCarried = 16

// CarriedTree is one other cleared change's objects on the active grant: only the objects whose hash differs from
// the active grant's own (a hash the active grant lists anyway need not be said twice).
type CarriedTree struct {
	Change    string                 `json:"change"`
	Tree      string                 `json:"tree,omitempty"`
	ExpiresAt string                 `json:"expiresAt"`
	Objects   map[string]GrantObject `json:"objects"`
}

// Grant is a ClearanceGrant: namespaced, with the agent's status.valid.
type Grant struct {
	Namespace string            `json:"-"`
	Name      string            `json:"-"`
	Labels    map[string]string `json:"-"`
	Spec      GrantSpec         `json:"spec"`
	Valid     *bool             `json:"-"` // status.valid; nil: never set
	// CheckedAt is status.checkedAt as stored (RFC 3339): when the agent last wrote status. With a status heartbeat
	// (Config.StatusHeartbeat) it is refreshed on every valid grant, so its age says whether the expiry pass still runs.
	CheckedAt string `json:"-"`
}

// Active reports whether g carries the active label.
func (g Grant) Active() bool { return g.Labels[LabelActive] == "true" }

// Object is a live namespaced object as the exception scan and the outcome read it.
type Object struct {
	APIVersion  string
	Kind        string
	Namespace   string
	Name        string
	UID         string
	Labels      map[string]string
	Annotations map[string]string
	Owned       bool   // controlled by another object (a controller made it, not a writer)
	Manager     string // the field manager of the newest write
}

// Group is the object's API group ("" for the core group).
func (o Object) Group() string {
	g, _, ok := strings.Cut(o.APIVersion, "/")
	if !ok {
		return ""
	}
	return g
}

// Resource names a kind the scan lists.
type Resource struct {
	Group, Version, Plural string
}

// Application is the slice of an Argo CD Application the agent reads.
type Application struct {
	Namespace string
	Name      string
	Labels    map[string]string
	// Annotations, ResourceVersion, Source and Sources are what the opt-in path (G-ARGO-10c) reads and writes: the
	// annotations, the version a write is guarded by, and spec.source / spec.sources exactly as stored (raw JSON, so
	// restoring an Application gives back the very bytes it had).
	Annotations     map[string]string
	ResourceVersion string
	Source          json.RawMessage   // spec.source (nil: absent)
	Sources         []json.RawMessage // spec.sources (nil: absent)
	Owners          []OwnerRef
	// IgnoreDifferences and SyncOptions are the Application's own spec.ignoreDifferences and spec.syncPolicy.syncOptions:
	// what a parent app-of-apps must say about its children (optin.go).
	IgnoreDifferences []IgnoreDifference
	SyncOptions       []string
	UID               string
	Project           string
	DestNS            string
	DestServer        string // spec.destination.server
	DestName          string // spec.destination.name
	SyncState         string
	Health            string
	Revisions         []string // status.sync.revisions (or revision)
	Op                *Operation
	// stored is the annotation keys on the cluster, when the REST layer translated Annotations (appIn): nil, Annotations
	// are as stored.
	stored map[string]bool
}

// OwnerRef is one metadata.ownerReferences entry.
type OwnerRef struct {
	Kind string
	Name string
}

// IgnoreDifference is one entry of an Application's spec.ignoreDifferences (or an ApplicationSet's
// ignoreApplicationDifferences, which has no group, kind or name).
type IgnoreDifference struct {
	Group, Kind, Name, Namespace string
	JSONPointers                 []string
	JQPathExpressions            []string
}

// AppSet is the slice of an ApplicationSet the agent reads: what a generated Application's parent says about
// differences it ignores.
type AppSet struct {
	Namespace, Name              string
	IgnoreApplicationDifferences []IgnoreDifference
	// PreservedAnnotations is spec.preservedFields.annotations: the annotations it leaves alone on its Applications.
	PreservedAnnotations []string
}

// Operation is status.operationState.
type Operation struct {
	Phase      string
	Message    string
	StartedAt  string
	FinishedAt string
	Revisions  []string
	Resources  []SyncResource
}

// SyncResource is one syncResult.resources entry.
type SyncResource struct {
	Group, Version, Kind, Namespace, Name, Status, Message string
}

// Terminal says whether an operation phase is final.
func Terminal(phase string) bool {
	return phase == "Succeeded" || phase == "Failed" || phase == "Error"
}

func rawJSON(v any) json.RawMessage { b, _ := json.Marshal(v); return b }

// gateApp is the app name a change is registered under: the value of the Application label Config.AppLabel names, else
// the Application's own name (an Application that is not labelled is named for the app; so is every one when no label is
// configured).
func (a *Agent) gateApp(app Application) string {
	if a.cfg.AppLabel != "" {
		if v := app.Labels[a.cfg.AppLabel]; v != "" {
			return v
		}
	}
	return app.Name
}

// appEnvLabel is the environment the Application's own label names, "" when none is configured or the label is unset.
func (a *Agent) appEnvLabel(app Application) string {
	if a.cfg.EnvLabel == "" {
		return ""
	}
	return app.Labels[a.cfg.EnvLabel]
}
