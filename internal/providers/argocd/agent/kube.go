package agent

import (
	"context"
	"encoding/json"
	"time"

	"github.com/jfillman/clearance/internal/providers/argocd/waitname"
)

// Kube is the cluster the agent runs on, as far as it reaches it. kubeapi.go is the REST implementation (in-cluster,
// no client library); the tests use an in-memory one, which is the fake Argo CD too.
type Kube interface {
	// ProtectedNamespaces are the namespaces labelled clearance.hangar.io/protected=true, with their labels.
	ProtectedNamespaces(ctx context.Context) (map[string]map[string]string, error)

	// ListGrants are the grants the agent manages, in every namespace.
	ListGrants(ctx context.Context) ([]Grant, error)
	// CreateGrant creates a grant the caller has seen is absent. If something created it in between (a 409) it reads
	// the grant and writes only when spec or labels differ. It never touches status.
	CreateGrant(ctx context.Context, g Grant) error
	// UpdateGrant replaces the spec and labels of a grant that exists, in the state cur (as listed): a patch, never a
	// create, so a refused attempt is not made. The caller has compared first and calls it only when g differs.
	UpdateGrant(ctx context.Context, g, cur Grant) error
	// SetGrantValid writes the grant's status.valid (the status subresource: only the agent has it).
	SetGrantValid(ctx context.Context, namespace, name string, valid bool, reason string, at time.Time) error
	DeleteGrant(ctx context.Context, namespace, name string) error

	// ListApplications and WatchApplications read the Applications in the Argo CD namespace. A watch starts after
	// resourceVersion rv and calls fn per added or modified Application until ctx ends or the stream breaks (it
	// returns the error; ErrWatchGone says rv is too old: list again).
	ListApplications(ctx context.Context) (apps []Application, rv string, err error)
	WatchApplications(ctx context.Context, rv string, fn func(Application)) error

	// UpdateApplicationSource is the one write the opt-in path makes to an Application (G-ARGO-10c): it sets spec.source,
	// spec.sources and the switched annotation as e says (nil / empty: the field is absent afterwards) and touches
	// nothing else. It is guarded by app.ResourceVersion: if the Application changed since the agent read it, it
	// fails with ErrConflict and the next pass starts from what is there.
	UpdateApplicationSource(ctx context.Context, app Application, e SourceEdit) error
	// GetApplicationSet reads one ApplicationSet of the Argo CD namespace (ErrNotFound when there is none).
	GetApplicationSet(ctx context.Context, name string) (AppSet, error)
	// SetNamespaceProtected puts the protected label (with the agent's marker) on a namespace, or takes both off.
	// One patch either way. Taking it off is refused (ErrNotOurs) when the namespace carries no marker.
	SetNamespaceProtected(ctx context.Context, namespace string, protected bool) error
	// GrantSchemaFields reads the installed ClearanceGrant CRD and says which of the fields the opt-in writes it has:
	// "objects.app", "objects.expiresAt", "carried.app". An API server prunes a field its schema lacks, so an older CRD
	// silently loses them; the opt-in does not run against one.
	GrantSchemaFields(ctx context.Context) (map[string]bool, error)
	// GetNamespaceLabels reads one namespace's labels (ErrNotFound when it does not exist yet).
	GetNamespaceLabels(ctx context.Context, namespace string) (map[string]string, error)
	// GetNamespace reads one Namespace as an object, with its stamps (ErrNotFound when it does not exist).
	GetNamespace(ctx context.Context, name string) (Object, error)
	// ClusterScopes is the cluster's discovery: kind -> cluster-scoped, from every API resource it serves (a kind
	// served in two groups with different scopes is left out: ambiguous).
	ClusterScopes(ctx context.Context) (map[string]bool, error)

	// ListObjects are the objects of one kind in one namespace.
	ListObjects(ctx context.Context, res Resource, namespace string) ([]ObjectDetail, error)

	// GetData and PutData keep the agent's state in a ConfigMap.
	GetData(ctx context.Context, namespace, name string) (map[string]string, error)
	PutData(ctx context.Context, namespace, name string, data map[string]string) error
}

// SourceEdit is the new spec.source, spec.sources and switched annotation of an Application.
type SourceEdit struct {
	Source   json.RawMessage
	Sources  []json.RawMessage
	Switched string
}

// Content is what a ConfigMap holds beside its metadata.
type Content struct {
	Data       map[string]string          `json:"data"`
	BinaryData map[string]json.RawMessage `json:"binaryData"`
	Immutable  *bool                      `json:"immutable"`
}

// RawContent is what an object of any kind has in the fields of Content, unparsed: in another kind each can be of any type, and that must
// fail neither a list nor a review.
type RawContent struct {
	Data       shortJSON `json:"data"`
	BinaryData shortJSON `json:"binaryData"`
	Immutable  shortJSON `json:"immutable"`
}

// maxShortJSON is far above what the wait's ConfigMap has in a field (under 200 bytes).
const maxShortJSON = 1 << 10

// shortJSON is a JSON value of at most maxShortJSON bytes. Of a longer one it keeps nothing but that it was too long: a list can have
// many large ConfigMaps, and the agent has little memory.
type shortJSON struct {
	raw     []byte
	tooLong bool
}

func (s *shortJSON) UnmarshalJSON(b []byte) error {
	*s = shortJSON{tooLong: len(b) > maxShortJSON}
	if !s.tooLong {
		s.raw = append(s.raw, b...) // b is the decoder's
	}
	return nil
}

// Of is the content of a ConfigMap with the name of the wait Job's. For any other object, and when a field is too long or cannot be read, it is
// empty, which isWaitData does not recognise.
func (r RawContent) Of(apiVersion, kind, name string) Content {
	var c Content
	if apiVersion != "v1" || kind != "ConfigMap" || !waitname.IsSync(name) {
		return c
	}
	for _, f := range []struct {
		from shortJSON
		into any
	}{{r.Data, &c.Data}, {r.BinaryData, &c.BinaryData}, {r.Immutable, &c.Immutable}} {
		if f.from.tooLong || len(f.from.raw) > 0 && json.Unmarshal(f.from.raw, f.into) != nil {
			return Content{}
		}
	}
	return c
}

// ObjectDetail is an Object with the last-applied configuration Argo CD (client-side apply) left on it.
type ObjectDetail struct {
	Object
	LastApplied string
	Spec        json.RawMessage // the live spec, read for Jobs only (isWaitObject)
	Content     Content         // read for a ConfigMap with the name of the wait Job's only (isWaitObject)
}
