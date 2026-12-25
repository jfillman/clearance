package gate

import (
	"context"
	"fmt"
	"net/http"

	"github.com/jfillman/clearance/internal/describe"
	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/store"
)

// KindReadback is a gate's record of what its readback checked after the apply (evidence revision 17): which values of the
// change it compared with the target, and whether each was what was cleared. It holds names and results only: never a
// value, a digest or the text of an error. The core checks the shape and the names against the change's own
// description, and that the provider that registered the change sent it; it did not look at the target, so the whole
// readback object is claimed. The record moves nothing: only an exception does.
const KindReadback = "deploy.readback"

// A readback's status, how a value was checked, and why a readback failed: closed lists.
const (
	ReadbackRan    = "ran"
	ReadbackFailed = "failed"

	CheckValue    = "value"    // the value was compared with the one that was cleared
	CheckPresence = "presence" // only whether the field is there: the kind marks it sensitive

	// MaxReadbackValues bounds a readback's list; a longer one is cut by the sender, which says so (truncated).
	MaxReadbackValues = 2000
)

var (
	ReadbackStatuses = []string{ReadbackRan, ReadbackFailed}
	ReadbackChecks   = []string{CheckValue, CheckPresence}
	ReadbackReasons  = []string{"inventory-missing", "command-failed", "output-unreadable", "applied-changes-unavailable",
		"applied-changes-incomplete", "timeout", "other"}
)

// ReadbackValue is one value a readback checked: the item's type and id, the field's JSON pointer, how it was checked
// and whether it matched.
type ReadbackValue struct {
	Type, ID, Pointer, Check string
	Matched                  bool
}

// ReadbackRefused is a deploy.readback record the gate refuses, with the HTTP status to answer. Its message names an
// entry by its place in the list, never by what the sender wrote.
type ReadbackRefused struct {
	Message string
	Status  int
}

func (e *ReadbackRefused) Error() string { return e.Message }

func noReadback(status int, format string, a ...any) *ReadbackRefused {
	return &ReadbackRefused{fmt.Sprintf(format, a...), status}
}

// RecordReadback appends a provider's deploy.readback record (sealed by wr) when provider is the one that registered
// the change ev names, the change has a description whose values the entries name, and an outcome that says it was
// applied. The provider and not the principal: a gate's hold and report may run as different jobs. The caller has
// checked the readback object's own shape. Nothing is written on a refusal, and the change is not touched.
// Errors: *BadReport and *ReadbackRefused, a store error.
func (s *Service) RecordReadback(ctx context.Context, provider string, values []ReadbackValue, ev store.Event, wr evidence.Writer) (store.Record, error) {
	id, err := changeRef(ev)
	if err != nil {
		return nil, err
	}
	if s.Config.Off {
		return nil, noReadback(http.StatusBadRequest, "this Clearance keeps no changes (the deployment gate is off), so it cannot check a readback")
	}
	var out store.Record
	err = s.op(ctx, func(tx store.Tx, _ *writer) error {
		c, err := load(ctx, tx, id)
		if err != nil {
			return err
		}
		if err := s.checkReadback(c, provider, values, ev); err != nil {
			return err
		}
		out, err = tx.Append(ctx, ev, wr)
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (s *Service) checkReadback(c *Change, provider string, values []ReadbackValue, ev store.Event) error {
	if c == nil {
		return noReadback(http.StatusBadRequest, "no such change")
	}
	registrar := ""
	if s.ProviderOf != nil {
		if p, ok := s.ProviderOf(c.RegisteredBy); ok {
			registrar = p.Name
		}
	}
	if registrar == "" || registrar != provider {
		return noReadback(http.StatusForbidden, "only the provider that registered a change records its readback")
	}
	if c.Description == nil {
		return noReadback(http.StatusBadRequest, "the change has no description, so there is no value to have checked")
	}
	if !outcomeIsFor(ev, c) {
		return noReadback(http.StatusBadRequest, "the app and the destination are the change's own")
	}
	type key struct{ typ, id string }
	digests := make(map[key]map[string]string, len(c.Description.Items))
	for _, it := range c.Description.Items {
		digests[key{it.Type, it.ID}] = it.ValueDigests
	}
	for i, v := range values {
		dg, declared := digests[key{v.Type, v.ID}][v.Pointer]
		if !declared {
			return noReadback(http.StatusBadRequest, "readback.values[%d] is not a value the change's description declares", i)
		}
		want := CheckValue
		if dg == describe.ValuePresent {
			want = CheckPresence
		}
		if v.Check != want {
			return noReadback(http.StatusBadRequest, "readback.values[%d].check is %s for this field", i, want)
		}
	}
	if c.Outcome == nil || !c.Outcome.Applied {
		return noReadback(http.StatusConflict, "the change has no outcome that says it was applied")
	}
	return nil
}
