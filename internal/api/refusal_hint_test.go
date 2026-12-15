package api

import (
	"strings"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/authn"
)

// A machine principal that is a notifier but not an observation reader is refused the observation reads, and the
// refusal says which list admits it. One in both lists reads them. A person cannot be an observer: listing one in
// CLEARANCE_API_OBSERVATION_READERS changes nothing, and the refusal does not tell a person to configure it.
func TestAnObservationReadRefusalSaysWhatIsMissing(t *testing.T) {
	onBoth(t, checkAnObservationReadRefusalSaysWhatIsMissing)
}

func checkAnObservationReadRefusalSaysWhatIsMissing(t *testing.T, f *fakeObserved) {
	start := time.Now().UTC().Truncate(time.Second)
	f.post("observation.health", obsHealth("healthy"))
	f.post("observation", obsEvent("e-1", "RunInstances", true))
	const (
		notifierOnly = "example/notifier-only"
		both         = "example/notifier-and-reader"
		person       = "user:reader"
	)
	h := f.harness(t, start.Add(time.Minute), func(o *Options) {
		o.Access.Notifiers = []string{notifierOnly, both, both, person} // a name listed twice, as a chart may render it
		o.Access.ObservationReaders = []string{both, person}
		principals["notifier-only"] = authn.Principal{ID: notifierOnly, Kind: authn.KindServiceAccount}
		principals["both"] = authn.Principal{ID: both, Kind: authn.KindServiceAccount}
		principals["reader-person"] = authn.Principal{ID: person, Kind: authn.KindPerson}
	})
	defer func() {
		for _, k := range []string{"notifier-only", "both", "reader-person"} {
			delete(principals, k)
		}
	}()
	routes := map[string]string{"/v1/coverage": "getCoverage", "/v1/exceptions": "listExceptions",
		"/v1/observations?scope=" + obsScope: "listObservations"}
	for path, op := range routes {
		r := h.get(path, "notifier-only")
		want := "a notifier may not call " + op + "; a machine poller also needs to be listed in " +
			"CLEARANCE_API_OBSERVATION_READERS (chart: api.observationReaders)"
		if r.status != 403 || !strings.Contains(string(r.body), want) {
			t.Errorf("%s as a notifier only: %d %s", path, r.status, r.body)
		}
		h.status(t, 200, "GET", path, "both", "")
		r = h.get(path, "reader-person")
		if r.status != 403 || !strings.Contains(string(r.body), "a notifier may not call "+op) ||
			strings.Contains(string(r.body), "OBSERVATION_READERS") {
			t.Errorf("%s as a person listed as an observation reader: %d %s", path, r.status, r.body)
		}
	}
	// a route the observer is not admitted to says nothing about the observation readers
	r := h.get("/v1/evidence", "notifier-only")
	if r.status != 403 || strings.Contains(string(r.body), "OBSERVATION_READERS") {
		t.Errorf("evidence as a notifier: %d %s", r.status, r.body)
	}
}
