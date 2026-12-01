package server_test

import (
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/server"
)

// A provider is an appender when its routes list sync.entries and its kinds list audit.event: either alone would do nothing
// and is refused, and no other route or a repeat is accepted.
func TestParseProvidersRoutes(t *testing.T) {
	ok := `[{"name":"a","version":"1","principals":["x/y"],"kinds":["audit.event"],"routes":["sync.entries"]}]`
	ps, err := server.ParseProviders(ok)
	if err != nil || len(ps) != 1 || ps[0].Routes[0] != "sync.entries" {
		t.Fatalf("%v %v", ps, err)
	}
	for name, c := range map[string]struct{ in, want string }{
		"the route without the kind":     {`[{"name":"a","version":"1","principals":["x/y"],"routes":["sync.entries"]}]`, "kinds to list audit.event"},
		"the route and other kinds only": {`[{"name":"a","version":"1","principals":["x/y"],"kinds":["session.open"],"routes":["sync.entries"]}]`, "kinds to list audit.event"},
		"the kind without the route":     {`[{"name":"a","version":"1","principals":["x/y"],"kinds":["audit.event"]}]`, "list the route"},
		"another route":                  {`[{"name":"a","version":"1","principals":["x/y"],"kinds":["audit.event"],"routes":["sync.records"]}]`, "not \"sync.entries\""},
		"a repeated route":               {`[{"name":"a","version":"1","principals":["x/y"],"kinds":["audit.event"],"routes":["sync.entries","sync.entries"]}]`, "twice"},
		"an unknown kind still refused":  {`[{"name":"a","version":"1","principals":["x/y"],"kinds":["nonsense"]}]`, "not one of"},
	} {
		if _, err := server.ParseProviders(c.in); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
	// audit.event is not a kind of POST /v1/records: the list the contract publishes does not carry it.
	for _, k := range server.RecordKinds {
		if k == "audit.event" {
			t.Error("audit.event is in RecordKinds")
		}
	}
}
