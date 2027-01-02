package server_test

import (
	"fmt"
	"strings"
	"testing"
)

// A statement's own packet can be sent again with supersedes: the new statement replaces the old one.
func TestAStatementIsReplacedByOneOverItsOwnPacket(t *testing.T) {
	l := p3Lab(t, p3opts{independent: true})
	old := l.issue(t, l.req())

	// A packet that is not what the chain gives replaces nothing.
	a := l.f.do("POST", "/v1/statements", "user:admin", l.req(map[string]any{"packet": l.edited(t, noExceptions), "supersedes": old.ID}))
	if msg := fmt.Sprint(a.body["error"]); a.status != 422 || !strings.Contains(msg, "its exceptions are not what the chain's records give") {
		t.Fatalf("%d %v", a.status, a.body)
	}
	if w := l.get(t, "/s/"+old.ID).word(); w == "SUPERSEDED" {
		t.Error("a refused statement replaced the old one")
	}

	nw := l.issue(t, l.req(map[string]any{"supersedes": old.ID}))
	if nw.ID == old.ID || !nw.Created || nw.Supersedes != old.ID || nw.Packet != old.Packet {
		t.Fatalf("old %+v, new %+v", old, nw)
	}
	if w := l.get(t, "/s/"+old.ID).word(); w != "SUPERSEDED" {
		t.Errorf("the old one reads %q", w)
	}
	if w := l.get(t, "/s/"+nw.ID).word(); w == "SUPERSEDED" || w == "FAILED" {
		t.Errorf("the new one reads %q", w)
	}

	// Replaced first, then revoked: the old one reads REVOKED and the new one stands.
	l.f.do("POST", "/v1/statements/"+old.ID+"/revoke", "user:admin", map[string]any{"reason": "it was false"}).want(t, 200, "")
	if w := l.get(t, "/s/"+old.ID).word(); w != "REVOKED" {
		t.Errorf("the old one reads %q after its revocation", w)
	}
	if w := l.get(t, "/s/"+nw.ID).word(); w == "SUPERSEDED" || w == "REVOKED" || w == "FAILED" {
		t.Errorf("the new one reads %q", w)
	}
}
