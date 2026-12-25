package vocab_test

import (
	"testing"

	"github.com/jfillman/clearance/internal/vocab"
)

func TestNameForms(t *testing.T) {
	v := vocab.Default()
	v.ApproverAliases = [][]string{{"user:erin@example.com", "Erin"}, {"user:fay@example.com", "sub-7"}}
	for _, c := range []struct {
		name         string
		skip         []string
		email, login bool
	}{
		{"user:dana@example.com", nil, true, false},
		{"user:dana", nil, false, true},
		{"User:ERIN@example.com", nil, true, true},               // the alias has the login
		{"erin", nil, true, true},                                // and from the other side
		{"user:fay@example.com", []string{"sub-7"}, true, false}, // a subject is no login a change carries
		{"user:gus", []string{"user:gus"}, false, true},          // its own name always counts
		{"", nil, false, false},
	} {
		if e, l := v.NameForms(c.name, c.skip...); e != c.email || l != c.login {
			t.Errorf("%q skip %v: email %v login %v", c.name, c.skip, e, l)
		}
	}
}
