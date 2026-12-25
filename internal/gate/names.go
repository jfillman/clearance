package gate

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"sync/atomic"

	"github.com/jfillman/clearance/internal/vocab"
)

// Whether the rule that the people behind a change cannot clear it (rolesBehind) could compare an approver's name with
// theirs. None of the three says that they are different people: two logins of one person compare as two names.
const (
	// NamesCompared: every person behind the change has a name of a form the approver has too, and none is the approver's.
	NamesCompared = "compared"
	// NamesNotComparable: a person behind the change has only a name of another form (a login, where the approver signs in
	// with an email address), and no approver alias joins the two.
	NamesNotComparable = "not-comparable"
	// NamesNoPerson: no name behind the change is a person's (the Argo CD plugin or a bot registered it and nobody was sent).
	NamesNoPerson = "no-person"
)

// OwnChangeNotCompared is what a report prints for an approval whose names were not compared, and "" for every other value:
// compared says nothing a person needs to act on, and an approval of an older release says nothing at all.
func OwnChangeNotCompared(check string) string {
	switch check {
	case NamesNotComparable:
		return "not established whether they cleared their own change: the names could not be compared"
	case NamesNoPerson:
		return "not established whether they cleared their own change: no person is named behind the change"
	}
	return ""
}

// compareNames is one of the three for person, who may clear c. It reads the sign-in name and the aliases only, never
// another claim of the ID token: the approver may choose those, and the result must not depend on what they choose.
func compareNames(person, sub string, c *Change) string {
	v := vocab.Get()
	email, login := v.NameForms(person, sub)
	people, comparable := 0, true
	see := func(name string) {
		if !personsName(v, name) {
			return
		}
		people++
		e, l := v.NameForms(name)
		comparable = comparable && (email && e || login && l)
	}
	p := c.peopleOf()
	for i, name := range p.proposers {
		if i == 0 && (c.ProposerKind == "system" || c.ProposerKind == "agent") {
			continue // the first is c.Proposer, the one the kind is about
		}
		see(name)
	}
	for _, l := range [][]string{p.authors, p.mergers, p.promoters} {
		for _, name := range l {
			see(name)
		}
	}
	switch {
	case people == 0:
		return NamesNoPerson
	case comparable:
		return NamesCompared
	}
	return NamesNotComparable
}

// personsName is whether a name behind a change is a person's, as far as a name says: not automation, and not the
// "unknown" the command line sends when it knows no proposer.
func personsName(v vocab.Vocabulary, name string) bool {
	n := bareName(name)
	return n != "" && n != "unknown" && automationMark(v, []string{name}, "") == ""
}

// clearCounts is clearance_gate_clears_total: the approvals this process recorded, by what compareNames said.
type clearCounts struct{ compared, notComparable, noPerson atomic.Int64 }

// cleared counts a recorded approval, and says in the log when the names could not be compared: the change and what to do,
// never a name.
func (s *Service) cleared(ctx context.Context, change, names string) {
	switch names {
	case NamesCompared:
		s.clears.compared.Add(1)
	case NamesNoPerson:
		s.clears.noPerson.Add(1)
	case NamesNotComparable:
		s.clears.notComparable.Add(1)
		slog.WarnContext(ctx, "gate: the approver's sign-in name and a name behind the change have different forms (an email address and a login), "+
			"so the rule against clearing one's own change could not compare them; add an approver alias", "change", change)
	}
}

func (c *clearCounts) write(w io.Writer) error {
	_, err := fmt.Fprintf(w, "# HELP clearance_gate_clears_total Approvals recorded, by whether the approver's name could be compared with the people behind the change.\n"+
		"# TYPE clearance_gate_clears_total counter\n"+
		"clearance_gate_clears_total{names=%q} %d\nclearance_gate_clears_total{names=%q} %d\nclearance_gate_clears_total{names=%q} %d\n",
		NamesCompared, c.compared.Load(), NamesNotComparable, c.notComparable.Load(), NamesNoPerson, c.noPerson.Load())
	return err
}
