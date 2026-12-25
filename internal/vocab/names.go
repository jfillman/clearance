package vocab

import "strings"

// A name has a form: an email address (it holds an "@") or a login (it does not). Two names of different forms are never
// equal, so the rule that the people behind a change cannot clear it (gate, DG-PROPOSER) says nothing about them. An
// approver alias gives a name the forms of every name in its group.

// NameForms is which forms name is known in, itself and through the approver aliases. A name in skip (such as the
// approver's subject at the identity provider, which an alias may list) adds none; it is no name a change carries.
func (v Vocabulary) NameForms(name string, skip ...string) (email, login bool) {
	add := func(n string) {
		if strings.Contains(n, "@") {
			email = true
		} else if n != "" {
			login = true
		}
	}
	own := bareName(name)
	add(own)
	for _, g := range v.ApproverAliases {
		in := false
		for _, a := range g {
			in = in || bareName(a) == own
		}
		if !in {
			continue
		}
	names:
		for _, a := range g {
			n := bareName(a)
			for _, s := range skip {
				if n != own && n == bareName(s) {
					continue names
				}
			}
			add(n)
		}
	}
	return email, login
}

// bareName is a name as the approver rules compare it: lower case, no "user:" prefix.
func bareName(s string) string {
	return strings.TrimPrefix(strings.ToLower(strings.TrimSpace(s)), "user:")
}
