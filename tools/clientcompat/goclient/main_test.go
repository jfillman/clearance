package main

import (
	"errors"
	"testing"
)

func TestNamesWantsTheQuotedField(t *testing.T) {
	if !names(errors.New(`evaluate: unknown field "at"`), []string{"at"}) {
		t.Error("the named field was not found")
	}
	if names(errors.New("evaluate: a response that cannot be read"), []string{"at"}) {
		t.Error("a word of the operation's name passed for the field")
	}
}
