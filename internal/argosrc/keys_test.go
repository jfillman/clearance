package argosrc

import (
	"strings"
	"testing"
)

func TestValidKeyLimits(t *testing.T) {
	prefix253 := strings.Repeat("a.", 126) + "a" // 253
	if len(prefix253) != 253 {
		t.Fatal(len(prefix253))
	}
	for k, want := range map[string]bool{
		"":                                       true,
		"example.com/app":                        true,
		"app":                                    true,
		strings.Repeat("n", 63):                  true,
		strings.Repeat("n", 64):                  false,
		"example.com/" + strings.Repeat("n", 63): true,
		"example.com/" + strings.Repeat("n", 64): false,
		prefix253 + "/n":                         true,
		prefix253 + "a/n":                        false,
		"/n":                                     false,
		"a/b/c":                                  false,
		"has space":                              false,
		"example.com/":                           false,
	} {
		if got := ValidKey(k); got != want {
			t.Errorf("ValidKey(%.40q, len %d) = %v, want %v", k, len(k), got, want)
		}
	}
}
