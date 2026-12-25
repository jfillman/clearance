package gate

import (
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

// The embedded Terraform kind is compiled at its first use (DefaultTagFields). The core builds its gate service while it
// starts, so a kind that does not load still stops the start, and is not an error of the first plan.
func TestTheServiceDoesNotStartWithoutTheTerraformKind(t *testing.T) {
	loaded := planBaseline
	t.Cleanup(func() { planBaseline = loaded })
	planBaseline = sync.OnceValue(func() *planRules { panic("gate: the embedded terraform-plan kind: broken") })
	defer func() {
		if r := fmt.Sprint(recover()); !strings.Contains(r, "the embedded terraform-plan kind") {
			t.Fatalf("NewService with a kind that does not load: %s; want a panic that names the kind", r)
		}
	}()
	NewService(Config{}, nil, time.Now)
	t.Error("NewService started")
}

// A caller may change what it gets: the next one gets the kind's fields again.
func TestDefaultTagFieldsIsACopy(t *testing.T) {
	want := DefaultTagFields()[0]
	DefaultTagFields()[0] = "/changed"
	if got := DefaultTagFields()[0]; got != want {
		t.Fatalf("DefaultTagFields()[0] is %q after a caller changed its copy, want %q", got, want)
	}
}
