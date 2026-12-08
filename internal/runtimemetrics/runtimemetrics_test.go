package runtimemetrics

import (
	"strings"
	"testing"
)

func TestWriteHasTheRuntimeNumbers(t *testing.T) {
	var b strings.Builder
	if err := Write(&b); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"go_goroutines", "go_memstats_heap_inuse_bytes", "go_gc_cycles_total"} {
		if !strings.Contains(b.String(), "\n"+n+" ") && !strings.HasPrefix(b.String(), n+" ") {
			t.Errorf("no %s", n)
		}
	}
}
