package main

import (
	"testing"
	"time"
)

func TestPercentile(t *testing.T) {
	var d []time.Duration
	for i := 1; i <= 100; i++ {
		d = append(d, time.Duration(i)*time.Millisecond)
	}
	for p, want := range map[float64]time.Duration{50: 50 * time.Millisecond, 95: 95 * time.Millisecond, 99: 99 * time.Millisecond, 100: 100 * time.Millisecond} {
		if got := percentile(d, p); got != want {
			t.Errorf("p%v = %v, want %v", p, got, want)
		}
	}
	if percentile(nil, 50) != 0 {
		t.Error("percentile of nothing is 0")
	}
	if got := percentile([]time.Duration{7}, 99); got != 7 {
		t.Errorf("one sample: %v", got)
	}
}

func TestFailureCode(t *testing.T) {
	if got := failureCode([]byte("clearance-cmp: CMP-FAULT-TOOL: x\ndetail"), 1); got != "CMP-FAULT-TOOL" {
		t.Errorf("got %q", got)
	}
	if got := failureCode([]byte("panic"), 2); got != "exit-2" {
		t.Errorf("got %q", got)
	}
}
