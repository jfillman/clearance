// Package runtimemetrics writes the Go runtime's memory and goroutine numbers as Prometheus text, in the names the Go
// client's collector uses so an existing dashboard for them works. The core's and the api's opt-in /metrics listeners
// share it. Numbers only: no memory contents, no request data.
package runtimemetrics

import (
	"fmt"
	"io"
	"runtime"
	"time"
)

// Write writes the runtime gauges and counters to w.
func Write(w io.Writer) error {
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	var err error
	g := func(name, typ, help string, v float64) {
		if err == nil {
			_, err = fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s %s\n%s %v\n", name, help, name, typ, name, v)
		}
	}
	g("go_goroutines", "gauge", "Goroutines that currently exist.", float64(runtime.NumGoroutine()))
	g("go_memstats_alloc_bytes", "gauge", "Bytes allocated and still in use.", float64(m.Alloc))
	g("go_memstats_heap_alloc_bytes", "gauge", "Heap bytes allocated and still in use.", float64(m.HeapAlloc))
	g("go_memstats_heap_inuse_bytes", "gauge", "Heap bytes in in-use spans.", float64(m.HeapInuse))
	g("go_memstats_heap_idle_bytes", "gauge", "Heap bytes in idle spans.", float64(m.HeapIdle))
	g("go_memstats_heap_released_bytes", "gauge", "Heap bytes released to the OS.", float64(m.HeapReleased))
	g("go_memstats_heap_sys_bytes", "gauge", "Heap bytes obtained from the system.", float64(m.HeapSys))
	g("go_memstats_stack_inuse_bytes", "gauge", "Bytes in stack spans.", float64(m.StackInuse))
	g("go_memstats_sys_bytes", "gauge", "Bytes obtained from the system.", float64(m.Sys))
	g("go_memstats_next_gc_bytes", "gauge", "Heap size at which the next GC starts.", float64(m.NextGC))
	g("go_memstats_mallocs_total", "counter", "Heap objects allocated.", float64(m.Mallocs))
	g("go_memstats_alloc_bytes_total", "counter", "Bytes allocated, including those freed.", float64(m.TotalAlloc))
	g("go_gc_cycles_total", "counter", "Completed GC cycles.", float64(m.NumGC))
	g("go_gc_pause_seconds_total", "counter", "Total GC stop-the-world pause.", float64(m.PauseTotalNs)/float64(time.Second))
	return err
}
