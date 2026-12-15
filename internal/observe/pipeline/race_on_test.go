//go:build race

package pipeline

// raceEnabled: the test binary is built with the race detector, which slows the per-event path about tenfold.
const raceEnabled = true
