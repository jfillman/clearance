//go:build race

package main

// raceEnabled: the test binary is built with the race detector, which changes what the heap holds and is much slower.
const raceEnabled = true
