//go:build !race

package main

const raceEnabled = false

// useRaceFreeShim and cleanupShim: without the race detector the test binary is itself a fit shim.
func useRaceFreeShim() {}
func cleanupShim()     {}
