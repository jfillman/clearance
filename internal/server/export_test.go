package server

// SetWitnessRecheckBudget lowers the per-read budget of witness re-verification for a test; the returned func restores it.
func SetWitnessRecheckBudget(n int) (restore func()) {
	prev := witnessRecheckBudget
	witnessRecheckBudget = n
	return func() { witnessRecheckBudget = prev }
}
