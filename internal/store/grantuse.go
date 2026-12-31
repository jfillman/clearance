package store

import "time"

// GrantUse is one row of clearance_grant_uses: a superseded change whose token was kept because the core did not know whether
// its target runs it. The cluster's agent is asked, and answers from the live objects. The row is deleted with the token, and
// when an outcome says that the change was applied (the target's LastApplied then says it).
type GrantUse struct {
	ChangeID          string
	Cluster, Env, App string
	// Horizon is the change's horizon from before it was superseded, which moves the time the horizon is counted from.
	Horizon time.Time
	// InUse is whether the agent said that the change is in use. False: it has not answered yet. (An answer "not in use" ends
	// the token, so no row says it.)
	InUse bool
	// Waited is for how long the agent has reported without an answer, and ReportedAt the report it was last counted at (nil:
	// the agent has not been asked yet).
	Waited     time.Duration
	ReportedAt *time.Time
}
