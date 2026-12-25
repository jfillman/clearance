package store

import "time"

// LastApplied is one row of clearance_last_applied: the change whose deploy.outcome was the last to say applied on a target
// (cluster, environment, application), so the version the target runs. One row per target, written with the outcome that
// moves it. A later outcome that failed leaves it as it is, and so does the change leaving the state cleared: the row says
// what was applied, not whether it is still allowed.
type LastApplied struct {
	Cluster, Env, App string
	ChangeID          string
	Seq               int64     // the deploy.outcome record's seq
	At                time.Time // when the core recorded it
	// InTime is whether the change was applied before its clearance's horizon and has been what the target runs since. False
	// also when an outcome that belongs to no change applied another tree after it. Nil when the core cannot tell: the outcome
	// came after the horizon and the target had no row (one from before the table existed). The backfill then answers from the
	// chain; until it does, nil counts as false.
	InTime *bool
}
