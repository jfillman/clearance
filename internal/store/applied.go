package store

import (
	"encoding/json"
	"sort"
	"time"
)

// AppliedTime is the form outcome.at is written in (pycompat.ISO): RFC 3339 to the second, UTC. Strings of this form
// order as their times do, so a store compares them as text.
const AppliedTime = "2006-01-02T15:04:05Z"

// appliedOf reads what ChangesApplied filters on from a change's record: its cluster and, when its outcome says
// applied, the outcome's seq and time.
func appliedOf(rec json.RawMessage) (cluster string, seq int64, at string, ok bool) {
	var r struct {
		Cluster string `json:"cluster"`
		Outcome *struct {
			Seq     int64  `json:"seq"`
			Applied bool   `json:"applied"`
			At      string `json:"at"`
		} `json:"outcome"`
	}
	if json.Unmarshal(rec, &r) != nil || r.Outcome == nil || !r.Outcome.Applied {
		return "", 0, "", false
	}
	return r.Cluster, r.Outcome.Seq, r.Outcome.At, true
}

// KeepApplied is ChangesApplied over rows already narrowed (or not) by env: it keeps the rows of cluster and env
// whose outcome says applied within [since, until), orders them by outcome seq (then id) and cuts at limit.
func KeepApplied(rows []Change, cluster, env string, since, until time.Time, limit int) []Change {
	from, to := since.UTC().Format(AppliedTime), until.UTC().Format(AppliedTime)
	type row struct {
		c   Change
		seq int64
	}
	var keep []row
	for _, c := range rows {
		cl, seq, at, ok := appliedOf(c.Record)
		if !ok || c.Env != env || cl != cluster || at < from || at >= to {
			continue
		}
		keep = append(keep, row{c, seq})
	}
	sort.SliceStable(keep, func(i, j int) bool {
		if keep[i].seq != keep[j].seq {
			return keep[i].seq < keep[j].seq
		}
		return keep[i].c.ID < keep[j].c.ID
	})
	out := make([]Change, 0, len(keep))
	for _, r := range keep {
		if limit > 0 && len(out) == limit {
			break
		}
		out = append(out, r.c)
	}
	return out
}
