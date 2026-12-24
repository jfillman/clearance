package packet_test

import "testing"

// A record can have a later seq and an earlier time than another. The statement holds a state up to the time of the next
// record by seq, so the packet carries the record directly before each record of its window.
func TestAPacketCarriesTheRecordBeforeARecordOfItsWindow(t *testing.T) {
	for _, c := range []carryCase{
		{"a record written between two earlier dated ones",
			[]carryRec{reportAt("2026-10-31T23:50:00Z", "healthy"), reportAt("2026-11-01T00:20:00Z", "healthy"),
				reportAt("2026-10-31T23:55:00Z", "healthy")},
			"healthy", []int64{0, 1, 2}},
		{"a flip in force at that record",
			[]carryRec{flipAt("2026-10-31T23:45:00Z", "degraded"), reportAt("2026-10-31T23:50:00Z", "healthy"),
				reportAt("2026-11-01T00:20:00Z", "healthy"), reportAt("2026-10-31T23:55:00Z", "healthy")},
			"degraded", []int64{0, 1, 2, 3}},
		{"a record dated after the window does not hide it",
			[]carryRec{reportAt("2026-10-31T23:50:00Z", "healthy"), reportAt("2026-11-01T00:50:00Z", "degraded"),
				reportAt("2026-11-01T00:20:00Z", "healthy"), reportAt("2026-10-31T23:55:00Z", "healthy")},
			"healthy", []int64{0, 2, 3}},
		{"records in order carry nothing extra",
			[]carryRec{reportAt("2026-10-31T23:50:00Z", "healthy"), reportAt("2026-10-31T23:55:00Z", "healthy"),
				reportAt("2026-11-01T00:20:00Z", "healthy")},
			"healthy", []int64{1, 2}},
	} {
		t.Run(c.name, func(t *testing.T) { checkCarried(t, c) })
	}
}
