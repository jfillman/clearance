package deprecation

import "time"

// items is every deprecated item of the clearance binaries; docs/deprecations.md lists the same ids (a test holds the two
// equal).
var items = []Item{
	{
		ID:           "D-backstage-env",
		What:         "BACKSTAGE_URL and BACKSTAGE_TOKEN_FILE",
		Replacement:  "CLEARANCE_DIRECTORY_URL and CLEARANCE_DIRECTORY_TOKEN_FILE (docs/directory.md)",
		DeprecatedIn: "v0.72.0",
		DeprecatedOn: time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC),
		RemoveAfter:  time.Date(2027, 3, 16, 0, 0, 0, 0, time.UTC),
	},
	{
		// A chart value: the render carries a comment and the install notes a line; the binaries never see it.
		ID:           "D-backstage-values",
		What:         "the clearance chart's backstage.url, backstage.tokenAudience and backstage.tokenExpirationSeconds",
		Replacement:  "directory.backstage.url, directory.backstage.tokenAudience and directory.backstage.tokenExpirationSeconds (docs/directory.md)",
		DeprecatedIn: "v0.72.0",
		DeprecatedOn: time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC),
		RemoveAfter:  time.Date(2027, 3, 16, 0, 0, 0, 0, time.UTC),
	},
}
