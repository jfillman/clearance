package deprecation

import "time"

// LegacyGateKeys is the id of the gate's labels and annotations read under the legacy product domain's prefix at
// domainMigration.step 3 (SEP-18): the readers still accept them, through every 1.0.x release.
const LegacyGateKeys = "D-legacy-gate-keys"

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
	{
		// A rule of the clearance-observe-k8s chart: the rule keeps accepting the name until removal; the binaries never see it.
		ID:           "D-wait-job-fixed-name",
		What:         "the wait Job's fixed name clearance-awaiting-approval in the observe-k8s rule job-controller-wait-job",
		Replacement:  "the per-Application name clearance-awaiting-approval-<suffix>, in use since v0.71.0",
		DeprecatedIn: "v0.74.0",
		DeprecatedOn: time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC),
		RemoveAfter:  time.Date(2027, 3, 16, 0, 0, 0, 0, time.UTC),
	},
	{
		// SEP-18 (D-1): read by the Argo CD agent and the grant-expiry webhook (one warning per process and the counter),
		// and by the admission policies' second binding, which keeps such a namespace protected (fail closed).
		ID: LegacyGateKeys,
		What: "the gate's labels and annotations under the legacy product domain's prefix at domainMigration.step 3 (the namespace labels " +
			"protected, environment and protected-by, the Application annotations protect and switched, the wait Job's injected label, " +
			"and observe-k8s's own annotations)",
		Replacement:  "the same keys under the product domain (<domain>/protected, ...; docs/product-domain.md)",
		DeprecatedIn: "v0.76.0",
		DeprecatedOn: time.Date(2026, 12, 22, 0, 0, 0, 0, time.UTC),
		// The first minor release after v1.0.0 (D-1), and not before the policy's 90 days.
		RemoveAfter: time.Date(2027, 3, 22, 0, 0, 0, 0, time.UTC),
	},
}
