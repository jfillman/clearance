package deprecation

import "time"

// LegacyGateKeys is the id of the gate's labels and annotations read under the legacy product domain's prefix at
// domainMigration.step 3 (SEP-18): the readers still accept them, through every 1.0.x release.
const LegacyGateKeys = "D-legacy-gate-keys"

// chartValue is a chart setting that changed its name. The binaries never see it: the chart renders the old name as the new
// one and its notes list it. It is removed with the chart's next major version, and not before RemoveAfter.
func chartValue(id, chart, old, replacement string) Item {
	return Item{
		ID:           id,
		What:         "the " + chart + " chart's " + old,
		Replacement:  replacement,
		DeprecatedIn: "v0.79.0",
		DeprecatedOn: time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC),
		RemoveAfter:  time.Date(2027, 4, 1, 0, 0, 0, 0, time.UTC),
	}
}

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
		RemoveAfter:  time.Date(2027, 3, 17, 0, 0, 0, 0, time.UTC),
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
		RemoveAfter: time.Date(2027, 3, 24, 0, 0, 0, 0, time.UTC),
	},
	{
		// Chart values, as D-backstage-values: the install notes list them; the binaries never see them. Removed with the
		// chart's next major version, and not before RemoveAfter. Out of use since 0.60.0; the 90 days count from the release
		// that announces it. That release had no day when this was written: RemoveAfter has a margin (90 days from
		// 2027-01-05), and DeprecatedOn, which only the Deprecation header reads, is left unset.
		ID:           "D-ledger-values",
		What:         "the clearance chart's ledger.existingSecret and a string ledger.key",
		Replacement:  "ledger.key.existingSecret and ledger.key.item (docs/core/ledger.md)",
		DeprecatedIn: "v0.82.0",
		RemoveAfter:  time.Date(2027, 4, 5, 0, 0, 0, 0, time.UTC),
	},
	{
		// Out of use since 0.69.0; dated as D-ledger-values.
		ID:           "D-argo-controller-subject",
		What:         "the clearance-observe-k8s chart's rules.argoControllerSubject",
		Replacement:  "argocd.applicationControllerServiceAccount",
		DeprecatedIn: "v0.82.0",
		RemoveAfter:  time.Date(2027, 4, 5, 0, 0, 0, 0, time.UTC),
	},
	{
		// A field of the Go client, which is Stable. The client ignores it, so nothing logs or counts a use. Out of use
		// since 0.64.0; dated as D-ledger-values.
		ID:           "D-go-client-allow-unknown-fields",
		What:         "the Go client's Options.AllowUnknownFields",
		Replacement:  "nothing: unknown response fields are tolerated by default (Options.StrictResponses refuses them)",
		DeprecatedIn: "v0.82.0",
		RemoveAfter:  time.Date(2027, 4, 5, 0, 0, 0, 0, time.UTC),
	},
	chartValue("D-values-audience", "clearance", "audience", "auth.workload.audience"),
	chartValue("D-values-signing", "clearance", "signing", "token.signingKey"),
	chartValue("D-values-agents", "clearance", "agents", "agentDefinitions"),
	chartValue("D-values-foreign-cluster", "clearance", "foreignCluster", "an entry of foreignClusters"),
	chartValue("D-values-authzen", "clearance", "authzen", "core.authzen"),
	chartValue("D-values-rbac", "clearance", "rbac", "auth.workload.authDelegator"),
	chartValue("D-values-route", "clearance", "route", "openshiftRoutes"),
	chartValue("D-values-vocabulary-gate-outside-groups", "clearance", "vocabulary.gateOutsideGroups", "gate.outsideGroups"),
	chartValue("D-values-vocabulary-gate-owner-fallback", "clearance", "vocabulary.gateOwnerFallback", "gate.ownerFallback"),
	chartValue("D-values-vocabulary-gate-release-stamps", "clearance", "vocabulary.gateReleaseStamps", "gate.releaseStamps"),
	chartValue("D-values-vocabulary-approver-aliases", "clearance", "vocabulary.approverAliases", "gate.approverAliases"),
	chartValue("D-values-vocabulary-automation-subjects", "clearance", "vocabulary.automationSubjects", "gate.automationSubjects"),
	chartValue("D-values-vocabulary-automation-issuers", "clearance", "vocabulary.automationIssuers", "gate.automationIssuers"),
	chartValue("D-values-slack-public-url", "clearance", "slack.publicUrl", "slack.publicURL"),
	chartValue("D-values-slack-web-url", "clearance", "slack.webUrl", "slack.webURL"),
	chartValue("D-values-attestation-rekor-url", "clearance", "attestation.rekorUrl", "attestation.rekorURL"),
	chartValue("D-values-api-attest-rekor-url", "clearance", "api.attest.rekorUrl", "api.attest.rekorURL"),
	chartValue("D-values-attestation-keyless-fulcio-url", "clearance", "attestation.keyless.fulcioUrl", "attestation.keyless.fulcioURL"),
	chartValue("D-values-grc-vanta-base-url", "clearance", "grc.vanta.baseUrl", "grc.vanta.baseURL"),
	chartValue("D-values-web-client-id", "clearance", "web.clientID", "web.clientId"),
	chartValue("D-values-api-definitions-interval", "clearance", "api.definitionsInterval", "api.definitionsSeconds"),
	chartValue("D-values-verify-page-network-policy-from", "clearance", "verifyPage.networkPolicy.from", "networkPolicy.verifyPage.from"),
	chartValue("D-values-verify-page-route", "clearance", "verifyPage.route", "verifyPage.openshiftRoute"),
	chartValue("D-values-sync-send-max-body", "clearance", "sync.send.maxBody", "sync.send.maxBodyBytes"),
	chartValue("D-values-sync-receive-limits-max-body", "clearance", "sync.receive.limits.maxBody", "sync.receive.limits.maxBodyBytes"),
	chartValue("D-values-sync-receive-limits-max-stream-body", "clearance", "sync.receive.limits.maxStreamBody", "sync.receive.limits.maxStreamBodyBytes"),
	chartValue("D-values-extauthz-tls-secret-name", "clearance", "extauthz.tls.secretName", "extauthz.tls.existingSecret"),
	chartValue("D-values-agent-labels", "clearance-argocd-agent", "labels", "applicationLabels"),
	chartValue("D-values-agent-annotations", "clearance-argocd-agent", "annotations", "applicationAnnotations"),
	chartValue("D-values-agent-issuer", "clearance-argocd-agent", "issuer", "tokenIssuer"),
	chartValue("D-values-agent-cmp-image", "clearance-argocd-agent", "cmpImage", "notes.cmpImage"),
	chartValue("D-values-agent-wait-image", "clearance-argocd-agent", "waitImage", "notes.waitImage"),
	chartValue("D-values-observe-k8s-webhook-tls-secret", "clearance-observe-k8s", "webhook.tlsSecret", "webhook.tls.existingSecret"),
	chartValue("D-values-observe-aws-rules", "clearance-observe-aws", "rules", "eventRules"),
	chartValue("D-values-observe-aws-rule-regions", "clearance-observe-aws", "ruleRegions", "eventRuleRegions"),
	chartValue("D-values-observe-aws-rules-bundle", "clearance-observe-aws", "rules_bundle", "ruleset.override"),
}
