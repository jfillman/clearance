// Package core wires the Go core: the store, the decision engine and its policy bundles, the gate, review, provenance and
// GitHub App services, the authenticator and the HTTP server (internal/server), from the environment. Run serves
// until its context ends, then shuts the server down gracefully and stops the background loops.
//
// # Environment
//
//	CLEARANCE_DSN                 the Postgres DSN (required unless Memory)
//	CLEARANCE_DB_AUTH             password (default: the DSN's password) or iam (a token per connection; docs/core.md, Database authentication)
//	CLEARANCE_DB_IAM_PROVIDER, CLEARANCE_DB_IAM_REGION, CLEARANCE_DB_SSL_ROOT_CERT_FILE   iam only: the token provider, its region, the pinned CA
//	CLEARANCE_LISTEN              listen address (default :8080)
//	CLEARANCE_CLIENT_CA_FILE      a PEM bundle of the CAs whose client certificates the https listener accepts (GW-5; needs
//	                              CLEARANCE_TLS_LISTEN). A verified certificate's one URI SAN is the caller's principal; unreadable: the start fails
//	CLEARANCE_METRICS_LISTEN      host:port for /metrics (Go runtime numbers and the verify gauges); unset: none (metrics.go)
//	CLEARANCE_PROVIDERS           the registered providers, JSON (server.Provider; required to serve decisions)
//	CLEARANCE_BUNDLES, CLEARANCE_BUNDLE_SOURCES, CLEARANCE_BUNDLE_SOURCE_WAIT, CLEARANCE_ENV_*
//	                              the policy bundles and environment naming (internal/bundles; default: the core
//	                              rules only). A bundle whose sources cannot be read fails the start.
//	CLEARANCE_KIND_PACKS, CLEARANCE_KIND_SIGNERS, CLEARANCE_KIND_TRUSTED_ROOT
//	                              the signed kind packs (SDK-2, internal/kinds/packs): pack files (each with its
//	                              <file>.sigstore.json) or source:<name> entries, the signers a pack must verify against
//	                              (JSON: {publicKeyFile} or {identity, issuer}) and the trusted root for keyless signers.
//	                              Unset: only the built-in kinds. A pack that does not verify, parse or fit fails the start
//	CLEARANCE_VERIFIERS           principal globs that may register changes and ask for provenance
//	CLEARANCE_VERIFIER_APP_BINDING  off: a verifier app-<app>-cicd/<sa> may register trees of any app (default: its own only)
//	CLEARANCE_DELEGATES           principal globs that may act for a person they name (the on-behalf-of header)
//	CLEARANCE_FRESH_AUTH_TIER2    longest sign-in age that may clear a tier 2 change (Go duration, 1m to 24h; unset = no limit)
//	CLEARANCE_FRESH_AUTH_TIER3_BREAKGLASS
//	                              the same for clearing tier 3 and for opening or closing break-glass (unset: tier 3
//	                              uses the tier 2 limit, break-glass none)
//	CLEARANCE_FRESH_AUTH_DELEGATES  exempt (default) or require: a delegate-named person's write needs the sign-in
//	                              time forwarded in X-Clearance-Auth-Time and checked against the same limits
//	CLEARANCE_VIAS_EXTRA          surface names a person's write may claim (X-Clearance-Via) beside cli, web, slack and api:
//	                              the deployment's portal (comma-separated lowercase words)
//	CLEARANCE_DELEGATE_PERSON_ALLOWED  globs (user:<login>) a person named by a delegate must match (unset: any)
//	CLEARANCE_ADMINS              principal globs (user:<login>) that may deny any held change and break glass
//	CLEARANCE_PROTECTED_ENVIRONMENTS
//	                              comma-separated <cluster glob>/<env glob> entries: the environments the gate
//	                              protects. Unset: every environment is protected (fail closed). A change to any
//	                              other is cleared at tier 0, reason unprotected
//	CLEARANCE_REQUIRE_VERIFIED_APPLY_PATH
//	                              reserved (SDK-10, experimental): the targets that will require a verified apply path at
//	                              tier 2 and above. The core records no apply path as verified yet, so it refuses to start
//	                              with a value. Leave it unset
//	CLEARANCE_BREAKGLASS_MAX_TTL  the longest break-glass window, a Go duration (default and ceiling 4h, at least 1m)
//	CLEARANCE_VERIFY_INTERVAL     how often the whole chain is re-verified in the background, a Go duration of 1h or more (default 24h; verify.go)
//	CLEARANCE_RECORDS_RATE, CLEARANCE_RECORDS_BURST
//	                              POST /v1/records' limit per authenticated sender: records a second (default 50; 0 is
//	                              no limit) and the burst (default 500). Over it a write is 429 with Retry-After and
//	                              writes nothing (server.ParseRecordsLimit)
//	CLEARANCE_RECORDS_INFLIGHT, CLEARANCE_RECORDS_INFLIGHT_WAIT
//	                              POST /v1/records' writes in flight: slots in the lookup and the append (default 64;
//	                              0 is no bound) and how long a write waits for one (default 2s). Without a slot a
//	                              write is 503 with Retry-After: 1 and writes nothing (server.ParseRecordsInflight)
//	CLEARANCE_EVIDENCE_WARN_RECORD_BYTES, CLEARANCE_EVIDENCE_WARN_SENDER_HOUR_BYTES
//	                              the size of one record (default 1 MiB), and of all records of one signed-in caller in
//	                              an hour (default 64 MiB), over which the core logs a line; 0 turns each off. Nothing is
//	                              refused for its size (store.ParseSizeWatch)
//	CLEARANCE_AUTHZEN_PUBLIC_URL  the https base URL (no path, query or credentials) that GET /.well-known/authzen-configuration
//	                              names as the policy decision point; unset, that route is 404. Never taken from a
//	                              request (ParseAuthzenPublicURL)
//	CLEARANCE_CORRELATION_BUSINESS_KEY  the one W3C baggage key whose value an evaluation's record keeps as business_ref
//	                              (its HMAC-SHA-256 unless the caller's provider has intent_capture full); unset: no
//	                              baggage is read
//	CLEARANCE_CORRELATION_HMAC_KEY_FILE
//	                              a file of at least 32 random bytes, the key of that HMAC. The core does not start
//	                              with the business key set and this unset
//	CLEARANCE_EXPIRE_SECONDS      how often holding changes past their TTL are expired (default 60)
//	CLEARANCE_MAX_CLOCK_SKEW      how far an evaluation's context.now may be from the core's clock, a Go duration
//	                              (default 5m, at most 24h); 0 turns the check off, which `clearance core` allows
//	                              only with --memory (ParseMaxClockSkew)
//	CLEARANCE_AGENTS_DIR          bundled agent definitions (*.yaml, profile.LoadDir); default none
//	AGENT_LOGINS                  GitHub logins agents open PRs as (default none: an agent PR is known by its
//	                              Clearance record or its trailers only)
//	MODEL_ROUTES                  alias=upstream,...: the model aliases a definition release may name (unset: not checked)
//	RUNTIME_IMAGES_EXTRA          globs a definition's runtime.image may match
//	CLEARANCE_TRUSTED_REGISTRIES  comma-separated image prefixes, each ending in "/", a tier-1 image bump may come from;
//	                              an image from anywhere else is tier 2 (image:not-trusted-registry). Unset: any registry
//	CLEARANCE_GATE_UNBOUND_TREE   flag (default) | refuse: a manifest-tree registration whose treeDigest is a placeholder
//	                              (64 copies of one digit, or sha256 of nothing) is flagged tree:unbound, or refused
//	                              DG-UNBOUND (docs/gate.md, The manifest-tree digest)
//	CLEARANCE_GITHUB_APP_ID, CLEARANCE_GITHUB_APP_KEY_FILE, CLEARANCE_GITHUB_APP_WEBHOOK_SECRET_FILE
//	                              the Clearance GitHub App: all three or none
//	CLEARANCE_HCP_RUN_TASK_CONFIG_FILE
//	                              the HCP Terraform run task (G-TF-6): a JSON file of installations {organization, host,
//	                              hmacKeyFile, environment} (docs/terraform-gate.md). Unset: the route answers 404
//	CLEARANCE_GITHUB_APP_COMMENTS off | agent-failures
//	CLEARANCE_GITHUB_API          the GitHub API base (default https://api.github.com)
//	CLEARANCE_DIRECTORY_KIND      the group directory's kind: backstage, file, or unset (taken from the settings that
//	                              are set; none: no directory, so nobody is in any group and no person can clear a
//	                              tier-2/3 change). Read by internal/directory/settings, as the api reads it
//	CLEARANCE_DIRECTORY_URL       the backstage kind: a Backstage catalog (http/https), the gate's group directory (a
//	                              person's memberOf groups) and app owners (a Component's spec.owner). Deprecated
//	                              alias BACKSTAGE_URL (D-backstage-env); this one wins when both are set
//	CLEARANCE_DIRECTORY_TOKEN_FILE  the bearer token for the catalog, re-read on every call (default
//	                              /var/run/clearance/backstage-token: a projected token for the backstage audience).
//	                              Deprecated alias BACKSTAGE_TOKEN_FILE
//	CLEARANCE_DIRECTORY_TOKEN_AUDIENCE  the audience that token was issued for: logged at start, not checked
//	CLEARANCE_DIRECTORY_FILE      the file kind: a group directory file (clearance.directory/v1, docs/directory.md):
//	                              the same lookups from one YAML file, for an install with no Backstage. Setting it with
//	                              a catalog URL, or naming an invalid file, refuses to start. The file is re-read
//	                              without a restart: a valid new file is recorded (directory.load, with its hash);
//	                              an invalid one is refused, the last good one stays in force, and /readyz says so
//	CLEARANCE_DIRECTORY_POLL_SECONDS  how often the file is re-read (default 10)
//	CLEARANCE_SIGNING_KEY_FILE    the clearance token signing key: a PEM ECDSA P-256 private key (SEC 1 or PKCS #8),
//	                              read once at start. Unset: no tokens are issued (and none of a gate provider's
//	                              deploys can be admitted on one)
//	CLEARANCE_SIGNING_KMS         a KMS key reference for the signing key (KMS signing is not built: setting it
//	                              stops the start; docs/core.md, The clearance token)
//	CLEARANCE_TOKEN_TTL           each token's life, a Go duration (default 15m, 1m to 24h, at least four expiry
//	                              intervals); tokens are re-issued at half-life while their change stays cleared
//	CLEARANCE_TOKEN_ISSUER        the tokens' iss, which verifiers check (default clearance)
//	CLEARANCE_PRODUCT_DOMAIN      the product domain (N-7, docs/product-domain.md): attestations are signed with its
//	                              predicate type; unset: the legacy names
//	CLEARANCE_ATTEST_KEY_FILE     change attestations, static backend (tests, labs): a PEM ECDSA P-256 private key
//	CLEARANCE_ATTEST_FULCIO_URL   change attestations, keyless backend: the Fulcio URL (needs CLEARANCE_ATTEST_REKOR_URL)
//	CLEARANCE_ATTEST_REKOR_URL    the Rekor URL: required with Fulcio, optional with a key
//	CLEARANCE_ATTEST_OIDC_TOKEN_FILE
//	                              keyless: the core's OIDC identity token, re-read per signing
//	                              (default /var/run/clearance/attest-oidc-token)
//	                              Neither a key nor Fulcio: attestations are off, and /readyz says so (docs/core.md)
//	CLEARANCE_LEDGER_DIR, _KEY_FILE, _WITNESS_POLICY_FILE, _RETIRED_KEYS_FILE, _CHECKPOINT_INTERVAL, _TIER3_WAIT,
//	_STALL_AFTER, _REQUIRE_WITNESS_AT_START
//	                              the evidence ledger (C-3, ledger.FromEnv): off unless CLEARANCE_LEDGER_DIR is set
//	CLEARANCE_SYNC_SEND, CLEARANCE_SYNC_SEND_URL, _STREAM, _BINDING, _TOKEN_FILE, _CURSOR_FILE, _MAX_RECORDS, _MAX_BODY,
//	_INTERVAL, _MAX_BACKOFF       the sync sender (C-26, syncsend.FromEnv, docs/sync.md): off unless CLEARANCE_SYNC_SEND=true
//	CLEARANCE_SYNC_RECEIVE, CLEARANCE_SYNC_MAX_ENTRIES, CLEARANCE_SYNC_MAX_BODY, CLEARANCE_SYNC_MAX_RECORDS,
//	CLEARANCE_SYNC_MAX_STREAM_BODY, CLEARANCE_SYNC_RATE, CLEARANCE_SYNC_MAX_QUEUE,
//	CLEARANCE_SYNC_REFUSAL_INTERVAL, CLEARANCE_SYNC_WITNESS_KEYS_FILE, CLEARANCE_SYNC_WITNESS_MIN,
//	CLEARANCE_SYNC_REGISTRARS     the sync receiver (C-24, syncrecv.FromEnv, docs/sync.md): POST /v1/sync/entries and
//	                              the mirrored-stream routes (C-25), off unless CLEARANCE_SYNC_RECEIVE=true; it needs a
//	                              provider with routes ["sync.entries"], CLEARANCE_ADMINS or CLEARANCE_SYNC_REGISTRARS
//	CLEARANCE_MODE                standard (default) or hosted-recorder (C-21): a validated preset. hosted-recorder refuses to start
//	                              without the ledger, with a file log key, without CLEARANCE_SYNC_RECEIVE=true, under
//	                              --insecure-dev-auth or with a signing key; the clearance token routes answer 501 not-in-this-mode
//
// and the authenticator's (authn.EnvVars: CLEARANCE_AUDIENCE, CLEARANCE_OIDC_*, CLEARANCE_FOREIGN_*,
// CLEARANCE_GITHUB_OIDC_*), and the deployment's vocabulary (vocab.EnvVars).
// An empty variable is an unset one.
package core

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jfillman/clearance/internal/attest"
	"github.com/jfillman/clearance/internal/attestor"
	"github.com/jfillman/clearance/internal/authn"
	"github.com/jfillman/clearance/internal/bundles"
	"github.com/jfillman/clearance/internal/correlation"
	"github.com/jfillman/clearance/internal/decide"
	"github.com/jfillman/clearance/internal/definitions"
	"github.com/jfillman/clearance/internal/deprecation"
	"github.com/jfillman/clearance/internal/directory/backstage"
	dirfile "github.com/jfillman/clearance/internal/directory/file"
	dirsettings "github.com/jfillman/clearance/internal/directory/settings"
	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/gate"
	"github.com/jfillman/clearance/internal/githubapp"
	"github.com/jfillman/clearance/internal/hcprun"
	"github.com/jfillman/clearance/internal/kinds/packs"
	"github.com/jfillman/clearance/internal/ledger"
	"github.com/jfillman/clearance/internal/product"
	"github.com/jfillman/clearance/internal/profile"
	"github.com/jfillman/clearance/internal/provenance"
	"github.com/jfillman/clearance/internal/pycompat"
	"github.com/jfillman/clearance/internal/review"
	"github.com/jfillman/clearance/internal/server"
	"github.com/jfillman/clearance/internal/store"
	"github.com/jfillman/clearance/internal/store/memory"
	"github.com/jfillman/clearance/internal/store/pg"
	"github.com/jfillman/clearance/internal/store/pg/dbauth"
	"github.com/jfillman/clearance/internal/syncrecv"
	"github.com/jfillman/clearance/internal/syncsend"
	"github.com/jfillman/clearance/internal/tlsutil"
	"github.com/jfillman/clearance/internal/token"
	"github.com/jfillman/clearance/internal/vocab"
)

// ShutdownTimeout is how long Run waits for requests in flight once its context ends.
const ShutdownTimeout = 20 * time.Second

// Config is the core's deployment.
type Config struct {
	DSN string
	// DBAuth is how the pools authenticate (CLEARANCE_DB_AUTH and its settings): a password in the DSN, or iam tokens.
	DBAuth dbauth.Config
	Memory bool // store/memory instead of Postgres: tests and `clearance core --memory`
	Listen string
	// Version is the build version: the provider version of the core's own records.
	Version   string
	Providers []server.Provider
	Policy    bundles.Config
	// KindPacks are the signed kind packs (SDK-2).
	KindPacks packs.Config
	// Vocabulary is the deployment's names (vocab); Build sets it process-wide.
	Vocabulary *vocab.Vocabulary // nil: the vocabulary already in force (vocab.Get; tests)
	Gate       gate.Config
	// AgentLogins are provenance's agent logins.
	AgentLogins []string
	AgentsDir   string
	ExpireEvery time.Duration
	GitHubApp   *githubapp.Config // nil: no App
	HCPRunTask  *hcprun.Config    // nil: no HCP Terraform run task
	Auth        authn.Authenticator
	// MaxClockSkew is server.Options.MaxClockSkew: 0 the default, negative off (CheckMaxClockSkew: --memory only).
	MaxClockSkew time.Duration
	// AuthzenPublicURL is server.Options.AuthzenPublicURL: "" or a validated https base URL without a trailing slash.
	AuthzenPublicURL string
	// CorrelationBusinessKey is server.Options.CorrelationBusinessKey (CLEARANCE_CORRELATION_BUSINESS_KEY).
	CorrelationBusinessKey string
	// CorrelationHMACKey is server.Options.CorrelationHMACKey, read from CLEARANCE_CORRELATION_HMAC_KEY_FILE.
	CorrelationHMACKey []byte
	// PacketReadsPerHour is server.Options.PacketReadsPerHour (CLEARANCE_PACKET_READS_PER_HOUR): 0 the default (60),
	// negative unlimited.
	PacketReadsPerHour int
	// RecordsLimit is POST /v1/records' per-sender rate (CLEARANCE_RECORDS_RATE, CLEARANCE_RECORDS_BURST, SC-5):
	// FromEnv's default is server.DefaultRecordsRate and DefaultRecordsBurst; a rate of 0 is no limit.
	RecordsLimit server.RecordsLimit
	// RecordsInflight bounds POST /v1/records' writes in flight (CLEARANCE_RECORDS_INFLIGHT,
	// CLEARANCE_RECORDS_INFLIGHT_WAIT, SC-9): FromEnv's default is server.DefaultRecordsInflight and
	// DefaultRecordsInflightWait; 0 slots is no bound.
	RecordsInflight server.RecordsInflight
	// EvidenceWarn is the evidence sizes to log a line at (CLEARANCE_EVIDENCE_WARN_RECORD_BYTES,
	// CLEARANCE_EVIDENCE_WARN_SENDER_HOUR_BYTES, CF-49). Build sets its clock and log. The zero value logs nothing.
	EvidenceWarn store.SizeWatch
	// DevRecords is server.Options.DevRecords (GET /v1/dev/records): `clearance core --memory --insecure-dev-auth`.
	// Build refuses it without Memory.
	DevRecords bool
	// BackstageURL is the backstage kind's catalog (CLEARANCE_DIRECTORY_URL or BACKSTAGE_URL), the gate's Directory and
	// Owners ("": neither).
	BackstageURL string
	// BackstageTokenFile is read on every Backstage call (default backstage.DefaultTokenFile).
	BackstageTokenFile string
	// BackstageTimeout is each Backstage call's deadline (<= 0: backstage.DefaultTimeout).
	BackstageTimeout time.Duration
	// DirectoryFile is the group directory file (CLEARANCE_DIRECTORY_FILE, OS-13): the gate's Directory and Owners
	// without Backstage. Set with BackstageURL is an error.
	DirectoryFile string
	// DirectoryEvery is how often the file is re-read (CLEARANCE_DIRECTORY_POLL_SECONDS; <= 0: 10 s).
	DirectoryEvery time.Duration
	// DirectoryTokenAudience is CLEARANCE_DIRECTORY_TOKEN_AUDIENCE, the audience BackstageTokenFile's token was issued
	// for: logged at start, not checked.
	DirectoryTokenAudience string
	// Deprecated is the deprecation ids of the deprecated settings FromEnv read (deprecation.Use, once at start).
	Deprecated []string
	// Mode is the deployment preset (C-21): ModeStandard (the default, "") or ModeHostedRecorder. See checkMode.
	Mode string
	// Signer signs clearance tokens (nil: none are issued); TokenTTL and TokenIssuer are gate.Tokens'.
	Signer      token.Signer
	TokenTTL    time.Duration
	TokenIssuer string
	// Attest signs change attestations after a deploy.outcome (C-2); nil: attestations are off (/readyz says so).
	Attest attest.Backend
	// Product is the product domain (CLEARANCE_PRODUCT_DOMAIN, N-7): attestations are signed with its predicate type.
	// The zero value is the legacy names.
	Product product.Migration
	// Ledger is the evidence ledger (C-3); nil: off, and nothing about it runs.
	Ledger *ledger.Config
	// SyncSend is the sync sender (C-26); nil: off, and nothing about it runs.
	SyncSend *syncsend.Config
	// SyncReceive is the sync receiver (C-24): POST /v1/sync/entries. nil: off, and the route is a 404.
	SyncReceive *syncrecv.Config
	// LedgerKeys is where the minted ledger key's private half lives (nil: the secret store of the core's namespace,
	// built from Ledger.Minted). Tests set a fake.
	LedgerKeys ledger.KeyStore
	// VerifyListen is the verify page's own listen address (CLEARANCE_VERIFY_LISTEN, P-3). "" (the default): there is no such
	// listener, no route and no port: the public page does not exist. Statements: its settings and the statement checks'
	// trust inputs.
	VerifyListen string
	Statements   server.StatementOptions
	// MetricsListen is the opt-in /metrics listener's address (CLEARANCE_METRICS_LISTEN, FS-7): the Go runtime's memory and
	// goroutine numbers, the verify-progress gauges and the deprecation counter, as Prometheus text on its own port. ""
	// (the default): no listener. It opens before the chain is verified, so the start can be watched. Unauthenticated.
	MetricsListen string
	// VerifyProgress, when set, is called as Build verifies the stored chain from genesis (verified records, chain length).
	// It runs on Build's goroutine and must not block. Run uses it for /readyz and the verify gauge.
	VerifyProgress func(verified, of int64)
	// VerifyBatch is the records read per batch when verifying the chain (0: the store's default, 1000). Tests set it small.
	VerifyBatch int
	// VerifyInterval is how often the background verification re-checks the whole chain (CLEARANCE_VERIFY_INTERVAL, FS-5; a
	// Go duration of at least 1h; 0: 24h). A pass also runs soon after the start.
	VerifyInterval time.Duration
	// Progress is the verify progress and the background-verification gauges. Run sets it, and the metrics listener reads it;
	// nil: Build makes its own.
	Progress *StartProgress
	// TLS is the optional https listener (CLEARANCE_TLS_LISTEN, _CERT_FILE, _KEY_FILE): the same handler beside Listen, the
	// certificate re-read when the files change. Listen "off" (CLEARANCE_LISTEN=off) drops the plain listener and needs it.
	TLS tlsutil.Listener
}

// FromEnv reads Config from getenv, the authenticator included (authn.FromEnv).
func FromEnv(getenv func(string) string) (Config, error) {
	get := func(k, def string) string {
		if v := getenv(k); v != "" {
			return v
		}
		return def
	}
	cfg := Config{DSN: get("CLEARANCE_DSN", ""), Listen: get("CLEARANCE_LISTEN", ":8080"),
		AgentsDir: get("CLEARANCE_AGENTS_DIR", "")}
	var err error
	if cfg.DBAuth, err = dbauth.FromEnv(getenv); err != nil {
		return cfg, err
	}
	if cfg.TLS, err = tlsutil.ListenerFromEnv(getenv, cfg.Listen); err != nil {
		return cfg, err
	}
	if cfg.TLS.ClientCAFile = getenv("CLEARANCE_CLIENT_CA_FILE"); cfg.TLS.ClientCAFile != "" && cfg.TLS.Addr == "" {
		return cfg, errors.New("CLEARANCE_CLIENT_CA_FILE needs CLEARANCE_TLS_LISTEN: client certificates are read on the https listener only")
	}
	if cfg.Providers, err = server.ParseProviders(get("CLEARANCE_PROVIDERS", "")); err != nil {
		return cfg, err
	}
	if get("CLEARANCE_PACKS", "") != "" {
		return cfg, errors.New("CLEARANCE_PACKS is gone: name policy bundle files in CLEARANCE_BUNDLES (docs/core.md, Policy bundles)")
	}
	if get("CLEARANCE_FLIGHT_REGISTRIES", "") != "" {
		return cfg, errors.New("CLEARANCE_FLIGHT_REGISTRIES is now CLEARANCE_TRUSTED_REGISTRIES")
	}
	if cfg.Policy, err = bundles.FromEnv(getenv); err != nil {
		return cfg, err
	}
	if cfg.KindPacks, err = packs.FromEnv(getenv, cfg.Policy); err != nil {
		return cfg, err
	}
	v, err := vocab.FromEnv(getenv)
	if err != nil {
		return cfg, err
	}
	cfg.Vocabulary = &v
	cfg.Gate = gate.Config{Verifiers: list(get("CLEARANCE_VERIFIERS", "")), VerifierAppBindingOff: get("CLEARANCE_VERIFIER_APP_BINDING", "") == "off",
		Delegates: list(get("CLEARANCE_DELEGATES", "")), Admins: list(get("CLEARANCE_ADMINS", "")),
		ImageAllow: list(get("RUNTIME_IMAGES_EXTRA", "")), TrustedRegistries: list(get("CLEARANCE_TRUSTED_REGISTRIES", ""))}
	if cfg.Gate.Protected, err = gate.ParseProtected(list(get("CLEARANCE_PROTECTED_ENVIRONMENTS", ""))); err != nil {
		return cfg, fmt.Errorf("CLEARANCE_PROTECTED_ENVIRONMENTS: %w", err)
	}
	if v := list(get("CLEARANCE_REQUIRE_VERIFIED_APPLY_PATH", "")); len(v) > 0 {
		// Nothing is recorded verified yet, so a listed target would refuse every change at tier 2 and above: say so
		// now, not at someone's hold.
		return cfg, fmt.Errorf("CLEARANCE_REQUIRE_VERIFIED_APPLY_PATH is set (%s), and this version cannot meet it: the core records "+
			"every apply path as claimed, failed or none, never verified, so every change to those targets at tier 2 and above would "+
			"be refused. Unset it (docs/cli-gate.md, The apply path)", strings.Join(v, ","))
	}
	if v := get("CLEARANCE_BREAKGLASS_MAX_TTL", ""); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d < gate.MinBreakglassTTL || d > gate.MaxBreakglassTTL {
			return cfg, fmt.Errorf("CLEARANCE_BREAKGLASS_MAX_TTL: %q is not a Go duration from %s to %s", v,
				gate.MinBreakglassTTL, gate.MaxBreakglassTTL)
		}
		cfg.Gate.BreakglassMaxTTL = d
	}
	switch cfg.Gate.UnboundTree = get("CLEARANCE_GATE_UNBOUND_TREE", gate.UnboundFlag); cfg.Gate.UnboundTree {
	case gate.UnboundFlag, gate.UnboundRefuse:
	default:
		return cfg, fmt.Errorf("CLEARANCE_GATE_UNBOUND_TREE is flag or refuse, not %q", cfg.Gate.UnboundTree)
	}
	switch v := get("CLEARANCE_UNKNOWN_CLUSTER_TIER", ""); v {
	case "", "2":
	case "3":
		cfg.Gate.UnknownClusterTier = 3
	default:
		return cfg, fmt.Errorf("CLEARANCE_UNKNOWN_CLUSTER_TIER is 2 or 3, not %q", v)
	}
	for _, r := range cfg.Gate.TrustedRegistries {
		// The check is a plain prefix test, so a prefix without its trailing slash would also admit a look-alike
		// owner (ghcr.io/acme matches ghcr.io/acme-evil/...).
		if !strings.HasSuffix(r, "/") || strings.ContainsAny(r, " \t") {
			return cfg, fmt.Errorf("CLEARANCE_TRUSTED_REGISTRIES: %q is not a registry prefix ending in \"/\"", r)
		}
	}
	cfg.Gate.DelegatePersons = list(get("CLEARANCE_DELEGATE_PERSON_ALLOWED", ""))
	cfg.Gate.ExtraVias = list(get("CLEARANCE_VIAS_EXTRA", ""))
	for _, v := range cfg.Gate.ExtraVias {
		if !gate.ViaName.MatchString(v) || slices.Contains(gate.Vias, v) {
			return cfg, fmt.Errorf("CLEARANCE_VIAS_EXTRA: %q is not a new surface name (a lowercase word of at most 32 characters, not one of %s)",
				v, strings.Join(gate.Vias, ", "))
		}
	}
	if cfg.Gate.Fresh, err = ParseFreshAuth(get("CLEARANCE_FRESH_AUTH_TIER2", ""), get("CLEARANCE_FRESH_AUTH_TIER3_BREAKGLASS", ""),
		get("CLEARANCE_FRESH_AUTH_DELEGATES", ""), get("CLEARANCE_FRESH_AUTH_TOKEN_TIME", "")); err != nil {
		return cfg, err
	}
	if routes := get("MODEL_ROUTES", ""); routes != "" {
		cfg.Gate.Models = []string{}
		for _, pair := range list(routes) {
			alias, upstream, ok := strings.Cut(pair, "=")
			if !ok || strings.TrimSpace(alias) == "" || strings.TrimSpace(upstream) == "" {
				return cfg, fmt.Errorf("MODEL_ROUTES entries are alias=upstream-model, not %q", pair)
			}
			cfg.Gate.Models = append(cfg.Gate.Models, strings.TrimSpace(alias))
		}
	}
	cfg.AgentLogins = list(get("AGENT_LOGINS", ""))
	secs, err := strconv.ParseFloat(get("CLEARANCE_EXPIRE_SECONDS", "60"), 64)
	if err != nil || secs <= 0 || secs > 86400 {
		return cfg, errors.New("CLEARANCE_EXPIRE_SECONDS must be a positive number of seconds (at most 86400)")
	}
	cfg.ExpireEvery = time.Duration(secs * float64(time.Second))
	if cfg.AuthzenPublicURL, err = ParseAuthzenPublicURL(get("CLEARANCE_AUTHZEN_PUBLIC_URL", "")); err != nil {
		return cfg, err
	}
	if cfg.CorrelationBusinessKey, err = ParseCorrelationBusinessKey(get("CLEARANCE_CORRELATION_BUSINESS_KEY", "")); err != nil {
		return cfg, fmt.Errorf("CLEARANCE_CORRELATION_BUSINESS_KEY: %w", err)
	}
	if path := get(correlation.EnvHMACKeyFile, ""); path != "" {
		if cfg.CorrelationHMACKey, err = correlation.ReadKey(path); err != nil {
			return cfg, fmt.Errorf("%s: %w", correlation.EnvHMACKeyFile, err)
		}
	}
	if cfg.CorrelationBusinessKey != "" && len(cfg.CorrelationHMACKey) == 0 {
		return cfg, correlation.ErrNoKey
	}
	if cfg.MaxClockSkew, err = ParseMaxClockSkew(get("CLEARANCE_MAX_CLOCK_SKEW", "")); err != nil {
		return cfg, fmt.Errorf("CLEARANCE_MAX_CLOCK_SKEW: %w", err)
	}
	if v := get("CLEARANCE_PACKET_READS_PER_HOUR", ""); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 100000 {
			return cfg, errors.New("CLEARANCE_PACKET_READS_PER_HOUR must be a whole number from 1 to 100000")
		}
		cfg.PacketReadsPerHour = n
	}
	if cfg.RecordsLimit, err = server.ParseRecordsLimit(get("CLEARANCE_RECORDS_RATE", ""), get("CLEARANCE_RECORDS_BURST", "")); err != nil {
		return cfg, err
	}
	if cfg.RecordsInflight, err = server.ParseRecordsInflight(get("CLEARANCE_RECORDS_INFLIGHT", ""), get("CLEARANCE_RECORDS_INFLIGHT_WAIT", "")); err != nil {
		return cfg, err
	}
	if cfg.EvidenceWarn, err = store.ParseSizeWatch(get("CLEARANCE_EVIDENCE_WARN_RECORD_BYTES", ""), get("CLEARANCE_EVIDENCE_WARN_SENDER_HOUR_BYTES", "")); err != nil {
		return cfg, err
	}
	parts := []string{get("CLEARANCE_GITHUB_APP_ID", ""), get("CLEARANCE_GITHUB_APP_KEY_FILE", ""),
		get("CLEARANCE_GITHUB_APP_WEBHOOK_SECRET_FILE", "")}
	set := 0
	for _, p := range parts {
		if p != "" {
			set++
		}
	}
	if set != 0 && set != 3 {
		return cfg, errors.New("CLEARANCE_GITHUB_APP_ID, _KEY_FILE and _WEBHOOK_SECRET_FILE are set together or not at all")
	}
	comments := get("CLEARANCE_GITHUB_APP_COMMENTS", "off")
	if comments != "off" && comments != "agent-failures" {
		return cfg, errors.New("CLEARANCE_GITHUB_APP_COMMENTS is off or agent-failures")
	}
	if set == 3 {
		if cfg.GitHubApp, err = githubapp.ReadConfig(parts[0], parts[1], parts[2], comments,
			get("CLEARANCE_GITHUB_API", githubapp.API)); err != nil {
			return cfg, err
		}
	}
	if cfg.HCPRunTask, err = hcprun.ReadConfig(get("CLEARANCE_HCP_RUN_TASK_CONFIG_FILE", "")); err != nil {
		return cfg, err
	}
	ds, err := dirsettings.FromEnv(func(k string) string { return get(k, "") })
	if err != nil {
		return cfg, err
	}
	cfg.BackstageURL, cfg.BackstageTokenFile, cfg.DirectoryFile = ds.URL, ds.TokenFile, ds.File
	cfg.DirectoryTokenAudience, cfg.Deprecated = ds.TokenAudience, ds.Deprecated
	if cfg.DirectoryFile != "" {
		if _, err := dirfile.Check(cfg.DirectoryFile); err != nil {
			return cfg, fmt.Errorf("CLEARANCE_DIRECTORY_FILE: %w", err)
		}
	}
	if v := get("CLEARANCE_DIRECTORY_POLL_SECONDS", ""); v != "" {
		secs, err := strconv.ParseFloat(v, 64)
		if err != nil || secs <= 0 || secs > 3600 {
			return cfg, errors.New("CLEARANCE_DIRECTORY_POLL_SECONDS is a number of seconds, over 0 and at most 3600")
		}
		cfg.DirectoryEvery = time.Duration(secs * float64(time.Second))
	}
	if get("CLEARANCE_SIGNING_KMS", "") != "" {
		return cfg, errors.New("CLEARANCE_SIGNING_KMS: KMS signing is not built yet; sign with a key file " +
			"(CLEARANCE_SIGNING_KEY_FILE) until it is (docs/core.md, The clearance token)")
	}
	if path := get("CLEARANCE_SIGNING_KEY_FILE", ""); path != "" {
		if cfg.Signer, err = token.LoadKeyFile(path); err != nil {
			return cfg, fmt.Errorf("CLEARANCE_SIGNING_KEY_FILE: %w", err)
		}
	}
	if cfg.TokenTTL, err = ParseTokenTTL(get("CLEARANCE_TOKEN_TTL", ""), cfg.ExpireEvery); err != nil {
		return cfg, fmt.Errorf("CLEARANCE_TOKEN_TTL: %w", err)
	}
	if cfg.Product, err = product.FromGetenv(getenv); err != nil {
		return cfg, err
	}
	if cfg.Attest, err = attest.FromEnv(getenv); err != nil {
		return cfg, err
	}
	if cfg.Ledger, err = ledger.FromEnv(getenv); err != nil {
		return cfg, err
	}
	if cfg.SyncSend, err = syncsend.FromEnv(getenv); err != nil {
		return cfg, err
	}
	if cfg.SyncSend != nil && cfg.Ledger == nil && cfg.SyncSend.Binding != syncsend.BindingNone {
		return cfg, errors.New("CLEARANCE_SYNC_SEND with binding checkpoint (the default) needs the evidence ledger (CLEARANCE_LEDGER_DIR): " +
			"a checkpoint stream is bound by the log's signed checkpoint; register the stream with binding none and set CLEARANCE_SYNC_SEND_BINDING=none to send without it")
	}
	if cfg.SyncReceive, err = syncrecv.FromEnv(getenv); err != nil {
		return cfg, err
	}
	if err = cfg.checkSyncReceive(); err != nil {
		return cfg, err
	}
	if cfg.Mode, err = ParseMode(get("CLEARANCE_MODE", "")); err != nil {
		return cfg, fmt.Errorf("CLEARANCE_MODE: %w", err)
	}
	if err = cfg.checkMode(); err != nil {
		return cfg, err
	}
	if cfg.VerifyListen, cfg.Statements, err = statementConfig(getenv, cfg.Ledger); err != nil {
		return cfg, err
	}
	if cfg.MetricsListen = get("CLEARANCE_METRICS_LISTEN", ""); cfg.MetricsListen != "" {
		if _, port, perr := net.SplitHostPort(cfg.MetricsListen); perr != nil || port == "" {
			return cfg, fmt.Errorf("CLEARANCE_METRICS_LISTEN %q is not host:port", cfg.MetricsListen)
		}
	}
	if cfg.VerifyInterval, err = ParseVerifyInterval(get("CLEARANCE_VERIFY_INTERVAL", "")); err != nil {
		return cfg, err
	}
	cfg.TokenIssuer = get("CLEARANCE_TOKEN_ISSUER", gate.DefaultTokenIssuer)
	if len(cfg.TokenIssuer) > 200 || strings.ContainsAny(cfg.TokenIssuer, " \t\r\n") {
		return cfg, errors.New("CLEARANCE_TOKEN_ISSUER is at most 200 characters, without spaces")
	}
	if cfg.Auth, err = authn.FromEnv(getenv); err != nil {
		return cfg, err
	}
	return cfg, nil
}

// ParseFreshAuth reads CLEARANCE_FRESH_AUTH_TIER2, CLEARANCE_FRESH_AUTH_TIER3_BREAKGLASS,
// CLEARANCE_FRESH_AUTH_DELEGATES and CLEARANCE_FRESH_AUTH_TOKEN_TIME: "" or "0" is no requirement; else a Go duration from gate.MinFreshAge to
// gate.MaxFreshAge. The delegates mode is exempt (the default) or require,
// the token time accept, refuse or "" (refuse).
func ParseFreshAuth(tier2, tier3, delegates, tokenTime string) (gate.Freshness, error) {
	var f gate.Freshness
	for _, c := range []struct {
		name, v string
		to      *time.Duration
	}{{"CLEARANCE_FRESH_AUTH_TIER2", tier2, &f.Tier2}, {"CLEARANCE_FRESH_AUTH_TIER3_BREAKGLASS", tier3, &f.Tier3Breakglass}} {
		if c.v == "" || c.v == "0" {
			continue
		}
		d, err := time.ParseDuration(c.v)
		if err != nil || d < gate.MinFreshAge || d > gate.MaxFreshAge {
			return f, fmt.Errorf("%s: %q is not a Go duration from %s to %s (0 or unset is no requirement)", c.name, c.v,
				gate.MinFreshAge, gate.MaxFreshAge)
		}
		*c.to = d
	}
	switch delegates {
	case "", gate.FreshDelegatesExempt:
		f.Delegates = gate.FreshDelegatesExempt
	case gate.FreshDelegatesRequire:
		f.Delegates = delegates
	default:
		return f, fmt.Errorf("CLEARANCE_FRESH_AUTH_DELEGATES is exempt or require, not %q", delegates)
	}
	f.TokenTime = tokenTime
	return f, gate.CheckFreshTokenTime(tokenTime)
}

// MinTokenTTL is the shortest token life a deployment may set.
const MinTokenTTL = time.Minute

// ParseTokenTTL reads CLEARANCE_TOKEN_TTL: "" is gate.DefaultTokenTTL; else a Go duration from MinTokenTTL to
// gate.MaxTokenTTL and at least four times the refresh interval (the expiry loop's), so a token is always
// re-issued before it lapses.
func ParseTokenTTL(v string, every time.Duration) (time.Duration, error) {
	d := gate.DefaultTokenTTL
	if v != "" {
		var err error
		if d, err = time.ParseDuration(v); err != nil {
			return 0, fmt.Errorf("%q is not a Go duration (15m, 1h)", v)
		}
	}
	if d < MinTokenTTL || d > gate.MaxTokenTTL {
		return 0, fmt.Errorf("%s is not between %s and %s", d, MinTokenTTL, gate.MaxTokenTTL)
	}
	if every > 0 && d < 4*every {
		return 0, fmt.Errorf("%s is under four refresh intervals (CLEARANCE_EXPIRE_SECONDS: %s)", d, every)
	}
	return d, nil
}

// ParseCorrelationBusinessKey reads CLEARANCE_CORRELATION_BUSINESS_KEY: "" (unset) or one W3C baggage key, an RFC 7230
// token of at most 64 characters.
func ParseCorrelationBusinessKey(v string) (string, error) {
	if v == "" {
		return "", nil
	}
	if len(v) > 64 || strings.Trim(v, "!#$%&'*+-.^_`|~0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ") != "" {
		return "", fmt.Errorf("%q is not a baggage key (a token of at most 64 characters)", v)
	}
	return v, nil
}

// ParseAuthzenPublicURL reads CLEARANCE_AUTHZEN_PUBLIC_URL: "" (unset) or an https base URL with no path, query, fragment
// or credentials, as CLEARANCE_VERIFY_PUBLIC_URL is. The trailing slash is dropped.
func ParseAuthzenPublicURL(v string) (string, error) {
	if v == "" {
		return "", nil
	}
	u, err := url.Parse(v)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.User != nil ||
		u.Fragment != "" || strings.Contains(v, "#") || strings.Contains(v, "?") || len(v) > 200 {
		return "", errors.New("CLEARANCE_AUTHZEN_PUBLIC_URL is an https URL with no path, query or credentials")
	}
	return strings.TrimSuffix(v, "/"), nil
}

// MaxClockSkewLimit is the largest clock-skew bound a deployment may set.
const MaxClockSkewLimit = decide.MaxClockSkewLimit

// ErrSkewOffNeedsMemory refuses a core with the clock-skew check off on a durable store.
var ErrSkewOffNeedsMemory = errors.New("the clock-skew check may be off (0) only with --memory: a decision " +
	"record's ts is the evaluation's context.now, and it is verified")

// ParseMaxClockSkew reads CLEARANCE_MAX_CLOCK_SKEW or --max-clock-skew into Config.MaxClockSkew's terms: "" is the
// default (0, server.DefaultMaxClockSkew), "0" is off (-1), else a positive Go duration of at most
// MaxClockSkewLimit.
func ParseMaxClockSkew(v string) (time.Duration, error) {
	if v == "" {
		return 0, nil
	}
	d, err := time.ParseDuration(v)
	switch {
	case err != nil:
		return 0, fmt.Errorf("%q is not a Go duration (5m, 30s; 0 is off)", v)
	case d == 0:
		return -1, nil
	case d < 0 || d > MaxClockSkewLimit:
		return 0, fmt.Errorf("%q is not between 0 and %s", v, MaxClockSkewLimit)
	}
	return d, nil
}

// CheckMaxClockSkew is the deployment rule for the clock-skew check: off only on an in-memory store. A test core
// on a fixed clock turns it off; a core whose records are kept may only widen or narrow it.
func (c Config) CheckMaxClockSkew() error {
	if c.MaxClockSkew < 0 && !c.Memory {
		return ErrSkewOffNeedsMemory
	}
	return nil
}

func list(v string) []string {
	out := []string{}
	for _, x := range strings.Split(v, ",") {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}

// Core is the wired core: what Run serves. Build it with Build; tests serve Server.Handler() themselves.
type Core struct {
	Config Config
	Store  store.Store
	Engine *decide.Engine
	Gate   *gate.Service
	// Kinds are the kind packs in force (SDK-2); Run keeps them current.
	Kinds  *packs.Loader
	Server *server.Server
	// Directory keeps the group directory file current (nil: the directory is Backstage, or none).
	Directory *dirfile.Loader
	App       *githubapp.App
	// RunTask is the HCP Terraform run task adapter (nil: off).
	RunTask *hcprun.Service
	// Attestor signs change attestations (nil: attestations are off).
	Attestor *attestor.Attestor
	// Ledger is the evidence ledger (nil: off).
	Ledger *ledger.Service
	// LedgerRotator rotates the minted log key (C-20): the rotate route, the key's maximum age and the switch run through
	// it. nil unless the log key is minted.
	LedgerRotator *ledger.Rotator
	// Sender mirrors the chain to a receiver (C-26); nil: off.
	Sender *syncsend.Sender
	// check is the comparison of this start with the witnesses (nil: the ledger is off); held says that the core refuses writes
	// until they have answered (startcheck.go).
	check *ledger.StartCheck
	held  bool
	// settleHook and expireHook replace the gate's SettleEvidence and Expire in tests only.
	settleHook, expireHook func(context.Context) ([]string, error)
	clock                  func() time.Time
	log                    *slog.Logger
	progress               *StartProgress
	closeFn                func()
	once                   sync.Once
}

// checkSyncReceive refuses a receiver that would be open or that nobody could use (docs/sync.md): writes are never public.
// It needs at least one way in: a registered appender (a provider whose routes list sync.entries) or somebody who
// registers streams (CLEARANCE_ADMINS or CLEARANCE_SYNC_REGISTRARS), who is how a new receiver is bootstrapped; with
// neither, no one could ever use it. And it never runs under the dev authenticator (`--insecure-dev-auth`), where every
// bearer token is a principal.
func (c Config) checkSyncReceive() error {
	if c.SyncReceive == nil {
		return nil
	}
	if c.DevRecords {
		return errors.New("core: the sync receiver (CLEARANCE_SYNC_RECEIVE) is refused with --insecure-dev-auth: every caller would be an appender")
	}
	for _, p := range c.Providers {
		if slices.Contains(p.Routes, server.RouteSyncEntries) {
			return nil
		}
	}
	if len(c.Gate.Admins) > 0 || len(c.SyncReceive.Registrars) > 0 {
		return nil
	}
	return errors.New("core: CLEARANCE_SYNC_RECEIVE needs a provider with routes [\"sync.entries\"] in CLEARANCE_PROVIDERS or a principal " +
		"in CLEARANCE_ADMINS or CLEARANCE_SYNC_REGISTRARS: with none of them, no one could use the receiver")
}

// The deployment modes (CLEARANCE_MODE).
const (
	ModeStandard       = "standard"
	ModeHostedRecorder = "hosted-recorder"
)

// ParseMode reads CLEARANCE_MODE: empty is standard.
func ParseMode(v string) (string, error) {
	switch v {
	case "", ModeStandard:
		return ModeStandard, nil
	case ModeHostedRecorder:
		return v, nil
	}
	return "", fmt.Errorf("%q is not standard or hosted-recorder", v)
}

// checkMode is the hosted-recorder preset (C-21): a validated combination of settings that exist anyway, not a code path of
// its own. A recorder keeps a verifiable record and does not decide, so it refuses to start without the ledger, with a log key
// the operator holds (a file), without the entries receiver (its way in), under the dev authenticator, or with a clearance
// token signing key, the GitHub App or the HCP Terraform run task, which would register changes it never decides. Standard mode checks nothing here.
func (c Config) checkMode() error {
	if c.Mode == "" || c.Mode == ModeStandard {
		return nil
	}
	if c.Mode != ModeHostedRecorder {
		return fmt.Errorf("core: CLEARANCE_MODE %q is not standard or hosted-recorder", c.Mode)
	}
	switch {
	case c.Ledger == nil:
		return errors.New("core: CLEARANCE_MODE=hosted-recorder needs the evidence ledger (CLEARANCE_LEDGER_DIR): a recorder without a log records nothing verifiable")
	case c.Ledger.Minted == nil:
		return errors.New("core: CLEARANCE_MODE=hosted-recorder needs CLEARANCE_LEDGER_KEY_SOURCE=minted: the operator never holds a recorder's log key, so a key file is refused")
	case c.SyncReceive == nil:
		return errors.New("core: CLEARANCE_MODE=hosted-recorder needs the entries receiver (CLEARANCE_SYNC_RECEIVE=true): it is how records arrive")
	case c.DevRecords:
		return errors.New("core: CLEARANCE_MODE=hosted-recorder is refused with --insecure-dev-auth: every caller would be an appender")
	case c.GitHubApp != nil:
		return errors.New("core: CLEARANCE_MODE=hosted-recorder does not run the GitHub App: it registers changes and decides on them (unset CLEARANCE_GITHUB_APP_ID)")
	case c.HCPRunTask != nil:
		return errors.New("core: CLEARANCE_MODE=hosted-recorder does not run the HCP Terraform run task: it registers changes (unset CLEARANCE_HCP_RUN_TASK_CONFIG_FILE)")
	case c.Signer != nil:
		return errors.New("core: CLEARANCE_MODE=hosted-recorder does not sign clearance tokens: unset CLEARANCE_SIGNING_KEY_FILE")
	}
	return nil
}

// Build opens the store (memory or Postgres, verified from genesis), loads the policy (a rule that does not compile
// fails here), the bundled and stored definitions, and wires every service and the server.
func Build(ctx context.Context, cfg Config, clock func() time.Time, log *slog.Logger) (*Core, error) {
	if clock == nil {
		clock = time.Now
	}
	if log == nil {
		log = slog.Default()
	}
	if cfg.Auth == nil {
		return nil, errors.New("core: no authenticator")
	}
	if cfg.DevRecords && !cfg.Memory {
		return nil, errors.New("core: the dev records read is for an in-memory core only")
	}
	if err := cfg.checkSyncReceive(); err != nil {
		return nil, err
	}
	if err := cfg.checkMode(); err != nil {
		return nil, err
	}
	eng, err := bundles.Engine(ctx, cfg.Policy, log)
	if err != nil {
		return nil, fmt.Errorf("core: loading the policy: %w", err)
	}
	kindPacks, err := packs.Load(ctx, cfg.KindPacks, log)
	if err != nil {
		return nil, fmt.Errorf("core: loading the kind packs: %w", err)
	}
	voc := vocab.Get()
	if cfg.Vocabulary != nil {
		voc = *cfg.Vocabulary
	}
	vocab.Set(voc.WithPolicy(eng))
	if cfg.Progress == nil {
		cfg.Progress = &StartProgress{}
	}
	var st store.Store
	var check *ledger.StartCheck
	held := false
	switch {
	case cfg.Memory:
		m := memory.New()
		if cfg.Ledger != nil { // an empty chain without a checkpoint: nothing is asked
			if check, err = compare(ctx, cfg, m, func(*evidence.BadRecord) {}, log); err != nil {
				m.Close()
				return nil, err
			}
		}
		st = m
	case cfg.DSN == "":
		return nil, errors.New("core: CLEARANCE_DSN is required (or --memory for an in-memory store, tests only)")
	default:
		before := func(ctx context.Context, s *pg.Store) (bool, error) {
			if cfg.Ledger == nil {
				return true, nil
			}
			var err error
			if check, err = compare(ctx, cfg, s, s.EnterChainSuspect, log); err != nil {
				return false, err
			}
			held = cfg.Ledger.RequireWitnessAtStart && s.ChainSuspect() == nil && len(check.Unconfirmed()) > 0
			return !held && check.Finding() == nil, nil
		}
		p, err := pg.Open(ctx, cfg.DSN, pg.Options{BeforeWrites: before, Logger: log, CoreVersion: cfg.Version, Auth: cfg.DBAuth, Progress: cfg.VerifyProgress, VerifyBatch: cfg.VerifyBatch, CheckpointKeys: cfg.checkpointKeys})
		if err != nil {
			return nil, fmt.Errorf("core: opening the store: %w", err)
		}
		st = p
		if held {
			st = heldStore{Store: p, check: check}
		}
	}
	c := &Core{Config: cfg, Store: st, Engine: eng, Kinds: kindPacks, clock: clock, log: log, closeFn: st.Close, progress: cfg.Progress, check: check, held: held}
	if cs, ok := st.(store.ChainSuspecter); ok && cs.ChainSuspect() != nil {
		c.progress.setSuspect() // CF-7: an uncleared chain-suspect marker; the store refuses writes and the verifier does not run
	}
	if w := cfg.Gate.Fresh.StartWarning(); w != "" {
		log.WarnContext(ctx, w, "setting", "CLEARANCE_FRESH_AUTH_TOKEN_TIME", "value", cfg.Gate.Fresh.TokenTime)
	}
	if err := c.finish(ctx); err != nil {
		return nil, err
	}
	return c, nil
}

// finish wires the core over its store and writes the start checkpoint. A core that cannot be wired is closed.
func (c *Core) finish(ctx context.Context) error {
	if wc, ok := c.Store.(store.WrittenCounter); ok {
		watch := c.Config.EvidenceWarn
		watch.Now, watch.Log = c.clock, c.log
		wc.Written().Watch(watch)
	}
	if err := c.wire(ctx); err != nil {
		c.Close()
		return err
	}
	live := &liveMetrics{} // a nil pointer in an interface field would not be a nil interface
	if wc, ok := c.Store.(store.WrittenCounter); ok {
		live.written = wc.Written()
	}
	if c.Server != nil {
		live.server = c.Server
	}
	if c.Gate != nil {
		live.gate = c.Gate
	}
	if c.Ledger != nil {
		live.ledger = c.Ledger
	}
	c.progress.live.Store(live)
	if c.held {
		c.logHeld(ctx)
		return nil
	}
	c.writeStartCheckpoint(ctx)
	return nil
}

// logClosed says that the ledger is on and its log is not opened: the core is held, or it started in chain-suspect and not
// every witness confirmed the chain. A core that writes nothing has nothing to add to the log, and a log over a chain that
// may lack cosigned records must sign nothing, mint no key and send no witness a checkpoint.
func (c *Core) logClosed() bool {
	if c.held {
		return true
	}
	cs, ok := c.Store.(store.ChainSuspecter)
	return ok && cs.ChainSuspect() != nil && c.check != nil && c.check.Comparison().State == ledger.ComparisonUnconfirmed
}

func (c *Core) wire(ctx context.Context) error {
	cfg := c.Config
	parse := profile.Parser()
	writer := evidence.Core(cfg.Version)

	bundled := map[string]definitions.Definition{}
	if cfg.AgentsDir != "" {
		defs, err := profile.LoadDir(cfg.AgentsDir)
		if err != nil {
			return fmt.Errorf("core: CLEARANCE_AGENTS_DIR: %w", err)
		}
		for name, d := range defs {
			bundled[name] = d.Definition()
		}
	}
	reg := definitions.NewRegistry(bundled)
	rows, err := c.Store.Definitions(ctx)
	if err != nil {
		return fmt.Errorf("core: reading the stored definitions: %w", err)
	}
	maps := make([]map[string]any, 0, len(rows))
	for _, r := range rows {
		var m map[string]any
		if err := json.Unmarshal(r.Record, &m); err != nil {
			return fmt.Errorf("core: stored definition %q: %w", r.Name, err)
		}
		maps = append(maps, m)
	}
	reg.ApplyRecords(maps, parse)

	tools := review.Registry{Tools: map[string]review.ToolSpec{}, Tripwires: map[string]bool{}}
	for _, t := range c.Engine.Tools() {
		tools.Tools[t.Name] = review.ToolSpec{Tier: t.Tier, ProposeOnly: t.ProposeOnly, WritesFiles: t.WritesFiles,
			ReadsRepo: t.ReadsRepo}
	}
	for _, n := range c.Engine.Tripwires() {
		tools.Tripwires[n] = true
	}

	g := gate.NewService(cfg.Gate, c.Store, c.clock)
	if c.Kinds != nil {
		g.Kinds = c.Kinds
	}
	g.Writer, g.Tools, g.Parse = writer, tools, parse
	g.TokenIssuer = cfg.TokenIssuer
	providers := cfg.Providers
	g.ProviderOf = func(principal string) (evidence.Provider, bool) { return server.ProviderFor(providers, principal) }
	var tokenSigning server.TokenSigning // /readyz's tokenSigning: on only once the key is published
	logClosed := c.logClosed()
	if c.held {
		// Nothing is signed, published or recorded until the witnesses have answered: the core that takes over does it.
	} else if cfg.Signer != nil {
		published, err := c.useKey(ctx, cfg.Signer)
		if err != nil {
			return err
		}
		if published {
			g.Tokens = &gate.Tokens{Signer: cfg.Signer, Issuer: cfg.TokenIssuer, TTL: cfg.TokenTTL}
			tokenSigning = server.TokenSigning{Enabled: true, KeyID: cfg.Signer.KeyID()}
		}
	} else if !cfg.Gate.Off {
		c.log.WarnContext(ctx, "gate: no CLEARANCE_SIGNING_KEY_FILE, so no clearance tokens: a gate provider that "+
			"admits on a token (the Argo CD grant sync) admits nothing")
	}
	if len(cfg.Deprecated) > 0 {
		// One warning per process for each deprecated setting in use (docs/deprecations.md), in the core's log.
		deprecation.Default.SetLogger(c.log)
		for _, id := range cfg.Deprecated {
			deprecation.Use(id)
		}
	}
	if cfg.BackstageURL != "" {
		if cfg.DirectoryTokenAudience != "" {
			c.log.InfoContext(ctx, "gate: group directory: backstage", "token_audience", cfg.DirectoryTokenAudience)
		}
		tokenFile := cfg.BackstageTokenFile
		if tokenFile == "" {
			tokenFile = backstage.DefaultTokenFile
		}
		cat := backstage.NewCatalog(cfg.BackstageURL, tokenFile, cfg.BackstageTimeout, c.log)
		g.Directory = backstage.NewDirectory(cat, 0, c.clock)
		g.Owners = backstage.NewOwners(cat, 0, c.clock)
	} else if cfg.DirectoryFile != "" {
		ld := dirfile.NewLoader(cfg.DirectoryFile, c.log)
		ld.Every = cfg.DirectoryEvery
		snap, err := ld.Load()
		if err != nil {
			return fmt.Errorf("core: CLEARANCE_DIRECTORY_FILE: %w", err)
		}
		if c.held {
			// recorded by the core that takes over
		} else if err := c.recordDirectory(ctx, snap, nil); errors.Is(err, store.ErrChainSuspect) {
			// CF-7: in chain-suspect nothing is recorded, and nothing the directory decides can be either; the start goes on.
			c.log.ErrorContext(ctx, "gate: the directory file's record is not written: the core is in chain-suspect", "sha256", snap.Hash)
		} else if err != nil {
			return err
		}
		c.warnEmailOnly(ctx, snap)
		ld.OnChange = func(ctx context.Context, s *dirfile.Snapshot, publish func()) error {
			if err := c.recordDirectory(ctx, s, publish); err != nil {
				return err
			}
			c.warnEmailOnly(ctx, s)
			return nil
		}
		c.Directory = ld
		g.Directory, g.Owners = ld.Dir, ld.Dir
	} else {
		c.log.WarnContext(ctx, "gate: no CLEARANCE_DIRECTORY_URL (or BACKSTAGE_URL) and no CLEARANCE_DIRECTORY_FILE, so no group directory and no app owners: "+
			"nobody is in any group and no person can clear a tier-2 or tier-3 change")
	}
	if !cfg.Gate.Off && len(cfg.Gate.Protected) == 0 {
		c.log.InfoContext(ctx, "gate: no CLEARANCE_PROTECTED_ENVIRONMENTS, so every environment is protected")
	}
	if cfg.Ledger != nil && logClosed {
		c.log.WarnContext(ctx, "ledger: the evidence ledger is on and its log is not opened: nothing is added to it, signed or sent to a witness")
	} else if cfg.Ledger != nil {
		lst, ok := c.Store.(store.Ledger)
		if !ok {
			return errors.New("core: the store cannot hold the evidence ledger's checkpoints")
		}
		lc := *cfg.Ledger
		lc.Records, lc.Version, lc.Check = c.Store, cfg.Version, c.check
		if m := lc.Minted; m != nil {
			ks := cfg.LedgerKeys
			if ks == nil {
				sec, err := ledger.NewSecretStore(m.SecretPrefix)
				if err != nil {
					return fmt.Errorf("core: the ledger key store: %w", err)
				}
				ks = sec
			}
			mc := ledger.MintConfig{Origin: m.Origin, Keys: ks, Store: c.Store, Clock: c.clock, Version: cfg.Version, Log: c.log}
			key, err := ledger.EnsureKey(ctx, mc)
			if err != nil {
				return fmt.Errorf("core: the ledger key: %w", err)
			}
			lc.Log.Key = key
			if c.LedgerRotator, err = ledger.NewRotator(mc, key.Ring, ledger.RotateOptions{Lead: m.RotationLead, MaxAge: m.MaxAge, Generations: m.Generations}); err != nil {
				return fmt.Errorf("core: the ledger key rotation: %w", err)
			}
		}
		if sf, ok := c.Store.(interface{ StartedFrom() pg.StartInfo }); ok {
			// FS-6: a store that started from a verified checkpoint has verified the chain up to its count; the ledger audits
			// only the entries after it at start, and the background pass audits the rest.
			if from := sf.StartedFrom(); from.FromCheckpoint {
				lc.Log.AuditFrom = from.Count
			}
		}
		led, err := ledger.Open(ctx, lc, c.Store, lst, c.clock, c.log)
		if err != nil {
			return fmt.Errorf("core: the evidence ledger: %w", err)
		}
		c.Ledger = led
		g.Evidence = led
		c.log.InfoContext(ctx, "ledger: the evidence ledger is on", "origin", led.Status(ctx).Origin,
			"tier3_wait", cfg.Ledger.Tier3Wait)
	} else {
		c.log.InfoContext(ctx, "ledger: the evidence ledger is off")
	}
	if cfg.SyncSend != nil && logClosed {
		c.log.WarnContext(ctx, "sync: the sender is not started: the evidence ledger's log is not opened")
	} else if cfg.SyncSend != nil {
		var lg syncsend.Ledger // a nil *Log in it would not be a nil interface
		if c.Ledger != nil {
			lg = c.Ledger.Log()
		}
		snd, err := syncsend.New(*cfg.SyncSend, syncsend.Options{Chain: c.Store, Ledger: lg, Clock: c.clock, Log: c.log,
			Halted: func() bool { return c.check != nil && c.check.Finding() != nil }})
		if err != nil {
			return fmt.Errorf("core: the sync sender: %w", err)
		}
		c.Sender = snd
		c.log.InfoContext(ctx, "sync: the sender is on", "stream", cfg.SyncSend.Stream, "binding", snd.Status().Binding)
	}
	c.Gate = g
	prov := &provenance.Service{Config: provenance.Config{Verifiers: cfg.Gate.Verifiers, AgentLogins: cfg.AgentLogins},
		Store: c.Store, Clock: c.clock, Defs: reg, Writer: writer}
	rev := &review.Handler{Config: review.Config{Verifiers: cfg.Gate.Verifiers, Delegates: cfg.Gate.Delegates,
		Models: cfg.Gate.Models, ImageAllow: cfg.Gate.ImageAllow}, Registry: tools, Parse: parse}
	if cfg.GitHubApp != nil {
		app, err := githubapp.New(*cfg.GitHubApp, prov, g, c.clock, c.log)
		if err != nil {
			return fmt.Errorf("core: the GitHub App: %w", err)
		}
		app.CheckSecret()
		c.App = app
		g.OnAnswered = append(g.OnAnswered, app.Poke)
		g.ApplyPathRules, g.ApplyPathAppID = app, app.AppID() // the github-environment apply path (SDK-10)
	}
	if cfg.HCPRunTask != nil {
		c.RunTask = &hcprun.Service{Config: cfg.HCPRunTask, Gate: g, Log: c.log}
	}
	status := server.Attestation{Detail: attest.Off}
	var onOutcome func(store.Record)
	switch {
	case cfg.Attest != nil && cfg.Gate.Off:
		status.Detail = "off: the deployment gate is off, so there are no changes to attest"
	case cfg.Attest != nil:
		c.Attestor = &attestor.Attestor{Backend: cfg.Attest, Store: c.Store, Gate: g, Issuer: cfg.TokenIssuer, Clock: c.clock, Log: c.log}
		if cfg.Product.Active() {
			c.Attestor.PredicateType = cfg.Product.Names.PredicateType()
		}
		g.OnOutcome = c.Attestor.Notify
		onOutcome = c.Attestor.NotifyRecord
		status = server.Attestation{Enabled: true, Backend: cfg.Attest.Name()}
	}
	var led interface {
		Status(context.Context) ledger.Status
	} // a nil *Service in it would not be a nil interface
	if c.Ledger != nil {
		led = c.Ledger
	} else if logClosed {
		led = ledger.Held{Check: c.check, Tier3Wait: cfg.Ledger.Tier3Wait}
	}
	var rotator server.LedgerRotator // a nil *Rotator in it would not be a nil interface
	if c.LedgerRotator != nil {
		rotator = c.LedgerRotator
	}
	var snd interface{ Status() syncsend.Status } // likewise
	if c.Sender != nil {
		snd = c.Sender
	}
	var dirStatus interface{ Status() dirfile.Status } // a nil *Loader in it would not be a nil interface
	if c.Directory != nil {
		dirStatus = c.Directory
	}
	srv, err := server.New(ctx, server.Options{Directory: dirStatus, Mode: cfg.Mode, SyncReceive: cfg.SyncReceive, SyncAdmins: cfg.Gate.Admins, Sync: snd, Ledger: led, LedgerKeys: cfg.Ledger != nil && cfg.Ledger.Minted != nil, LedgerRotator: rotator, OnOutcome: onOutcome, Attestation: status, TokenSigning: tokenSigning, Store: c.Store, Engine: c.Engine, Auth: cfg.Auth,
		Providers: cfg.Providers, Version: cfg.Version, Clock: c.clock, Log: c.log, MaxClockSkew: cfg.MaxClockSkew, AuthzenPublicURL: cfg.AuthzenPublicURL, CorrelationBusinessKey: cfg.CorrelationBusinessKey, CorrelationHMACKey: cfg.CorrelationHMACKey, PacketReadsPerHour: cfg.PacketReadsPerHour,
		RecordsLimit: cfg.RecordsLimit, RecordsInflight: cfg.RecordsInflight,
		Statements: cfg.Statements, DevRecords: cfg.DevRecords,
		Definitions:     &definitions.Service{Registry: reg, Store: c.Store, Clock: c.clock, Writer: writer},
		ParseDefinition: parse, Gate: g, Review: rev, Provenance: prov, App: c.App, RunTask: c.RunTask})
	if err != nil {
		return err
	}
	c.Server = srv
	return nil
}

// warnEmailOnly says how many people of the directory file the rule against clearing one's own change cannot compare with
// a login. The number only: `clearance doctor directory` names them, on the operator's terminal.
func (c *Core) warnEmailOnly(ctx context.Context, s *dirfile.Snapshot) {
	if n := len(s.EmailOnly(vocab.Get())); n > 0 {
		c.log.WarnContext(ctx, "gate: people in the directory file have an email address and no login, so the rule against clearing one's own change "+
			"cannot compare them with a proposer named by a login (as GitHub Actions names one); add approver aliases, or sign people in with "+
			"their login; clearance doctor directory names them", "people", n, "of", s.People())
	}
}

// recordDirectory writes the config record of a directory file taking effect: the file's hash, so the chain shows
// which directory was in force when a change was cleared. The core writes it itself (it is not a provider record).
//
// publish (nil at start) is called inside the transaction, after the append: the gate does its lookups inside its own
// transactions, which the store serializes with this one, so an operation sees the old directory and an earlier
// record, or the new directory and a later one, never the new record with the old directory. (Holding the
// directory's lock across the append instead would deadlock against a gate operation waiting on it.)
func (c *Core) recordDirectory(ctx context.Context, s *dirfile.Snapshot, publish func()) error {
	ev := store.Event{"ts": pycompat.ISO(c.clock()), "task_id": nil, "session": nil, "parent": nil,
		"principal": "platform", "agent": "directory", "tool": "directory.load", "tier": nil, "decision": "allow",
		"rule": nil, "target": "directory:file", "args_sha256": s.Hash, "result": "loaded sha256:" + s.Hash}
	w := evidence.Core(c.Config.Version)
	return c.Store.Atomic(ctx, func(tx store.Tx) error {
		if _, err := tx.Append(ctx, ev, w); err != nil {
			return err
		}
		if publish != nil {
			publish()
		}
		return nil
	})
}

// useKey publishes the signing key's public half (GET /v1/keys) and retires the one used before it. It reports whether
// the key is published: in chain-suspect (CF-7) nothing can be written, so the key counts as published only when it is
// already the stored current key; otherwise the caller must not sign with it, or a status it signs could not be verified
// offline (GET /v1/statement-keys lists stored keys only).
func (c *Core) useKey(ctx context.Context, s token.Signer) (bool, error) {
	j, err := token.PublicJWK(s.Public())
	if err != nil {
		return false, fmt.Errorf("core: the signing key: %w", err)
	}
	raw, err := json.Marshal(j)
	if err != nil {
		return false, err
	}
	if err := c.Store.Atomic(ctx, func(tx store.Tx) error {
		return tx.UseSigningKey(ctx, store.SigningKey{KeyID: j.Kid, JWK: raw}, c.clock().UTC())
	}); errors.Is(err, store.ErrChainSuspect) {
		// CF-7: the core starts in chain-suspect and writes nothing, so the key is not published; the start goes on, so
		// /readyz can say why the core is not ready and the chain can still be read.
		rows, rerr := c.Store.SigningKeys(ctx, time.Time{}) // reads work in chain-suspect
		if rerr != nil {
			return false, fmt.Errorf("core: reading the signing keys: %w", rerr)
		}
		for _, k := range rows {
			if k.KeyID == j.Kid && k.RetiredAt == nil && k.RevokedAt == nil {
				c.log.ErrorContext(ctx, "clearance tokens: the core is in chain-suspect; signing with the key already published", "kid", j.Kid)
				return true, nil
			}
		}
		c.log.ErrorContext(ctx, "clearance tokens: the signing key is not published and the core is in chain-suspect: nothing is signed", "kid", j.Kid)
		return false, nil
	} else if err != nil {
		return false, fmt.Errorf("core: publishing the signing key: %w", err)
	}
	c.log.InfoContext(ctx, "clearance tokens: signing", "kid", j.Kid)
	return true, nil
}

// Close closes the evidence ledger, if any, and the store (once).
func (c *Core) Close() {
	c.once.Do(func() {
		if c.Server != nil {
			c.Server.StopStatements()
		}
		if c.Ledger != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = c.Ledger.Close(ctx)
			cancel()
		}
		c.closeFn()
	})
}

// Loops runs the background work until ctx ends: the gate's expiry every ExpireEvery, the holding counts for the gate's
// metric every gate.HoldingEvery (its own goroutine), and the GitHub App's worker.
func (c *Core) Loops(ctx context.Context) {
	done := make(chan struct{})
	if c.App != nil {
		go func() { c.App.Run(ctx); done <- struct{}{} }()
	}
	if c.RunTask != nil {
		runTasks := make(chan struct{})
		go func() { c.RunTask.Run(ctx); close(runTasks) }()
		defer func() { <-runTasks }()
	}
	if c.Attestor != nil {
		attested := make(chan struct{})
		go func() { c.Attestor.Run(ctx); close(attested) }()
		defer func() { <-attested }()
		c.log.InfoContext(ctx, "attest: signing change attestations", "backend", c.Attestor.Backend.Name())
	} else {
		c.log.InfoContext(ctx, "attest: change attestations are off")
	}
	if c.Ledger != nil {
		ledgered := make(chan struct{})
		go func() { c.Ledger.Run(ctx); close(ledgered) }()
		defer func() { <-ledgered }()
		// The witnesses that did not answer at the start are asked until they have; a finding then acts as at the start.
		asked := make(chan struct{})
		go func() { c.check.Run(ctx); close(asked) }()
		defer func() { <-asked }()
	}
	if c.Sender != nil {
		sent := make(chan struct{})
		go func() { c.Sender.Run(ctx); close(sent) }()
		defer func() { <-sent }()
	}
	if c.Directory != nil {
		c.Directory.Every = c.Config.DirectoryEvery
		dirDone := make(chan struct{})
		go func() { c.Directory.Run(ctx); close(dirDone) }()
		defer func() { <-dirDone }()
	}
	// The background verification (FS-5): every record is re-checked from genesis, off the writer's lock.
	verified := make(chan struct{})
	go func() { c.runVerifier(ctx); close(verified) }()
	defer func() { <-verified }()
	// A degraded policy bundle loads once its source answers (bundles.Watch); the gate and records never wait on it.
	watched := make(chan struct{})
	go func() { bundles.Watch(ctx, c.Config.Policy, c.Engine, c.log); close(watched) }()
	defer func() { <-watched }()
	// Kind packs are re-read the same way: the last good copy of each stays in force (packs.Loader.Watch).
	kindsWatched := make(chan struct{})
	go func() { c.Kinds.Watch(ctx); close(kindsWatched) }()
	defer func() { <-kindsWatched }()
	every := c.Config.ExpireEvery
	if every <= 0 {
		every = time.Minute
	}
	t := time.NewTicker(every)
	defer t.Stop()
	// The grant feeds are re-signed on their own beat, whatever CLEARANCE_EXPIRE_SECONDS is.
	feeds := time.NewTicker(gate.FeedResign / 2)
	defer feeds.Stop()
	// The holding counts the gate's metric serves are read on their own beat, in their own goroutine so a slow read never
	// delays the expiry, token or feed work below, and never by a scrape.
	held := make(chan struct{})
	go func() { c.holdingLoop(ctx); close(held) }()
	defer func() { <-held }()
	if c.Config.Mode != ModeHostedRecorder {
		c.refresh(ctx) // a restart with a new key re-signs the live tokens at once
	}
	for {
		select {
		case <-feeds.C:
			if c.Config.Mode != ModeHostedRecorder {
				c.refreshFeeds(ctx)
			}
		case <-ctx.Done():
			if c.App != nil {
				<-done
			}
			return
		case <-t.C:
			c.tick(ctx)
		}
	}
}

func (c *Core) expireChanges(ctx context.Context) ([]string, error) {
	if c.expireHook != nil {
		return c.expireHook(ctx)
	}
	return c.Gate.Expire(ctx)
}

// tick is one beat of the maintenance loop. The steps that decide (expiring holding changes, re-issuing tokens, closing
// break-glass windows, settling changes that waited for the ledger) are skipped in hosted-recorder mode (C-21): a recorder
// makes no decisions. Rotating the log key is its own work and runs in both.
func (c *Core) tick(ctx context.Context) {
	if c.Config.Mode != ModeHostedRecorder {
		ids, err := c.expireChanges(ctx)
		if err != nil && ctx.Err() == nil {
			c.log.ErrorContext(ctx, "gate: expiring changes failed", "error", err.Error())
		} else if len(ids) > 0 {
			c.log.InfoContext(ctx, "gate: expired changes", "count", len(ids))
		}
		c.refresh(ctx)
		c.reconcile(ctx)
		c.settleEvidence(ctx)
	}
	c.rotateLedgerKey(ctx)
}

// holdingLoop refreshes the holding counts at once and then every gate.HoldingEvery, one read at a time, until ctx ends.
func (c *Core) holdingLoop(ctx context.Context) {
	t := time.NewTicker(gate.HoldingEvery)
	defer t.Stop()
	for {
		c.refreshHolding(ctx)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// refreshHolding re-reads the changes in holding for clearance_gate_holding (gate.Service.RefreshHolding), bounded so a slow
// store cannot hold up the loop for long.
func (c *Core) refreshHolding(ctx context.Context) {
	if c.Gate == nil {
		return
	}
	rctx, cancel := context.WithTimeout(ctx, gate.HoldingEvery/2)
	defer cancel()
	if err := c.Gate.RefreshHolding(rctx); err != nil && ctx.Err() == nil {
		c.log.WarnContext(ctx, "gate: counting the holding changes for the metrics failed", "error", err.Error())
	}
}

// rotateLedgerKey is the minted log key's turn in the expiry loop: it loads a key a rotation added, so the switch at the new
// key's not_before needs no restart, and starts a rotation when the key in use is older than CLEARANCE_LEDGER_KEY_MAX_AGE.
func (c *Core) rotateLedgerKey(ctx context.Context) {
	if c.LedgerRotator == nil || (c.check != nil && c.check.Finding() != nil) {
		return // off, or a witness made a finding: no key is minted
	}
	rot, err := c.LedgerRotator.Tick(ctx)
	switch {
	case err != nil && ctx.Err() == nil:
		c.log.ErrorContext(ctx, "ledger: the log key's turn in the expiry loop failed", "error", err.Error())
	case rot != nil:
		c.log.InfoContext(ctx, "ledger: the log key is older than its maximum age: rotation started", "key_id", rot.KeyID)
	}
}

// settleEvidence clears the tier 3 changes that waited for the evidence ledger once it can checkpoint again.
func (c *Core) settleEvidence(ctx context.Context) {
	if c.Ledger == nil {
		return
	}
	settle := c.Gate.SettleEvidence
	if c.settleHook != nil {
		settle = c.settleHook
	}
	ids, err := settle(ctx)
	switch {
	case err != nil && ctx.Err() == nil:
		c.log.ErrorContext(ctx, "gate: settling changes that waited for the ledger failed", "error", err.Error())
	case len(ids) > 0:
		c.log.InfoContext(ctx, "gate: changes that waited for the ledger cleared", "count", len(ids))
	}
}

// reconcile closes the break-glass windows whose TTL has passed (gate.Service.ReconcileBreakglass).
func (c *Core) reconcile(ctx context.Context) {
	ids, err := c.Gate.ReconcileBreakglass(ctx)
	switch {
	case err != nil && ctx.Err() == nil:
		c.log.ErrorContext(ctx, "gate: reconciling break-glass windows failed", "error", err.Error())
	case len(ids) > 0:
		c.log.InfoContext(ctx, "gate: break-glass windows closed", "count", len(ids))
	}
}

// refresh re-issues the clearance tokens due and revokes the lapsed (gate.Service.Refresh), gives the running versions that
// an earlier release let lapse their token back (gate.Service.RecoverLapsed), then re-signs the grant
// feeds due (gate.Service.RefreshFeeds).
func (c *Core) refresh(ctx context.Context) {
	n, revoked, err := c.Gate.Refresh(ctx)
	switch {
	case err != nil && ctx.Err() == nil:
		c.log.ErrorContext(ctx, "gate: refreshing clearance tokens failed", "error", err.Error())
	case n > 0 || revoked > 0:
		c.log.InfoContext(ctx, "gate: clearance tokens refreshed", "reissued", n, "revoked", revoked)
	}
	ids, err := c.Gate.RecoverLapsed(ctx)
	switch {
	case err != nil && ctx.Err() == nil:
		c.log.ErrorContext(ctx, "gate: giving running versions their token back failed", "error", err.Error())
	case len(ids) > 0:
		c.log.InfoContext(ctx, "gate: running versions whose token had lapsed have it again", "changes", ids)
	}
	c.refreshFeeds(ctx)
}

// refreshFeeds keeps every cluster's signed grant feed fresh (gate.FeedResign) when none of its tokens changed.
func (c *Core) refreshFeeds(ctx context.Context) {
	signed, err := c.Gate.RefreshFeeds(ctx)
	switch {
	case err != nil && ctx.Err() == nil:
		c.log.ErrorContext(ctx, "gate: re-signing grant feeds failed", "error", err.Error(), "signed", signed)
	case signed > 0:
		c.log.DebugContext(ctx, "gate: grant feeds re-signed", "clusters", signed)
	}
}

// listen opens Run's plain, metrics and verify listeners. A variable so that a test can see which listeners Run opened and on
// which ports, instead of guessing a free port beforehand.
var listen = net.Listen

// Run builds the core and serves it on cfg.Listen until ctx ends, then drains requests (ShutdownTimeout), stops
// the loops and closes the store. ready, when set, gets the bound address once the core is built and serving (the listener itself opens earlier and answers only /healthz and /readyz until then).
func Run(ctx context.Context, cfg Config, log *slog.Logger, ready func(addr string)) error {
	if log == nil {
		log = slog.Default()
	}
	// The listeners open before Build, which verifies the whole chain and can take minutes on a long one. Until the
	// server is built they answer /healthz (200) and /readyz (503, with the verify progress) and nothing else.
	tlsLn, err := cfg.TLS.Listen()
	if err != nil {
		return fmt.Errorf("core: %w", err)
	}
	var ln net.Listener
	if cfg.Listen != tlsutil.Off {
		if ln, err = listen("tcp", cfg.Listen); err != nil {
			if tlsLn != nil {
				_ = tlsLn.Close()
			}
			return fmt.Errorf("core: listen %s: %w", cfg.Listen, err)
		}
	}
	prog := &StartProgress{}
	cfg.Progress = prog
	userProgress := cfg.VerifyProgress
	cfg.VerifyProgress = func(v, of int64) {
		prog.setVerifying(v, of)
		if userProgress != nil {
			userProgress(v, of)
		}
	}
	swap := &SwapHandler{}
	swap.Set(prog.Handler())
	newSrv := func(addr string) *http.Server {
		return &http.Server{
			Addr: addr, Handler: swap,
			ReadHeaderTimeout: server.ReadHeaderTimeout, ReadTimeout: server.ReadTimeout, WriteTimeout: server.WriteTimeout,
			IdleTimeout: server.IdleTimeout, MaxHeaderBytes: 64 << 10,
			ErrorLog: slog.NewLogLogger(log.Handler(), slog.LevelWarn),
		}
	}
	serveErr := make(chan error, 5)
	var hs, ts, ms *http.Server
	if ln != nil {
		hs = newSrv(cfg.Listen)
		go func() { serveErr <- hs.Serve(ln) }()
	}
	if tlsLn != nil {
		ts = newSrv(cfg.TLS.Addr)
		go func() { serveErr <- ts.Serve(tlsLn) }()
		log.Info("clearance core serving https", "addr", tlsLn.Addr().String())
	}
	first := ln
	if first == nil {
		first = tlsLn
	}
	shutdown := func() {
		sctx, cancel := context.WithTimeout(context.Background(), ShutdownTimeout)
		defer cancel()
		if ms != nil {
			_ = ms.Shutdown(sctx)
		}
		if hs != nil {
			_ = hs.Shutdown(sctx)
		}
		if ts != nil {
			_ = ts.Shutdown(sctx)
		}
	}
	// The opt-in metrics listener opens with the others, so the verify gauges can be scraped while the chain is verified.
	if cfg.MetricsListen != "" {
		mln, err := listen("tcp", cfg.MetricsListen)
		if err != nil {
			shutdown()
			return fmt.Errorf("core: metrics listen %s: %w", cfg.MetricsListen, err)
		}
		ms = MetricsServer(cfg.MetricsListen, prog)
		go func() { serveErr <- ms.Serve(mln) }()
		log.Info("clearance core metrics serving (unauthenticated)", "addr", mln.Addr().String())
	}
	log.Info("clearance core listening; verifying before it serves", "addr", first.Addr().String())
	type built struct {
		c   *Core
		err error
	}
	buildCtx, cancelBuild := context.WithCancel(ctx)
	defer cancelBuild()
	buildDone := make(chan built, 1)
	go func() {
		c, err := Build(buildCtx, cfg, nil, log)
		buildDone <- built{c, err}
	}()
	var c *Core
	select {
	case b := <-buildDone:
		if b.err != nil {
			shutdown()
			if ctx.Err() != nil {
				log.Info("clearance core stopped while starting", "reason", b.err.Error())
				return nil
			}
			return b.err
		}
		c = b.c
	case <-ctx.Done():
		// A stop during verification: close the listeners, wait for Build to notice the cancelled context, release what it opened.
		shutdown()
		if b := <-buildDone; b.c != nil {
			b.c.Close()
		}
		log.Info("clearance core stopped while starting")
		return nil
	case err := <-serveErr:
		cancelBuild()
		shutdown()
		if b := <-buildDone; b.c != nil {
			b.c.Close()
		}
		if errors.Is(err, http.ErrServerClosed) {
			err = nil
		}
		return err
	}
	// cur is the core that serves: c, or the one that takes over once c, held, may write. The loops' goroutine sets it, and it is
	// read again only after that has ended.
	cur := c
	defer func() { cur.Close() }()
	if s, ok := cfg.Auth.(authn.Starter); ok {
		s.Start(ctx) // the workload signing keys' refresh timer, until ctx ends
	}
	loopCtx, stopLoops := context.WithCancel(context.Background())
	loopsDone := make(chan struct{})
	verifySwap := &SwapHandler{}
	show := func(c *Core) {
		swap.Set(c.Server.HTTPServer(cfg.Listen).Handler)
		if cfg.VerifyListen != "" {
			verifySwap.Set(c.Server.VerifyHTTPServer(cfg.VerifyListen).Handler)
		}
	}
	show(c)
	go func() {
		defer close(loopsDone)
		if c.Held() {
			n, err := c.Opened(loopCtx)
			if err != nil {
				if loopCtx.Err() == nil {
					serveErr <- fmt.Errorf("core: opening for writes: %w", err)
				}
				return
			}
			if n == nil {
				return // stopping, or in chain-suspect: the held core stays, and nothing runs in it
			}
			cur = n
			show(n)
			if cfg.VerifyListen != "" {
				n.Server.StartStatements()
			}
		}
		cur.Loops(loopCtx)
	}()
	// The verify page (P-3) is a second listener, started only when CLEARANCE_VERIFY_LISTEN is set. With it unset nothing
	// below runs: there is no socket for the public page.
	var vs *http.Server
	if cfg.VerifyListen != "" {
		vln, err := listen("tcp", cfg.VerifyListen)
		if err != nil {
			stopLoops()
			<-loopsDone
			shutdown()
			return fmt.Errorf("core: verify listen %s: %w", cfg.VerifyListen, err)
		}
		// The statement index is read in the background, after the core serves, page by page; the page answers 503 until it is warm.
		c.Server.StartStatements()
		vs = c.Server.VerifyHTTPServer(cfg.VerifyListen)
		vs.Handler = verifySwap
		go func() { serveErr <- vs.Serve(vln) }()
		log.Info("clearance verify page serving (public, read-only)", "addr", vln.Addr().String())
	}
	pol := c.Engine.Policy()
	log.Info("clearance core serving", "addr", first.Addr().String(), "memory", cfg.Memory, "policy", pol.Bundle,
		"policy_version", pol.Version, "bundles", c.Engine.BundleNames(), "providers", len(cfg.Providers), "github_app", c.App != nil,
		"backstage", cfg.BackstageURL != "", "directory_file", cfg.DirectoryFile != "")
	if ready != nil {
		ready(first.Addr().String())
	}
	var runErr error
	select {
	case <-ctx.Done():
	case err := <-serveErr:
		runErr = err
	}
	sctx, cancel := context.WithTimeout(context.Background(), ShutdownTimeout)
	defer cancel()
	if hs != nil {
		if err := hs.Shutdown(sctx); err != nil && runErr == nil {
			runErr = err
		}
	}
	if ts != nil {
		_ = ts.Shutdown(sctx)
	}
	if vs != nil {
		_ = vs.Shutdown(sctx)
	}
	if ms != nil {
		_ = ms.Shutdown(sctx)
	}
	stopLoops()
	<-loopsDone
	if errors.Is(runErr, http.ErrServerClosed) {
		runErr = nil
	}
	log.Info("clearance core stopped")
	return runErr
}

// DevAuthenticator accepts any bearer token as the principal it names ("Bearer gateway-system/gateway",
// "Bearer user:alice"): `clearance core --memory --insecure-dev-auth` only, for local runs and other packages'
// tests. Never the default, never with a durable store.
func DevAuthenticator() authn.Authenticator {
	return authn.AuthenticatorFunc(func(_ context.Context, token string) (authn.Principal, error) {
		if token == "" || len(token) > 256 || strings.ContainsAny(token, " \t\r\n") {
			return authn.Principal{}, errors.New("dev auth: the token is the principal id")
		}
		kind := authn.KindServiceAccount
		if strings.HasPrefix(token, "user:") {
			kind = authn.KindPerson
		}
		p := authn.Principal{ID: token, Kind: kind}
		if kind == authn.KindPerson {
			// A dev token has no sign-in age: it just signed in, so a freshness limit never refuses it.
			p.Claims = map[string]any{authn.ClaimAuthTime: time.Now().Unix(), authn.ClaimAuthTimeSource: "dev"}
		}
		return p, nil
	})
}
