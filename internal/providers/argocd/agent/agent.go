package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jfillman/clearance/client"
	"github.com/jfillman/clearance/internal/argosrc"
	"github.com/jfillman/clearance/internal/product"
	"github.com/jfillman/clearance/internal/token"
)

// Core is the Clearance core as the agent uses it: its own records, and the break-glass windows open now.
type Core interface {
	Record(ctx context.Context, req *client.RecordRequest) (*client.RecordRef, error)
	Breakglass(ctx context.Context, cluster string) ([]Window, error)
	// ReportProtection reports the cluster's protected app/environment pairs (PUT /v1/protection/{cluster}); only the
	// opt-in (Config.OptIn) calls it.
	ReportProtection(ctx context.Context, cluster string, req *client.ProtectionRequest) (*client.ProtectionResult, error)
	// ProtectionSeq is the sequence number of the last report the core took for the cluster (0: none), and its pairs.
	ProtectionSeq(ctx context.Context, cluster string) (int64, []client.ProtectedPair, error)
	// ReportGranted reports the cleared changes an active grant now lists (PUT /v1/grant-reports/{cluster}, CF-38): the
	// PreSync wait Job waits for it. The answer says which cleared changes are not reported yet and how many are held.
	ReportGranted(ctx context.Context, cluster string, req *client.GrantReportRequest) (*client.GrantReportResult, error)
}

// Window is an open break-glass window (GET /v1/breakglass).
type Window struct {
	ID      string  `json:"id"`
	Cluster string  `json:"cluster"`
	Env     string  `json:"env"`
	App     *string `json:"app"`
}

// Feeds is clearance-api as the agent reads it: the verification keys, the cluster's signed grant feed, and a change as the core stored it
// (coreprotects.go).
type Feeds interface {
	Keys(ctx context.Context) (jwks []byte, err error)
	Feed(ctx context.Context, cluster string) (body []byte, err error)
	Clearance(ctx context.Context, change string) (body []byte, err error)
}

// Config is the agent's settings.
type Config struct {
	Cluster     string // the protected cluster this agent runs on: its feed, and every record's destination
	Environment string // the environment of a namespace that does not say (clearance.hangar.io/environment)
	// AppLabel, EnvLabel and ReleaseAnnotation are the three names a platform may set so that changes are registered
	// under the platform's own vocabulary: the Application label that names the app, the Application label that names
	// the environment, and the annotation a chart renders its release id under (an annotation only, as the plugin reads it). Each is a Kubernetes
	// qualified name or empty. Empty is the built-in fallback: the app is the Application's name, there is no
	// environment label, and the release id is the plugin's stamp alone.
	AppLabel, EnvLabel, ReleaseAnnotation string
	Issuer                                string // the tokens' and feeds' iss (CLEARANCE_TOKEN_ISSUER; default clearance)
	// Pin is the keys the grant feed and every token in it must be signed by (CLEARANCE_TRUSTED_KEY_FILE,
	// CLEARANCE_TRUSTED_KEY_THUMBPRINTS); nil: any key clearance-api serves, which is also who serves the feed.
	Pin     *token.Pin
	Version string // the agent's version: argocd-agent/<version> on every record

	GrantInterval time.Duration // grant sync, default 30 s
	// GrantFastInterval is the grant sync's interval while the core says a change is held for people or cleared and not
	// yet granted (CF-38), default 5 s: a clear then reaches a grant within it, not within GrantInterval.
	GrantFastInterval time.Duration
	ScanInterval      time.Duration // exception scan, default 60 s
	ResyncEvery       time.Duration // outcomes re-list, default 2 min (a post that failed is retried by it)

	ArgoNamespace string   // where the Applications live
	Projects      []string // the protected Argo CD projects ("*": every project)
	StateNS       string   // the ConfigMap holding the agent's state
	StateName     string
	Resources     []Resource // the kinds the exception scan reads
	Ignore        []string   // Kind/name the scan skips (the objects every namespace gets)
	// IgnoreManagers are field managers whose writes the scan does not report: an object whose newest write is by one of
	// them is not an exception (a platform controller's own writes). Default empty. The scan logs how many it skipped.
	IgnoreManagers []string
	Wait           WaitPin // the gate's own wait Jobs, which the scan does not report
	// PolicyMarkers are the texts that mark an Argo CD sync message as the admission policy's refusal.
	PolicyMarkers []string
	// OptIn is the annotation opt-in (G-ARGO-10c); the zero value is off, and an agent with it off behaves as it did.
	OptIn OptIn
	// GrantCRD is the ClearanceGrant CRD's name (<plural>.<group>), for the opt-in's schema check and its report.
	GrantCRD string
	// RepostOnStart posts each Application's last operation again on start. Each outcome carries a stable
	// source.event_id (EventID), so a core that has the operation already answers duplicate and records nothing more;
	// the default stays off, because the state ConfigMap already stops a restart posting what was posted.
	RepostOnStart bool
	// StatusHeartbeat, when above zero, refreshes status.checkedAt of every valid, unexpired grant once it is this old
	// (one status patch per grant per heartbeat), so the age of checkedAt says whether the expiry pass still runs
	// (I-44, option 0: the alert on it). Zero, the default, writes status only when valid changes, as before.
	StatusHeartbeat time.Duration
	// Product is the product-domain migration (N-7, docs/product-domain.md; CLEARANCE_PRODUCT_DOMAIN and
	// CLEARANCE_DOMAIN_STEP). The zero value is the legacy names and no migration: the agent behaves as before. The
	// caller gives the agent the primary group's Kube and the other groups through SetGrantGroups.
	Product product.Migration
}

// Defaults fills in what is unset.
func (c *Config) Defaults() {
	set := func(d *time.Duration, v time.Duration) {
		if *d <= 0 {
			*d = v
		}
	}
	set(&c.GrantInterval, 30*time.Second)
	set(&c.GrantFastInterval, 5*time.Second)
	set(&c.ScanInterval, time.Minute)
	c.OptIn.defaults()
	if c.GrantCRD == "" {
		c.GrantCRD = DefaultGrantAPI.Plural + "." + DefaultGrantAPI.Group
	}
	set(&c.ResyncEvery, 2*time.Minute)
	if c.Issuer == "" {
		c.Issuer = "clearance"
	}
	if c.Environment == "" {
		c.Environment = "prod"
	}
	if c.StateName == "" {
		c.StateName = "clearance-argocd-agent-state"
	}
	if c.Resources == nil {
		c.Resources = DefaultResources
	}
	if c.Ignore == nil {
		c.Ignore = []string{"ConfigMap/kube-root-ca.crt", "ServiceAccount/default"}
	}
	if c.PolicyMarkers == nil {
		c.PolicyMarkers = []string{"ValidatingAdmissionPolicy", product.LegacyDomain}
		if c.Product.Active() {
			c.PolicyMarkers = append(c.PolicyMarkers, c.Product.Names.Group())
		}
	}
}

// DefaultResources are the kinds a protected namespace holds that a writer could change.
var DefaultResources = []Resource{
	{"apps", "v1", "deployments"}, {"apps", "v1", "statefulsets"}, {"apps", "v1", "daemonsets"},
	{"batch", "v1", "cronjobs"}, {"batch", "v1", "jobs"},
	{"", "v1", "services"}, {"", "v1", "configmaps"}, {"", "v1", "serviceaccounts"},
	{"networking.k8s.io", "v1", "networkpolicies"}, {"networking.k8s.io", "v1", "ingresses"},
	{"argoproj.io", "v1alpha1", "rollouts"},
}

// Check refuses a configuration that cannot work.
func (c *Config) Check() error {
	switch {
	case c.Cluster == "":
		return errors.New("agent: the cluster is required")
	case c.ArgoNamespace == "":
		return errors.New("agent: the Argo CD namespace is required")
	case c.StateNS == "":
		return errors.New("agent: the state namespace is required")
	case c.Version == "":
		return errors.New("agent: the version is required")
	case !argosrc.ValidKey(c.AppLabel) || !argosrc.ValidKey(c.EnvLabel) || !argosrc.ValidKey(c.ReleaseAnnotation):
		return fmt.Errorf("agent: the app label %q, environment label %q and release annotation %q must each be empty or a Kubernetes qualified name (optional DNS-subdomain prefix, a slash, then a name)",
			c.AppLabel, c.EnvLabel, c.ReleaseAnnotation)
	case c.Product.Reserved(c.ReleaseAnnotation):
		return fmt.Errorf("agent: the release annotation %q is in the gate's own key space (the stamp keys are the plugin's and are stripped before a chart's annotation is read): name the chart's own annotation", c.ReleaseAnnotation)
	case c.OptIn.Rule.File != "" && !c.OptIn.Enabled:
		return errors.New("agent: a gate rule (--gate-rule-file) needs the opt-in (--optin): the rule switches Applications as the opt-in does")
	}
	return c.OptIn.Rule.check()
}

// Agent is the controller. Create it with New, run it with Run (the three loops), or call the loops' steps.
type Agent struct {
	cfg   Config
	kube  Kube
	feeds Feeds
	core  Core
	now   func() time.Time
	log   *slog.Logger

	mu   sync.Mutex // the state, the keys, seen and waiting
	st   State
	keys keyCache
	seen map[string]seenClaim // the clearances of the feeds verified in the last day, by change id (approved.go)

	waiting map[string]waitingOutcome // the outcomes that wait for the feed, by application (approved.go)

	unlabelled map[string]bool // the protected namespaces without an environment label that were warned about (grantenv.go)
	unlisted   bool            // the last grant pass could not list the protected namespaces (withdraw.go)

	protects   map[protectsKey]bool // what clearance-api said about the clearances of the feed (coreprotects.go)
	unanswered map[string]int       // the changes that it has not answered for: the asking at which a read last failed, 0 when none has
	askings    int                  // how many grant passes have asked it
	reads      protectsReads

	feedStats feedStats      // metrics.go
	unadopted unadoptedStats // adopt.go

	schemaMu sync.Mutex
	schema   schemaState
	optMu    sync.Mutex // optS's creation
	warnMu   sync.Mutex // optS.warned (both loops warn)
	optS     *optState  // the opt-in's memory (the opt-in loop's own)
	// hurry: the core's last answer to the granted report said a change is held or cleared and not yet granted (CF-38), so
	// the next grant pass comes after GrantFastInterval. grantWarn: the last refusal of a granted report was logged.
	hurry     atomic.Bool
	grantWarn atomic.Bool
	repMu     sync.Mutex // rep
	rep       report     // the last set of protected pairs the core took
	// reportUnknown: the last report got no answer (or a server error), so the core may hold a set other than the one last
	// acknowledged; until a report is acknowledged no pair counts as held (pairAccepted) and rep is not reused.
	reportUnknown bool
	// coreAnswered: the agent's last call to the core got a 2xx or 4xx answer; false for a 5xx or no answer, and
	// got none (and before any call). The re-gate of an exemption-released Application switches at once only when it is false.
	coreAnswered bool
	// explained: the opt-outs the core has been told about (memory; a restart tells it once more, inside its hourly bound)
	explained    map[string]bool
	lastSend     time.Time // when the core last took a report
	refusedSince time.Time // since when the core has been refusing the agent's reports

	ruleMu sync.Mutex // rs
	rs     ruleState  // the gate rule in force and the core's answers about its exemptions

	protMu   sync.Mutex // the protected-namespace cache of handleApp
	prot     map[string]map[string]string
	protUpTo time.Time

	// The product-domain migration's other groups (domain.go): mirror is written with the same grants, retiring is
	// removed under the guard at step 3. nil: none.
	mirror   GrantStore
	retiring RetiringGroup
}

// New builds an agent. now and log may be nil.
func New(cfg Config, kube Kube, feeds Feeds, core Core, now func() time.Time, log *slog.Logger) (*Agent, error) {
	cfg.Defaults()
	if err := cfg.Check(); err != nil {
		return nil, err
	}
	if now == nil {
		now = time.Now
	}
	if log == nil {
		log = slog.Default()
	}
	if !cfg.Wait.Product.Active() {
		cfg.Wait.Product = cfg.Product // SEP-18: the wait Job's label follows the agent's step
	}
	a := &Agent{cfg: cfg, kube: kube, feeds: feeds, now: now, log: log, reads: defaultProtectsReads}
	a.core = &answerTracker{Core: core, a: a}
	return a, nil
}

// Provider is argocd-agent/<version>, which every record carries in source.provider.
func (a *Agent) Provider() string { return ProviderName + "/" + a.cfg.Version }

// State is what survives a restart: the feed epoch beside the last seq applied, the last outcome posted per
// Application and the exceptions already reported.
type State struct {
	Epoch      string            `json:"epoch"`
	Seq        int64             `json:"seq"`
	Outcomes   map[string]string `json:"outcomes"` // Application -> OperationKey of the last operation posted
	Exceptions map[string]string `json:"exceptions"`
	// OutcomeEnds is operationEnd of the operation in Outcomes. An agent before 0.82.0 does not write it, and drops it when it saves.
	OutcomeEnds map[string]string `json:"outcomeEnds,omitempty"`
	// The opt-in's (G-ARGO-10c) memory that must survive a restart: when each Application was last written (the
	// three-writes-in-ten-minutes bound), the merged-grant problems being reported and since when, the pairs the core
	// last took and the sequence number of the last report.
	Writes    map[string][]string     `json:"writes,omitempty"`
	Problems  map[string]ProblemState `json:"problems,omitempty"`
	Reported  []Pair                  `json:"reported,omitempty"`
	ReportSeq int64                   `json:"reportSeq,omitempty"`
	// Once: exceptions the opt-in reported once and will not report again until the condition has gone (fingerprint -> time).
	Once map[string]string `json:"once,omitempty"`
	// The gate rule's (W-42) memory: the last good rule file and its digest (used when the file cannot be read at a
	// restart), the Applications the rule gates (Application key -> rule entry), the rule-caused releases in the window,
	// and the Applications an exemption released (Application key -> when), which are gated again without waiting for the core only while it is unreachable (CF-4).
	RuleRaw        string            `json:"ruleRaw,omitempty"`
	RuleDigest     string            `json:"ruleDigest,omitempty"`
	RuleGated      map[string]string `json:"ruleGated,omitempty"`
	Releases       []RuleSlot        `json:"ruleReleases,omitempty"`
	ExemptReleased map[string]string `json:"exemptReleased,omitempty"`
	// Pending are gate exemption records the core could not be reached for (event id -> the request), retried every pass.
	Pending map[string]string `json:"pendingRecords,omitempty"`
	// PendingLost counts the exemption ends the queue had no room for (since PendingLostSince, the first 50 Applications),
	// posted as one exception once the queue drains.
	PendingLost      int      `json:"pendingLost,omitempty"`
	PendingLostSince string   `json:"pendingLostSince,omitempty"`
	PendingLostApps  []string `json:"pendingLostApps,omitempty"`
}

// Pair is an app and environment.
type Pair struct {
	App string `json:"app"`
	Env string `json:"env"`
}

// ProblemState is one merged-grant problem (a conflict, an overflow) that is being reported: since when, and when it
// was last reported.
type ProblemState struct {
	Namespace string `json:"namespace"`
	Kind      string `json:"kind"`
	Since     string `json:"since"`
	Last      string `json:"last"`
	Detail    string `json:"detail"`
}

const stateKey = "state.json"

// Load reads the state ConfigMap (none yet: empty state).
func (a *Agent) Load(ctx context.Context) error {
	data, err := a.kube.GetData(ctx, a.cfg.StateNS, a.cfg.StateName)
	if err != nil {
		return fmt.Errorf("agent: reading the state: %w", err)
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.st = State{}
	if raw, ok := data[stateKey]; ok {
		if err := json.Unmarshal([]byte(raw), &a.st); err != nil {
			return fmt.Errorf("agent: the state is not JSON: %w", err)
		}
	}
	if a.st.Outcomes == nil {
		a.st.Outcomes = map[string]string{}
	}
	if a.st.OutcomeEnds == nil {
		a.st.OutcomeEnds = map[string]string{}
	}
	if a.st.Exceptions == nil {
		a.st.Exceptions = map[string]string{}
	}
	if a.st.Writes == nil {
		a.st.Writes = map[string][]string{}
	}
	if a.st.Once == nil {
		a.st.Once = map[string]string{}
	}
	if a.st.Problems == nil {
		a.st.Problems = map[string]ProblemState{}
	}
	return nil
}

// saveLocked writes the state; the caller holds a.mu.
func (a *Agent) saveLocked(ctx context.Context) error {
	raw, err := json.Marshal(a.st)
	if err != nil {
		return err
	}
	return a.kube.PutData(ctx, a.cfg.StateNS, a.cfg.StateName, map[string]string{stateKey: string(raw)})
}

// Run starts the three loops and returns when ctx ends. A loop's failure is logged and retried on its interval:
// nothing here deletes or restarts a workload, so a failing loop leaves what runs as it is.
func (a *Agent) Run(ctx context.Context) error {
	if err := a.Load(ctx); err != nil {
		return err
	}
	var wg sync.WaitGroup
	tick := func(every time.Duration, name string, fn func(context.Context) error) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				if err := fn(ctx); err != nil && ctx.Err() == nil {
					a.log.Warn("loop failed", "loop", name, "err", err)
				}
				select {
				case <-ctx.Done():
					return
				case <-time.After(every):
				}
			}
		}()
	}
	wg.Add(1)
	go func() { defer wg.Done(); a.runGrants(ctx) }()
	tick(a.cfg.ScanInterval, "exceptions", a.ScanExceptions)
	if a.cfg.Product.Active() {
		tick(a.cfg.ScanInterval, "product-domain", func(ctx context.Context) error { _, err := a.DomainPass(ctx); return err })
	}
	wg.Add(1)
	go func() { defer wg.Done(); a.RunOutcomes(ctx) }()
	if a.cfg.OptIn.Enabled {
		wg.Add(1)
		go func() { defer wg.Done(); a.RunOptIn(ctx) }()
	}
	wg.Wait()
	return ctx.Err()
}

// answerTracker wraps the core and notes, after every call, whether it got an answer it can act on. A 2xx or 4xx counts (the
// core is up, a 408 or 429 included); a 5xx or a transport error does not (an unhealthy core cannot take a registration either). Cancellation of the agent's own context is not
// the core's silence, so it leaves the note as it was; a deadline (the exemption recheck's) is, so it clears it.
type answerTracker struct {
	Core
	a *Agent
}

func (t *answerTracker) note(ctx context.Context, err error) {
	var ae *client.APIError
	answered := err == nil || (errors.As(err, &ae) && (ae.Status >= 200 && ae.Status < 300 || ae.Status >= 400 && ae.Status < 500))
	if !answered && errors.Is(ctx.Err(), context.Canceled) {
		return
	}
	t.a.repMu.Lock()
	t.a.coreAnswered = answered
	t.a.repMu.Unlock()
}

func (t *answerTracker) Record(ctx context.Context, req *client.RecordRequest) (*client.RecordRef, error) {
	r, err := t.Core.Record(ctx, req)
	t.note(ctx, err)
	return r, err
}

func (t *answerTracker) Breakglass(ctx context.Context, cluster string) ([]Window, error) {
	w, err := t.Core.Breakglass(ctx, cluster)
	t.note(ctx, err)
	return w, err
}

func (t *answerTracker) ReportProtection(ctx context.Context, cluster string, req *client.ProtectionRequest) (*client.ProtectionResult, error) {
	r, err := t.Core.ReportProtection(ctx, cluster, req)
	t.note(ctx, err)
	return r, err
}

func (t *answerTracker) ReportGranted(ctx context.Context, cluster string, req *client.GrantReportRequest) (*client.GrantReportResult, error) {
	r, err := t.Core.ReportGranted(ctx, cluster, req)
	t.note(ctx, err)
	return r, err
}

func (t *answerTracker) ProtectionSeq(ctx context.Context, cluster string) (int64, []client.ProtectedPair, error) {
	s, p, err := t.Core.ProtectionSeq(ctx, cluster)
	t.note(ctx, err)
	return s, p, err
}

// coreReachable is whether the agent's last call to the core got a 2xx or 4xx answer.
func (a *Agent) coreReachable() bool {
	a.repMu.Lock()
	defer a.repMu.Unlock()
	return a.coreAnswered
}
