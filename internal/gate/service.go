package gate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/jfillman/clearance/internal/vocab"
	"log/slog"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/jfillman/clearance/internal/applypath"
	"github.com/jfillman/clearance/internal/authn"
	"github.com/jfillman/clearance/internal/definitions"
	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/pycompat"
	"github.com/jfillman/clearance/internal/review"
	"github.com/jfillman/clearance/internal/store"
)

// Config is the gate's part of the deployment (Gateway's constructor arguments; R-1d/R-2 map the environment).
type Config struct {
	// Off is a Clearance that keeps no changes: every gate route answers DG-OFF (Gateway(changes=None)).
	Off bool `json:"off"`
	// Verifiers are principal globs that may register changes (CLEARANCE_VERIFIERS).
	Verifiers []string `json:"verifiers"`
	// VerifierAppBindingOff turns off the binding of a verifier named app-<app>-cicd/<sa> to <app> (CLEARANCE_VERIFIER_APP_BINDING=off).
	VerifierAppBindingOff bool `json:"verifierAppBindingOff"`
	// Delegates are principal globs that may act for a person they name (CLEARANCE_DELEGATES).
	Delegates []string `json:"delegates"`
	// Admins are principal globs (user:<login>) that may deny any held change (CLEARANCE_ADMINS).
	Admins []string `json:"admins"`
	// TrustedRegistries narrow tier 1 to images from these prefixes (GatePolicy.trusted_registries; empty = any).
	TrustedRegistries []string `json:"trustedRegistries"`
	// UnknownClusterTier is the tier of a changed cluster-scoped object of a kind no table names: 0 or 2 is tier 2 (the
	// default), 3 is tier 3 (CLEARANCE_UNKNOWN_CLUSTER_TIER).
	UnknownClusterTier int `json:"unknownClusterTier,omitempty"`
	// Models are the deployment's model routes, for a definition release's review (nil = not checked).
	Models []string `json:"models"`
	// ImageAllow are the runtime-image globs a definition release's runtime.image must match.
	ImageAllow []string `json:"imageAllow"`
	// Protected are the environments the gate protects, "<cluster glob>/<env glob>" (CLEARANCE_PROTECTED_ENVIRONMENTS,
	// ParseProtected). Empty: every environment is protected (fail closed). A change elsewhere is cleared at tier 0,
	// reason unprotected.
	Protected []string `json:"protected"`
	// BreakglassMaxTTL caps a break-glass window (CLEARANCE_BREAKGLASS_MAX_TTL; 0 is MaxBreakglassTTL, never more).
	BreakglassMaxTTL time.Duration `json:"breakglassMaxTTL"`
	// UnboundTree is what a manifest-tree registration with a placeholder treeDigest gets (CLEARANCE_GATE_UNBOUND_TREE):
	// "flag" (the default for one release, then planned to be refuse: registered, flagged tree:unbound, bound to its commit only) or "refuse"
	// (DG-UNBOUND, 400).
	UnboundTree string `json:"unboundTree"`
	// DelegatePersons are principal globs ("user:<login>") a person named by a delegate must match
	// (CLEARANCE_DELEGATE_PERSON_ALLOWED). A person who signs in themselves passes the OIDC allowlist
	// (CLEARANCE_OIDC_ALLOWED_USERS) in the authenticator; a delegate's named person never meets it, so this is the same
	// door for them. Empty: any user:<name> the delegate says (the behaviour before this existed).
	DelegatePersons []string `json:"delegatePersons"`
	// ExtraVias are surface names a write may claim beside gate.Vias (CLEARANCE_VIAS_EXTRA): the deployment's portal.
	ExtraVias []string `json:"extraVias"`
	// Fresh is how recent a person's sign-in must be per action (CLEARANCE_FRESH_AUTH_*; zero values: no requirement).
	Fresh Freshness `json:"fresh"`
	// RequireVerifiedApplyPath are the targets that require a verified apply path at tier 2 and above
	// (CLEARANCE_REQUIRE_VERIFIED_APPLY_PATH, SDK-10), "[<kind glob>:]<cluster glob>/<env glob>" as ParseProtected
	// reads them. Empty (the default): none does. FromEnv refuses any other value until the core records verified.
	RequireVerifiedApplyPath []string `json:"requireVerifiedApplyPath,omitempty"`
}

// verifierApp matches the principals of a pipeline in an app's cicd namespace: <ns>/<sa> (in-cluster) and
// <cluster>/<ns>/<sa> (a foreign cluster's workload, authn.KindForeignWorkload). Persons (user:), GitHub Actions
// (github:) and any other name are not matched.
var verifierApp = regexp.MustCompile(`^(?:[^/]+/)?app-([^/]+)-cicd/[^/]+$`)

// Unbound-tree modes (Config.UnboundTree).
const (
	UnboundFlag   = "flag"
	UnboundRefuse = "refuse"
)

// Owners says who owns an app (a group ref) when the check does not: for example, the Backstage Component's
// spec.owner. "" when unknown.
type Owners interface {
	OwnerOf(ctx context.Context, app string) string
}

// Directory is a person's groups (inbox.Directory).
type Directory interface {
	Groups(ctx context.Context, person string) []string
}

// MemberCounter is an optional part of a Directory: whether a group has any member. The gate asks it when a change is
// held for an owner seat, to warn that the seat cannot be filled. An error is "unknown" (no warning); a Directory
// without it is never asked.
type MemberCounter interface {
	GroupHasMembers(ctx context.Context, group string) (bool, error)
}

// NotVerifier is provenance.NotVerifier raised by the gate (403, {"error": ...}).
type NotVerifier struct{ Message string }

func (e *NotVerifier) Error() string { return e.Message }

// Service is the deployment gate on a store: one store.Atomic per operation (the change row and its deploy.*
// records commit together) and one operation at a time (Gateway.lock).
type Service struct {
	Config    Config
	Policy    Policy // the baseline; DefaultPolicy() unless the deployment says otherwise
	Store     store.Store
	Clock     func() time.Time
	Writer    evidence.Writer // who the deploy.* records name as provider; zero: evidence.Core("")
	Owners    Owners          // nil: the owner fallback stands in, or the first outside group
	Directory Directory       // nil: nobody is in any group
	Tools     review.Registry
	Parse     definitions.Parser
	// ApplyPathRules reads a GitHub environment's deployment protection rules for the github-environment apply path
	// (the GitHub App), and ApplyPathAppID is the App's id a rule must name. nil: the path is recorded as claimed.
	ApplyPathRules applypath.RuleLister
	ApplyPathAppID string
	// ApplyPathTimeout bounds those reads together, per registration; 0 is DefaultApplyPathTimeout.
	ApplyPathTimeout time.Duration
	// OnAnswered is called (non-blocking, after the commit) when a waiting GitHub deployment got its answer: the
	// GitHub App's delivery poke.
	OnAnswered []func()
	// OnOutcome is called (after the commit, never inside the transaction) with a change's id and the seq of the
	// deploy.outcome record just written for it: the attestation signer's trigger (C-2). nil: none.
	OnOutcome func(changeID string, seq int64)
	// Tokens issues the clearance token on deploy.clear (C-1); nil: no tokens (a deployment without a signing key).
	Tokens *Tokens
	// TokenIssuer is the issuer the core's tokens and statements carry when Tokens is nil (a suspect restart whose signing key is
	// not published signs nothing but still verifies what it signed); empty: DefaultTokenIssuer.
	TokenIssuer string
	// ProviderOf is the registered provider (CLEARANCE_PROVIDERS) that a principal is, if it is one. The outcome of a
	// terraform-plan change is written by the core on the caller's behalf (POST /v1/clearances/{id}/outcome), and
	// names that provider, so a Terraform CI's records say terraform-ci and not clearance. nil, or a principal that is
	// no provider: the core's own name.
	ProviderOf func(principal string) (evidence.Provider, bool)
	// Evidence is the evidence ledger's outage knob (C-3): while it says to hold, a tier 3 change whose
	// approvals are all in waits instead of clearing (SettleEvidence clears it when the ledger recovers).
	// nil: no ledger, nothing waits.
	Evidence EvidenceGate
	// Kinds are the kinds loaded from packs (SDK-2); nil: none, so a described change is refused DG-UNBOUND.
	Kinds KindSource

	mu      sync.Mutex
	notify  Notifier
	holding holdingCounts // clearance_gate_holding (RefreshHolding)
	clears  clearCounts   // clearance_gate_clears_total (cleared)
	entries feedEntries   // clearance_grant_feed_entries (signFeed)
}

// Watch is the gate's Notifier.Watch: a channel closed when change id is next written.
func (s *Service) Watch(id string) (<-chan struct{}, func(), error) { return s.notify.Watch(id) }

// NewService is a Service with the baseline policy (and the configured trusted registries).
func NewService(cfg Config, st store.Store, clock func() time.Time) *Service {
	p := DefaultPolicy()
	p.TrustedRegistries = append([]string(nil), cfg.TrustedRegistries...)
	if cfg.UnknownClusterTier == 3 {
		p.UnknownClusterTier = 3
	}
	return &Service{Config: cfg, Policy: p, Store: st, Clock: clock}
}

func (s *Service) now() time.Time { return s.Clock().UTC().Truncate(time.Microsecond) }

// op runs fn under the gate's lock in one transaction; fn's result error is returned after the commit (a refusal
// that follows a write, such as an expiry found while clearing, still commits the write).
func (s *Service) op(ctx context.Context, fn func(tx store.Tx, w *writer) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var result, failed error
	var answered int
	var touched map[string]string
	err := s.Store.Atomic(ctx, func(tx store.Tx) error {
		w := &writer{ctx: ctx, tx: tx, now: s.now(), wr: s.Writer.OrCore(), svc: s}
		result = fn(tx, w)
		if w.fail != nil {
			// The operation says its refusal leaves nothing behind (Register): roll the whole transaction back.
			failed = w.fail
			return w.fail
		}
		var long *store.IDTooLongError
		if errors.As(result, &long) {
			// The database refused the insert, so the transaction cannot commit: roll it back and answer with why.
			failed = result
			return result
		}
		w.answerDeployments()
		w.signFeeds() // the touched clusters' grant feeds, in this transaction
		if w.err != nil {
			return w.err
		}
		answered, touched = w.answered, w.touched
		return nil
	})
	if failed != nil && errors.Is(err, failed) {
		return failed
	}
	if err != nil {
		return fmt.Errorf("gate: %w", err)
	}
	s.notify.notify(touched)
	if answered > 0 {
		for _, poke := range s.OnAnswered {
			poke()
		}
	}
	return result
}

// writer collects a gate operation's writes inside its transaction; the first store error aborts it.
type writer struct {
	ctx      context.Context
	tx       store.Tx
	now      time.Time
	err      error
	answered int
	wr       evidence.Writer
	svc      *Service
	touched  map[string]string // change id -> cluster, of every change or token written
	written  map[string]*Change
	settled  []deployKey // the commits whose changes or links moved (settle, linkCommit)
	ended    []string    // the changes that ended: the commits linked to them are judged too
	// fail, when set by the operation, rolls the whole transaction back and is returned as it is (op otherwise commits what
	// fn wrote when fn returns an error: an expiry found while clearing, a refused clear's record).
	fail error
}

func (w *writer) put(c *Change) {
	if w.err != nil {
		return
	}
	c.View()
	raw, err := json.Marshal(c)
	if err != nil {
		w.err = err
		return
	}
	w.touch(c.ID, c.Cluster)
	if w.written == nil {
		w.written = map[string]*Change{}
	}
	w.written[c.ID] = c
	w.err = w.tx.PutChange(w.ctx, store.Change{ID: c.ID, App: c.App, Env: c.Env, State: c.State, Repo: c.Repo,
		Head: c.Head, PR: int(c.PR), ExpiresAt: c.ExpiresAt.Time, Record: raw})
}

func (w *writer) append(ev store.Event) store.Record {
	if w.err != nil {
		return nil
	}
	rec, err := w.tx.Append(w.ctx, ev, w.wr)
	if err != nil {
		w.err = err
	}
	return rec
}

// record is Gateway._gate_record. extra are fields beside the record's own (approvals, cleared_by, token).
func (w *writer) record(principal string, via *string, tool string, c *Change, decision string, rule *string, result string, args any, extra ...map[string]any) store.Record {
	if via != nil {
		result += " via " + *via
	}
	ev := store.Event{
		"ts": pycompat.ISO(w.now), "task_id": strOrNil(c.TaskID), "session": nil, "parent": nil, "principal": principal,
		"agent": strOrNil(c.Agent), "tool": tool, "tier": nil, "decision": decision, "rule": strOrNil(rule),
		"target": c.TargetOf(), "args_sha256": pycompat.ArgsDigest(args), "result": evidence.CutResult(result), "app": c.App,
		"boundary": "deployment", "change": c.Summary(), "subject": c.recordSubject(), "policy": c.PolicyGroup(),
	}
	for _, x := range extra {
		for k, v := range x {
			ev[k] = v
		}
	}
	// The classes are the core's own computation from the diff it holds, so they are verified; a change registered
	// before I-1 has none stored and gets them computed from what it stores, under the baseline.
	stampClass(ev, c, w.svc.Policy)
	return w.recordVerified([]string{"operational_class", "class_mapping", "kind"}, func() store.Record { return w.append(ev) })
}

func strOrNil(p *string) any {
	if p == nil {
		return nil
	}
	return *p
}

func load(ctx context.Context, r store.Reader, id string) (*Change, error) {
	row, err := r.Change(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return FromRecord(row.Record)
}

func loadAll(rows []store.Change, err error) ([]*Change, error) {
	if err != nil {
		return nil, err
	}
	out := make([]*Change, 0, len(rows))
	for _, row := range rows {
		c, err := FromRecord(row.Record)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	// ORDER BY record->>'created_at' (pg.py): isoformat strings, compared as text.
	sort.SliceStable(out, func(i, j int) bool {
		return pycompat.Isoformat(out[i].CreatedAt.Time) < pycompat.Isoformat(out[j].CreatedAt.Time)
	})
	return out, nil
}

func (s *Service) gateOn() error {
	if s.Config.Off {
		return gerr("DG-OFF", "this Clearance keeps no changes (the deployment gate is off)", "", 404)
	}
	return nil
}

// verifier is *NotVerifier for a principal that may not register changes. The route asks it before it reads the body.
func (s *Service) verifier(p authn.Principal) error {
	if !pycompat.MatchAny(p.ID, s.Config.Verifiers) {
		return &NotVerifier{p.ID + " is not a verifier"}
	}
	return nil
}

// Registered is register_change's answer: the change's view.
type Registered = Change

// Register is Gateway.register_change: the clearance-gate check registers (or re-evaluates) a change. The caller
// must be a verifier. Idempotent by (repo, pr, head, app, env, cluster), the change's id (ChangeRequest.ID): a holding change is
// re-evaluated with the new checks, a decided one returned as it stands (a stored change of another kind or target, or a
// decided one of another bound tree, is refused DG-CHANGE-MISMATCH); a new head on the same PR supersedes the heads still holding (only
// those of its own app and those its app's verifiers registered, when the verifier is bound to an app). body is the decoded JSON (numbers as json.Number). Errors: *NotVerifier, *BadChange, *Error.
func (s *Service) Register(ctx context.Context, p authn.Principal, body any) (*Change, error) {
	if err := s.verifier(p); err != nil {
		return nil, err
	}
	if err := s.gateOn(); err != nil {
		return nil, err
	}
	req, err := ParseRequest(body)
	if err != nil {
		return nil, err
	}
	if !req.Protected {
		// Clearance decides protection from its own list (Config.Protected); a caller cannot opt a change out.
		return nil, gerr("DG-PROTECTED", "protected: false is refused: Clearance decides which environments it protects",
			"Drop the field; a change to an environment the deployment does not protect is cleared at tier 0 (unprotected).", 400)
	}
	if req.Description != nil {
		// A described change (SDK-2): its kind must be loaded from a pack in force, and its root must be what its
		// root function gives over its items and facts.
		if req.loaded, err = s.loadedKind(req.Kind()); err != nil {
			return nil, err
		}
		if _, rerr := req.Description.VerifyRoot(); rerr != nil {
			return nil, gerr("DG-DESCRIPTION", "description: "+rerr.Error(), "compute subject.root with the kind's root function (docs/change-description.md)", 400)
		}
		// Bind and the consistency checks refuse here, before anything is written: a description the kind cannot
		// bind is never a change, held, denied or cleared.
		if _, berr := req.loaded.Evaluate(req.Description); berr != nil {
			return nil, kindRefusal(berr)
		}
	}
	req.Protected = s.ProtectsTarget(ctx, req.Kind(), req.Cluster, req.App, req.Env)
	if s.Config.UnboundTree == UnboundRefuse && req.treeKind() && Unbound(req.TreeDigest) {
		return nil, gerr("DG-UNBOUND", "treeDigest is a placeholder, not the digest of the rendered tree",
			"Send the manifest-tree digest of what will be applied (`clearance register` computes it; docs/gate.md, The manifest-tree digest).", 400)
	}
	boundApp := s.boundApp(p.ID)
	if boundApp != "" && boundApp != req.App && req.Kind() != KindTerraformPlan {
		// A verifier running in app-<app>-cicd registers manifest-tree changes, definition releases and changes of a kind
		// loaded from a pack for <app> only (a terraform plan is its workspace's, whoever registers it), so a verifier cannot
		// add names to another app's trees or take a token for another app's change.
		return nil, gerr("DG-VERIFIER-APP", fmt.Sprintf("%s may register changes for %s only, not %s", p.ID, boundApp, req.App),
			"Register from the app's own pipeline (CLEARANCE_VERIFIER_APP_BINDING=off turns this check off).", 403)
	}
	if bound, ok := p.Claims["repository"].(string); ok {
		// A workflow's OIDC token registers changes for its own repository only (`clearance register`).
		if req.Repo != lower(bound) {
			return nil, gerr("DG-REPO", fmt.Sprintf("%s may register changes for %s only, not %s", p.ID, bound, req.Repo),
				"Register from a workflow in the repository the change deploys.", 403)
		}
	}
	if req.Owner == "" && s.Owners != nil {
		req.Owner = s.Owners.OwnerOf(ctx, req.App)
	}
	if req.Owner == "" {
		// The fallback an operator sets wins; the first outside group stands in only when there is none.
		req.Owner = vocab.Get().OwnerFallback
		if req.Owner == "" && len(s.Policy.OutsideGroups) > 0 {
			req.Owner = s.Policy.OutsideGroups[0]
		}
	}
	if req.Owner == "" {
		// Registered all the same: a tier 0 change needs no owner. One that needs an owner clear is refused DG-NO-OWNER
		// until the app's owner is set and the change registered again (docs/directory.md, An app with no owner).
		slog.WarnContext(ctx, "gate: the app has no owner group; no one can give its owner clear", "app", req.App, "change", req.ID())
	}
	// The apply path is read before the write, like the owner group: GitHub must not hold the lock or the transaction.
	req.applyPath = s.assessApplyPath(ctx, p, req)
	if req.Enforcement == EnforcementRecordOnly {
		return s.registerRecordOnly(ctx, p, req, body)
	}
	emptyOwner := s.emptyOwnerGroup(ctx, req) // before the write: a slow directory must not hold the lock or the transaction
	var out *Change
	err = s.op(ctx, func(tx store.Tx, w *writer) (rerr error) {
		if err := w.recordModeChange(tx, p.ID, EnforcementEnforce); err != nil {
			return err
		}
		// A registration is all or nothing: any error it returns rolls everything back (nothing superseded, no record).
		defer func() {
			if rerr != nil {
				w.fail = rerr
			}
		}()
		if c, err := s.clearedByTree(ctx, tx, req); err != nil {
			return err
		} else if c != nil {
			out = c
			return w.linkCommit(req, c)
		}
		// The people behind the change, before any state moves: the tree's record (grow-only, outlives every change on
		// the tree) takes this registration's proposer and set, or the registration is refused whole (DG-SOURCE-LIMIT).
		tree, err := s.unionTree(ctx, tx, req)
		if err != nil {
			return err
		}
		existing, err := load(ctx, tx, req.ID())
		if err != nil {
			return err
		}
		if existing != nil && req.Kind() == KindTerraformPlan && !s.ownChange(p, existing) {
			// A verifier bound to an app may register a plan for any app, but not register again the one that another
			// registrar holds for another app: what the plan is judged by (its owner group, paths, checks and policy) and the
			// people behind it come from its own registrar. That holds for a decided plan too, whose answer can carry a token.
			return gerr("DG-VERIFIER-APP", fmt.Sprintf("%s may not register change %s again: it is a plan for %s, and another app's verifier or an unbound one registered it", p.ID,
				existing.ID, existing.App), fmt.Sprintf("Nothing was registered. Register the plan again from the pipeline of the app that registered it first, or from %s's own "+
				"(CLEARANCE_VERIFIER_APP_BINDING=off turns this check off).", existing.App), 403)
		}
		if err := mismatch(existing, req); err != nil {
			return err
		}
		if existing != nil && req.Kind() == KindTerraformPlan && !sameTarget(existing, req) {
			// The plan is the change's, and the change keeps its target: it is judged for that one, so a registration for
			// another neither takes the protection of its environment away nor names another owner group.
			req.Protected, req.Owner = req.Protected || existing.Protected, existing.Owner
		}
		stands := existing != nil && (existing.State != StateHolding || existing.keepsItsTree(req))
		if existing != nil {
			// A re-registration adds its proposer and set to the change's, never removes (the change's snapshot of the tree's).
			changed, err := s.applyPeople(w, existing, req, tree, p.ID, false)
			if err != nil {
				return err
			}
			if changed && stands {
				w.put(existing)
			}
		}
		if err := tree.save(ctx, tx, w.now); err != nil {
			return err
		}
		if stands {
			out = existing
			return w.linkCommit(req, existing)
		}
		// A plugin's added InferenceService names the model it replaces: From from the target's last registration (CF-43).
		if err := fillLastModel(ctx, tx, &req); err != nil {
			return err
		}
		var c Classification
		var cerr error
		if !req.Protected {
			c = unprotected(req, s.Policy)
		} else {
			var problems []review.Problem
			if req.Definition != nil {
				problems = s.definitionProblems(req)
			}
			c, cerr = Classify(req, s.Policy, s.Tools, problems)
		}
		var ge *Error
		if errors.As(cerr, &ge) {
			// A clearance.yaml that loosens the baseline: the change is denied, not the file ignored.
			ch := existing
			if ch == nil {
				ch = Open(req, Classification{3, []Reason{{"clearance.yaml", "policy:loosens", 3}}, "deny", &ge.Rule, ge.Message, nil, s.Policy}, w.now, p.ID)
				ch.State = ""
				w.opened(ch, StateDenied)
			} else {
				// The denial is of this request's tree: a holding change of another tree takes it first, so the
				// stored change describes what was denied and the same request again is answered with the denial.
				w.takeTree(ch, req, s.Policy)
				w.move(ch, StateDenied, "", nil)
			}
			now := PyTime{w.now}
			ch.DenyReason, ch.DeniedBy, ch.DecidedAt, ch.UpdatedAt = strp(ge.Message), strp("policy"), &now, now
			w.settle(ch)
			w.put(ch)
			if existing == nil {
				w.record(p.ID, nil, "deploy.request", ch, "allow", nil, fmt.Sprintf("tier %d: denied (%s)", ch.Tier, ge.Rule), body, modelExtra(ch.Objects))
			}
			if existing != nil {
				w.reRegistered(p.ID, ch, fmt.Sprintf("tier %d: denied (%s)", ch.Tier, ge.Rule), body)
			}
			w.record("policy", nil, "deploy.deny", ch, "deny", &ge.Rule, ge.Message, map[string]any{"rule": ge.Rule})
			out = ch
			return w.linkCommit(req, ch)
		} else if cerr != nil {
			return cerr
		}
		if err := s.applyPathRefusal(req, c.Tier); err != nil {
			return err // refused whole: nothing superseded, opened or recorded
		}
		warnEmptyOwnerGroup(ctx, req, &c, emptyOwner)
		now := PyTime{w.now}
		to := map[string]string{"deny": StateDenied, "clear": StateCleared, "hold": StateHolding}[c.Decision]
		var ch *Change
		if existing == nil {
			olds, err := loadAll(tx.ChangesForPR(ctx, req.Repo, int(req.PR)))
			if err != nil {
				return err
			}
			for _, old := range olds {
				// A new head supersedes the heads still holding, and takes the clearance (and the token) of a
				// cleared older head: on the same pull request, or, for a pushed commit (pr 0), for the same app,
				// environment and cluster. A verifier bound to an app replaces that app's changes and those its verifiers registered
				// (ownChange): one pull request can hold the changes of several apps, each with a pipeline of its own.
				if !s.ownChange(p, old) {
					continue
				}
				if old.Head == req.Head || !(req.PR != 0 || (old.App == req.App && old.Env == req.Env && old.Cluster == req.Cluster)) {
					continue
				}
				if old.State != StateHolding && old.State != StateCleared {
					continue
				}
				w.move(old, StateSuperseded, "superseded by "+pycompat.Truncate(req.Head, 7), map[string]any{"by": req.Head})
				old.SupersededBy, old.DecidedAt, old.UpdatedAt = strp(req.Head), &now, now
				w.settle(old)
				w.put(old)
				w.record("policy", nil, "deploy.expire", old, "allow", nil, "superseded by "+pycompat.Truncate(req.Head, 7), map[string]any{"by": req.Head})
			}
			ch = Open(req, c, w.now, p.ID)
			if _, err := s.applyPeople(w, ch, req, tree, p.ID, true); err != nil {
				return err
			}
			ch.State = ""
			w.opened(ch, to)
			w.record(p.ID, nil, "deploy.request", ch, "allow", nil, c.Why, body, map[string]any{"change": ch.recordChange()}, modelExtra(ch.Objects))
		} else {
			ch = existing
			was, wasTier := requirementWords(ch.Requirement), ch.Tier
			ch.Checks, ch.Tier, ch.Reasons, ch.UpdatedAt = copyChecks(req.Checks), c.Tier, append([]Reason(nil), c.Reasons...), now
			ch.Requirement, ch.Owner, ch.Protected, ch.Outage = c.Requirement, req.Owner, req.Protected, c.Policy.OutageFor(c.Tier)
			ch.Admission = copyAdmission(req.Admission)
			ch.ApplyPath = req.applyPath // what this registration declared and the core found now
			// The kind in force now decided this evaluation: its pack (a reload may have replaced it), the rules that
			// fired and the description as sent this time, never the first registration's.
			ch.Kind, ch.Description, ch.Firing = kindRef(req), req.Description, kindFiring(req, c.Policy)
			if req.Description != nil {
				ch.OperationalClasses, ch.ClassMapping = OperationalClasses(ch, c.Policy), OperationalClassMapping()
			}
			ch.PolicyRef, ch.PolicyVersion, ch.RepoPolicyDigest = policyRefOf(req), c.Policy.Version, c.Policy.RepoPolicyDigest
			w.takeTree(ch, req, c.Policy)
			if to != StateHolding {
				w.move(ch, to, "", nil)
			}
			if to != StateHolding || ch.Tier != wasTier || requirementWords(ch.Requirement) != was {
				w.reRegistered(p.ID, ch, c.Why, body)
			}
		}
		switch c.Decision {
		case "deny":
			ch.DenyReason, ch.DeniedBy, ch.DecidedAt = strp(c.Why), strp("policy"), &now
			w.record("policy", nil, "deploy.deny", ch, "deny", c.Rule, c.Why, map[string]any{"rule": strOrNil(c.Rule)})
		case "clear":
			ch.ClearedBy, ch.DecidedAt = strp("policy"), &now
			// The approvals a held change already had, against the people of the change itself: the token and the record list
			// those that still count. Not recheckPeople: its window of other changes can refuse, and policy needs no person.
			if err := s.setAside(w, ch, false); err != nil {
				return err
			}
			nonce, err := w.issue(ch, "")
			if err != nil {
				return err
			}
			w.record("policy", nil, "deploy.clear", ch, "allow", nil, c.Why, map[string]any{"tier": c.Tier}, clearedFields(ch, nonce))
		}
		w.settle(ch)
		w.put(ch)
		out = ch
		return w.linkCommit(req, ch) // a plan held under another commit
	})
	if err != nil {
		return nil, err
	}
	return out.View(), nil
}

// boundApp is the app a verifier running in app-<app>-cicd is bound to, and "" for every other registrar (the Argo CD
// plugin, a CI account, a workflow) and when the binding is off.
func (s *Service) boundApp(principal string) string {
	if m := verifierApp.FindStringSubmatch(principal); m != nil && !s.Config.VerifierAppBindingOff {
		return m[1]
	}
	return ""
}

// ownChange says whether the stored change c is the verifier's own to replace or to register again. For a verifier bound to
// an app those are its app's changes and the ones that a verifier bound to the same app registered, which for a Terraform plan may
// name another app; for every other registrar, all of them. The app is compared, not the principal: every service account of
// app-<app>-cicd, in this cluster or another, has the same right over the app.
func (s *Service) ownChange(p authn.Principal, c *Change) bool {
	app := s.boundApp(p.ID)
	return app == "" || c.App == app || s.boundApp(c.RegisteredBy) == app
}

// reRegistered records the registration that changed the decision on a holding change (its state, its tier or who must
// clear it): a deploy.request as the first registration's, by the principal that sent this one. One that changes none of
// them writes no record, so a provider may register the same change as often as it renders it.
func (w *writer) reRegistered(principal string, ch *Change, why string, body any) {
	w.record(principal, nil, "deploy.request", ch, "allow", nil, "registered again: "+why, body, map[string]any{"change": ch.recordChange()}, modelExtra(ch.Objects))
}

// requirementWords is who must clear a change, "" when nobody must.
func requirementWords(q *Requirement) string {
	if q == nil {
		return ""
	}
	return q.Words()
}

// subjectKind is the kind of the change as stored: a change without a subject (v0.30.0 and earlier) is a manifest tree.
func (c *Change) subjectKind() string {
	if c.Subject == nil || c.Subject.Kind == "" {
		return KindManifestTree
	}
	return c.Subject.Kind
}

// sameTarget says whether the change is stored for the request's app, environment and cluster.
func sameTarget(c *Change, req ChangeRequest) bool {
	return c.App == req.App && c.Env == req.Env && c.Cluster == req.Cluster
}

// keepsItsTree says whether a holding change stands as it is against req: the change has a rendered tree and the request a
// placeholder, which is an empty or a failed render and describes nothing of that tree. The other way round, the change
// takes the request's tree (takeTree).
func (c *Change) keepsItsTree(req ChangeRequest) bool {
	return req.treeKind() && Unbound(req.TreeDigest) && !Unbound(c.TreeDigest)
}

// mismatch refuses a registration the change stored under its id may not answer: the stored change must be of the same kind
// (a definition release and a manifest tree of one commit and target have one id, and so have the releases of two agents: the
// agent must be the same too), of the same app, environment, cluster and
// repository (except a Terraform plan's), and a decided one of the same bound tree (bare hex; a placeholder on either side is
// not compared). A Terraform plan must do the same as the stored one (samePlan). Otherwise DG-CHANGE-MISMATCH (409), and the
// registration changes nothing. A holding change of another tree is not refused: it takes the new request and its tree, and is
// classified again, unless that tree is a placeholder (keepsItsTree).
func mismatch(existing *Change, req ChangeRequest) error {
	if existing == nil {
		return nil
	}
	if kind := existing.subjectKind(); kind != req.Kind() {
		return gerr("DG-CHANGE-MISMATCH", fmt.Sprintf("change %s is a %s, not a %s as in this registration", existing.ID, kind, req.Kind()),
			"Nothing was registered. Register the two kinds from different commits, or for different environments.", 409)
	}
	// The id does not name the agent. A stored release without a name (none is written so) is not compared.
	if req.Kind() == KindDefinition && existing.Subject.Name != "" {
		if name, _ := req.Definition["name"].(string); name != existing.Subject.Name {
			return gerr("DG-CHANGE-MISMATCH", fmt.Sprintf("change %s releases the agent %s, not %s as in this registration", existing.ID, existing.Subject.Name, name),
				"Nothing was registered. Release each agent from a pull request of its own.", 409)
		}
	}
	// A saved Terraform plan's id is per repository, workspace and plan, whoever registers it: the target is not compared,
	// but a plan cleared only because its environment is not protected does not answer for one that is. What the plan does
	// is compared: one plan file has one list of resources.
	if req.Kind() == KindTerraformPlan {
		if !samePlan(existing.Subject, req.Subject) {
			return gerr("DG-CHANGE-MISMATCH", fmt.Sprintf("change %s, registered by %s, is of the same plan with other resources, or with another targeted",
				existing.ID, existing.RegisteredBy),
				"Nothing was registered. Describe the plan as it was described first, or make a new plan.", 409)
		}
		if existing.State == StateCleared && !existing.Protected && req.Protected && !sameTarget(existing, req) {
			return gerr("DG-CHANGE-MISMATCH", fmt.Sprintf("change %s was cleared for %s/%s, which is not protected, and %s/%s is", existing.ID,
				existing.App, existing.Env, req.App, req.Env), "Nothing was registered. Make a new plan and register it for its own environment.", 409)
		}
	} else if !sameTarget(existing, req) || existing.Repo != req.Repo {
		return gerr("DG-CHANGE-MISMATCH", fmt.Sprintf("change %s is of %s/%s on %s from %s, not of this registration", existing.ID,
			existing.App, existing.Env, existing.Cluster, existing.Repo), "Nothing was registered.", 409)
	}
	if existing.State != StateHolding && !Unbound(existing.TreeDigest) && !Unbound(req.TreeDigest) &&
		bareHex(existing.TreeDigest) != bareHex(req.TreeDigest) {
		return gerr("DG-CHANGE-MISMATCH", fmt.Sprintf("change %s is %s for another tree than this registration's", existing.ID, existing.State),
			"Nothing was registered.", 409)
	}
	return nil
}

// memberLookupTimeout bounds the directory's membership answer: the warning is advice, and it is asked for before the
// registration's write, which holds the service lock and the store's transaction deadline.
const memberLookupTimeout = 2 * time.Second

// emptyOwnerGroup asks the directory, before the write, whether the owner group of a change that classifies as a hold
// with an owner seat has no members. It returns that group's ref, or "" for every other answer (no MemberCounter, an
// error or timeout, a group with members, a change that is not held for an owner). It classifies the request on its own
// and writes nothing; Register applies the answer to the classification it makes inside the write.
func (s *Service) emptyOwnerGroup(ctx context.Context, req ChangeRequest) string {
	mc, ok := s.Directory.(MemberCounter)
	if !ok || !req.Protected {
		return ""
	}
	var problems []review.Problem
	if req.Definition != nil {
		problems = s.definitionProblems(req)
	}
	c, err := Classify(req, s.Policy, s.Tools, problems)
	if err != nil || c.Decision != "hold" || c.Requirement == nil || c.Requirement.Owner <= 0 || c.Requirement.OwnerGroup == "" {
		return ""
	}
	group := c.Requirement.OwnerGroup
	lctx, cancel := context.WithTimeout(ctx, memberLookupTimeout)
	defer cancel()
	has, err := mc.GroupHasMembers(lctx, group)
	if err != nil || has {
		return ""
	}
	return group
}

// warnEmptyOwnerGroup adds the warning to a held change's why when its owner group is the one found empty. It changes
// nothing else: the change is registered and held as before.
func warnEmptyOwnerGroup(ctx context.Context, req ChangeRequest, c *Classification, empty string) {
	if empty == "" || c.Decision != "hold" || c.Requirement == nil || c.Requirement.Owner <= 0 || c.Requirement.OwnerGroup != empty {
		return
	}
	c.Why += fmt.Sprintf("; owner group %s has no members; the owner seat cannot be filled (fix the owner in the catalog, or break-glass)", empty)
	slog.WarnContext(ctx, "gate: the owner group of a held change has no members", "change", req.ID(), "group", empty)
}

// clearedByTree is G-ARGO-4's lookup: a registration without a pull request (pr 0: Argo CD syncs the merge commit
// on main, which is no PR head) for a bound manifest tree answers the live cleared change for the same app,
// environment, cluster, repository and tree, if there is one, and registers nothing. The tree is what a grant binds to, so the
// commit and the PR the change was cleared under do not matter. It answers for as long as the change's token lives (counts), so
// past the horizon for the version that runs. Otherwise nil: the registration is evaluated as a
// new change (an uncovered tree is held for people unless its checks and tier let policy clear it).
func (s *Service) clearedByTree(ctx context.Context, r store.Reader, req ChangeRequest) (*Change, error) {
	if req.PR != 0 || req.Kind() != KindManifestTree || Unbound(req.TreeDigest) {
		return nil, nil
	}
	cleared, err := loadAll(r.ChangesCleared(ctx, req.App, req.Env))
	if err != nil {
		return nil, err
	}
	now := s.now()
	for i := len(cleared) - 1; i >= 0; i-- { // newest first
		c := cleared[i]
		if (c.Subject == nil || c.Subject.Kind == KindManifestTree) && c.Cluster == req.Cluster && c.Repo == req.Repo && bareHex(c.TreeDigest) == bareHex(req.TreeDigest) {
			ok, err := counts(ctx, r, c, now)
			if err != nil {
				return nil, err
			}
			if ok {
				return c.View(), nil
			}
		}
	}
	return nil, nil
}

func (s *Service) definitionProblems(req ChangeRequest) []review.Problem {
	newDoc := req.Definition["new"]
	if newDoc == nil {
		return nil
	}
	name, _ := req.Definition["name"].(string)
	o := review.Options{Name: &name, Models: s.Config.Models, ImageAllow: s.Config.ImageAllow}
	if req.Owner != "" {
		o.Owner = strp(req.Owner)
	}
	if p, ok := req.Definition["path"].(string); ok {
		o.Path = &p
	}
	return review.Validate(newDoc, s.Tools, s.Parse, o)
}

// identity is who approved, at their identity provider: the subject and issuer of the ID token they signed in
// with, or, through a delegate, the person as the delegate named them and the delegate as the issuer.
type identity struct{ sub, iss, sid string }

// UnattestedIssuer is the iss of a person whose principal carries no issuer (an authenticator that does not say,
// such as `clearance core --insecure-dev-auth`).
const UnattestedIssuer = "unattested"

// person is Gateway._person through _gate_person: a person signed in themselves, or a delegate naming one.
func (s *Service) person(ctx context.Context, p authn.Principal, onBehalfOf string) (string, *string, map[string]bool, identity, error) {
	person, via := p.ID, (*string)(nil)
	var who identity
	if onBehalfOf != "" {
		if !pycompat.MatchAny(p.ID, s.Config.Delegates) {
			return "", nil, nil, who, gerr("DG-DELEGATE", p.ID+" may not act for a person", "", 403)
		}
		if len(onBehalfOf) < 5 || onBehalfOf[:5] != "user:" || pycompat.Len(onBehalfOf) > 200 {
			return "", nil, nil, who, gerr("DG-PERSON", "on-behalf-of must name a person (user:<name>)", "", 400)
		}
		if len(s.Config.DelegatePersons) > 0 && !pycompat.MatchAny(onBehalfOf, s.Config.DelegatePersons) {
			return "", nil, nil, who, gerr("DG-PERSON-ALLOWED", onBehalfOf+" is not allowed to act through a delegate on this Clearance",
				"The person is outside CLEARANCE_DELEGATE_PERSON_ALLOWED.", 403)
		}
		person, via = onBehalfOf, strp(p.ID)
		who = identity{sub: onBehalfOf, iss: "delegate:" + p.ID}
	} else if !p.IsPerson() {
		return "", nil, nil, who, gerr("DG-PERSON", p.ID+" is not a person", "", 403)
	} else {
		who = identity{sub: p.ID, iss: UnattestedIssuer}
		if v, ok := p.Claims["sub"].(string); ok && v != "" {
			who.sub = v
		}
		if v, ok := p.Claims["iss"].(string); ok && v != "" {
			who.iss = v
		}
		if v, ok := p.Claims["sid"].(string); ok {
			who.sid = v
		}
	}
	groups := map[string]bool{}
	if s.Directory != nil {
		for _, g := range s.Directory.Groups(ctx, person) {
			groups[g] = true
		}
	}
	return person, via, groups, who, nil
}

// Decided is clear_change's and deny_change's answer: the change's view and the record's seq.
type Decided struct {
	*Change
	AuditSeq any `json:"audit_seq"`
}

// MarshalJSON writes the change's view with audit_seq last ({**c.view(now), "audit_seq": seq}).
func (d Decided) MarshalJSON() ([]byte, error) {
	raw, err := json.Marshal(d.Change)
	if err != nil {
		return nil, err
	}
	seq, err := json.Marshal(d.AuditSeq)
	if err != nil {
		return nil, err
	}
	return append(append(raw[:len(raw)-1], []byte(`,"audit_seq":`)...), append(seq, '}')...), nil
}

// Clear is Gateway.clear_change: one approval in the role the person qualifies for; the change is cleared when the
// requirement is met. Recorded as deploy.clear naming person and delegate.
func (s *Service) Clear(ctx context.Context, p authn.Principal, changeID, onBehalfOf string) (Decided, error) {
	if err := s.gateOn(); err != nil {
		return Decided{}, err
	}
	var out Decided
	var names string  // whether the approver's name could be compared (compareNames)
	var source string // where the sign-in time came from (checkFresh)
	err := s.op(ctx, func(tx store.Tx, w *writer) error {
		c, err := load(ctx, tx, changeID)
		if err != nil {
			return err
		}
		if c == nil {
			return gerr("DG-UNKNOWN", "no such change", "", 404)
		}
		if onBehalfOf == "" && !p.IsPerson() {
			return automationRefusal(p.ID, "a "+p.Kind+" principal")
		}
		person, via, groups, who, err := s.person(ctx, p, onBehalfOf)
		if err != nil {
			return err
		}
		if source, err = s.checkFresh(ctx, p, onBehalfOf, clearAction(c.Tier)); err != nil {
			return err
		}
		if c.State == StateHolding && !w.now.Before(c.ExpiresAt.Time) {
			s.expire(w, c)
			return gerr("DG-STATE", "this change has expired; a new push registers it again", "", 409)
		}
		if err := checkApproverKind(onBehalfOf, person, who); err != nil {
			return err
		}
		// The people as they are now, and the approvals that still count under them.
		// (A holding change only: a cleared, denied or expired change is settled and a clear attempt on it touches nothing.)
		if c.State == StateHolding {
			if err := s.recheckPeople(ctx, tx, w, c); err != nil {
				return err
			}
		}
		role, err := RoleFor(person, groups, c)
		if err != nil {
			var ge *Error
			if errors.As(err, &ge) && ge.Rule == "DG-PROPOSER" {
				// A refused clear is a record (who tried, which role excluded them), bounded per change.
				w.refused(c, person, via, ge)
			}
			return err
		}
		if err := checkApproverDistinct(c, person, who, sessionDigest(who.iss, who.sid), onBehalfOf != ""); err != nil {
			return err
		}
		names = compareNames(person, who.sub, c)
		now := PyTime{w.now}
		c.Approvals = append(c.Approvals, Approval{person, via, role, pycompat.ISO(w.now), who.sub, who.iss, KindPerson, sessionDigest(who.iss, who.sid), "", names})
		c.UpdatedAt = now
		req := c.RequirementObj()
		done := req != nil && req.Satisfied(c.Approvals)
		nonce := ""
		var waiting string
		if done {
			if waiting = s.evidenceHold(ctx, c); waiting != "" {
				done = false
				if c.EvidenceWait == nil {
					c.EvidenceWait = &EvidenceWait{Since: pycompat.ISO(w.now)}
				}
				c.EvidenceWait.Assurance, c.EvidenceWait.Reason = AssuranceWaiting, waiting
			}
		}
		if done {
			c.EvidenceWait = nil
			w.move(c, StateCleared, "", nil)
			c.ClearedBy, c.DecidedAt = strp("people"), &now
			w.settle(c)
			if nonce, err = w.issue(c, ""); err != nil {
				return err
			}
		}
		w.put(c)
		result := "cleared as " + role
		if done {
			result += " (requirement met)"
		} else if waiting != "" {
			result += " (requirement met; waiting, the evidence cannot be checkpointed: " + waiting + ")"
		} else {
			result += fmt.Sprintf(" (%d of the people needed)", len(CountedApprovals(c.Approvals)))
		}
		extra := clearedFields(c, nonce)
		withSurface(ctx, extra)
		if r := metaFrom(ctx).Reason; r != "" {
			extra["reason"] = r
		}
		if waiting != "" {
			extra["evidence"] = map[string]any{"assurance": AssuranceWaiting, "detail": waiting}
		}
		extra["change"] = c.recordChange() // the set this clear was checked against (change.people.digest)
		signedIn(extra, source)
		rec := w.recordVerified([]string{signInSource}, func() store.Record {
			return w.record(person, via, "deploy.clear", c, "allow", nil, result, map[string]any{"role": role}, extra)
		})
		out = Decided{c.View(), recordSeq(rec)}
		return nil
	})
	if err == nil {
		s.cleared(ctx, changeID, names)
	}
	return out, err
}

// Deny is Gateway.deny_change: a person who could clear a holding change denies it, with a reason.
func (s *Service) Deny(ctx context.Context, p authn.Principal, changeID string, reason any, onBehalfOf string) (Decided, error) {
	if err := s.gateOn(); err != nil {
		return Decided{}, err
	}
	var out Decided
	err := s.op(ctx, func(tx store.Tx, w *writer) error {
		c, err := load(ctx, tx, changeID)
		if err != nil {
			return err
		}
		if c == nil {
			return gerr("DG-UNKNOWN", "no such change", "", 404)
		}
		person, via, groups, _, err := s.person(ctx, p, onBehalfOf)
		if err != nil {
			return err
		}
		text, err := CheckReason(reason)
		if err != nil {
			return err
		}
		if c.State != StateHolding {
			return gerr("DG-STATE", "this change is "+c.State, "", 409)
		}
		req := c.RequirementObj()
		eligible := false
		if req != nil {
			eligible = groups[req.OwnerGroup] || pycompat.MatchAny(person, s.Config.Admins)
			for _, g := range req.OutsideGroups {
				eligible = eligible || groups[g]
			}
		}
		if !eligible {
			return gerr("DG-FORBIDDEN", person+" may not decide this change", "Only the owner group, the outside group or a platform admin may.", 403)
		}
		now := PyTime{w.now}
		w.move(c, StateDenied, "", nil)
		c.DenyReason, c.DeniedBy, c.DecidedAt, c.UpdatedAt = &text, &person, &now, now
		w.settle(c)
		w.put(c)
		extra := map[string]any{}
		withSurface(ctx, extra)
		rec := w.record(person, via, "deploy.deny", c, "deny", strp("DG-DENIED"), text, map[string]any{"reason": text}, extra)
		out = Decided{c.View(), recordSeq(rec)}
		return nil
	})
	return out, err
}

func (s *Service) expire(w *writer, c *Change) {
	now := PyTime{w.now}
	w.move(c, StateExpired, "", nil)
	c.DecidedAt, c.UpdatedAt = &now, now
	w.settle(c)
	w.put(c)
	w.record("policy", nil, "deploy.expire", c, "allow", nil, "not cleared within "+s.ttlWords(c),
		map[string]any{"expires_at": pycompat.ISO(c.ExpiresAt.Time)})
}

// Expire is Gateway.expire_changes: holding changes past their TTL expire, each a deploy.expire record. The ids
// expired, in created order.
func (s *Service) Expire(ctx context.Context) ([]string, error) {
	if s.Config.Off {
		return nil, nil
	}
	var done []string
	err := s.op(ctx, func(tx store.Tx, w *writer) error {
		hold, err := loadAll(tx.ChangesHolding(ctx))
		if err != nil {
			return err
		}
		for _, c := range hold {
			if c.State == StateHolding && !w.now.Before(c.ExpiresAt.Time) {
				s.expire(w, c)
				done = append(done, c.ID)
			}
		}
		return nil
	})
	return done, err
}

// recordSeq is the stored record's seq as a JSON number.
func recordSeq(rec store.Record) any {
	if rec == nil {
		return nil
	}
	return rec["seq"]
}

// SeqInt is a record's seq as an integer (any of the number types a store may return).
func SeqInt(v any) (int64, bool) {
	switch x := v.(type) {
	case int64:
		return x, true
	case int:
		return int64(x), true
	case float64:
		return int64(x), true
	case json.Number:
		n, err := x.Int64()
		return n, err == nil
	}
	return 0, false
}

func lower(s string) string { return strings.ToLower(s) }

// PolicyView is Gateway.gate_policy_view.
func (s *Service) PolicyView() PolicyView { return s.Policy.View() }

// treeKey is what "the same tree" means for the people rule, as clearedByTree keys it: a manifest tree of the same app,
// environment, cluster and repository with the same bound tree digest, whatever its pull request or head. A change
// whose tree is a placeholder has a record of its own per head ("unbound@<head>"), so its people still count in its
// target's window (targetOf). "" for a terraform plan or a definition release, whose people stay with the change.
func treeKey(app, env, cluster, repo, digest, head string, manifest bool) string {
	if !manifest {
		return ""
	}
	if Unbound(digest) {
		return targetKey(app, env, cluster, repo) + "|unbound@" + head
	}
	return targetKey(app, env, cluster, repo) + "|" + bareHex(digest)
}

// targetKey is the target a tree belongs to: the app's environment on a cluster, from a repository.
func targetKey(app, env, cluster, repo string) string {
	return app + "|" + env + "|" + cluster + "|" + repo
}

func treeKeyOfReq(r ChangeRequest) string {
	return treeKey(r.App, r.Env, r.Cluster, r.Repo, r.TreeDigest, r.Head, r.Kind() == KindManifestTree)
}

func treeKeyOf(c *Change) string {
	return treeKey(c.App, c.Env, c.Cluster, c.Repo, c.TreeDigest, c.Head, c.Subject == nil || c.Subject.Kind == KindManifestTree)
}

// treeState is the tree's record as read and as it will be written.
type treeState struct {
	key    string
	target string
	rec    TreeRecord
	grew   bool
}

func (t *treeState) save(ctx context.Context, tx store.Tx, now time.Time) error {
	if t.key == "" || !t.grew {
		return nil
	}
	raw, err := json.Marshal(t.rec)
	if err != nil {
		return err
	}
	return tx.PutTreePeople(ctx, store.TreePeople{Key: t.key, Target: t.target, UpdatedAt: now, HasSource: !t.rec.noPeopleOfItsOwn(), Record: raw})
}

func readTree(ctx context.Context, r store.Reader, key string) (TreeRecord, error) {
	row, err := r.TreePeople(ctx, key)
	if errors.Is(err, store.ErrNotFound) {
		return TreeRecord{}, nil
	}
	if err != nil {
		return TreeRecord{}, err
	}
	var rec TreeRecord
	if err := json.Unmarshal(row.Record, &rec); err != nil {
		return TreeRecord{}, fmt.Errorf("gate: tree people %s: %w", key, err)
	}
	return rec, nil
}

// unionTree reads the request's tree record (one primary-key read) and adds the request's people to it, refusing the
// registration before anything is written when a role would pass MaxTreePeople. A request with no tree key has none.
func (s *Service) unionTree(ctx context.Context, r store.Reader, req ChangeRequest) (*treeState, error) {
	t := &treeState{key: treeKeyOfReq(req), target: targetKey(req.App, req.Env, req.Cluster, req.Repo)}
	if t.key == "" {
		return t, nil
	}
	rec, err := readTree(ctx, r, t.key)
	if err != nil {
		return nil, err
	}
	t.rec, t.grew, err = rec.union(requestPeople(req))
	return t, err
}

// recheckPeople is what a clear stands on: the people behind the change as they are now, and the approvals that still
// count under them. It gives the change the tree's record as it is (a registration since the change's last one may have
// added people); when the change has no people of its own (its tree's record holds no author, merger or promoter; proposers do not
// count), every other people record of its target written or grown within its hold window is behind it
// too (the plugin's pr 0 change for a tree that is not the pull request's), a read bounded at MaxTargetRecords: past it
// the clear is refused (DG-PEOPLE-WINDOW). Then each approval from a person now behind the change is set aside (kept in
// the history, not counted, with a record saying why). It persists what it changed.
func (s *Service) recheckPeople(ctx context.Context, tx store.Tx, w *writer, c *Change) error {
	key := treeKeyOf(c)
	if key == "" {
		return s.setAside(w, c, false)
	}
	rec, err := readTree(ctx, tx, key)
	if err != nil {
		return err
	}
	added, err := c.absorb(rec.people())
	if err != nil {
		return err
	}
	changed := len(added) > 0
	if rec.noPeopleOfItsOwn() {
		since := w.now.Add(-holdWindow(c))
		rows, err := tx.TreePeopleForTarget(ctx, targetKey(c.App, c.Env, c.Cluster, c.Repo), since, MaxTargetRecords+1)
		if err != nil {
			return err
		}
		if len(rows) > MaxTargetRecords {
			return gerr("DG-PEOPLE-WINDOW", fmt.Sprintf("this target has more than %d recent people records, so who may clear cannot be settled; use break-glass", MaxTargetRecords),
				"Nobody can clear it through the gate until older changes lapse; break-glass (not source-aware, at most 4 hours) is the path.", 409)
		}
		for _, row := range rows {
			if row.Key == key {
				continue
			}
			var other TreeRecord
			if err := json.Unmarshal(row.Record, &other); err != nil {
				return fmt.Errorf("gate: tree people %s: %w", row.Key, err)
			}
			a, err := c.absorb(other.people())
			if err != nil {
				return err
			}
			changed = changed || len(a) > 0
		}
	}
	return s.setAside(w, c, changed)
}

// holdWindow is how long a change holds: its own TTL (the hold window the target's recent records are read over).
func holdWindow(c *Change) time.Duration {
	if d := c.ExpiresAt.Sub(c.CreatedAt.Time); d > 0 {
		return d
	}
	return 7 * 24 * time.Hour
}

// otherTree begins the reason an approval is set aside when its change takes another tree.
const otherTree = "approved for tree "

// forAnotherTree is whether the approval was set aside because its change took another tree since it was given. Its
// person may approve the tree the change names now; the checks that refuse a second approval from one person skip it.
func (a Approval) forAnotherTree() bool { return strings.HasPrefix(a.SetAside, otherTree) }

// takeTree gives a holding change the request's tree when the request names another bound tree (a placeholder is not
// compared), and what describes it, as Open sets them: the change is classified, cleared and later matched by tree
// (clearedByTree) as the tree it now names. An approval clears the tree it was given for, so each approval that still
// counts is set aside (it stays in the history, as a set-aside for the people does): the new tree needs its own.
func (w *writer) takeTree(ch *Change, req ChangeRequest, pol Policy) {
	if Unbound(req.TreeDigest) || bareHex(req.TreeDigest) == bareHex(ch.TreeDigest) {
		return
	}
	was := bareHex(ch.TreeDigest)
	ch.TreeDigest, ch.Subject = req.TreeDigest, subjectFor(req)
	ch.Paths, ch.LinesChanged = append([]string(nil), req.Paths...), req.LinesChanged
	ch.Objects = append([]ObjectChange(nil), req.Objects...)
	ch.OperationalClasses, ch.ClassMapping = OperationalClasses(ch, pol), OperationalClassMapping()
	for i := range ch.Approvals {
		a := &ch.Approvals[i]
		if !a.Counts() {
			continue
		}
		a.SetAside = otherTree + pycompat.Truncate(was, 12) + "; the change now names tree " + pycompat.Truncate(bareHex(req.TreeDigest), 12)
		w.note(ch, "policy", "approval of "+a.Person+" set aside: "+a.SetAside)
	}
}

// setAside marks each approval from a person now behind c, takes OwnChangeCheck again for each that still counts (the
// people or the aliases may have changed since; an approval without one keeps none), and persists c when something changed.
func (s *Service) setAside(w *writer, c *Change, changed bool) error {
	for i := range c.Approvals {
		a := &c.Approvals[i]
		if a.SetAside != "" {
			continue
		}
		if roles := rolesBehind(a.Person, c); len(roles) > 0 {
			a.SetAside = a.Person + " is " + strings.Join(roles, " and ") + " of this change since they approved"
			changed = true
			w.note(c, "policy", "people: approval of "+a.Person+" set aside: "+a.SetAside)
			continue
		}
		if a.OwnChangeCheck == "" {
			continue
		}
		if now := compareNames(a.Person, a.Sub, c); now != a.OwnChangeCheck {
			a.OwnChangeCheck, changed = now, true
		}
	}
	if changed {
		w.put(c)
	}
	return nil
}

// applyPeople gives ch the tree's people (or, with no tree key, this request's) and records a re-registration that
// omitted names the change has (only when it sent a set: a verifier that sends none gets today's behaviour). It only
// adds. It reports whether ch changed.
func (s *Service) applyPeople(w *writer, ch *Change, req ChangeRequest, tree *treeState, principal string, fresh bool) (bool, error) {
	changed := false
	if !fresh && req.Source != nil {
		if n := ch.omitted(req); n > 0 && ch.PeopleNotes < MaxPeopleNotes {
			changed = true
			w.note(ch, principal, fmt.Sprintf("people: the registration omitted %d source name(s) the change has; kept (the set only grows)", n))
		}
	}
	add := requestPeople(req)
	if tree.key != "" {
		add = tree.rec.people()
	}
	added, err := ch.absorb(add)
	if err != nil {
		return false, err
	}
	if len(added) > 0 {
		changed = true
		if !fresh {
			w.note(ch, principal, "people: added "+strings.Join(added, ", "))
		}
	}
	return changed, nil
}

// note records a growth of (or an omission from) a change's people, as deploy.people, bounded per change.
func (w *writer) note(c *Change, principal, result string) {
	if c.PeopleNotes >= MaxPeopleNotes {
		return
	}
	c.PeopleNotes++
	w.record(principal, nil, "deploy.people", c, "allow", nil, result, map[string]any{"change": c.recordChange()})
}

// refused records a clear the people rule refused, as deploy.refuse (decision deny, rule DG-PROPOSER), bounded per
// change and apart from the people notes, so refusals cannot use up the budget that records a shrink attempt; the
// packet reads deploy.request, deploy.clear and deploy.deny, so this is not mistaken for a state.
func (w *writer) refused(c *Change, person string, via *string, ge *Error) {
	if c.RefusalNotes >= MaxPeopleNotes {
		return
	}
	c.RefusalNotes++
	w.record(person, via, "deploy.refuse", c, "deny", strp(ge.Rule), ge.Message, map[string]any{"rule": ge.Rule}, map[string]any{"change": c.recordChange()})
	w.put(c)
}

// registerRecordOnly is Register for a provider in record-only mode (docs/gate.md, Record-only mode). The change is
// classified exactly as it would be, and one record says what Clearance would have decided; nothing else is written. No
// change is opened, so nothing holds, nothing can be approved or cleared, no token or grant is issued, and an earlier or
// later enforce registration of the same commit is unaffected. The record's coverage is recorded-not-gated, so no
// packet counts it as authorized-and-verified. The returned view carries the decision it would have taken in state
// and tier, and enforcement "record-only"; it was never stored.
func (s *Service) registerRecordOnly(ctx context.Context, p authn.Principal, req ChangeRequest, body any) (*Change, error) {
	var out *Change
	err := s.op(ctx, func(tx store.Tx, w *writer) error {
		// Classified in the transaction, after the target's last registration is read (CF-43): a plugin's added
		// InferenceService names the model it replaces, as an enforce registration's does.
		if err := fillLastModel(ctx, tx, &req); err != nil {
			return err
		}
		var c Classification
		var cerr error
		if !req.Protected {
			c = unprotected(req, s.Policy)
		} else {
			var problems []review.Problem
			if req.Definition != nil {
				problems = s.definitionProblems(req)
			}
			c, cerr = Classify(req, s.Policy, s.Tools, problems)
		}
		var ge *Error
		if errors.As(cerr, &ge) {
			c = Classification{3, []Reason{{"clearance.yaml", "policy:loosens", 3}}, "deny", &ge.Rule, ge.Message, nil, s.Policy}
		} else if cerr != nil {
			return cerr
		}
		if err := w.recordModeChange(tx, p.ID, EnforcementRecordOnly); err != nil {
			return err
		}
		ch := Open(req, c, w.now, p.ID)
		ch.State = map[string]string{"deny": StateDenied, "clear": StateCleared, "hold": StateHolding}[c.Decision]
		ch.Enforcement = EnforcementRecordOnly
		would := WouldHave(c)
		summary := ch.recordChange()
		summary["state"] = EnforcementRecordOnly // the change was never opened: its state is not a state it is in
		w.recordVerified([]string{"enforcement", "would_have"}, func() store.Record {
			return w.record(p.ID, nil, "deploy.recorded", ch, "allow", nil, would["text"].(string), body, map[string]any{
				"coverage": evidence.CoverageRecordedNotGated, "enforcement": EnforcementRecordOnly, "would_have": would,
				"change": summary}, modelExtra(ch.Objects))
		})
		out = ch
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out.View(), nil
}

// WouldHave is what a record-only registration records: the decision the change would have taken, its tier, the rule
// that decided it and a sentence ("would hold at tier 2 by rule kind:InferenceService").
func WouldHave(c Classification) map[string]any {
	rule := ""
	switch {
	case c.Rule != nil:
		rule = *c.Rule
	default:
		for _, r := range c.Reasons { // the first reason at the change's tier is the one that set it
			if r.Tier == c.Tier {
				rule = r.Rule
				break
			}
		}
	}
	verb := map[string]string{"clear": "clear", "hold": "hold", "deny": "deny"}[c.Decision]
	text := fmt.Sprintf("record-only: would %s at tier %d", verb, c.Tier)
	if rule != "" {
		text += " by rule " + rule
	}
	// A rule names a kind, a path or a field of the request, and a reason an object or a path: what the record holds
	// of them is bounded as a result is (the reasons as a whole list).
	m := map[string]any{"decision": c.Decision, "tier": json.Number(fmt.Sprint(c.Tier)), "text": evidence.CutResult(text)}
	if rule != "" {
		m["rule"] = evidence.CutResult(rule)
	}
	// The reasons at the change's tier (CF-43), so a record-only record says which model it would hold, not only the rule.
	var subjects []string
	for _, r := range c.Reasons {
		if r.Tier == c.Tier {
			subjects = append(subjects, r.Subject)
		}
	}
	if len(subjects) > 0 {
		var reasons []any
		for _, s := range evidence.CutResults(subjects) {
			reasons = append(reasons, s)
		}
		m["reasons"] = reasons
	}
	return m
}

// KindConfig is the record the core writes when a principal's enforcement mode changes (OS-3).
const KindConfig = "deploy.config"

// recordModeChange writes one deploy.config record when mode differs from the last enforcement recorded for the
// principal, and on the first registration it ever sees from that principal whatever the mode (CF-42), so every
// principal's mode is on the chain. A first record carries enforcement only; a switch carries enforcement and
// previous_enforcement. The record opens no change and is verified by the core.
func (w *writer) recordModeChange(tx store.Tx, principal, mode string) error {
	last, err := tx.LatestConfig(w.ctx, principal)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return err
	}
	ev := store.Event{
		"ts": pycompat.ISO(w.now), "task_id": nil, "session": nil, "parent": nil, "principal": principal, "agent": nil,
		"tool": KindConfig, "tier": nil, "decision": "allow", "rule": nil, "target": principal,
		"args_sha256": pycompat.ArgsDigest(map[string]any{"enforcement": mode}), "boundary": "deployment",
		"enforcement": mode,
	}
	verified := []string{"enforcement"}
	prev := ""
	if err == nil {
		prev, _ = last["enforcement"].(string)
	}
	// No record, or a stored record with no enforcement string, counts as no record: nothing shows a previous mode, so
	// none is invented (CF-42).
	if prev == "" {
		ev["result"] = fmt.Sprintf("enforcement is %s (first registration from this principal)", mode)
	} else {
		if prev == mode {
			return nil
		}
		ev["result"] = fmt.Sprintf("enforcement changed from %s to %s", prev, mode)
		ev["previous_enforcement"] = prev
		verified = append(verified, "previous_enforcement")
	}
	w.recordVerified(verified, func() store.Record { return w.append(ev) })
	return w.err
}
