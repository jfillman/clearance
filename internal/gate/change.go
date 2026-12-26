package gate

import (
	"encoding/json"
	"fmt"
	"github.com/jfillman/clearance/internal/applypath"
	"github.com/jfillman/clearance/internal/describe"
	"github.com/jfillman/clearance/internal/kinds"
	"strings"
	"time"

	"github.com/jfillman/clearance/internal/gate/render"
	"github.com/jfillman/clearance/internal/pycompat"
)

// PyTime is a datetime the way gate.py stores it: isoformat() ("2026-09-26T12:00:00+00:00", microseconds when
// non-zero), read back with fromisoformat.
type PyTime struct{ time.Time }

// MarshalJSON writes isoformat.
func (t PyTime) MarshalJSON() ([]byte, error) { return json.Marshal(pycompat.Isoformat(t.Time)) }

// UnmarshalJSON reads isoformat.
func (t *PyTime) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	v, err := pycompat.ParseIsoformat(s)
	if err != nil {
		return err
	}
	t.Time = v
	return nil
}

// Approval is one person's clearance: {person, via, role, at, sub, iss}. sub and iss name the person at their
// identity provider: the ID token's subject and issuer when the person signed in themselves; the person as the
// delegate named them and "delegate:<delegate>" when a delegate (a portal) acted for them. Approvals recorded
// before C-1 have neither.
type Approval struct {
	Person string  `json:"person"`
	Via    *string `json:"via"`
	Role   string  `json:"role"`
	At     string  `json:"at"`
	Sub    string  `json:"sub,omitempty"`
	Iss    string  `json:"iss,omitempty"`
	// Kind is "person" once the approval route checked the approver is a person (GATE-APPROVER-001); absent before.
	Kind string `json:"kind,omitempty"`
	// Session is a digest of the approver's session at their identity provider, when the ID token carried one (kept to
	// refuse a second approval from the same session; the session id itself is not kept, and is not in the token).
	Session string `json:"session,omitempty"`
	// SetAside is why this approval no longer counts: the person is, as the tree's people stand now, behind the change
	// (a registration after they approved named them), or the holding change took another tree since they approved
	// (takeTree). It stays in the history; it is not counted and not in the token.
	SetAside string `json:"set_aside,omitempty"`
	// OwnChangeCheck is whether the rule against clearing one's own change could compare the person's name with the people
	// behind the change (compareNames): compared, not-comparable or no-person. It is taken at the approval, and again for
	// each approval that still counts (setAside) before a person clears, with the people recheckPeople finds, and when
	// policy clears a held change, with the people of the change itself. Empty on an approval an older release recorded.
	// Never in the token: every older verifier refuses a token with a field it does not know.
	OwnChangeCheck string `json:"own_change_check,omitempty"`
}

// Counts is whether the approval counts: one set aside (its person is behind the change since they approved) does not.
// Every count of a change's approvals (the requirement, the seats, the token, Slack, the GRC report) goes through it.
func (a Approval) Counts() bool { return a.SetAside == "" }

// CountedApprovals are the approvals that count.
func CountedApprovals(as []Approval) []Approval {
	out := make([]Approval, 0, len(as))
	for _, a := range as {
		if a.Counts() {
			out = append(out, a)
		}
	}
	return out
}

// Deployment is a GitHub Actions deployment waiting on a change (github_app.py's deployment protection rule).
// Answer stays nil while the change holds; deliveries are retried until GitHub takes them.
type Deployment struct {
	RunID        int64   `json:"run_id"`
	Environment  string  `json:"environment"`
	Installation string  `json:"installation"`
	CallbackURL  string  `json:"callback_url"`
	RequestedAt  string  `json:"requested_at"`
	Answer       *string `json:"answer"`
	AnsweredAt   *string `json:"answered_at"`
	Delivered    bool    `json:"delivered"`
	DeliveredAt  *string `json:"delivered_at"`
}

// Change is the change on record (gate.Change). Its JSON is Change.view(): the dataclass fields in order (subject,
// what the change binds to, after tree_digest), then target, objects_count and paths_count; it is the row's jsonb
// record. A change stored before subjects were (v0.30.0 and earlier) is read with a manifest-tree subject.
type Change struct {
	ID           string  `json:"id"`
	App          string  `json:"app"`
	Env          string  `json:"env"`
	Cluster      string  `json:"cluster"`
	Repo         string  `json:"repo"`
	PR           int64   `json:"pr"`
	Head         string  `json:"head"`
	Base         string  `json:"base"`
	Proposer     string  `json:"proposer"`
	ProposerKind string  `json:"proposer_kind"`
	Agent        *string `json:"agent"`
	TaskID       *string `json:"task_id"`
	// Source is the people behind the change as the verifier sent them (request source); grow-only (never shrinks) and
	// absent on changes registered without it.
	Source *SourcePeople `json:"source,omitempty"`
	// AlsoBehind is who else is excluded from clearing it, added after the first registration (another proposer, another
	// promoter): the set only grows. PeopleNotes counts the deploy.people records written (bounded).
	AlsoBehind  []Behind `json:"also_behind,omitempty"`
	PeopleNotes int      `json:"people_notes,omitempty"`
	// RefusalNotes counts the refused-clear records written for the change (a budget apart from PeopleNotes).
	RefusalNotes     int               `json:"refusal_notes,omitempty"`
	Owner            string            `json:"owner"`
	Protected        bool              `json:"protected"`
	TreeDigest       string            `json:"tree_digest"`
	Subject          *Subject          `json:"subject"`
	Paths            []string          `json:"paths"`
	LinesChanged     int64             `json:"lines_changed"`
	Objects          []ObjectChange    `json:"objects"`
	Checks           map[string]string `json:"checks"`
	PolicyVersion    string            `json:"policy_version"`
	RepoPolicyDigest *string           `json:"repo_policy_digest"`
	PolicyRef        string            `json:"policy_ref,omitempty"`
	Admission        *Admission        `json:"admission,omitempty"`
	Tier             int               `json:"tier"`
	Reasons          []Reason          `json:"reasons"`
	Requirement      *Requirement      `json:"requirement"`
	State            string            `json:"state"`
	CreatedAt        PyTime            `json:"created_at"`
	UpdatedAt        PyTime            `json:"updated_at"`
	ExpiresAt        PyTime            `json:"expires_at"`
	RegisteredBy     string            `json:"registered_by"`
	Approvals        []Approval        `json:"approvals"`
	ClearedBy        *string           `json:"cleared_by"`
	DecidedAt        *PyTime           `json:"decided_at"`
	DenyReason       *string           `json:"deny_reason"`
	DeniedBy         *string           `json:"denied_by"`
	SupersededBy     *string           `json:"superseded_by"`
	Deployments      []Deployment      `json:"deployments"`
	Outcome          *Outcome          `json:"outcome,omitempty"` // the apply's outcome, once (G-TF-2)
	Target           string            `json:"target"`
	ObjectsCount     int               `json:"objects_count"`
	PathsCount       int               `json:"paths_count"`
	// Outage is what a provider does with this change while the core is unreachable: allow-and-record or hold
	// (its tier under its effective policy's outage block). Absent on changes registered before C-6.
	Outage string `json:"outage,omitempty"`
	// OperationalClasses and ClassMapping are I-1's operational class: what the change does (availability, privilege,
	// data-integrity, security-boundary, credential-exposure, or none), and the mapping version that computed it.
	OperationalClasses []string `json:"operational_class,omitempty"`
	ClassMapping       string   `json:"class_mapping,omitempty"`
	// Enforcement is "record-only" on the view of a change registered in record-only mode (never stored: such a change is
	// classified and recorded, not opened), and absent otherwise.
	Enforcement string `json:"enforcement,omitempty"`
	// Ended is the record that moved the change to degraded or exception (C-6): its seq, its tool and, for an
	// exception, its kind.
	Ended *Ended `json:"ended,omitempty"`
	// EvidenceWait is set while a tier 3 change whose approvals are all in has not been cleared because its evidence
	// cannot be checkpointed (C-3, the evidence ledger's outage knob). It is removed when the change clears.
	EvidenceWait *EvidenceWait `json:"evidence_wait,omitempty"`
	// Kind names the change's subject kind as its records do (SDK-2, D-5): name, and for a kind loaded from a pack the
	// kind's version and the pack's digest. Absent on a definition release and on changes registered before SDK-2.
	Kind *kinds.Ref `json:"kind,omitempty"`
	// Description is a described change's description (a kind loaded from a pack), as registered.
	Description *describe.Description `json:"description,omitempty"`
	// Firing are the kind's rules that fired on a described change, with the classes they name.
	Firing []kinds.Firing `json:"firing,omitempty"`
	// ApplyPath is the apply path the registration declared and what the core found of it (SDK-10): declared,
	// status (claimed, failed or none; verified is reserved), the GitHub environment read and why. Absent when none was declared.
	ApplyPath *applypath.Result `json:"apply_path,omitempty"`
}

// AssuranceWaiting is EvidenceWait.Assurance: the change is waiting for evidence to be checkpointed.
const AssuranceWaiting = "waiting-for-checkpoint"

// EvidenceWait says why an approved tier 3 change is still holding.
type EvidenceWait struct {
	Since     string `json:"since"`     // when the last approval arrived and the ledger could not checkpoint
	Assurance string `json:"assurance"` // AssuranceWaiting
	Reason    string `json:"reason"`    // the ledger's state and why
}

// Ended names the provider record that took a change out of the main path.
type Ended struct {
	Seq  int64  `json:"seq"`
	Tool string `json:"tool"`
	Kind string `json:"kind,omitempty"`
}

// TargetOf is "repo#pr@short" (or "repo@short" for a pushed commit).
func (c *Change) TargetOf() string {
	if c.PR != 0 {
		return fmt.Sprintf("%s#%d@%s", c.Repo, c.PR, pycompat.Truncate(c.Head, 7))
	}
	return fmt.Sprintf("%s@%s", c.Repo, pycompat.Truncate(c.Head, 7))
}

// View fills the derived fields (target, objects_count, paths_count) and empty lists; it returns c for chaining.
func (c *Change) View() *Change {
	c.Target, c.ObjectsCount, c.PathsCount = c.TargetOf(), len(c.Objects), len(c.Paths)
	if c.Subject == nil {
		c.Subject = c.legacySubject()
	}
	if c.Paths == nil {
		c.Paths = []string{}
	}
	if c.Objects == nil {
		c.Objects = []ObjectChange{}
	}
	if c.Checks == nil {
		c.Checks = map[string]string{}
	}
	if c.Reasons == nil {
		c.Reasons = []Reason{}
	}
	if c.Approvals == nil {
		c.Approvals = []Approval{}
	}
	if c.Deployments == nil {
		c.Deployments = []Deployment{}
	}
	for i := range c.Objects {
		if c.Objects[i].Fields == nil {
			c.Objects[i].Fields = []string{}
		}
		if c.Objects[i].Images == nil {
			c.Objects[i].Images = []string{}
		}
	}
	return c
}

// Summary is what a record carries about the change (claimed: the verifier described it). ownerMissing is there, true,
// only when the change has no owner group (no one can give its owner clear: DG-NO-OWNER); it is absent otherwise.
func (c *Change) Summary() map[string]any {
	m := map[string]any{"id": c.ID, "app": c.App, "env": c.Env, "cluster": c.Cluster, "head": c.Head,
		"tree": c.TreeDigest, "tier": json.Number(fmt.Sprint(c.Tier)), "state": c.State,
		"objects": json.Number(fmt.Sprint(len(c.Objects)))}
	if c.Owner == "" {
		m["ownerMissing"] = true
	}
	return m
}

// RequirementObj is the requirement, if any.
func (c *Change) RequirementObj() *Requirement { return c.Requirement }

// Open is Change.open: a new holding change from a request and its classification.
func Open(req ChangeRequest, cl Classification, now time.Time, registeredBy string) *Change {
	reasons := append([]Reason(nil), cl.Reasons...)
	c := &Change{ID: req.ID(), App: req.App, Env: req.Env, Cluster: req.Cluster, Repo: req.Repo, PR: req.PR,
		Head: req.Head, Base: req.Base, Proposer: req.Proposer, ProposerKind: req.ProposerKind, Agent: req.Agent, TaskID: req.TaskID, Source: req.Source.clone(),
		Owner: req.Owner, Protected: req.Protected, TreeDigest: req.TreeDigest, Subject: subjectFor(req), Paths: append([]string(nil), req.Paths...),
		LinesChanged: req.LinesChanged, Objects: append([]ObjectChange(nil), req.Objects...), Checks: copyChecks(req.Checks),
		PolicyVersion: cl.Policy.Version, RepoPolicyDigest: cl.Policy.RepoPolicyDigest, PolicyRef: policyRefOf(req),
		Admission: copyAdmission(req.Admission), Tier: cl.Tier, Reasons: reasons,
		Requirement: cl.Requirement, State: "holding", CreatedAt: PyTime{now}, UpdatedAt: PyTime{now},
		ExpiresAt: PyTime{now.AddDate(0, 0, cl.Policy.TTLDays)}, RegisteredBy: registeredBy,
		Outage: cl.Policy.OutageFor(cl.Tier), Kind: kindRef(req), Description: req.Description, Firing: kindFiring(req, cl.Policy),
		ApplyPath: req.applyPath}
	c.OperationalClasses, c.ClassMapping = OperationalClasses(c, cl.Policy), OperationalClassMapping()
	return c.View()
}

func copyAdmission(a *Admission) *Admission {
	if a == nil {
		return nil
	}
	out := *a
	return &out
}

func copyChecks(m map[string]string) map[string]string {
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// FromRecord is Change.from_record: the row's jsonb back to a change.
func FromRecord(raw []byte) (*Change, error) {
	var c Change
	if err := json.Unmarshal(raw, &c); err != nil {
		return nil, fmt.Errorf("gate: change record: %w", err)
	}
	// A row stored before the core redacted model values may hold a URL's credentials: they are not shown. The row
	// itself is not rewritten here.
	for i := range c.Objects {
		for j, v := range c.Objects[i].Values {
			c.Objects[i].Values[j].From, c.Objects[i].Values[j].To = redactURL(v.From), redactURL(v.To)
		}
	}
	// The same for the address a model-change reason quotes: 0.64.0 to 0.73.0 hid only the login there, up to its first
	// "@", and not a signed link.
	for i, r := range c.Reasons {
		if r.Rule == "model-change" {
			c.Reasons[i].Subject = render.RedactQuoted(r.Subject)
		}
	}
	return c.View(), nil
}

// DeploymentAnswer is what a waiting GitHub deployment is told for a change in state: approved once cleared,
// rejected once it can never be, nothing while it holds.
func DeploymentAnswer(state string) *string {
	switch state {
	case StateCleared:
		return strp("approved")
	case StateHolding:
		return nil
	}
	return strp("rejected")
}

// AnswerDeployments settles the deployments waiting on c from its state; returns how many were answered now.
// answered_at is isoformat here (gate.answer_deployments), audit.iso in DeploymentRequested, as in gate.py.
func AnswerDeployments(c *Change, now time.Time) int {
	answer := DeploymentAnswer(c.State)
	if answer == nil {
		return 0
	}
	n := 0
	for i := range c.Deployments {
		d := &c.Deployments[i]
		if d.Answer == nil {
			at := pycompat.Isoformat(now)
			d.Answer, d.AnsweredAt, d.Delivered = strp(*answer), &at, false
			n++
		}
	}
	return n
}

// CheckReason is gate.check_reason.
func CheckReason(reason any) (string, error) {
	s, ok := reason.(string)
	if !ok || strings.TrimSpace(s) == "" {
		return "", gerr("DG-REASON", "a reason is required", "Say why, in a sentence; it is recorded.", 400)
	}
	if pycompat.Len(s) > MaxReason {
		return "", gerr("DG-REASON", fmt.Sprintf("the reason is longer than %d characters", MaxReason), "", 400)
	}
	return strings.TrimSpace(s), nil
}

// RoleFor is gate.role_for: which requirement a person satisfies, owner first, else outside.
func RoleFor(person string, groups map[string]bool, c *Change) (string, error) {
	if c.State != StateHolding {
		return "", gerr("DG-STATE", "this change is "+c.State, "", 409)
	}
	if roles := rolesBehind(person, c); len(roles) > 0 {
		// The proposer, a source pull request's author or merger, and the promoter cannot clear the change (rule
		// GATE-APPROVER-001's neighbour): who is compared as the approver rules compare names.
		m := "the proposer of a change cannot clear it"
		if len(roles) > 1 || roles[0] != "the proposer" {
			m = person + " is " + strings.Join(roles, " and ") + " of this change and cannot clear it"
		}
		return "", gerr("DG-PROPOSER", m, "Someone else from the owner group must: the people behind a change (proposer, source authors and mergers, promoter) never clear it.", 403)
	}
	for _, a := range c.Approvals {
		if a.Person == person && !a.forAnotherTree() {
			return "", gerr("DG-TWICE", person+" already cleared this change", "A second person is needed.", 409)
		}
	}
	req := c.RequirementObj()
	if req == nil {
		return "", gerr("DG-STATE", "this change needs no person", "", 409)
	}
	owner, outside := 0, 0
	for _, a := range c.Approvals {
		if !a.Counts() {
			continue // no longer counts: its seat is open again
		}
		switch a.Role {
		case "owner":
			owner++
		case "outside":
			outside++
		}
	}
	inOutside := false
	for _, g := range req.OutsideGroups {
		if groups[g] {
			inOutside = true
		}
	}
	// An empty owner group never matches: a person cannot be "in" a group nobody named (fail closed by construction).
	inOwner := req.OwnerGroup != "" && groups[req.OwnerGroup]
	if inOwner && owner < req.Owner {
		return "owner", nil
	}
	if inOutside && outside < req.Outside {
		return "outside", nil
	}
	if req.OwnerGroup == "" && owner < req.Owner {
		// No one can give an owner clear for an app without an owner group (clearance#408): say so, and how to fix it.
		return "", gerr("DG-NO-OWNER", fmt.Sprintf("app %s has no owner group, so no one can give its owner clear. Set the app's owner in the "+
			"directory (or CLEARANCE_GATE_OWNER_FALLBACK) and register the change again; a holding change takes the new owner.", c.App),
			"docs/directory.md, An app with no owner.", 403)
	}
	if inOwner || inOutside {
		which := "outside"
		if inOwner {
			which = "owner"
		}
		left := Requirement{Owner: max(req.Owner-owner, 0), Outside: max(req.Outside-outside, 0), OwnerGroup: req.OwnerGroup, OutsideGroups: req.OutsideGroups}
		return "", gerr("DG-FILLED", fmt.Sprintf("the %s requirement is already met; this change still needs %s", which, left.Words()), "", 409)
	}
	return "", gerr("DG-FORBIDDEN", forbiddenWords(person, req), "Only the app's owner group and the outside group may clear.", 403)
}

// forbiddenWords names the groups a person is in none of, and says so when there is no outside group (never "()").
func forbiddenWords(person string, req *Requirement) string {
	outside := "no outside group is configured"
	if len(req.OutsideGroups) > 0 {
		outside = "an outside group (" + strings.Join(req.OutsideGroups, ", ") + ")"
	}
	switch {
	case req.OwnerGroup != "" && len(req.OutsideGroups) > 0:
		return fmt.Sprintf("%s is in neither %s nor %s", person, req.OwnerGroup, outside)
	case req.OwnerGroup != "":
		return fmt.Sprintf("%s is not in %s, and %s", person, req.OwnerGroup, outside)
	case len(req.OutsideGroups) > 0:
		return fmt.Sprintf("%s is not in %s, and the change has no owner group", person, outside)
	}
	return fmt.Sprintf("%s may not clear: the change has no owner group and %s", person, outside)
}
