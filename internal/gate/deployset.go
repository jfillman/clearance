package gate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/jfillman/clearance/internal/pycompat"
	"github.com/jfillman/clearance/internal/store"
)

// maxDeployComment is how much of a comment GitHub gets (githubapp cuts the rest).
const maxDeployComment = 1024

// deployTarget is one change a deployment of a commit depends on: a change of the commit itself, or, linked, the change of
// another registration that answered this commit's: it had cleared the same tree, or it is of the same Terraform plan.
type deployTarget struct {
	*Change
	link *store.CommitChange // nil for a change of the commit itself
	at   time.Time           // when the commit got it: the change's registration, or the link's
	past bool                // the commit's own clearance has ended, and another version is known to run (pastClearance)
	runs bool                // a linked change past its end (ends) is known to be the version that runs (runsTree)
}

// answer is what the target alone says. A linked change counts only while it is cleared, not past its end (ends) unless it is known to run, and of the
// target the commit was registered for (a plan's change is found by its workspace and digest only). One that holds rejects: a deployment waits only
// on changes of its own commit, whose clearing wakes it.
func (t deployTarget) answer(now time.Time) string {
	if t.link != nil && (t.State != StateCleared || (!ends(t.Change).After(now) && !t.runs) || t.elsewhere()) {
		return "rejected"
	}
	if t.past {
		return "rejected"
	}
	if a := DeploymentAnswer(t.State); a != nil {
		return *a
	}
	return ""
}

// pastClearance is whether c, cleared, is past its horizon while its target is known to run another version. The horizon and not
// expires_at: people may clear a change late in its hold. Without a known running version the clearance counts as before, so a
// target whose deployments report no outcome is not covered, and neither are a Terraform plan and a pack's kind, which have none.
//
// The target's row says what was applied last. The same tree is the same version, whichever change it was applied for. A row
// that says "not in time" does not tell a version that was applied too late, and runs, from one that another tree has replaced
// since: it is replaced when the last apply of its change was in time.
func pastClearance(ctx context.Context, r store.Reader, c *Change, now time.Time) (bool, error) {
	if c.State != StateCleared || !isTree(c) || !now.After(horizon(c)) {
		return false, nil
	}
	l, err := r.LastApplied(ctx, c.Cluster, c.Env, c.App)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("gate: the version that runs: %w", err)
	}
	if applied(c) && c.Outcome.Seq > l.Seq {
		return false, nil // the row is older than c's own apply (runs)
	}
	v := c
	if l.ChangeID != c.ID {
		if v, err = load(ctx, r, l.ChangeID); err != nil {
			return false, err
		}
		if !sameTree(v, c) {
			return true, nil
		}
	}
	if l.InTime == nil || *l.InTime || !applied(v) {
		return false, nil
	}
	at, err := pycompat.ParseIsoformat(v.Outcome.At)
	return err == nil && !at.After(horizon(v)), nil
}

// sameTree is whether both bind one tree. v is nil when it is not stored.
func sameTree(v, c *Change) bool {
	return v != nil && !Unbound(c.TreeDigest) && bareHex(v.TreeDigest) == bareHex(c.TreeDigest)
}

// runsTree is whether c's target is known to run c's tree, applied in time for c or for another change. A linked change past its
// end counts only then. It gets no benefit of the doubt, as the commit's own change does in pastClearance: a target without
// a row, or with one that does not say "in time", says nothing for it.
func runsTree(ctx context.Context, r store.Reader, c *Change) (bool, error) {
	if !isTree(c) {
		return false, nil
	}
	l, err := r.LastApplied(ctx, c.Cluster, c.Env, c.App)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("gate: the version that runs: %w", err)
	}
	if !running(&l) || l.ChangeID == c.ID {
		return running(&l), nil
	}
	v, err := load(ctx, r, l.ChangeID)
	return err == nil && sameTree(v, c), err
}

// elsewhere: the linked change was registered for another application, environment or cluster than the commit was.
func (t deployTarget) elsewhere() bool {
	return t.link != nil && (t.App != t.link.App || t.Env != t.link.Env || t.Cluster != t.link.Cluster)
}

// targetOf is the kind and, for a Terraform plan, its workspace, as a JSON array. It is stored (store.CommitChange.Target), so
// the encoding stays as it is.
func targetOf(s *Subject) string {
	key := []string{KindManifestTree}
	if s != nil && s.Kind != "" {
		key[0] = s.Kind
		if s.Kind == KindTerraformPlan && s.Workspace != nil {
			key = append(key, s.Workspace.Backend, s.Workspace.Key, s.Workspace.Name)
		}
	}
	raw, _ := json.Marshal(key)
	return string(raw)
}

// group is what the target deploys for this commit: the application, the cluster, the kind and a plan's workspace.
func (t deployTarget) group() [3]string {
	if t.link != nil {
		return [3]string{t.link.App, t.link.Cluster, t.link.Target}
	}
	return [3]string{t.App, t.Cluster, targetOf(t.Subject)}
}

// label names the target in a comment.
func (t deployTarget) label() string {
	app, cluster := t.group()[0], t.group()[1]
	l := app
	if cluster != "" {
		l += " on " + cluster
	}
	if s := t.Subject; s != nil && s.Kind != "" && s.Kind != KindManifestTree {
		l += " (" + s.Kind
		if s.Workspace != nil {
			l += " " + s.Workspace.Key
		}
		l += ")"
	}
	return clip(l, 120)
}

func (t deployTarget) plan() bool { return t.Subject != nil && t.Subject.Kind == KindTerraformPlan }

// source says, for a linked change, whose it is: "commit bbbbbbb has the tree cleared as ch-... at aaaaaaa".
func (t deployTarget) source(head string) string {
	what, how := "tree", "registered"
	if t.plan() {
		what = "plan"
	}
	if t.ClearedBy != nil && *t.ClearedBy != "" {
		how = "cleared"
	}
	return fmt.Sprintf("commit %s has the %s %s as %s at %s", pycompat.Truncate(head, 7), what, how, t.ID, pycompat.Truncate(t.Head, 7))
}

// approvers are who cleared the change, for a record of the deployment. A clearing that does not count names nobody.
func (t deployTarget) approvers(now time.Time) map[string]any {
	if t.answer(now) == "rejected" {
		return nil
	}
	return approverFields(t.Change)
}

// deploySet is everything a deployment of head to an environment depends on, oldest change first.
type deploySet struct {
	head string
	now  time.Time
	all  []deployTarget
}

// deploySetOf reads the changes of the commit and the ones it is linked to. A change of the commit itself wins over a link
// of the same group. written are the changes this transaction holds, by id: they are used instead of
// a second copy, so an answer shows on the change the operation returns.
func deploySetOf(ctx context.Context, r store.Reader, repo, head, env string, now time.Time, written map[string]*Change) (deploySet, error) {
	d := deploySet{head: head, now: now}
	changes, err := loadAll(r.ChangesForHead(ctx, repo, head))
	if err != nil {
		return d, err
	}
	own, byID := map[[3]string]bool{}, map[string]*Change{}
	for _, c := range changes {
		if c.Env != env {
			continue
		}
		if held := written[c.ID]; held != nil {
			c = held
		}
		t := deployTarget{Change: c, at: c.CreatedAt.Time}
		if t.past, err = pastClearance(ctx, r, c, now); err != nil {
			return d, err
		}
		own[t.group()], byID[c.ID] = true, c
		d.all = append(d.all, t)
	}
	links, err := r.CommitChanges(ctx, repo, head)
	if err != nil {
		return d, err
	}
	for _, l := range links {
		if l.Env != env || own[[3]string{l.App, l.Cluster, l.Target}] {
			continue
		}
		c := byID[l.ChangeID] // one change can answer for two targets
		if c == nil {
			c = written[l.ChangeID]
		}
		if c == nil {
			if c, err = load(ctx, r, l.ChangeID); err != nil {
				return d, err
			}
		}
		if c == nil {
			return d, fmt.Errorf("change %s, which answered the registration of commit %s, is not stored", l.ChangeID, pycompat.Truncate(head, 7))
		}
		byID[c.ID] = c
		t := deployTarget{Change: c, link: &l, at: l.At}
		if c.State == StateCleared && !ends(c).After(now) && !t.elsewhere() {
			if t.runs, err = runsTree(ctx, r, c); err != nil {
				return d, err
			}
		}
		d.all = append(d.all, t)
	}
	sort.SliceStable(d.all, func(i, j int) bool { return d.all[i].CreatedAt.Before(d.all[j].CreatedAt.Time) })
	return d, nil
}

// with are the targets that say answer. An ended change does not count once its group has a newer change that holds or is
// cleared; an older one that holds does, because it may be separate work.
func (d deploySet) with(answer string) []deployTarget {
	var out []deployTarget
	for _, t := range d.all {
		if t.answer(d.now) != answer {
			continue
		}
		if answer == "rejected" && slices.ContainsFunc(d.all, func(n deployTarget) bool {
			return n.group() == t.group() && n.CreatedAt.After(t.CreatedAt.Time) && n.answer(d.now) != "rejected"
		}) {
			continue
		}
		out = append(out, t)
	}
	return out
}

// judge is the rule: one change that can never be cleared rejects the deployment at once; else one that holds makes it wait
// (nil); else, all of them cleared, it is approved. on are the changes that decided it. The set is not empty.
func (d deploySet) judge() (answer *string, on []deployTarget) {
	if on = d.with("rejected"); len(on) > 0 {
		return strp("rejected"), on
	}
	if on = d.with(""); len(on) > 0 {
		return nil, on
	}
	return strp("approved"), d.with("approved")
}

// onlySuperseded: a commit whose own changes were all replaced by newer commits' is answered as one with no change.
func (d deploySet) onlySuperseded() bool {
	return !slices.ContainsFunc(d.all, func(t deployTarget) bool { return t.link != nil || t.State != StateSuperseded })
}

// replaced is the comment for a commit with superseded changes only. To register the commit again gives the same changes, also
// when its tree was cleared under another commit since. Only a plan can be made anew for the same commit.
func (d deploySet) replaced(environment string) string {
	by, out := "a newer commit", "push a new commit"
	if s := deref(d.all[len(d.all)-1].SupersededBy); s != "" {
		by += " (" + pycompat.Truncate(s, 7) + ")"
	}
	if !slices.ContainsFunc(d.all, func(t deployTarget) bool { return !t.plan() }) {
		out = "make a new plan and register it, or push a new commit"
	}
	return fmt.Sprintf("%s replaced %s for %s, and registering it again does not change that; %s", by, pycompat.Truncate(d.head, 7), environment, out)
}

// target is c in the set; a linked change that the commit's registrations no longer name stands as it is.
func (d deploySet) target(c *Change) deployTarget {
	if i := slices.IndexFunc(d.all, func(t deployTarget) bool { return t.ID == c.ID }); i >= 0 {
		return d.all[i]
	}
	t := deployTarget{Change: c}
	if c.Head != d.head {
		t.link = &store.CommitChange{Repo: c.Repo, Head: d.head, Env: c.Env, App: c.App, Cluster: c.Cluster, Target: targetOf(c.Subject), ChangeID: c.ID}
	}
	return t
}

// behind are the changes an answer already given stands on: what blocks, for a rejection, and for an approval every change
// that was there when it was given. c, which keeps the entry, stands in when nothing else does.
func (d deploySet) behind(c *Change, entry Deployment) []deployTarget {
	var on []deployTarget
	switch deref(entry.Answer) {
	case "":
		on = d.with("")
	case "approved":
		at, err := pycompat.ParseIsoformat(deref(entry.AnsweredAt))
		for _, t := range d.all {
			// answered_at may be in whole seconds
			if t.ID == c.ID || (err == nil && !t.at.Truncate(time.Second).After(at) && t.ClearedBy != nil && *t.ClearedBy != "") {
				on = append(on, t)
			}
		}
		if !slices.ContainsFunc(on, func(t deployTarget) bool { return t.ID == c.ID }) {
			on = append(on, d.target(c))
		}
		return on
	default:
		on = d.with("rejected")
	}
	if len(on) == 0 {
		on = []deployTarget{d.target(c)}
	}
	return on
}

// missingFrom is whether on has a change that l lacks.
func missingFrom(l, on []deployTarget) bool {
	return slices.ContainsFunc(on, func(t deployTarget) bool {
		return !slices.ContainsFunc(l, func(o deployTarget) bool { return o.ID == t.ID })
	})
}

// result is the result text of a record about target i of n.
func (d deploySet) result(runID int64, environment, word string, t deployTarget, i, n int) string {
	s := fmt.Sprintf("deployment run %d to %s: %s", runID, environment, word)
	if n > 1 {
		s += fmt.Sprintf(" (change %d of %d)", i+1, n)
	}
	if t.link != nil {
		s += "; " + t.source(d.head)
	}
	return s
}

// comment is what GitHub shows on the run. on are the changes behind the answer. A deployment with one change says it in a
// sentence; one with several names each of on, as many as fit, and how to keep applications apart.
func (d deploySet) comment(answer *string, on []deployTarget) string {
	if len(d.all) <= 1 && len(on) == 1 {
		t := on[0]
		s := ""
		switch deref(answer) {
		case "approved":
			s = fmt.Sprintf("Cleared by %s (tier %d). Clearance change `%s`.", t.by(), t.Tier, t.ID)
		case "rejected":
			s = fmt.Sprintf("Not cleared: %s. Clearance change `%s`.", t.why(d), t.ID)
		default:
			return fmt.Sprintf("Held for people (tier %d): %s. Clearance change `%s`; this deployment goes as soon as it is cleared.", t.Tier, t.words(), t.ID)
		}
		if t.link != nil {
			says := t.source(d.head)
			s += " C" + says[1:] + "."
		}
		return s
	}
	var start, end string
	item := func(t deployTarget) string { return "" }
	const apart = " Every change of a commit must be cleared. One GitHub environment for each application keeps them apart."
	switch deref(answer) {
	case "approved":
		start = "Cleared: "
		item = func(t deployTarget) string { return fmt.Sprintf("%s by %s (tier %d)", t.label(), t.by(), t.Tier) }
	case "rejected":
		start, end = fmt.Sprintf("Not cleared: %d of %d changes. ", len(on), len(d.all)), apart
		item = func(t deployTarget) string { return t.label() + ": " + clip(t.why(d), 320) }
	default:
		start, end = fmt.Sprintf("Held for people: %d of %d changes. ", len(on), len(d.all)), " This deployment goes as soon as all are cleared."+apart
		item = func(t deployTarget) string {
			return fmt.Sprintf("%s (tier %d): %s", t.label(), t.Tier, clip(t.words(), 240))
		}
	}
	s, room := start, maxDeployComment-pycompat.Len(end)-len("; and 1000000 more.")
	for i, t := range on {
		next := item(t) + ", change `" + t.ID + "`"
		if t.link != nil {
			what := "tree"
			if t.plan() {
				what = "plan"
			}
			next += " of commit " + pycompat.Truncate(t.Head, 7) + ", which has the same " + what
		}
		if i > 0 {
			next = "; " + next
		}
		if pycompat.Len(s)+pycompat.Len(next) > room {
			s += fmt.Sprintf("; and %d more", len(on)-i)
			break
		}
		s += next
	}
	return s + "." + end
}

func clip(s string, n int) string {
	if pycompat.Len(s) <= n {
		return s
	}
	return pycompat.Truncate(s, n-1) + "…"
}

func (t deployTarget) by() string {
	if t.ClearedBy != nil && *t.ClearedBy != "" {
		return *t.ClearedBy
	}
	return "policy"
}

func (t deployTarget) words() string {
	if req := t.RequirementObj(); req != nil {
		return req.Words()
	}
	return "a person must clear it"
}

// why is why the target does not let the deployment go.
func (t deployTarget) why(d deploySet) string {
	var why string
	if t.elsewhere() {
		// The plan's change id has no commit and no target in it: the same file gives the same change again, a new plan its own.
		of := fmt.Sprintf("Terraform plan %s was registered for %s, ", t.ID, clip(strings.TrimSuffix(t.App+"/"+t.Env+" on "+t.Cluster, " on "), 80))
		if t.Env != t.link.Env {
			of += "not for this environment. "
			if t.Subject.Workspace != nil && t.Subject.Workspace.Backend == "remote" { // registered by the HCP Terraform run task
				return of + "Start a new run in HCP Terraform for this environment"
			}
			return of + "Make a new plan for this environment and register it with `clearance hold --env " + clip(t.link.Env, 40) + "`"
		}
		return of + "not for " + clip(strings.TrimSuffix(t.link.App+" on "+t.link.Cluster, " on "), 60) + ". Make a new plan for it and register that with `clearance hold`"
	}
	switch t.State {
	case StateHolding:
		if t.link == nil {
			return t.State
		}
		return fmt.Sprintf("held for people under commit %s; %s", pycompat.Truncate(t.Head, 7), planHeldAgain)
	case StateCleared:
		if t.past {
			return "its clearance has ended and another version runs there; push a new commit and have it cleared"
		}
		if t.link == nil || t.runs || ends(t.Change).After(d.now) { // the answer was given before
			again := askAgain
			if t.link != nil && t.plan() {
				again = planClearedAgain
			}
			return "it was not cleared when GitHub asked; " + again
		}
		why = "its clearance has expired"
	case StateDenied:
		why = fmt.Sprintf("denied by %s: %s", pycompat.Str(strOrNil(t.DeniedBy)), pycompat.Str(strOrNil(t.DenyReason)))
	case StateExpired:
		if t.link != nil {
			why = "it expired before it was cleared"
			break
		}
		return "it expired before it was cleared; registering this commit again does not renew it, so push a new commit"
	case StateSuperseded:
		why = fmt.Sprintf("a newer commit (%s) replaced it", pycompat.Truncate(deref(t.SupersededBy), 7))
	case StateDegraded:
		why = "it landed while Clearance was unreachable, before it was cleared"
	case StateException:
		kind := "an exception"
		if t.Ended != nil && t.Ended.Kind != "" {
			kind = "an exception (" + t.Ended.Kind + ")"
		}
		why = kind + " was recorded against it"
	default:
		why = t.State
	}
	if t.link != nil && t.plan() {
		why += "; make a new plan and register it" // the same plan is the same change
	} else if t.link != nil {
		// Registered again, the commit gets a change of its own, unless the tree is cleared under yet another commit.
		why += "; register commit " + pycompat.Truncate(d.head, 7) + " again, or push a new commit"
	}
	return why
}

// How a deployment that was rejected is asked for again: the next request of the run is judged afresh. For a Terraform plan held
// under another commit, the failed jobs alone take the same plan file, whose change is cleared by then.
const (
	askAgain         = "run this again"
	planHeldAgain    = "run this again once it is cleared (\"Re-run failed jobs\" keeps the plan)"
	planClearedAgain = "run this again (\"Re-run failed jobs\" keeps the plan)"
)

// deployKey is a commit and the environment it is deployed to.
type deployKey struct{ repo, head, env string }

// settle notes that c moved: what waits on its commit is judged at the end of the transaction (answerDeployments), when every
// change is as it will be stored.
func (w *writer) settle(c *Change) {
	w.settleCommit(deployKey{c.Repo, c.Head, c.Env})
	// What c cleared or still holds rejects no commit that is linked to it: a deployment never waits on a linked change.
	if c.State != StateCleared && c.State != StateHolding && !slices.Contains(w.ended, c.ID) {
		w.ended = append(w.ended, c.ID)
	}
}

func (w *writer) settleCommit(k deployKey) {
	if !slices.Contains(w.settled, k) {
		w.settled = append(w.settled, k)
	}
}

// answerDeployments answers the deployments that wait on the commits of the changes that moved, and on the commits linked to one
// that ended, each from every change of its commit. A waiting entry is always on a change of the commit itself: a linked change
// never makes a deployment wait.
func (w *writer) answerDeployments() {
	for _, id := range w.ended {
		if w.err != nil {
			return
		}
		linked, err := w.tx.HoldingLinkedTo(w.ctx, id)
		if err != nil {
			w.err = err
			return
		}
		for _, k := range linked {
			w.settleCommit(deployKey{k.Repo, k.Head, k.Env})
		}
	}
	for _, k := range w.settled {
		if w.err != nil {
			return
		}
		d, err := deploySetOf(w.ctx, w.tx, k.repo, k.head, k.env, w.now, w.written)
		if err != nil {
			w.err = err
			return
		}
		if len(d.all) == 0 {
			continue
		}
		answer, _ := d.judge()
		if answer == nil {
			continue
		}
		for _, t := range d.all {
			if t.link != nil {
				continue
			}
			if n := AnswerDeployments(t.Change, *answer, w.now); n > 0 {
				w.answered += n
				w.put(t.Change)
			}
		}
	}
}

// linkCommit remembers that the registration req was answered with c, when c is not the commit's own change for that target.
// It is called once the registration's own checks have passed.
func (w *writer) linkCommit(req ChangeRequest, c *Change) error {
	if c.Head == req.Head && c.App == req.App && c.Env == req.Env && c.Cluster == req.Cluster {
		return nil
	}
	link := store.CommitChange{Repo: req.Repo, Head: req.Head, Env: req.Env, App: req.App, Cluster: req.Cluster, Target: targetOf(c.Subject),
		ChangeID: c.ID, At: w.now}
	links, err := w.tx.CommitChanges(w.ctx, req.Repo, req.Head)
	if err != nil {
		return err
	}
	for _, l := range links {
		if l.Env != link.Env || l.App != link.App || l.Cluster != link.Cluster || l.Target != link.Target {
			continue
		}
		if l.ChangeID == c.ID {
			return nil
		}
		old, err := load(w.ctx, w.tx, l.ChangeID)
		if err != nil {
			return err
		}
		if old == nil {
			return nil
		}
		if moves, err := linkMoves(w.ctx, w.tx, old, c, w.now); err != nil || !moves {
			return err
		}
	}
	if err := w.tx.PutCommitChange(w.ctx, link); err != nil {
		return err
	}
	w.settleCommit(deployKey{link.Repo, link.Head, link.Env}) // a run of the commit may wait already
	return nil
}

// linkMoves: a later registration may move a commit's link from old to c, for the same target. From a live, cleared change the link
// follows the last registration, whatever c's state is: what was registered last is what is deployed. From one that expired or is
// past its horizon only to a live, cleared one, and from a superseded one only to one cleared after that: an older clearing of the same tree
// must not bring back a commit that a newer push had replaced. Never away from a change that people or an event stopped, or that
// still holds.
func linkMoves(ctx context.Context, r store.Reader, old, c *Change, now time.Time) (bool, error) {
	live, err := counts(ctx, r, c, now)
	if err != nil {
		return false, err
	}
	switch old.State {
	case StateCleared:
		if live {
			return true, nil
		}
		return counts(ctx, r, old, now)
	case StateExpired:
		return live, nil
	case StateSuperseded:
		return live && c.DecidedAt != nil && old.DecidedAt != nil && c.DecidedAt.After(old.DecidedAt.Time), nil
	}
	return false, nil
}
