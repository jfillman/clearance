package gate

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jfillman/clearance/client"
	"github.com/jfillman/clearance/internal/describe"
	gatecore "github.com/jfillman/clearance/internal/gate"
	"github.com/jfillman/clearance/internal/pycompat"
	"github.com/jfillman/clearance/internal/token"
	"github.com/jfillman/clearance/sdk/gate/internal/coretest"
)

// ---- the golden vectors (refinement 7) ------------------------------------------------------------------------------

func readVectors(t *testing.T, name string, into any) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "schemas", "vectors", name))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, into); err != nil {
		t.Fatal(err)
	}
}

func TestCanonicalVectors(t *testing.T) {
	var v struct {
		Cases []struct{ Name, Input, Canonical, SHA256 string } `json:"cases"`
	}
	readVectors(t, "canon-v1.json", &v)
	if len(v.Cases) < 10 {
		t.Fatalf("%d cases", len(v.Cases))
	}
	for _, c := range v.Cases {
		got, err := CanonicalJSON([]byte(c.Input))
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		if string(got) != c.Canonical {
			t.Errorf("%s: %s, want %s", c.Name, got, c.Canonical)
		}
	}
}

func TestMerkleVectors(t *testing.T) {
	var v struct {
		Cases []struct {
			Name        string       `json:"name"`
			Description *Description `json:"description"`
			ItemDigests []string     `json:"itemDigests"`
			FactsDigest string       `json:"factsDigest"`
			Root        string       `json:"root"`
			Proofs      []Inclusion  `json:"proofs"`
		} `json:"cases"`
	}
	readVectors(t, "merkle-v1.json", &v)
	if len(v.Cases) < 3 {
		t.Fatalf("%d cases", len(v.Cases))
	}
	for _, c := range v.Cases {
		d := c.Description
		root, err := Root(d.Items, d.Subject.Facts)
		if err != nil || root != c.Root || d.Subject.Root != c.Root {
			t.Errorf("%s: root %s %v, want %s", c.Name, root, err, c.Root)
		}
		if f, err := FactsDigest(d.Subject.Facts); err != nil || f != c.FactsDigest {
			t.Errorf("%s: facts digest %s %v", c.Name, f, err)
		}
		for i, it := range d.Items {
			if dg, err := ItemDigest(it); err != nil || dg != c.ItemDigests[i] {
				t.Errorf("%s: item %d digest %s %v", c.Name, i, dg, err)
			}
			p, err := d.ProveItem(i)
			if err != nil || !reflect.DeepEqual(p, c.Proofs[i]) {
				t.Errorf("%s: item %d proof %+v %v", c.Name, i, p, err)
			}
			if err := VerifyItem(c.Root, it, c.Proofs[i]); err != nil {
				t.Errorf("%s: item %d: %v", c.Name, i, err)
			}
		}
		if len(d.Items) > 0 {
			moved := d.Items[0]
			moved.Op = OpDelete
			if moved.Op == d.Items[0].Op {
				moved.Op = OpCreate
			}
			if VerifyItem(c.Root, moved, c.Proofs[0]) == nil {
				t.Errorf("%s: a changed item verifies", c.Name)
			}
		}
	}
}

// ---- the registration: the core's own mapping, inverted ---------------------------------------------------------

// Every registration in the core's subject corpus, described by the core and registered back through the SDK,
// describes to the same thing: the SDK's request is the inverse of the core's description.
func TestRegistrationIsTheInverseOfTheCoresDescription(t *testing.T) {
	f, err := os.Open(filepath.Join("..", "..", "testdata", "golden", "subjects.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<24)
	n := map[string]int{}
	for sc.Scan() {
		var c struct {
			Name    string `json:"name"`
			Request any    `json:"request"`
		}
		if err := json.Unmarshal(sc.Bytes(), &c); err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(c.Request)
		v, _ := pycompat.Decode(bytes.NewReader(raw))
		req, err := gatecore.ParseRequest(v)
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		d, err := gatecore.Describe(req)
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		if d == nil {
			continue // a definition release has no description
		}
		p := Provenance{Proposer: req.Proposer, ProposerKind: req.ProposerKind, Checks: map[string]string(req.Checks)}
		sent, err := changeRequest(d, p)
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		raw, _ = json.Marshal(sent)
		v, _ = pycompat.Decode(bytes.NewReader(raw))
		back, err := gatecore.ParseRequest(v)
		if err != nil {
			t.Fatalf("%s: the core refuses the SDK's request: %v\n%s", c.Name, err, raw)
		}
		d2, err := gatecore.Describe(back)
		if err != nil {
			t.Fatal(err)
		}
		a, _ := d.MarshalCanonical()
		b, _ := d2.MarshalCanonical()
		if !bytes.Equal(a, b) {
			t.Errorf("%s:\n%s\n%s", c.Name, a, b)
		}
		n[d.Subject.Kind]++
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	if n[KindManifestTree] < 10 || n[KindTerraformPlan] < 5 {
		t.Fatalf("too few cases: %v", n)
	}
}

// A description built from Go types (not decoded from JSON) registers the same as its JSON.
func TestRegistrationReadsGoTypedFactsAndAttrs(t *testing.T) {
	d := &Description{
		Subject: Subject{Kind: KindTerraformPlan, Version: 1, RootFn: RootPlan1, Root: strings.Repeat("a", 64),
			Facts: map[string]any{"planJsonDigest": strings.Repeat("b", 64), "variableSetDigest": strings.Repeat("c", 64),
				"workspace": map[string]string{"backend": "s3", "key": "net/terraform.tfstate", "name": "prod"},
				"versions":  map[string]any{"terraform": "1.9.0", "providers": map[string]string{"registry.terraform.io/hashicorp/aws": "5.0.0"}},
				"targeted":  true}},
		Target:      Target{Environment: "prod", App: "net"},
		Items:       []Item{{Type: "aws_vpc", ID: "aws_vpc.main", Op: OpUpdate, Attrs: map[string]any{"actions": []string{"update"}}}},
		Source:      Source{Repo: "example/net", Commit: head('a')},
		DescribedBy: DescribedBy{Provider: "p"},
	}
	req, err := changeRequest(d, Provenance{Proposer: "user:dana"})
	if err != nil {
		t.Fatal(err)
	}
	s := req.Subject
	if s.Workspace.Name != "prod" || s.Versions.Providers["registry.terraform.io/hashicorp/aws"] != "5.0.0" || !s.Targeted ||
		len(s.Resources) != 1 || strings.Join(s.Resources[0].Actions, ",") != "update" {
		t.Fatalf("%+v", s)
	}
}

func TestRegistrationRefusesWhatTheCoreCannotTake(t *testing.T) {
	g := tree(head('a'), "pass")
	other := g.d
	other.Subject = Subject{Kind: "io.example.db-migration", Version: 1, RootFn: RootMerkle1}
	other.Items = []Item{{Type: "table", ID: "public.t", Op: OpDelete}}
	other.Subject.Root, _ = Root(other.Items, nil)
	// A kind loaded from a pack registers as its description, with no treeDigest key (SDK-8).
	req, err := changeRequest(&other, g.p)
	if err != nil || req.Description == nil || req.Description.Subject.Root != other.Subject.Root || req.Subject != nil {
		t.Fatalf("a third-party kind: %+v %v", req, err)
	}
	if raw, _ := json.Marshal(req); strings.Contains(string(raw), "treeDigest") || !strings.Contains(string(raw), `"description":`) {
		t.Fatalf("the wire request: %s", raw)
	}
	wrongRoot := other
	wrongRoot.Subject.Root = strings.Repeat("0", 64)
	if _, err := changeRequest(&wrongRoot, g.p); !errors.Is(err, describe.ErrRootMismatch) {
		t.Fatalf("a wrong merkle/1 root: %v", err)
	}
	bad := g.d
	bad.Items = append([]Item{}, bad.Items...)
	bad.Items[0].Op = "patch"
	if _, err := changeRequest(&bad, g.p); err == nil {
		t.Fatal("an unknown op")
	}
	if _, err := changeRequest(&g.d, Provenance{}); err == nil {
		t.Fatal("no proposer")
	}
}

// ---- configuration ---------------------------------------------------------------------------------------------

func TestNewRefusesAMissingOutboxAndALooserOutage(t *testing.T) {
	core := ClientOptions{BaseURL: "http://127.0.0.1:1", Token: client.StaticToken("x"), Provider: "p"}
	dir := t.TempDir()
	file := filepath.Join(dir, "f")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for name, cfg := range map[string]Config{
		"no outbox":            {Core: core},
		"missing outbox":       {Core: core, OutboxDir: filepath.Join(dir, "nope")},
		"a file":               {Core: core, OutboxDir: file},
		"no provider":          {Core: ClientOptions{BaseURL: core.BaseURL}, OutboxDir: dir},
		"tier 2 allowed":       {Core: core, OutboxDir: dir, Outage: map[int]OutageAction{2: OutageAllowAndRecord}},
		"tier 5":               {Core: core, OutboxDir: dir, Outage: map[int]OutageAction{5: OutageHold}},
		"an unknown action":    {Core: core, OutboxDir: dir, Outage: map[int]OutageAction{1: "maybe"}},
		"a bad core URL":       {Core: ClientOptions{BaseURL: "ftp://x", Provider: "p"}, OutboxDir: dir},
		"tier 3 allowed again": {Core: core, OutboxDir: dir, Outage: map[int]OutageAction{3: OutageAllowAndRecord}},
	} {
		if _, err := New(cfg); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if runtime.GOOS != "windows" && os.Getuid() != 0 {
		ro := t.TempDir()
		if err := os.Chmod(ro, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(ro, 0o700) })
		if _, err := New(Config{Core: core, OutboxDir: ro}); err == nil {
			t.Error("a read-only outbox: accepted")
		}
	}
	r, err := New(Config{Core: core, OutboxDir: dir, Outage: map[int]OutageAction{1: OutageHold}})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		tier   int
		change string
		want   OutageAction
	}{{-1, "", OutageHold}, {0, "", OutageAllowAndRecord}, {0, "hold", OutageHold}, {1, "allow-and-record", OutageHold},
		{2, "", OutageHold}, {0, "something-new", OutageHold}} {
		if got := r.outageAction(c.tier, c.change); got != c.want {
			t.Errorf("tier %d change %q: %s", c.tier, c.change, got)
		}
	}
}

// ---- the outbox, on its own ------------------------------------------------------------------------------------

func TestOutboxOrderAndRecovery(t *testing.T) {
	dir := t.TempDir()
	o, err := openOutbox(dir)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 12; i++ {
		if _, err := o.put(client.RecordRequest{Kind: "deploy.exception", Record: client.ProviderEvent{Result: client.String(string(rune('a' + i)))}}, "p"); err != nil {
			t.Fatal(err)
		}
	}
	// A write cut short by a crash is a .tmp file: it is not a report, and it is cleared at the next open.
	if err := os.WriteFile(filepath.Join(dir, outboxTmp+"x"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-time.Hour)
	if err := os.Chtimes(filepath.Join(dir, outboxTmp+"x"), old, old); err != nil {
		t.Fatal(err)
	}
	// A young one may be another runner's write in progress: it stays.
	if err := os.WriteFile(filepath.Join(dir, outboxTmp+"y"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	o2, err := openOutbox(dir)
	if err != nil {
		t.Fatal(err)
	}
	names, _ := o2.pending()
	if len(names) != 12 || o2.next != 13 {
		t.Fatalf("%v next %d", names, o2.next)
	}
	ids := map[string]bool{}
	for i, n := range names {
		req, err := o2.read(n)
		if err != nil || *req.Record.Result != string(rune('a'+i)) {
			t.Fatalf("%s: %+v %v", n, req, err)
		}
		id, _ := req.Record.Source["event_id"].(string)
		if id == "" || ids[id] || req.Record.Source["name"] != "p" {
			t.Fatalf("%s: source %v", n, req.Record.Source)
		}
		ids[id] = true
	}
	if _, err := os.Stat(filepath.Join(dir, outboxTmp+"x")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("the cut-short write is still there")
	}
	if _, err := os.Stat(filepath.Join(dir, outboxTmp+"y")); err != nil {
		t.Fatal("a young temporary file was removed")
	}
	// Two runners on one directory: both number their reports 13 to 15, and neither overwrites the other.
	a, _ := openOutbox(dir)
	b, _ := openOutbox(dir)
	for i := 0; i < 3; i++ {
		if _, err := a.put(client.RecordRequest{Kind: "deploy.exception"}, "a"); err != nil {
			t.Fatal(err)
		}
		if _, err := b.put(client.RecordRequest{Kind: "deploy.exception"}, "b"); err != nil {
			t.Fatal(err)
		}
	}
	if all, _ := a.pending(); len(all) != 18 {
		t.Fatalf("%d reports, want 18", len(all))
	}

	// A rejected report keeps its number taken: a new report is numbered after it (15, in rejected/, is the highest).
	all, _ := o2.pending()
	if err := o2.reject(all[len(all)-1]); err != nil {
		t.Fatal(err)
	}
	if err := o2.remove(all[len(all)-2]); err != nil {
		t.Fatal(err)
	}
	o3, _ := openOutbox(dir)
	if o3.next != 16 {
		t.Fatalf("next %d", o3.next)
	}
}

// Two runners that opened one empty directory start at the same seq. Once the first's report has left (sent or
// refused), the second's report of that seq must neither take its place in rejected/ nor be removed by its send.
func TestOutboxNamesAreNeverReused(t *testing.T) {
	dir := t.TempDir()
	a, _ := openOutbox(dir)
	b, _ := openOutbox(dir)
	ra, err := a.put(client.RecordRequest{Kind: "deploy.exception"}, "a")
	if err != nil {
		t.Fatal(err)
	}
	if err := a.reject(ra); err != nil {
		t.Fatal(err)
	}
	rb, err := b.put(client.RecordRequest{Kind: "deploy.exception"}, "b")
	if err != nil {
		t.Fatal(err)
	}
	if sa, _ := outboxSeq(ra); rb == ra || sa != 1 {
		t.Fatalf("names %s and %s", ra, rb)
	}
	if err := b.reject(rb); err != nil {
		t.Fatal(err)
	}
	rej, _ := os.ReadDir(filepath.Join(dir, outboxRejected))
	if len(rej) != 2 {
		t.Fatalf("%d reports in rejected/, want 2", len(rej))
	}
	// A sent report of seq 2 is removed; the other runner's seq 2 stays pending.
	sa, _ := a.put(client.RecordRequest{Kind: "deploy.exception"}, "a")
	sb, _ := b.put(client.RecordRequest{Kind: "deploy.exception"}, "b")
	if err := a.remove(sa); err != nil {
		t.Fatal(err)
	}
	if left, _ := b.pending(); len(left) != 1 || left[0] != sb {
		t.Fatalf("pending %v, want [%s]", left, sb)
	}
}

// A pending file that is not a report never will be: a flush moves it to rejected/ and goes on.
func TestOutboxUnreadableReportMovesAside(t *testing.T) {
	dir := t.TempDir()
	o, _ := openOutbox(dir)
	bad := fmt.Sprintf("%020d-%016x%s", 1, 0, outboxExt)
	if err := os.WriteFile(filepath.Join(dir, bad), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	r := &Runner{box: o}
	out, err := r.flush(context.Background())
	if err == nil || out[bad] == nil {
		t.Fatalf("flush: %v %v", out, err)
	}
	if !o.rejected(bad) {
		t.Fatal("the unreadable report is not in rejected/")
	}
	if left, _ := o.pending(); len(left) != 0 {
		t.Fatalf("pending %v", left)
	}
}

// ---- workload sign-in ------------------------------------------------------------------------------------------

func TestSignIn(t *testing.T) {
	ctx := context.Background()
	f := filepath.Join(t.TempDir(), "tok")
	if err := os.WriteFile(f, []byte("sa-token\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if tok, err := ServiceAccountToken(f).Token(ctx); err != nil || tok != "sa-token" {
		t.Fatalf("%q %v", tok, err)
	}

	t.Setenv("MY_ID_TOKEN", "")
	if _, err := GitLabCIToken("MY_ID_TOKEN").Token(ctx); err == nil {
		t.Fatal("an empty GitLab variable")
	}
	t.Setenv("MY_ID_TOKEN", " gl-token ")
	if tok, err := GitLabCIToken("MY_ID_TOKEN").Token(ctx); err != nil || tok != "gl-token" {
		t.Fatalf("%q %v", tok, err)
	}

	calls := 0
	exp := time.Now().Add(time.Hour).Unix()
	jwt := "e30." + strings.TrimRight(b64(`{"exp":`+itoa(exp)+`}`), "=") + ".sig"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Header.Get("Authorization") != "Bearer runner-secret" || r.URL.Query().Get("audience") != "clearance core" ||
			r.URL.Query().Get("api-version") != "2.0" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"value": jwt})
	}))
	defer srv.Close()
	at := GitHubActionsToken("clearance core").(*actionsToken)
	at.getenv = func(k string) string {
		return map[string]string{"ACTIONS_ID_TOKEN_REQUEST_URL": srv.URL + "?api-version=2.0",
			"ACTIONS_ID_TOKEN_REQUEST_TOKEN": "runner-secret"}[k]
	}
	for i := 0; i < 3; i++ {
		if tok, err := at.Token(ctx); err != nil || tok != jwt {
			t.Fatalf("%q %v", tok, err)
		}
	}
	if calls != 1 {
		t.Fatalf("fetched %d times: a live token is kept", calls)
	}
	at.now = func() time.Time { return time.Unix(exp, 0) } // within a minute of exp: fetched again
	if _, err := at.Token(ctx); err != nil || calls != 2 {
		t.Fatalf("%v %d", err, calls)
	}
	at.getenv = func(string) string { return "" }
	at.tok = ""
	if _, err := at.Token(ctx); err == nil {
		t.Fatal("no endpoint")
	}
}

// ---- the grant feed --------------------------------------------------------------------------------------------

// A grant feed signed with the core's key verifies against the core's keys (GET /v1/keys); the cluster, the
// sequence within its epoch and freshness are held; another key is refused.
func TestVerifyFeedAgainstTheCoresKeys(t *testing.T) {
	core := coretest.Start(t, "", nil)
	r := runner(t, core.URL, "", nil)
	signer, err := token.LoadKeyFile(core.KeyFile)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	sign := func(s token.Signer, seq int64, epoch string, iat time.Time) []byte {
		env, err := token.SignFeed(context.Background(), s, token.Feed{Type: token.FeedType, Issuer: DefaultIssuer,
			Cluster: "workload", Epoch: epoch, Seq: seq, IssuedAt: iat.Unix(), Expires: iat.Add(5 * time.Minute).Unix(),
			RecordsSeq: 10})
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(env)
		return raw
	}
	ctx := context.Background()
	f, err := r.VerifyFeed(ctx, sign(signer, 5, "e1", now), FeedOptions{Cluster: "workload", MinSeq: 4, Epoch: "e1"})
	if err != nil || f.Seq != 5 {
		t.Fatalf("%+v %v", f, err)
	}
	if _, err := r.VerifyFeed(ctx, sign(signer, 3, "e1", now), FeedOptions{Cluster: "workload", MinSeq: 4, Epoch: "e1"}); !errors.Is(err, ErrFeedReplay) {
		t.Fatalf("replay: %v", err)
	}
	if _, err := r.VerifyFeed(ctx, sign(signer, 1, "e2", now), FeedOptions{Cluster: "workload", MinSeq: 4, Epoch: "e1"}); err != nil {
		t.Fatalf("a new epoch starts again: %v", err)
	}
	if _, err := r.VerifyFeed(ctx, sign(signer, 5, "e1", now), FeedOptions{Cluster: "other"}); !errors.Is(err, ErrFeedCluster) {
		t.Fatalf("another cluster: %v", err)
	}
	if _, err := r.VerifyFeed(ctx, sign(signer, 5, "e1", now.Add(-time.Hour)), FeedOptions{Cluster: "workload"}); !errors.Is(err, ErrExpired) {
		t.Fatalf("stale: %v", err)
	}
	other, err := token.LoadKeyFile(coretest.NewKey(t))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := r.VerifyFeed(ctx, sign(other, 5, "e1", now), FeedOptions{Cluster: "workload"}); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("another key: %v", err)
	}
}

func b64(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }

func itoa(n int64) string { return strconv.FormatInt(n, 10) }

// The key set: concurrent misses on one rotated key fetch once; a set older than keyTTL is fetched again, so a key the
// core stopped publishing is dropped.
func TestKeyCache(t *testing.T) {
	fetches := 0
	now := time.Unix(1000, 0)
	k := &keyCache{now: func() time.Time { return now }, fetch: func(context.Context) (token.KeySet, []token.SkippedKey, error) {
		fetches++
		return token.KeySet{}, nil, nil
	}}
	ctx := context.Background()
	_, _, gen, _ := k.get(ctx, 0)
	if _, _, g2, _ := k.get(ctx, gen); g2 != gen+1 || fetches != 2 {
		t.Fatalf("a miss refetches: gen %d fetches %d", g2, fetches)
	}
	if _, _, _, _ = k.get(ctx, gen); fetches != 2 {
		t.Fatalf("a second miss of the same generation fetched again: %d", fetches)
	}
	if _, _, _, _ = k.get(ctx, 0); fetches != 2 {
		t.Fatalf("a fresh set was fetched again: %d", fetches)
	}
	now = now.Add(keyTTL)
	if _, _, _, _ = k.get(ctx, 0); fetches != 3 {
		t.Fatalf("an old set was kept: %d", fetches)
	}
}

// The outage rule is judged on what the core said last, at every answer: a change that moved from tier 2 to tier 3
// and back to tier 2 is tier 2 again, and its own outage action is back with it.
func TestOutageUsesTheLatestTier(t *testing.T) {
	ch := &Change{State: "holding", Tier: 2, Outage: string(OutageHold)}
	ans := func(tier int) *client.WaitAnswer {
		return &client.WaitAnswer{ClearanceAnswer: client.ClearanceAnswer{State: "holding", Tier: tier}}
	}
	for _, c := range []struct {
		last         *client.WaitAnswer
		tier         int
		action       string
		wantedAction string
	}{
		{nil, 2, string(OutageHold), "registration"},
		{ans(3), 3, "", "re-classified"},
		{ans(2), 2, string(OutageHold), "back at its registered tier"},
	} {
		_, tier, action := latest(ch, c.last)
		if tier != c.tier || action != c.action {
			t.Fatalf("%s: tier %d action %q, want %d %q", c.wantedAction, tier, action, c.tier, c.action)
		}
	}
	// The sequence 2, 3, 2: the last answer decides, whatever came before it.
	var tier int
	for _, a := range []*client.WaitAnswer{ans(2), ans(3), ans(2)} {
		_, tier, _ = latest(ch, a)
	}
	if tier != 2 {
		t.Fatalf("tier %d after 2, 3, 2", tier)
	}
}

// The core refuses a report and it cannot be moved to rejected/: the caller still hears of the refusal (and of the
// failed move), and the report stays pending, to be moved by a later flush.
func TestRefusedReportThatCannotBeMoved(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusUnprocessableEntity)
		_, _ = w.Write([]byte(`{"type":"about:blank","title":"refused","status":422,"detail":"not a report this core takes"}`))
	}))
	defer srv.Close()
	dir := t.TempDir()
	r, err := New(Config{Core: ClientOptions{BaseURL: srv.URL, Token: client.StaticToken("user:ops"), Provider: "example-gate",
		Timeout: 2 * time.Second}, OutboxDir: dir})
	if err != nil {
		t.Fatal(err)
	}
	// rejected/ cannot be made: a file has its name.
	if err := os.WriteFile(filepath.Join(dir, outboxRejected), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	rep := Report{Principal: "user:ops", Target: "apps/v1/Deployment/shop-prod/shop", Result: "applied without a grant",
		Destination: Destination{Cluster: "workload", Environment: "prod"}}
	err = r.OutOfBand(context.Background(), rep, []ObjectRef{{APIVersion: "apps/v1", Kind: "Deployment", Namespace: "shop-prod", Name: "shop"}})
	var apiErr *client.APIError
	if !errors.As(err, &apiErr) || !strings.Contains(err.Error(), "not moved") {
		t.Fatalf("queue: %v", err)
	}
	if left, _ := r.box.pending(); len(left) != 1 {
		t.Fatalf("pending %v", left)
	}
}

// A busy core (503 with Retry-After) answered: it is not an outage. A 503 without one, or a transport failure, is.
func TestBusyIsNotAnOutage(t *testing.T) {
	if !busy(fmt.Errorf("register: %w", &client.UnavailableError{Status: 503, RetryAfter: time.Second})) {
		t.Fatal("a 503 with Retry-After is not busy")
	}
	if busy(&client.UnavailableError{Status: 503}) || busy(errors.New("dial tcp: refused")) {
		t.Fatal("an outage is busy")
	}
}
