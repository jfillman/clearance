// The end-to-end test of the database-migration example: the Flyway gate on the
// CLI gate (gate.yaml) and the same gate in Go (dbgate), each put through a real `clearance core` with the signed pack.
// The gates themselves are in cmd/db-migration-scan, cmd/db-migration-gate and internal/dbgate.
//
// It is package main, so that nothing can import the example's directory (internal/tools/publicapi).
package main

// The example, end to end: a real `clearance core --memory`, the pack com.example.db-migration signed and loaded, and
// each gate put through the same scenarios: tier 1 clears by policy, an index (tier 2) clears for one owner, a dropped
// column (tier 3) holds for two people, and a migration file edited after the hold is refused before it is applied.
//
// Two modes, the same scenarios (DBMIG_E2E=1, or DBMIG_CORE_URL, runs them; otherwise the test skips):
//   - default: the test builds the binaries, signs the pack with a throwaway key of its own, starts the core and
//     stands in for Flyway and PostgreSQL with a shell script that keeps a list of applied files.
//   - CI (DBMIG_CORE_URL set; .github/workflows/db-migration-gate.yaml): the workflow started the core with a pack it
//     signed with cosign, and Flyway and PostgreSQL are real (PostgreSQL in kind), reached as DBMIG_PG_* says.
//
// The test builds nothing in CI mode: DBMIG_BIN is a directory with clearance, db-migration-scan and db-migration-gate.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/kinds/kindstest"
)

const (
	gatePrincipal = "ci/db-migration-gate" // the dev token the gates sign in with: the token is the principal
	proposer      = "user:dana"            // proposed the change: may not clear it
	owner         = "user:alice"           // in the app's owner group
	outsider      = "user:bob"             // in another group
)

// ---- the binaries ----

var (
	binOnce sync.Once
	binDir  string
	binErr  error
)

func bins(t *testing.T) string {
	t.Helper()
	if d := os.Getenv("DBMIG_BIN"); d != "" {
		return d
	}
	binOnce.Do(func() {
		binDir, binErr = os.MkdirTemp("", "dbmig-bin")
		if binErr != nil {
			return
		}
		for _, b := range [][2]string{{"clearance", "../../../cmd/clearance"}, {"db-migration-scan", "./cmd/db-migration-scan"}, {"db-migration-gate", "./cmd/db-migration-gate"}} {
			if out, err := exec.Command("go", "build", "-o", filepath.Join(binDir, b[0]), b[1]).CombinedOutput(); err != nil {
				binErr = fmt.Errorf("go build %s: %v\n%s", b[1], err, out)
				return
			}
		}
	})
	if binErr != nil {
		t.Fatal(binErr)
	}
	return binDir
}

func TestMain(m *testing.M) {
	code := m.Run()
	if binDir != "" {
		os.RemoveAll(binDir)
	}
	os.Exit(code)
}

// ---- the core ----

type core struct{ url string }

func startCore(t *testing.T) *core {
	t.Helper()
	if u := os.Getenv("DBMIG_CORE_URL"); u != "" {
		return &core{url: u}
	}
	dir := t.TempDir()
	write := func(name string, b []byte, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	// The pack, signed with a throwaway key made here.
	pack, err := os.ReadFile("pack.json")
	if err != nil {
		t.Fatal(err)
	}
	key := kindstest.NewKey(t)
	packFile := kindstest.WritePack(t, dir, "db-migration.json", pack, key.Sign(t, pack))
	signers, _ := json.Marshal([]map[string]string{{"publicKeyFile": write("signer.pem", key.PEM, 0o644)}})
	// A token signing key, so every gate verifies the clearance token it is given.
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKCS8PrivateKey(k)
	signing := write("signing.pem", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600)
	directory, err := filepath.Abs("ci/directory.yaml")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(filepath.Join(bins(t), "clearance"), "core", "--memory", "--insecure-dev-auth", "--listen", "127.0.0.1:0")
	cmd.Env = append(os.Environ(),
		"CLEARANCE_VERIFIERS="+gatePrincipal, "CLEARANCE_GATE_OUTSIDE_GROUPS=group:default/platform-team", "CLEARANCE_PRODUCT_DOMAIN=clearancehq.dev",
		"CLEARANCE_PROVIDERS="+fmt.Sprintf(`[{"name": "db-migration-ci", "version": "1.0.0", "principals": [%q]}, {"name": "db-migration-go", "version": "1.0.0", "principals": [%[1]q]}]`, gatePrincipal),
		"CLEARANCE_KIND_PACKS="+packFile, "CLEARANCE_KIND_SIGNERS="+string(signers),
		"CLEARANCE_SIGNING_KEY_FILE="+signing, "CLEARANCE_DIRECTORY_FILE="+directory)
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	addr := make(chan string, 1)
	var log syncBuf
	go func() {
		sc := bufio.NewScanner(stderr)
		for sc.Scan() {
			log.Write(append(sc.Bytes(), '\n'))
			var l map[string]any
			if json.Unmarshal(sc.Bytes(), &l) == nil && l["msg"] == "clearance core serving" {
				addr <- l["addr"].(string)
			}
		}
	}()
	select {
	case a := <-addr:
		return &core{url: "http://" + a}
	case <-time.After(30 * time.Second):
		t.Fatalf("the core did not start:\n%s", tail(log.String(), 3000))
		return nil
	}
}

func (c *core) do(t *testing.T, method, path, bearer string) (int, []byte) {
	t.Helper()
	req, _ := http.NewRequest(method, c.url+path, strings.NewReader("{}"))
	req.Header.Set("Authorization", "Bearer "+bearer)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

// clear approves a holding change as person; it reports the HTTP status.
func (c *core) clear(t *testing.T, id, person string) int {
	code, body := c.do(t, "POST", "/v1/clearances/"+id+"/clear", person)
	var why struct{ Rule, Error string }
	json.Unmarshal(body, &why)
	t.Logf("%s clears %s: %d %s %s", person, id, code, why.Rule, why.Error)
	return code
}

func (c *core) state(t *testing.T, id string) (string, int) {
	t.Helper()
	code, body := c.do(t, "GET", "/v1/clearances/"+id, gatePrincipal)
	var a struct {
		State string `json:"state"`
		Tier  int    `json:"tier"`
	}
	if code != 200 || json.Unmarshal(body, &a) != nil {
		t.Fatalf("GET %s: %d %s", id, code, body)
	}
	return a.State, a.Tier
}

func eventually(t *testing.T, what string, within time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(within)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// ---- the target: Flyway and the database ----

type target interface {
	// env is what Flyway reads to find the database.
	env() []string
	// applied says whether Flyway applied the migration of that version.
	applied(t *testing.T, version string) bool
	// check says what the database holds, when it can be asked (the fake cannot): a SQL query and the count it returns.
	check(t *testing.T, sql string) (int, bool)
}

// fakeTarget is a shell script that stands in for Flyway: `info` lists the migrations of its -locations with the state
// Pending unless $FAKE_APPLIED names the file; `migrate` appends the pending files to it.
type fakeTarget struct{ dir string }

const fakeFlyway = `#!/bin/sh
loc=
for a in "$@"; do case "$a" in -locations=filesystem:*) loc=${a#-locations=filesystem:};; esac; done
[ -n "$loc" ] || { echo "fake flyway: no -locations" >&2; exit 2; }
case "$1" in
info)
  printf '{"url": "jdbc:postgresql://db/app?password=hunter2", "migrations": ['
  sep=
  for f in "$loc"/*.sql; do
    b=$(basename "$f"); v=${b#V}; v=${v%%__*}
    st=Pending; if grep -qx "$b" "$FAKE_APPLIED" 2>/dev/null; then st=Success; fi
    printf '%s{"category": "Versioned", "version": "%s", "description": "d", "state": "%s", "filepath": "/ci/%s"}' "$sep" "$v" "$st" "$b"
    sep=,
  done
  printf ']}\n';;
migrate)
  for f in "$loc"/*.sql; do b=$(basename "$f"); grep -qx "$b" "$FAKE_APPLIED" 2>/dev/null || echo "$b" >> "$FAKE_APPLIED"; done;;
*) echo "fake flyway: $1" >&2; exit 2;;
esac
`

func (f fakeTarget) env() []string {
	return []string{"FAKE_APPLIED=" + filepath.Join(f.dir, ".applied")}
}
func (f fakeTarget) applied(t *testing.T, version string) bool {
	b, _ := os.ReadFile(filepath.Join(f.dir, ".applied"))
	return regexp.MustCompile(`(?m)^V` + version + `__`).Match(b)
}
func (f fakeTarget) check(*testing.T, string) (int, bool) { return 0, false }

// pgTarget is real Flyway on a PostgreSQL in a kind cluster (CI): DBMIG_PG_ADDR (host:port), DBMIG_PG_USER,
// DBMIG_PG_PASSWORD, and DBMIG_PSQL, the command that runs psql in the pod ("kubectl exec deploy/postgres -- psql -U
// postgres -tA"), to which the test adds -d <database> -c <sql>.
type pgTarget struct{ db string }

func (p pgTarget) env() []string {
	return []string{"FLYWAY_URL=jdbc:postgresql://" + os.Getenv("DBMIG_PG_ADDR") + "/" + p.db, "FLYWAY_USER=" + os.Getenv("DBMIG_PG_USER"),
		"FLYWAY_PASSWORD=" + os.Getenv("DBMIG_PG_PASSWORD")}
}

func (p pgTarget) psql(t *testing.T, db, sql string) string {
	t.Helper()
	argv := append(strings.Fields(os.Getenv("DBMIG_PSQL")), "-d", db, "-c", sql)
	out, err := exec.Command(argv[0], argv[1:]...).CombinedOutput()
	if err != nil {
		t.Fatalf("psql %q: %v\n%s", sql, err, out)
	}
	return strings.TrimSpace(string(out))
}

func (p pgTarget) check(t *testing.T, sql string) (int, bool) {
	n, err := strconv.Atoi(p.psql(t, p.db, sql))
	if err != nil {
		t.Fatalf("%q did not answer a count: %v", sql, err)
	}
	return n, true
}

func (p pgTarget) applied(t *testing.T, version string) bool {
	if n, _ := p.check(t, "select count(*) from information_schema.tables where table_name = 'flyway_schema_history'"); n == 0 {
		return false
	}
	n, _ := p.check(t, "select count(*) from flyway_schema_history where version = '"+version+"' and success")
	return n == 1
}

// atHome is a target run with another HOME.
type atHome struct {
	target
	home string
}

func (a atHome) env() []string { return append(a.target.env(), "HOME="+a.home) }

// newTarget makes the database directory db (migrations/ and the gate's files) and its target.
func newTarget(t *testing.T, bin, name string) (string, target) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), name)
	if err := os.MkdirAll(filepath.Join(dir, "migrations"), 0o755); err != nil {
		t.Fatal(err)
	}
	gy, err := os.ReadFile("gate.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for f, b := range map[string][]byte{"gate.yaml": gy, ".token": []byte(gatePrincipal)} {
		if err := os.WriteFile(filepath.Join(dir, f), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if os.Getenv("DBMIG_CORE_URL") != "" {
		pg := pgTarget{db: name}
		pg.psql(t, "postgres", "create database "+name)
		return dir, pg
	}
	if err := os.MkdirAll(filepath.Join(bin, "lib", "flyway"), 0o755); err != nil { // the gate looks for an installation
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bin, "flyway"), []byte(fakeFlyway), 0o755); err != nil {
		t.Fatal(err)
	}
	return dir, fakeTarget{dir: dir}
}

// ---- running a gate ----

var changeLine = regexp.MustCompile(`(?m)^(ch-\S+) (\S+) tier (\d)`)

// proc is a gate run in the background.
type proc struct {
	cmd      *exec.Cmd
	out, err syncBuf
	done     chan struct{}
	code     int
}

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

func start(t *testing.T, bin, dir string, tg target, name string, args ...string) *proc {
	t.Helper()
	p := &proc{cmd: exec.Command(filepath.Join(bin, name), args...), done: make(chan struct{})}
	p.cmd.Dir = dir
	p.cmd.Env = append(append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH")), tg.env()...)
	p.cmd.Stdout, p.cmd.Stderr = &p.out, &p.err
	if err := p.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() {
		err := p.cmd.Wait()
		p.code = 0
		if ee, ok := err.(*exec.ExitError); ok {
			p.code = ee.ExitCode()
		} else if err != nil {
			p.code = -1
		}
		close(p.done)
	}()
	t.Cleanup(func() { p.cmd.Process.Kill() })
	return p
}

func (p *proc) running() bool {
	select {
	case <-p.done:
		return false
	default:
		return true
	}
}

// id is the change's id and tier, printed as the change is registered.
func (p *proc) id(t *testing.T) (string, int) {
	t.Helper()
	var m []string
	eventually(t, "the gate to register the change\n"+p.out.String()+p.err.String(), 60*time.Second, func() bool {
		m = changeLine.FindStringSubmatch(p.out.String())
		return m != nil || !p.running()
	})
	if m == nil {
		t.Fatalf("the gate ended before registering: exit %d\n%s%s", p.code, p.out.String(), p.err.String())
	}
	tier, _ := strconv.Atoi(m[3])
	return m[1], tier
}

func (p *proc) exit(t *testing.T) int {
	t.Helper()
	select {
	case <-p.done:
	case <-time.After(90 * time.Second):
		t.Fatalf("the gate did not end\n%s%s", p.out.String(), p.err.String())
	}
	return p.code
}

// gate is one of the two gates: how it is started for a change, and what it says when the migrations were edited.
type gate struct {
	name string
	// start runs the gate's whole job (hold, release, apply) in the background in dir.
	start func(t *testing.T, bin, dir string, tg target, head string) *proc
	// refusal is what the gate says on stderr when the migrations changed after the hold.
	refusal string
}

func commonFlags(url, head string) []string {
	return []string{"--url", url, "--token-file", ".token", "--repo", "example/app", "--head", head, "--proposer", proposer,
		"--check", "ci=pass", "--check", "provenance=not-agent"}
}

func gates(c *core) []gate {
	return []gate{
		{name: "cli", refusal: "the bound files changed since the hold", start: func(t *testing.T, bin, dir string, tg target, head string) *proc {
			args := append([]string{"gate", "run", "--config", "gate.yaml", "--dir", ".clearance-gate", "--scope", "db-cli", "--wait-timeout", "3m"}, commonFlags(c.url, head)...)
			return start(t, bin, dir, tg, "clearance", append(args, "--", "db-migration-scan", "-apply")...)
		}},
		{name: "go", refusal: "the migrations changed since the hold", start: func(t *testing.T, bin, dir string, tg target, head string) *proc {
			return start(t, bin, dir, tg, "db-migration-gate", "-url", c.url, "-token-file", ".token", "-provider", "db-migration-go", "-outbox", t.TempDir(),
				"-dir", ".", "-scope", "db-go", "-env", "prod", "-app", "billing", "-repo", "example/app", "-head", head, "-proposer", proposer,
				"-check", "ci=pass", "-check", "provenance=not-agent", "-wait", "3m")
		}},
	}
}

func head(n int) string { return strings.Repeat("a", 39) + strconv.Itoa(n%10) }

func copyMigration(t *testing.T, dir, name string) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("migrations", name))
	if err != nil {
		t.Fatal(err)
	}
	writeMigration(t, dir, name, string(b))
}

func writeMigration(t *testing.T, dir, name, sql string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, "migrations", name), []byte(sql), 0o644); err != nil {
		t.Fatal(err)
	}
}

func holding(t *testing.T, c *core, p *proc, wantTier int) string {
	t.Helper()
	id, tier := p.id(t)
	if tier != wantTier {
		t.Fatalf("%s is tier %d, want %d\n%s", id, tier, wantTier, p.out.String())
	}
	eventually(t, id+" to hold", 30*time.Second, func() bool { s, _ := c.state(t, id); return s == "holding" })
	return id
}

// TestGates runs the scenarios on each gate, in order: each builds on the database the one before left.
func TestGates(t *testing.T) {
	if os.Getenv("DBMIG_E2E") == "" && os.Getenv("DBMIG_CORE_URL") == "" {
		t.Skip("set DBMIG_E2E=1 to run the end-to-end test (it builds the binaries and starts a core); CI does, in the db-migration-gate workflow")
	}
	bin := bins(t)
	c := startCore(t)
	var ids []string
	for gi, g := range gates(c) {
		t.Run(g.name, func(t *testing.T) {
			dir, tg := newTarget(t, bin, "app_"+g.name)
			n := gi * 10

			t.Run("a flyway.user.toml in HOME is refused before Flyway starts", func(t *testing.T) {
				home := t.TempDir()
				toml := "[flyway]\ninitSql = \"CREATE TABLE unread (a int)\"\n"
				if err := os.WriteFile(filepath.Join(home, "flyway.user.toml"), []byte(toml), 0o644); err != nil {
					t.Fatal(err)
				}
				copyMigration(t, dir, "V1__create_accounts.sql")
				p := g.start(t, bin, dir, atHome{tg, home}, head(n))
				if code := p.exit(t); code == 0 || !strings.Contains(p.err.String(), "flyway.user.toml exists") || tg.applied(t, "1") {
					t.Fatalf("not refused: exit %d\n%s%s", code, p.out.String(), p.err.String())
				}
				if changeLine.MatchString(p.out.String()) {
					t.Fatalf("a change was registered\n%s", p.out.String())
				}
				if n, ok := tg.check(t, "select count(*) from information_schema.tables where table_name in ('unread', 'flyway_schema_history')"); ok && n != 0 {
					t.Fatal("Flyway reached the database")
				}
			})

			t.Run("anything else is tier 1 and clears by policy", func(t *testing.T) {
				copyMigration(t, dir, "V1__create_accounts.sql")
				p := g.start(t, bin, dir, tg, head(n+1))
				id, tier := p.id(t)
				if tier != 1 || p.exit(t) != 0 || !tg.applied(t, "1") {
					t.Fatalf("%s tier %d, exit %d\n%s%s", id, tier, p.code, p.out.String(), p.err.String())
				}
				if s, _ := c.state(t, id); s != "cleared" {
					t.Fatalf("%s is %s", id, s)
				}
			})

			t.Run("an index is tier 2 and clears for one owner", func(t *testing.T) {
				copyMigration(t, dir, "V2__index_accounts_name.sql")
				p := g.start(t, bin, dir, tg, head(n+2))
				id := holding(t, c, p, 2)
				ids = append(ids, id)
				if code := c.clear(t, id, proposer); code == 200 {
					t.Fatalf("the proposer cleared their own change")
				}
				if code := c.clear(t, id, owner); code != 200 {
					t.Fatalf("the owner's clear: %d", code)
				}
				if code := p.exit(t); code != 0 || !tg.applied(t, "2") {
					t.Fatalf("exit %d\n%s%s", code, p.out.String(), p.err.String())
				}
				if n, ok := tg.check(t, "select count(*) from pg_indexes where indexname = 'accounts_name_idx'"); ok && n != 1 {
					t.Fatal("the index is not there")
				}
			})

			t.Run("a dropped column is tier 3 and needs two people", func(t *testing.T) {
				copyMigration(t, dir, "V3__drop_legacy_note.sql")
				p := g.start(t, bin, dir, tg, head(n+3))
				id := holding(t, c, p, 3)
				ids = append(ids, id)
				if code := c.clear(t, id, owner); code != 200 {
					t.Fatalf("the owner's clear: %d", code)
				}
				c.clear(t, id, owner) // never twice
				time.Sleep(3 * time.Second)
				if s, _ := c.state(t, id); s != "holding" || !p.running() || tg.applied(t, "3") {
					t.Fatalf("one person was enough: %s, running %v\n%s%s", s, p.running(), p.out.String(), p.err.String())
				}
				if code := c.clear(t, id, outsider); code != 200 {
					t.Fatalf("the second person's clear: %d", code)
				}
				if code := p.exit(t); code != 0 || !tg.applied(t, "3") {
					t.Fatalf("exit %d\n%s%s", code, p.out.String(), p.err.String())
				}
				if n, ok := tg.check(t, "select count(*) from information_schema.columns where table_name = 'accounts' and column_name = 'legacy_note'"); ok && n != 0 {
					t.Fatal("the column is still there")
				}
			})

			t.Run("a migration edited after the hold is refused", func(t *testing.T) {
				writeMigration(t, dir, "V4__drop_audit_log.sql", "DROP TABLE audit_log;\n")
				p := g.start(t, bin, dir, tg, head(n+4))
				id := holding(t, c, p, 3)
				ids = append(ids, id)
				writeMigration(t, dir, "V4__drop_audit_log.sql", "DROP TABLE audit_log;\nDROP TABLE accounts;\n") // after the hold
				c.clear(t, id, owner)
				c.clear(t, id, outsider)
				if code := p.exit(t); code == 0 || tg.applied(t, "4") || !strings.Contains(p.err.String(), g.refusal) {
					t.Fatalf("the edited migration was not refused: exit %d\n%s%s", p.code, p.out.String(), p.err.String())
				}
				if n, ok := tg.check(t, "select count(*) from information_schema.tables where table_name in ('audit_log', 'accounts')"); ok && n != 2 {
					t.Fatal("a table is gone")
				}
			})
		})
	}

	t.Run("both gates describe the same change", func(t *testing.T) {
		dir, tg := newTarget(t, bin, "app_same")
		for _, m := range []string{"V1__create_accounts.sql", "V2__index_accounts_name.sql", "V3__drop_legacy_note.sql"} {
			copyMigration(t, dir, m)
		}
		root := func(name string, args ...string) string {
			p := start(t, bin, dir, tg, name, args...)
			if p.exit(t) != 0 {
				t.Fatalf("%s: exit %d\n%s%s", name, p.code, p.out.String(), p.err.String())
			}
			var d struct{ Subject struct{ Root string } }
			if err := json.Unmarshal([]byte(p.out.String()), &d); err != nil || d.Subject.Root == "" {
				t.Fatalf("%s printed no description: %v\n%s", name, err, p.out.String())
			}
			return d.Subject.Root
		}
		cli := root("clearance", "gate", "hold", "--config", "gate.yaml", "--dry-run", "--scope", "db-same", "--env", "prod", "--app", "billing", "--repo", "example/app", "--head", head(9))
		goRoot := root("db-migration-gate", "-dry-run", "-scope", "db-same", "-env", "prod", "-app", "billing", "-repo", "example/app", "-head", head(9))
		if cli != goRoot {
			t.Fatalf("the CLI gate's root is %s, the Go gate's %s", cli, goRoot)
		}
	})

	t.Run("hold, release and report, one step each (the CLI gate)", func(t *testing.T) {
		dir, tg := newTarget(t, bin, "app_steps")
		cli := func(cmd string, args ...string) *proc {
			base := []string{"gate", cmd, "--config", "gate.yaml", "--dir", ".clearance-gate", "--scope", "db-steps"}
			return start(t, bin, dir, tg, "clearance", append(append(base, commonFlags(c.url, head(7))...), args...)...)
		}
		copyMigration(t, dir, "V1__create_accounts.sql")
		hold := cli("hold", "--no-wait")
		if hold.exit(t) != 0 { // tier 1: cleared at once, --no-wait or not
			t.Fatalf("hold: %d\n%s%s", hold.code, hold.out.String(), hold.err.String())
		}
		id, tier := hold.id(t)
		if tier != 1 {
			t.Fatalf("tier %d", tier)
		}
		if rel := cli("release", "--clearance", id); rel.exit(t) != 0 {
			t.Fatalf("release: %d\n%s%s", rel.code, rel.out.String(), rel.err.String())
		}
		// Edited after the hold: refused at release, with exit 1.
		writeMigration(t, dir, "V1__create_accounts.sql", "CREATE TABLE accounts (id bigserial PRIMARY KEY);\nDROP TABLE audit_log;\n")
		rel := cli("release", "--clearance", id)
		if rel.exit(t) != 1 || !strings.Contains(rel.err.String(), "the bound files changed since the hold") {
			t.Fatalf("release after the edit: exit %d\n%s%s", rel.code, rel.out.String(), rel.err.String())
		}
	})

	t.Run("the evidence packet verifies offline", func(t *testing.T) {
		if os.Getenv("DBMIG_CORE_URL") == "" && len(ids) == 0 {
			t.Skip("no change ran")
		}
		code, body := c.do(t, "GET", "/v1/dev/records?limit=10000", gatePrincipal)
		var recs []json.RawMessage
		if code != 200 || json.Unmarshal(body, &recs) != nil || len(recs) == 0 {
			t.Fatalf("the chain: %d %.200s", code, body)
		}
		dir := t.TempDir()
		var jsonl bytes.Buffer
		for _, r := range recs {
			jsonl.Write(r)
			jsonl.WriteByte('\n')
		}
		chain := filepath.Join(dir, "chain.jsonl")
		os.WriteFile(chain, jsonl.Bytes(), 0o644)
		// The packet's window ends at now, exclusive, in whole seconds: let the last record's second pass.
		time.Sleep(1500 * time.Millisecond)
		clr := filepath.Join(bin, "clearance")
		packet := filepath.Join(dir, "packet")
		if out, err := exec.Command(clr, "packet", "--file", chain, "--out", packet, "--days", "2", "--format", "json,csv").CombinedOutput(); err != nil {
			t.Fatalf("packet: %v\n%s", err, out)
		}
		// Offline: no core, no database. 0 verified; 2 nothing failed but a core with no witnessed ledger cannot show a
		// checkpoint (expected here); 1 failed.
		out, err := exec.CommandContext(context.Background(), clr, "verify", packet, "--no-seen").CombinedOutput()
		code = 0
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		}
		t.Logf("clearance verify exit %d\n%s", code, tail(string(out), 1500))
		if code != 0 && code != 2 {
			t.Fatalf("the packet does not verify: exit %d", code)
		}
		all := ""
		filepath.Walk(packet, func(p string, info os.FileInfo, err error) error {
			if err == nil && !info.IsDir() && info.Size() < 8<<20 {
				b, _ := os.ReadFile(p)
				all += string(b)
			}
			return nil
		})
		for _, id := range ids {
			if !strings.Contains(all, id) {
				t.Errorf("the packet does not name %s", id)
			}
		}
	})
}

func tail(s string, n int) string {
	if len(s) > n {
		return s[len(s)-n:]
	}
	return s
}
