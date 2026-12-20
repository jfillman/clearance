package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/jfillman/clearance/internal/ledger"
	"github.com/jfillman/clearance/internal/store"
	"github.com/jfillman/clearance/internal/store/pg"
)

const (
	// startTimeout bounds a core's start: it verifies the chain and fills the ledger volume before it is ready.
	startTimeout = 20 * time.Minute
	seedBatch    = 500
	// The load provider's caller: a service account of another cluster, whose issuer the harness is.
	loadCluster, loadAccount = "load", "recordload/writer"
)

// The tables whose growth is reported: the evidence chain and the evidence ledger's.
var growthTables = []string{"clearance_evidence", "clearance_ledger_checkpoints", "clearance_ledger_keys"}

// proc is a program the harness started.
type proc struct {
	name string
	cmd  *exec.Cmd
	done chan struct{}
	err  error // set before done is closed
}

func startProc(name, bin string, args, env []string, log *os.File) (*proc, error) {
	p := &proc{name: name, cmd: exec.Command(bin, args...), done: make(chan struct{})}
	p.cmd.Env = append([]string{"PATH=" + os.Getenv("PATH"), "HOME=" + os.Getenv("HOME")}, env...)
	p.cmd.Stdout, p.cmd.Stderr = log, log
	if err := p.cmd.Start(); err != nil {
		return nil, fmt.Errorf("starting the %s: %w", name, err)
	}
	go func() {
		p.err = p.cmd.Wait()
		close(p.done)
	}()
	return p, nil
}

// alive is an error once the program has ended.
func (p *proc) alive() error {
	select {
	case <-p.done:
		return fmt.Errorf("the %s ended (%v): see its log", p.name, p.err)
	default:
		return nil
	}
}

// stop asks the program to end and waits. One that had already ended, does not end in time or ends badly is an error.
func (p *proc) stop(timeout time.Duration) error {
	if err := p.alive(); err != nil {
		return err
	}
	if err := p.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		return fmt.Errorf("stopping the %s: %w", p.name, err)
	}
	select {
	case <-p.done:
	case <-time.After(timeout):
		_ = p.cmd.Process.Kill()
		<-p.done
		return fmt.Errorf("the %s did not stop in %s", p.name, short(timeout))
	}
	if p.err != nil {
		return fmt.Errorf("the %s stopped with %w", p.name, p.err)
	}
	return nil
}

// harness is the running system: one database, a core, a witness and the load's token issuer.
type harness struct {
	o       options
	work    string
	dsn     string
	db      *pgx.Conn
	core    *proc
	witness *proc
	watch   *watcher
	load    *writer

	coreEnv, witnessEnv []string
	coreURL, witnessURL string
	coreLog, witnessLog *os.File
	closers             []func()
	coreBin, witnessBin string
}

func (h *harness) onClose(f func()) { h.closers = append(h.closers, f) }

// close stops what is still running and removes what was made, newest first.
func (h *harness) close() {
	for _, p := range []*proc{h.core, h.witness} {
		if p != nil && p.alive() == nil {
			_ = p.stop(time.Minute)
		}
	}
	for i := len(h.closers) - 1; i >= 0; i-- {
		h.closers[i]()
	}
}

func freeAddr() (string, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", err
	}
	defer l.Close()
	return l.Addr().String(), nil
}

// databaseURL is admin with its database replaced by name. Only the URL form is taken, and not one whose query names the
// database (it would win over the path).
func databaseURL(admin, name string) (string, error) {
	u, err := url.Parse(admin)
	if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") || u.Host == "" {
		return "", errors.New("--dsn is a postgres:// URL") // without the URL: it carries a password
	}
	for k := range u.Query() {
		if strings.EqualFold(k, "dbname") || strings.EqualFold(k, "database") {
			return "", errors.New("--dsn names its database in the query: put it in the path")
		}
	}
	u.Path = "/" + name
	return u.String(), nil
}

// startPostgres runs a throwaway PostgreSQL in docker and returns its URL.
func (h *harness) startPostgres(ctx context.Context) (string, error) {
	pw := make([]byte, 16)
	if _, err := rand.Read(pw); err != nil {
		return "", err
	}
	password := hex.EncodeToString(pw)
	cmd := exec.CommandContext(ctx, "docker", "run", "-d", "--rm", "-e", "POSTGRES_PASSWORD", "-p", "127.0.0.1::5432", "postgres:17")
	cmd.Env = append(os.Environ(), "POSTGRES_PASSWORD="+password)
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("no --dsn, and a postgres:17 container could not be started with docker: %w", err)
	}
	id := strings.TrimSpace(string(out))
	h.onClose(func() {
		if err := exec.Command("docker", "rm", "-f", "-v", id).Run(); err != nil {
			logf("removing the PostgreSQL container %s: %v", id, err)
		}
	})
	if out, err = exec.CommandContext(ctx, "docker", "port", id, "5432/tcp").Output(); err != nil {
		return "", fmt.Errorf("the PostgreSQL container's port: %w", err)
	}
	addr, _, _ := strings.Cut(strings.TrimSpace(string(out)), "\n")
	return "postgres://postgres:" + password + "@" + addr + "/postgres?sslmode=disable", nil
}

// connect retries for a minute: a PostgreSQL that was just started does not answer at once.
func connect(ctx context.Context, dsn string) (*pgx.Conn, error) {
	for deadline := time.Now().Add(time.Minute); ; {
		c, err := pgx.Connect(ctx, dsn)
		if err == nil {
			return c, nil
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			return nil, fmt.Errorf("connecting to PostgreSQL: %w", err) // pgx does not put the password in it
		}
		time.Sleep(time.Second)
	}
}

// setUp makes the database, the keys and the configuration, and builds the two programs. Nothing of the product runs yet.
func (h *harness) setUp(ctx context.Context, rep *report) error {
	var err error
	if h.work, err = os.MkdirTemp("", "recordload-"); err != nil {
		return err
	}
	h.onClose(func() { os.RemoveAll(h.work) })
	for name, f := range map[string]**os.File{"core.log": &h.coreLog, "witness.log": &h.witnessLog} {
		if *f, err = os.Create(filepath.Join(h.o.out, name)); err != nil {
			return err
		}
	}
	h.onClose(func() { h.coreLog.Close(); h.witnessLog.Close() })

	root, err := exec.CommandContext(ctx, "go", "list", "-m", "-f", "{{.Dir}}", "github.com/jfillman/clearance").Output()
	if err != nil {
		return fmt.Errorf("run it from a checkout of the repository: %w", err)
	}
	h.coreBin, h.witnessBin = filepath.Join(h.work, "clearance"), filepath.Join(h.work, "clearance-witness")
	for bin, pkg := range map[string]string{h.coreBin: "./cmd/clearance", h.witnessBin: "./cmd/clearance-witness"} {
		// Without the version control stamp the core has no release version, so the schema guard leaves it alone.
		cmd := exec.CommandContext(ctx, "go", "build", "-buildvcs=false", "-o", bin, pkg)
		cmd.Dir = strings.TrimSpace(string(root))
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("building %s: %w\n%s", pkg, err, out)
		}
	}

	admin := h.o.dsn
	if admin == "" {
		if admin, err = h.startPostgres(ctx); err != nil {
			return err
		}
	}
	name := fmt.Sprintf("recordload_%d", time.Now().UnixNano())
	if h.dsn, err = databaseURL(admin, name); err != nil {
		return err
	}
	ac, err := connect(ctx, admin)
	if err != nil {
		return err
	}
	_, err = ac.Exec(ctx, "CREATE DATABASE "+name)
	ac.Close(ctx)
	if err != nil {
		return fmt.Errorf("creating the database %s: %w", name, err)
	}
	h.onClose(func() {
		dctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		c, err := connect(dctx, admin)
		if err == nil {
			defer c.Close(dctx)
			_, err = c.Exec(dctx, "DROP DATABASE IF EXISTS "+name+" WITH (FORCE)")
		}
		if err != nil {
			logf("dropping the database %s: %v", name, err)
		}
	})
	if h.db, err = connect(ctx, h.dsn); err != nil {
		return err
	}
	h.onClose(func() { h.db.Close(context.Background()) })
	var on string
	if err := h.db.QueryRow(ctx, "SELECT current_database(), current_setting('server_version')").Scan(&on, &rep.Postgres); err != nil {
		return err
	}
	if on != name {
		return fmt.Errorf("--dsn reaches the database %s, not %s", on, name)
	}
	return h.configure()
}

// configure writes the keys and the witness policy and fills in the two programs' environments.
func (h *harness) configure() error {
	coreAddr, err := freeAddr()
	if err != nil {
		return err
	}
	metricsAddr, err := freeAddr()
	if err != nil {
		return err
	}
	witnessAddr, err := freeAddr()
	if err != nil {
		return err
	}
	h.coreURL, h.witnessURL = "http://"+coreAddr, "http://"+witnessAddr
	file := func(name string) string { return filepath.Join(h.work, name) }
	skey, vkey, _, err := ledger.GenerateKey("recordload-ledger")
	if err != nil {
		return err
	}
	wskey, _, wcosig, err := ledger.GenerateKey("recordload-witness")
	if err != nil {
		return err
	}
	if err := errors.Join(ledger.WriteKeyFile(file("log.key"), skey), ledger.WriteKeyFile(file("witness.key"), wskey),
		os.WriteFile(file("logs"), []byte(vkey+"\n"), 0o600),
		os.WriteFile(file("policy"), []byte(fmt.Sprintf("witness w %s %s\nquorum w\n", wcosig, h.witnessURL)), 0o600)); err != nil {
		return err
	}
	issuer, token, stop, err := startIssuer()
	if err != nil {
		return err
	}
	h.onClose(stop)
	providers, err := json.Marshal([]map[string]any{{"name": providerName, "version": providerVersion,
		"principals": []string{loadCluster + "/" + loadAccount}, "kinds": []string{kindObservation, kindException}}})
	if err != nil {
		return err
	}
	h.coreEnv = []string{"CLEARANCE_DSN=" + h.dsn, "CLEARANCE_LISTEN=" + coreAddr, "CLEARANCE_METRICS_LISTEN=" + metricsAddr,
		"CLEARANCE_PROVIDERS=" + string(providers), "CLEARANCE_PRODUCT_DOMAIN=clearancehq.dev",
		"CLEARANCE_FOREIGN_ISSUER=" + issuer, "CLEARANCE_FOREIGN_CLUSTER=" + loadCluster, "CLEARANCE_FOREIGN_SERVICE_ACCOUNTS=" + loadAccount,
		"CLEARANCE_LEDGER_DIR=" + file("ledger"), "CLEARANCE_LEDGER_KEY_FILE=" + file("log.key"),
		"CLEARANCE_LEDGER_WITNESS_POLICY_FILE=" + file("policy"), "CLEARANCE_LEDGER_CHECKPOINT_INTERVAL=" + h.o.interval.String(),
		// The harness measures what one core can write, from one sender: the per-sender limit (SC-5) would measure itself.
		"CLEARANCE_RECORDS_RATE=0"}
	h.witnessEnv = []string{"CLEARANCE_WITNESS_LISTEN=" + witnessAddr, "CLEARANCE_WITNESS_KEY_FILE=" + file("witness.key"),
		"CLEARANCE_WITNESS_LOGS_FILE=" + file("logs"), "CLEARANCE_WITNESS_STATE_FILE=" + file("witness.state")}
	h.load = newWriter(h.coreURL, token)
	h.watch = &watcher{metricsURL: "http://" + metricsAddr + "/metrics", readyURL: h.coreURL + "/readyz", http: &http.Client{Timeout: 10 * time.Second},
		alive: func() error { return h.core.alive() }}
	return nil
}

// startIssuer serves a key set on the loopback and returns the issuer's URL and a service-account token it signed.
func startIssuer() (issuer, token string, stop func(), err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", nil, err
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", "", nil, err
	}
	issuer = "http://" + l.Addr().String()
	b64 := base64.RawURLEncoding.EncodeToString
	point, err := key.PublicKey.Bytes() // 0x04, x, y
	if err != nil {
		l.Close()
		return "", "", nil, err
	}
	jwks, _ := json.Marshal(map[string]any{"keys": []any{map[string]any{"kty": "EC", "crv": "P-256", "kid": "recordload", "alg": "ES256", "use": "sig",
		"x": b64(point[1:33]), "y": b64(point[33:])}}})
	mux := http.NewServeMux()
	mux.HandleFunc("GET /jwks.json", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(jwks)
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = srv.Serve(l) }()
	stop = func() { srv.Close() }

	now := time.Now()
	header, _ := json.Marshal(map[string]any{"alg": "ES256", "typ": "JWT", "kid": "recordload"})
	claims, _ := json.Marshal(map[string]any{"iss": issuer, "aud": "clearance", "iat": now.Unix(), "exp": now.Add(24 * time.Hour).Unix(),
		"sub": "system:serviceaccount:" + strings.Replace(loadAccount, "/", ":", 1)})
	signed := b64(header) + "." + b64(claims)
	sum := sha256.Sum256([]byte(signed))
	r, s, err := ecdsa.Sign(rand.Reader, key, sum[:])
	if err != nil {
		stop()
		return "", "", nil, err
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return issuer, signed + "." + b64(sig), stop, nil
}

// startCore starts the core and waits until it is ready.
func (h *harness) startCore(ctx context.Context) error {
	var err error
	if h.core, err = startProc("core", h.coreBin, []string{"core"}, h.coreEnv, h.coreLog); err != nil {
		return err
	}
	return h.watch.until(ctx, "the core to be ready", 250*time.Millisecond, startTimeout, func() (bool, string, error) {
		_, err := h.watch.ledgerStatus(ctx)
		return err == nil, fmt.Sprint(err), nil
	})
}

// startWitness starts the witness and waits until it answers. It first waits for the old witness to exit and for its
// address to be free: at high rates the load's own connections take ports from the range the address was picked from,
// and a witness started onto a taken port ends at once with "bind: address already in use" (a 1600/s run, 2026-12-17).
// A witness that still ends before it answers is started again, within the minute.
func (h *harness) startWitness(ctx context.Context) error {
	deadline := time.Now().Add(time.Minute)
	if old := h.witness; old != nil {
		select {
		case <-old.done:
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Until(deadline)):
			return errors.New("the old witness did not exit")
		}
	}
	for {
		if err := waitFree(ctx, strings.TrimPrefix(h.witnessURL, "http://"), deadline); err != nil {
			return err
		}
		var err error
		if h.witness, err = startProc("witness", h.witnessBin, nil, h.witnessEnv, h.witnessLog); err != nil {
			return err
		}
		err = h.awaitWitness(ctx, deadline)
		if err == nil || h.witness.alive() == nil || time.Now().After(deadline) {
			return err
		}
		logf("the witness ended as it started (%v): starting it again", err)
	}
}

// waitFree waits until addr can be listened on, so a program started on it can bind it.
func waitFree(ctx context.Context, addr string, deadline time.Time) error {
	for {
		l, err := net.Listen("tcp", addr)
		if err == nil {
			return l.Close()
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			return fmt.Errorf("the witness's address %s is not free: %w", addr, err)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// awaitWitness waits until the witness answers its health check.
func (h *harness) awaitWitness(ctx context.Context, deadline time.Time) error {
	for {
		if err := h.witness.alive(); err != nil {
			return err
		}
		_, code, err := h.watch.get(ctx, h.witnessURL+"/healthz")
		if err == nil && code == http.StatusOK {
			return nil
		}
		if time.Now().After(deadline) || ctx.Err() != nil {
			return fmt.Errorf("the witness does not answer (HTTP %d, %v)", code, err)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// chainLen is the number of records in the chain.
func (h *harness) chainLen(ctx context.Context) (int64, error) {
	var n int64
	err := h.db.QueryRow(ctx, "SELECT COALESCE(max(seq) + 1, 0) FROM clearance_evidence").Scan(&n)
	return n, err
}

// settled waits until the ledger is current over the whole chain and returns when, then until the database agrees: a stored
// witnessed checkpoint over the chain, and its last record marked checkpointed (records are marked in order).
func (h *harness) settled(ctx context.Context) (current, marked time.Time, err error) {
	n, err := h.chainLen(ctx)
	if err != nil {
		return current, marked, err
	}
	if err := h.watch.current(ctx, n, h.o.drainTimeout); err != nil {
		return current, marked, err
	}
	current = time.Now()
	if n == 0 {
		return current, current, nil
	}
	var size int64
	if err := h.db.QueryRow(ctx, "SELECT COALESCE(max(size), 0) FROM clearance_ledger_checkpoints").Scan(&size); err != nil {
		return current, marked, err
	}
	if size < n {
		return current, marked, fmt.Errorf("the ledger says current at %d records and the newest stored checkpoint covers %d", n, size)
	}
	err = h.watch.until(ctx, "every record to be marked checkpointed", 250*time.Millisecond, h.o.drainTimeout, func() (bool, string, error) {
		var a string
		err := h.db.QueryRow(ctx, "SELECT assurance FROM clearance_evidence WHERE seq = $1", n-1).Scan(&a)
		return a == store.AssuranceCheckpointed, "the last record is " + a, err
	})
	return current, time.Now(), err
}

// sizes is the tables' sizes now: the table itself (with TOAST), its indexes, and pg_total_relation_size.
func (h *harness) sizes(ctx context.Context) (map[string][3]int64, error) {
	out := map[string][3]int64{}
	for _, t := range growthTables {
		var s [3]int64
		if err := h.db.QueryRow(ctx, "SELECT pg_table_size($1::regclass), pg_indexes_size($1::regclass), pg_total_relation_size($1::regclass)", t).Scan(&s[0], &s[1], &s[2]); err != nil {
			return nil, fmt.Errorf("the size of %s: %w", t, err)
		}
		out[t] = s
	}
	return out, nil
}

func grown(phase string, records int64, before, after map[string][3]int64) []growth {
	var out []growth
	for _, t := range growthTables {
		b, a := before[t], after[t]
		out = append(out, growth{Phase: phase, Table: t, Records: records, Heap: a[0] - b[0], Index: a[1] - b[1], Total: a[2] - b[2]})
	}
	return out
}

// measure is the run: it fills rep in as it goes, and returns an error when it cannot go on.
func measure(ctx context.Context, o options, rep *report) error {
	h := &harness{o: o}
	defer h.close()
	logf("setting up")
	if err := h.setUp(ctx, rep); err != nil {
		return err
	}
	if err := h.startWitness(ctx); err != nil {
		return err
	}
	if err := h.startCore(ctx); err != nil {
		return err
	}
	if _, _, err := h.settled(ctx); err != nil {
		return err
	}
	from, err := h.chainLen(ctx)
	if err != nil {
		return err
	}
	before, err := h.sizes(ctx)
	if err != nil {
		return err
	}
	for _, rate := range o.rates {
		if err := h.runRate(ctx, rate, rep); err != nil {
			return fmt.Errorf("%d records/s: %w", rate, err)
		}
	}
	to, err := h.chainLen(ctx)
	if err != nil {
		return err
	}
	after, err := h.sizes(ctx)
	if err != nil {
		return err
	}
	rep.Growth = append(rep.Growth, grown("rates", to-from, before, after)...)
	return h.runDrain(ctx, after, rep)
}

// runRate is one rate: the writes, the witness stopped for its window, and the wait for the ledger to be current again.
func (h *harness) runRate(ctx context.Context, rate int, rep *report) error {
	n := rate * int(h.o.duration/time.Second)
	from, err := h.chainLen(ctx)
	if err != nil {
		return err
	}
	m0, err := h.watch.scrape(ctx)
	if err != nil {
		return err
	}
	logf("%d records/s for %s (%d records), the witness stopped for %s from %s", rate, short(h.o.duration), n, short(h.o.pauseFor), short(h.o.pauseFrom))
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	smp := h.watch.sample(ctx)
	outage := make(chan error, 1)
	go func() {
		err := h.outage(ctx)
		if err != nil {
			cancel() // the rest of this rate measures nothing
		}
		outage <- err
	}()
	start, answers := drive(ctx, rate, n, func(ctx context.Context, i int) (int64, string) {
		return h.load.post(ctx, record(fmt.Sprintf("rate-%d", rate), i, time.Now()))
	})
	ended := time.Now()
	res := summarize(rate, start, answers)
	logf("%d records/s: %d of %d written, p50 %.1f ms, p99 %.1f ms, errors %s", rate, res.Written, res.Sent, res.P50, res.P99, errorsText(res.Errors))
	runErr := <-outage
	if runErr == nil {
		var current time.Time
		if current, _, runErr = h.settled(ctx); runErr == nil {
			res.SettleSeconds = current.Sub(ended).Seconds()
			smp.add(current.Sub(smp.start), ledger.StateCurrent, 0, nil)
		}
	}
	var sampleErr error
	res.Timeline, res.MaxPending, sampleErr = smp.stop()
	if err := errors.Join(runErr, sampleErr); err != nil {
		rep.RateResults = append(rep.RateResults, res)
		return err
	}
	m1, err := h.watch.scrape(ctx)
	if err != nil {
		return err
	}
	res.WitnessFailures = m1.witnessFailures() - m0.witnessFailures()
	counted := map[string]int64{}
	for _, k := range []string{kindObservation, kindException} {
		counted[k] = m1.written(k) - m0.written(k)
	}
	var inChain int64
	if err := h.db.QueryRow(ctx, "SELECT count(*) FROM clearance_evidence WHERE seq >= $1 AND record->'provider'->>'name' = $2", from, providerName).Scan(&inChain); err != nil {
		return err
	}
	rep.RateResults = append(rep.RateResults, res)
	for _, p := range checkWrites(res, answers, counted, inChain) {
		rep.problem("%s", p)
	}
	if p := checkOutage(res, h.o.pauseFor, h.o.interval); p != "" {
		rep.problem("%s", p)
	}
	return nil
}

// outage stops the witness for the rate's window and starts it again.
func (h *harness) outage(ctx context.Context) error {
	for _, step := range []struct {
		after time.Duration
		do    func() error
	}{{h.o.pauseFrom, func() error { return h.witness.stop(30 * time.Second) }}, {h.o.pauseFor, func() error { return h.startWitness(ctx) }}} {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(step.after):
		}
		if err := step.do(); err != nil {
			return err
		}
	}
	return nil
}

// runDrain is the backlog phase. The drain starts from what a long witness outage leaves: the core up and refused by the
// witness's address, every record in the ledger's own log, and none of the backlog under a witnessed checkpoint.
func (h *harness) runDrain(ctx context.Context, before map[string][3]int64, rep *report) error {
	if err := h.witness.stop(30 * time.Second); err != nil {
		return err
	}
	if err := h.core.stop(time.Minute); err != nil {
		return err
	}
	d := &drainResult{Backlog: h.o.backlog}
	logf("seeding a backlog of %d records", h.o.backlog)
	t := time.Now()
	want, err := h.seed(ctx)
	if err != nil {
		return fmt.Errorf("seeding the backlog: %w", err)
	}
	d.SeedSeconds = time.Since(t).Seconds()
	logf("seeded in %.0f s; starting the core", d.SeedSeconds)
	t = time.Now()
	if err := h.startCore(ctx); err != nil {
		return err
	}
	d.CoreStartSeconds = time.Since(t).Seconds()
	if err := h.watch.until(ctx, "the ledger to hold the backlog", time.Second, startTimeout, func() (bool, string, error) {
		st, err := h.watch.ledgerStatus(ctx)
		return st.Chain >= want && st.Ledger >= want, fmt.Sprintf("chain %d, ledger %d of %d", st.Chain, st.Ledger, want), err
	}); err != nil {
		return err
	}
	// Wait until the core has asked and got no answer, so the drain starts in an outage the ledger knows of. That is just
	// after a refused ask, and the next one is a checkpoint interval away: the drain time includes up to one interval.
	if err := h.watch.until(ctx, "the ledger to say "+ledger.StateWitnessUnavailable, 250*time.Millisecond, 2*h.o.interval+time.Minute, func() (bool, string, error) {
		m, err := h.watch.scrape(ctx)
		if err == nil {
			d.StateBefore, d.PendingBefore, err = m.ledgerState()
		}
		return d.StateBefore == ledger.StateWitnessUnavailable, d.StateBefore, err
	}); err != nil {
		return err
	}
	if d.PendingBefore < h.o.backlog {
		return fmt.Errorf("the ledger is %s with %d records pending before the witness starts: there is no backlog of %d to drain", d.StateBefore, d.PendingBefore, h.o.backlog)
	}
	logf("starting the witness: %s, %d records pending", d.StateBefore, d.PendingBefore)
	smp := h.watch.sample(ctx)
	t = time.Now()
	err = h.startWitness(ctx)
	var current, marked time.Time
	if err == nil {
		current, marked, err = h.settled(ctx)
	}
	if !current.IsZero() {
		smp.add(current.Sub(smp.start), ledger.StateCurrent, 0, nil)
		d.Seconds = current.Sub(t).Seconds()
	}
	var sampleErr error
	d.Timeline, _, sampleErr = smp.stop()
	rep.Drain = d
	if err := errors.Join(err, sampleErr); err != nil {
		return err
	}
	d.MarkedSeconds = marked.Sub(t).Seconds()
	logf("current after %.1f s, every record marked after %.1f s", d.Seconds, d.MarkedSeconds)
	after, err := h.sizes(ctx)
	if err != nil {
		return err
	}
	rep.Growth = append(rep.Growth, grown("backlog", h.o.backlog, before, after)...)
	if err := h.witness.alive(); err != nil {
		return err
	}
	return h.core.stop(time.Minute)
}

// seed appends the backlog through the store and returns the chain's length after it.
func (h *harness) seed(ctx context.Context) (int64, error) {
	s, err := pg.Open(ctx, h.dsn, pg.Options{Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), WriteTimeout: time.Minute})
	if err != nil {
		return 0, err
	}
	defer s.Close()
	seq, _, err := s.Head(ctx)
	if err != nil {
		return 0, err
	}
	want := seq + 1 + h.o.backlog
	for i := int64(0); i < h.o.backlog; {
		end := min(i+seedBatch, h.o.backlog)
		if err := s.Atomic(ctx, func(tx store.Tx) error {
			for ; i < end; i++ {
				now := time.Now()
				r := record("backlog", int(i), now)
				ev, err := seedEvent(r, now)
				if err != nil {
					return err
				}
				if _, err := tx.Append(ctx, ev, seedWriter(r.Kind)); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			return 0, err
		}
	}
	got, err := h.chainLen(ctx)
	if err == nil && got != want {
		err = fmt.Errorf("the chain holds %d records, not %d", got, want)
	}
	return want, err
}
