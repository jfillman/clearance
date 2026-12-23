package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jfillman/clearance/client"
	"github.com/jfillman/clearance/internal/evidence"
	"github.com/jfillman/clearance/internal/store"
)

// providerName is the load's registered provider: the source label of its records.
const (
	providerName    = "recordload"
	providerVersion = "0.0.0"
)

// The two kinds the load writes: one exception for every four observations.
const (
	kindObservation = evidence.KindObservation
	kindException   = "deploy.exception"
)

func digest(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// record is the i'th record of a batch: what a Kubernetes audit collector or a deployment agent sends, about 1 KB, with an
// event id of its own. The same arguments give the same record.
func record(batch string, i int, at time.Time) *client.RecordRequest {
	id := digest(fmt.Sprintf("%s-%d", batch, i))
	ts := at.UTC().Format(time.RFC3339)
	app := fmt.Sprintf("app-%d", i%200)
	ns := fmt.Sprintf("ns-%d", i%30)
	if i%5 == 4 {
		return &client.RecordRequest{Provider: providerName, Kind: kindException, Record: client.ProviderEvent{
			Principal: client.String(fmt.Sprintf("system:serviceaccount:%s:controller-%d", ns, i%20)),
			Target:    client.String(fmt.Sprintf("apps/v1/Deployment/%s/%s", ns, app)), App: client.String(app), Result: client.String("no-grant"),
			Destination: map[string]any{"cluster": "load", "environment": "dev", "namespace": ns},
			Source:      map[string]any{"name": "load-agent", "event_id": id},
			Exception: map[string]any{"kind": "out-of-band", "detected_at": ts,
				"objects": []any{map[string]any{"apiVersion": "apps/v1", "kind": "Deployment", "namespace": ns, "name": app, "rendered": "sha256:" + digest("rendered-"+id)}},
				"detail":  "the live object has no grant: its rendered hash is in no grant of this application"}}}
	}
	subject := fmt.Sprintf("system:serviceaccount:%s:controller-%d", ns, i%50)
	return &client.RecordRequest{Provider: providerName, Kind: kindObservation, Record: client.ProviderEvent{
		Scope:    client.String(fmt.Sprintf("load-cluster-%d", i%8)),
		Source:   map[string]any{"name": "load-audit", "event_id": id, "level": "RequestResponse"},
		Resource: map[string]any{"kind": "Deployment", "name": app, "namespace": ns, "group": "apps", "api_version": "v1"},
		Actor: map[string]any{"subject": subject, "client": "controller-manager/v1.34.0 (linux/amd64)",
			"attributes": map[string]any{"groups": []any{"system:serviceaccounts", "system:serviceaccounts:" + ns, "system:authenticated"}, "source_ip": "192.0.2.10"}},
		Action:      map[string]any{"verb": []string{"create", "update", "patch", "delete"}[i%4], "api": "apps/v1/deployments", "succeeded": true},
		Integrity:   map[string]any{"sourceVerified": true, "completenessClaimed": false, "method": "kube-apiserver audit event"},
		Times:       map[string]any{"observed": ts, "delivered": ts},
		StateChange: map[string]any{"before": map[string]any{"hash": "sha256:" + digest("before-"+id)}, "after": map[string]any{"hash": "sha256:" + digest("after-"+id)}}}}
}

// seedEvent is the event the core would append for r: its fields with what the core adds, for the seeded backlog.
func seedEvent(r *client.RecordRequest, at time.Time) (store.Event, error) {
	b, err := json.Marshal(r.Record)
	if err != nil {
		return nil, err
	}
	ev := store.Event{}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	if err := dec.Decode(&ev); err != nil {
		return nil, err
	}
	for _, k := range []string{"task_id", "session", "parent", "principal", "agent", "target", "decision", "rule", "args_sha256", "result", "tier"} {
		if _, ok := ev[k]; !ok {
			ev[k] = nil
		}
	}
	ev["ts"], ev["tool"], ev["boundary"] = evidence.ISO(at), r.Kind, "deployment"
	// the core stamps the authenticated caller on every record written through /v1/records (GW-6)
	ev["caller"] = map[string]any{"provider": providerName, "principal": loadCluster + "/" + loadAccount}
	if r.Kind == kindObservation {
		ev["coverage"], ev["completeness_supported"] = evidence.CoverageObservedNotAttributed, false
	} else {
		ev["coverage"] = "out-of-band-detected"
	}
	return ev, nil
}

// seedWriter seals a seeded record as the core seals the load provider's of that kind.
func seedWriter(kind string) evidence.Writer {
	return evidence.Writer{Provider: evidence.Provider{Name: providerName, Version: providerVersion},
		Verified: map[string]bool{"provider": true, "ts": true, "caller": true, "completeness_supported": kind == kindObservation}}
}

// answer is one write: "" in failed when it was answered 200 with a new record.
type answer struct {
	latency time.Duration
	done    time.Time
	failed  string
	seq     int64
}

// drive sends n writes, rate a second, each in its own goroutine when it is due, and waits for every answer. Latency counts
// from when the write was due. A cancelled ctx stops it early; the writes not sent have failed as "not-sent".
func drive(ctx context.Context, rate, n int, send func(ctx context.Context, i int) (int64, string)) (start time.Time, out []answer) {
	out = make([]answer, n)
	var wg sync.WaitGroup
	start = time.Now()
	for i := range out {
		due := start.Add(time.Duration(i) * time.Second / time.Duration(rate))
		select {
		case <-ctx.Done():
			out[i].failed = "not-sent"
			continue
		case <-time.After(time.Until(due)):
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			seq, failed := send(ctx, i)
			now := time.Now()
			out[i] = answer{latency: now.Sub(due), done: now, failed: failed, seq: seq}
		}()
	}
	wg.Wait()
	return start, out
}

// writer posts records to a core.
type writer struct {
	url, token string
	http       *http.Client
	logged     atomic.Int64 // refusals logged: the first few say why, the report counts them all
}

func newWriter(url, token string) *writer {
	return &writer{url: url, token: token, http: &http.Client{Timeout: 30 * time.Second,
		Transport: &http.Transport{MaxIdleConns: 1024, MaxIdleConnsPerHost: 1024, IdleConnTimeout: 10 * time.Second}}}
}

// post writes r once (no retry) and says why when the answer is not 200 with a new record.
func (w *writer) post(ctx context.Context, r *client.RecordRequest) (int64, string) {
	body, err := json.Marshal(r)
	if err != nil {
		return 0, "bad-request-body"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, w.url+"/v1/records", bytes.NewReader(body))
	if err != nil {
		return 0, "bad-request"
	}
	req.Header.Set("Authorization", "Bearer "+w.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := w.http.Do(req)
	if err != nil {
		return 0, transportFailure(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return 0, transportFailure(err)
	}
	if resp.StatusCode != http.StatusOK {
		if w.logged.Add(1) <= 20 {
			logf("a write was answered %d: %.300s", resp.StatusCode, b)
		}
		return 0, strconv.Itoa(resp.StatusCode)
	}
	var ref struct {
		Seq       *int64 `json:"seq"`
		Hash      string `json:"hash"`
		Duplicate bool   `json:"duplicate"`
	}
	switch err := json.Unmarshal(b, &ref); {
	case err != nil || ref.Seq == nil || ref.Hash == "":
		return 0, "bad-answer"
	case ref.Duplicate:
		return 0, "duplicate"
	}
	return *ref.Seq, ""
}

func transportFailure(err error) string {
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "timeout"
	}
	return "transport"
}

// summarize is the numbers of one rate. The percentiles are of the writes that were written.
func summarize(rate int, start time.Time, as []answer) rateResult {
	m := rateResult{Rate: rate, Sent: len(as), Errors: map[string]int{}}
	var lat, refused []time.Duration
	end := start
	for _, a := range as {
		if a.done.After(end) {
			end = a.done
		}
		if a.failed != "" {
			m.Errors[a.failed]++
			if _, err := strconv.Atoi(a.failed); err == nil {
				refused = append(refused, a.latency) // answered with an HTTP status: the core refused it
			}
			continue
		}
		lat = append(lat, a.latency)
	}
	m.Written = len(lat)
	sort.Slice(lat, func(i, j int) bool { return lat[i] < lat[j] })
	m.P50, m.P99, m.Max = ms(percentile(lat, 50)), ms(percentile(lat, 99)), ms(percentile(lat, 100))
	sort.Slice(refused, func(i, j int) bool { return refused[i] < refused[j] })
	m.RefusedP99 = ms(percentile(refused, 99))
	// The last write is due one interval before the window ends, so a core that keeps up achieves the rate itself.
	if window := max(end.Sub(start), time.Duration(len(as))*time.Second/time.Duration(rate)); window > 0 {
		m.Achieved = float64(m.Written) / window.Seconds()
	}
	return m
}

func ms(d time.Duration) float64 { return float64(d) / float64(time.Millisecond) }

// percentile is the nearest-rank percentile (0 < p <= 100) of the sorted durations; 0 for none.
func percentile(sorted []time.Duration, p int) time.Duration {
	if len(sorted) == 0 {
		return 0
	}
	return sorted[max((len(sorted)*p+99)/100, 1)-1]
}

// wantKinds is how many of the first n records are of each kind.
func wantKinds(n int) map[string]int64 {
	return map[string]int64{kindObservation: int64(n - n/5), kindException: int64(n / 5)}
}

// checkWrites compares what was sent with what the core counted (its clearance_records_written_total by kind, over the run)
// and what the chain holds (the load provider's rows after the run's start). Each difference is a problem.
func checkWrites(m rateResult, as []answer, counted map[string]int64, inChain int64) []string {
	var out []string
	if m.Written != m.Sent {
		out = append(out, fmt.Sprintf("%d records/s: %d of %d writes did not write a record: %s", m.Rate, m.Sent-m.Written, m.Sent, errorsText(m.Errors)))
	}
	seqs := map[int64]bool{}
	for _, a := range as {
		if a.failed == "" {
			seqs[a.seq] = true
		}
	}
	if len(seqs) != m.Written {
		out = append(out, fmt.Sprintf("%d records/s: %d writes were answered with %d different records", m.Rate, m.Written, len(seqs)))
	}
	if inChain != int64(m.Sent) {
		out = append(out, fmt.Sprintf("%d records/s: the chain holds %d of the %d records sent", m.Rate, inChain, m.Sent))
	}
	for _, k := range []string{kindObservation, kindException} {
		if want := wantKinds(m.Sent)[k]; counted[k] != want {
			out = append(out, fmt.Sprintf("%d records/s: the core counted %d %s records, %d were sent", m.Rate, counted[k], k, want))
		}
	}
	return out
}
