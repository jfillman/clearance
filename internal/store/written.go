package store

import (
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"

	"github.com/jfillman/clearance/internal/evidence"
)

// The labels clearance_records_written_total uses beside the recorded names.
const (
	// WrittenSourceCore is the source of the core's own records (evidence.CoreProviderName in the record).
	WrittenSourceCore = "core"
	// WrittenKindToolCall is the kind of every record whose tool is not one of writtenKinds: a decision on a tool call, or a
	// provider's outage read (kind tool.call), whose tool is the tool that was called. Tool names are the caller's and the
	// policy's, so they are never a label.
	WrittenKindToolCall = "tool.call"
)

// writtenKinds is the closed vocabulary of the kind label: every kind a provider may post (server.RecordKinds) and every
// kind the core writes itself. TestWrittenKindsCoverTheSource fails when a new kind in the source is not here.
var writtenKinds = func() map[string]bool {
	m := map[string]bool{}
	for _, k := range strings.Fields(`
		app.installation
		assessment
		assurance.key.revoke
		audit.event
		breakglass.close breakglass.open
		definition.load definition.reject definition.unload
		deploy.answer deploy.attestation deploy.clear deploy.config deploy.degraded deploy.deny deploy.exception deploy.expire
		deploy.outcome deploy.people deploy.readback deploy.recorded deploy.refuse deploy.request deploy.revoke
		directory.load
		federated.decision
		grc.push grc.report
		human.answer
		ledger.key.mint ledger.key.rotate
		model.call
		observation observation.audit-gap observation.health observation.verification
		packet.deliver packet.fetch packet.publish packet.receipt packet.revoke packet.sample
		protection.refused protection.report
		provenance.verify
		resolution
		run.delete run.finish run.launch
		session.end session.freeze session.open
		statement.issue statement.revoke
		sync.accepted sync.refused sync.stream.register
		targets.load
		token.key.revoke
		tool.call
		trigger.hold trigger.release`) {
		m[k] = true
	}
	return m
}()

// WrittenKey is the labels of one appended record.
type WrittenKey struct{ Kind, Source string }

// WrittenKeyOf is the labels of a sealed record: its kind, from the closed vocabulary, and the registered name of the
// provider that wrote it (from the writer the core sealed it with, never from the request), or core.
func WrittenKeyOf(rec Record, w evidence.Writer) WrittenKey {
	kind, _ := rec["tool"].(string)
	// A decision on a call that names a tool deploy.something is still a tool call: the gate's and the providers' own
	// deploy.* records have the deployment boundary, a decision the runtime one.
	if !writtenKinds[kind] || (strings.HasPrefix(kind, "deploy.") && rec["boundary"] != "deployment") {
		kind = WrittenKindToolCall
	}
	source := w.Provider.Name
	if source == evidence.CoreProviderName {
		source = WrittenSourceCore
	}
	return WrittenKey{kind, source}
}

// Written counts the records a store appended since it was opened, by kind and source. A store adds a transaction's
// records once it has committed. The zero value is ready; safe for concurrent use.
type Written struct {
	mu    sync.Mutex
	n     map[WrittenKey]int64
	sizes sizes
}

// Watch sets the sizes to warn at. Until it is called nothing is logged; the sizes are counted all the same.
func (c *Written) Watch(w SizeWatch) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sizes.watch = w
}

// Add counts what one committed transaction wrote.
func (c *Written) Add(m Measured) {
	if len(m.Records) == 0 && len(m.Changes) == 0 {
		return
	}
	c.mu.Lock()
	if c.n == nil {
		c.n = map[WrittenKey]int64{}
	}
	for _, r := range m.Records {
		c.n[r.Key]++
	}
	notices := c.sizes.add(m)
	watch := c.sizes.watch
	c.mu.Unlock()
	watch.log(notices)
}

// WriteMetrics writes the counter as Prometheus text. It reads nothing from the database.
//
//	clearance_records_written_total{kind,source}   counter  records appended to the evidence chain since the core started
//
// The sizes follow (sizes.writeMetrics).
func (c *Written) WriteMetrics(w io.Writer) error {
	c.mu.Lock()
	lines := make([]string, 0, len(c.n))
	for k, n := range c.n {
		lines = append(lines, fmt.Sprintf("clearance_records_written_total{kind=%q,source=%q} %d\n", k.Kind, k.Source, n))
	}
	var sized strings.Builder
	err := c.sizes.writeMetrics(&sized)
	c.mu.Unlock()
	if err != nil {
		return err
	}
	sort.Strings(lines)
	_, err = io.WriteString(w, "# HELP clearance_records_written_total Records appended to the evidence chain since the core started, by kind and by who wrote them.\n"+
		"# TYPE clearance_records_written_total counter\n"+strings.Join(lines, "")+sized.String())
	return err
}

// WrittenCounter is a store that counts what it appends; the core serves the counts on its metrics listener.
type WrittenCounter interface{ Written() *Written }
