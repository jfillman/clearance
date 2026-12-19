package ledger_test

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/ledger"
)

// probeRig is a log key, a real witness behind httptest, and the policy naming it.
type probeRig struct {
	log keyPair
	lab *lab
	w   ledger.PolicyWitness
}

func newProbeRig(t *testing.T) *probeRig {
	t.Helper()
	k := newKey(t, origin)
	l := newLab(t, k)
	ws, err := ledger.PolicyWitnesses(l.policy)
	if err != nil || len(ws) != 1 {
		t.Fatalf("policy: %v %v", ws, err)
	}
	return &probeRig{log: k, lab: l, w: ws[0]}
}

// add sends a log-signed checkpoint of size n (leaves salted by tag) to the witness as its first one.
func (p *probeRig) add(t *testing.T, old, n int, tag string) string {
	t.Helper()
	r := &wrig{t: t, log: p.log}
	root := rootOf(n, tag)
	cp := r.cp(uint64(n), root)
	resp, err := http.Post(p.w.URL, "text/plain", strings.NewReader(fmt.Sprintf("old %d\n\n%s", old, cp)))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("add %d: HTTP %d", n, resp.StatusCode)
	}
	return cp
}

// signed is a log-signed checkpoint of size n that is not sent anywhere.
func (p *probeRig) signed(t *testing.T, n int, tag string) string {
	return (&wrig{t: t, log: p.log}).cp(uint64(n), rootOf(n, tag))
}

func rootOf(n int, tag string) []byte {
	var es [][]byte
	for i := 0; i < n; i++ {
		h := sha256.Sum256([]byte(fmt.Sprintf("%s-%d", tag, i)))
		es = append(es, h[:])
	}
	root, _ := ledger.NewTree(es).Root(int64(n))
	return root
}

func TestProbeWitnessVerdicts(t *testing.T) {
	ctx := context.Background()
	t.Run("same", func(t *testing.T) {
		p := newProbeRig(t)
		cp := p.add(t, 0, 10, "a")
		res, err := ledger.ProbeWitness(ctx, nil, p.w, []byte(cp))
		if err != nil || res.Verdict != ledger.ProbeSame || res.Size != 10 {
			t.Fatalf("%+v %v", res, err)
		}
		if got := p.lab.witness.Size(origin); got != 10 {
			t.Fatalf("the probe moved the witness to %d", got)
		}
	})
	t.Run("ahead: a restore of an older point", func(t *testing.T) {
		p := newProbeRig(t)
		p.add(t, 0, 15, "a")
		res, err := ledger.ProbeWitness(ctx, nil, p.w, []byte(p.signed(t, 10, "a")))
		if err != nil || res.Verdict != ledger.ProbeAhead || res.Size != 15 {
			t.Fatalf("%+v %v", res, err)
		}
		if got := p.lab.witness.Size(origin); got != 15 {
			t.Fatalf("the probe moved the witness to %d", got)
		}
	})
	t.Run("behind: the witness lost its state", func(t *testing.T) {
		p := newProbeRig(t)
		p.add(t, 0, 5, "a")
		res, err := ledger.ProbeWitness(ctx, nil, p.w, []byte(p.signed(t, 10, "a")))
		if err != nil || res.Verdict != ledger.ProbeBehind || res.Size != 5 {
			t.Fatalf("%+v %v", res, err)
		}
		if got := p.lab.witness.Size(origin); got != 5 {
			t.Fatalf("the probe moved the witness to %d", got)
		}
	})
	t.Run("fork", func(t *testing.T) {
		p := newProbeRig(t)
		p.add(t, 0, 10, "a")
		res, err := ledger.ProbeWitness(ctx, nil, p.w, []byte(p.signed(t, 10, "b")))
		if err != nil || res.Verdict != ledger.ProbeFork {
			t.Fatalf("%+v %v", res, err)
		}
	})
	t.Run("a log the witness does not know", func(t *testing.T) {
		p := newProbeRig(t)
		other := &probeRig{log: newKey(t, origin)}
		res, err := ledger.ProbeWitness(ctx, nil, p.w, []byte(other.signed(t, 10, "a")))
		if err != nil || res.Verdict != ledger.ProbeRefused || !strings.Contains(res.Detail, "403") {
			t.Fatalf("%+v %v", res, err)
		}
	})
	t.Run("a 200 without the witness's cosignature is not agreement", func(t *testing.T) {
		p := newProbeRig(t)
		fake := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
			_, _ = rw.Write([]byte("ok\n"))
		}))
		defer fake.Close()
		w := p.w
		w.URL = fake.URL
		res, err := ledger.ProbeWitness(ctx, nil, w, []byte(p.signed(t, 10, "a")))
		if err != nil || res.Verdict != ledger.ProbeRefused {
			t.Fatalf("%+v %v", res, err)
		}
		// Another witness's real cosignature is not this one's either.
		q := newProbeRig(t)
		cp := q.add(t, 0, 10, "a")
		w.URL = q.w.URL // q's witness answers; p's key is expected
		res, err = ledger.ProbeWitness(ctx, nil, w, []byte(cp))
		if err != nil || res.Verdict == ledger.ProbeSame {
			t.Fatalf("another witness's cosignature passed: %+v %v", res, err)
		}
	})
	t.Run("a 409 or 422 that is not this witness's fork answer is inconclusive", func(t *testing.T) {
		p := newProbeRig(t)
		for _, code := range []int{http.StatusConflict, http.StatusUnprocessableEntity} {
			fake := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
				http.Error(rw, "conflict", code)
			}))
			w := p.w
			w.URL = fake.URL
			res, err := ledger.ProbeWitness(ctx, nil, w, []byte(p.signed(t, 10, "a")))
			fake.Close()
			if err != nil || res.Verdict != ledger.ProbeRefused {
				t.Fatalf("HTTP %d: %+v %v", code, res, err)
			}
		}
	})
	t.Run("unreachable is an error, not a verdict", func(t *testing.T) {
		p := newProbeRig(t)
		p.lab.srv.Close()
		if res, err := ledger.ProbeWitness(ctx, nil, p.w, []byte(p.signed(t, 10, "a"))); err == nil {
			t.Fatalf("no error: %+v", res)
		}
	})
	t.Run("a witness that is down answers 503: refused", func(t *testing.T) {
		p := newProbeRig(t)
		p.lab.down.Store(true)
		res, err := ledger.ProbeWitness(ctx, nil, p.w, []byte(p.signed(t, 10, "a")))
		if err != nil || res.Verdict != ledger.ProbeRefused {
			t.Fatalf("%+v %v", res, err)
		}
	})
	t.Run("not a signed note", func(t *testing.T) {
		p := newProbeRig(t)
		if _, err := ledger.ProbeWitness(ctx, nil, p.w, []byte("garbage")); err == nil {
			t.Fatal("no error")
		}
	})
}

func TestPolicyWitnesses(t *testing.T) {
	a, b := newKey(t, "wa"), newKey(t, "wb")
	ws, err := ledger.PolicyWitnesses([]byte(fmt.Sprintf("witness wb %s https://b.example\nwitness wa %s https://a.example\ngroup g all wa wb\nquorum g\n", b.cosig, a.cosig)))
	if err != nil || len(ws) != 2 || ws[0].Name != "wa" || ws[1].Name != "wb" || ws[0].URL != "https://a.example/add-checkpoint" {
		t.Fatalf("%+v %v", ws, err)
	}
	// Every declared witness is asked, even one the quorum does not reach, and two keys at one URL are two witnesses.
	ws, err = ledger.PolicyWitnesses([]byte(fmt.Sprintf("witness wa %s https://a.example # main\nwitness wb %s https://a.example\nquorum wa\n", a.cosig, b.cosig)))
	if err != nil || len(ws) != 2 || ws[0].Name != "wa" || ws[1].Name != "wb" || ws[1].URL != ws[0].URL {
		t.Fatalf("%+v %v", ws, err)
	}
	if _, err := ledger.PolicyWitnesses([]byte("quorum none\n")); err == nil {
		t.Fatal("a policy with no witness was accepted")
	}
}
