package githubapp

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// wrong has the form of a signature and is none.
var wrong = "sha256=" + strings.Repeat("0", 64)

func appWithSecret(t *testing.T, secret string, log *slog.Logger) *App {
	t.Helper()
	f := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(f, []byte(secret), 0o600); err != nil {
		t.Fatal(err)
	}
	a, err := New(Config{AppID: "1", KeyFile: "unused", WebhookSecretFile: f, Comments: "off"}, nil, nil, nil, log)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func signature(secret string, body []byte) string {
	m := hmac.New(sha256.New, []byte(secret))
	m.Write(body)
	return "sha256=" + hex.EncodeToString(m.Sum(nil))
}

func deliver(h *Handler, sig string, body io.Reader) int {
	r := httptest.NewRequest(http.MethodPost, "/v1/github/webhook", body)
	r.Header.Set("X-GitHub-Event", "installation")
	if sig != "" {
		r.Header.Set("X-Hub-Signature-256", sig)
	}
	w := httptest.NewRecorder()
	h.webhook(w, r)
	return w.Code
}

// installation is a message of about n bytes that the App acts on.
func installation(n int) []byte {
	return fmt.Appendf(nil, `{"action":"created","installation":{"id":1},"sender":%q}`, strings.Repeat("x", n))
}

// stalled is a body of left bytes that then waits for more until release is closed. It says on sent when it waits.
type stalled struct {
	left          int
	once          sync.Once
	sent, release chan struct{}
}

func (s *stalled) Read(p []byte) (int, error) {
	if s.left == 0 {
		s.once.Do(func() { s.sent <- struct{}{} })
		<-s.release
		return 0, io.EOF
	}
	n := min(len(p), s.left)
	s.left -= n
	return n, nil
}

// stall has n requests send size bytes each and wait. It returns when all wait or were answered, with the answers so far; end lets the
// others finish.
func stall(t *testing.T, h *Handler, n, size int) (answered []int, end func()) {
	t.Helper()
	sent, release, codes := make(chan struct{}, n), make(chan struct{}), make(chan int, n)
	var wg sync.WaitGroup
	for range n {
		wg.Go(func() { codes <- deliver(h, wrong, &stalled{left: size, sent: sent, release: release}) })
	}
	late := time.After(20 * time.Second)
	for range n {
		select {
		case <-sent:
		case c := <-codes:
			answered = append(answered, c)
		case <-late:
			close(release)
			t.Fatal("the requests neither wait nor are answered")
		}
	}
	return answered, func() { close(release); wg.Wait() }
}

func TestAFileWithoutAWebhookSecretAcceptsNothing(t *testing.T) {
	for _, secret := range []string{"", "\n", " \t\r\n"} {
		var logs bytes.Buffer
		a := appWithSecret(t, secret, slog.New(slog.NewTextHandler(&logs, nil)))
		a.CheckSecret()
		if n := strings.Count(logs.String(), "level=ERROR"); n != 1 || !strings.Contains(logs.String(), "CLEARANCE_GITHUB_APP_WEBHOOK_SECRET_FILE") {
			t.Errorf("secret %q, at the start: %s", secret, logs.String())
		}
		body := installation(10)
		for _, key := range []string{"", secret} {
			if c := deliver(&Handler{App: a}, signature(key, body), bytes.NewReader(body)); c != 500 {
				t.Errorf("secret %q: a delivery is %d", secret, c)
			}
		}
		if n := len(a.queue); n != 0 {
			t.Errorf("secret %q: %d deliveries queued", secret, n)
		}
	}
}

func TestAWebhookSecretLogsNothingAndIsReadAgain(t *testing.T) {
	var logs bytes.Buffer
	a := appWithSecret(t, "", slog.New(slog.NewTextHandler(&logs, nil)))
	if err := os.WriteFile(a.cfg.WebhookSecretFile, []byte("s\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	a.CheckSecret()
	body := installation(10)
	if c := deliver(&Handler{App: a}, signature("s", body), bytes.NewReader(body)); c != 202 || logs.Len() != 0 {
		t.Errorf("%d, log %q", c, logs.String())
	}
}

type counted struct{ read int }

func (c *counted) Read(p []byte) (int, error) { c.read += len(p); return len(p), nil }

func TestABodyWithoutAWellFormedSignatureIsNotRead(t *testing.T) {
	h := &Handler{App: appWithSecret(t, "s", nil)}
	for _, sig := range []string{"", "sha256=", "sha256=00", "sha1=" + strings.Repeat("0", 64), wrong + "0", "sha256=" + strings.Repeat("g", 64),
		strings.Repeat("0", 64), " " + wrong} {
		b := &counted{}
		if c := deliver(h, sig, b); c != 401 || b.read != 0 {
			t.Errorf("signature %q: %d after %d bytes", sig, c, b.read)
		}
	}
}

func TestABodyIsReadWhole(t *testing.T) {
	h := &Handler{App: appWithSecret(t, "s", nil)}
	for _, n := range []int{0, 4000, 4 << 10, 64 << 10, 64<<10 + 1, 3 << 20} {
		body := installation(n)
		if c := deliver(h, signature("s", body), bytes.NewReader(body)); c != 202 {
			t.Fatalf("%d bytes: %d", len(body), c)
		}
		if it := <-h.App.queue; len(it.payload["sender"].(string)) != n {
			t.Errorf("%d bytes: another payload", len(body))
		}
	}
	if c := deliver(h, wrong, io.LimitReader(&counted{}, MaxWebhookBody)); c != 401 {
		t.Errorf("a body at the limit: %d", c)
	}
	if c := deliver(h, wrong, io.LimitReader(&counted{}, MaxWebhookBody+1)); c != 413 {
		t.Errorf("a body over the limit: %d", c)
	}
	if b := h.App.bodies; b.small.left != smallMemory || b.large.left != largeMemory {
		t.Errorf("not given back: %d of %d, %d of %d", b.small.left, smallMemory, b.large.left, largeMemory)
	}
}

// The limits here are small, so that the test holds little. What the constants allow is in TestTwoOfTheLargestBodiesFit.
func TestTheBodiesInMemoryAreBounded(t *testing.T) {
	h := &Handler{App: appWithSecret(t, "s", nil)}
	h.App.bodies = newBodyMemory(1<<20, 4<<20)
	answered, end := stall(t, h, 12, 1<<20)
	if len(answered) < 8 {
		t.Errorf("%d of 12 were answered: more than 4 MiB are held", len(answered))
	}
	for _, c := range answered {
		if c != 503 {
			t.Errorf("answered %d, want 503", c)
		}
	}
	end()
	if c := deliver(h, wrong, io.LimitReader(&counted{}, 1<<20)); c != 401 {
		t.Errorf("after the others have ended: %d", c)
	}
}

// The answer to a body over the limit does not wait for the rest of it.
func TestABodyOverTheLimitIsAnsweredAtOnce(t *testing.T) {
	h := &Handler{App: appWithSecret(t, "s", nil)}
	sent, release, code := make(chan struct{}, 1), make(chan struct{}), make(chan int, 1)
	defer close(release)
	go func() { code <- deliver(h, wrong, &stalled{left: MaxWebhookBody + 1, sent: sent, release: release}) }()
	select {
	case c := <-code:
		if c != 413 {
			t.Errorf("answered %d, want 413", c)
		}
	case <-sent:
		t.Error("more than one byte over the limit is asked for")
	}
}

func TestTwoOfTheLargestBodiesFit(t *testing.T) {
	b := newBodyMemory(smallMemory, largeMemory)
	for i, want := range []error{nil, nil, errBusy} {
		_, done, err := b.read(io.LimitReader(&counted{}, MaxWebhookBody))
		defer done()
		if err != want {
			t.Errorf("body %d: %v, want %v", i+1, err, want)
		}
	}
}

// GitHub's usual messages are accepted while other requests are open.
func TestNormalDeliveriesAreAcceptedUnderLoad(t *testing.T) {
	for name, load := range map[string]struct{ n, size, limit int }{
		"large bodies":  {12, 1 << 20, 4 << 20},
		"65 KiB bodies": {smallMemory / smallBody, 65 << 10, largeMemory},
		"open requests": {200, 0, largeMemory},
	} {
		t.Run(name, func(t *testing.T) {
			h := &Handler{App: appWithSecret(t, "s", nil)}
			h.App.bodies = newBodyMemory(smallMemory, load.limit)
			_, end := stall(t, h, load.n, load.size)
			defer end()
			codes := make(chan int, 50)
			var wg sync.WaitGroup
			for range cap(codes) {
				wg.Go(func() {
					body := installation(30 << 10)
					codes <- deliver(h, signature("s", body), bytes.NewReader(body))
				})
			}
			wg.Wait()
			close(codes)
			for c := range codes {
				if c != 202 {
					t.Errorf("a normal delivery: %d", c)
				}
			}
		})
	}
}
