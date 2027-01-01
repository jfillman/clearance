package personcli

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os/exec"
	"runtime"
	"strings"
	"sync/atomic"
	"time"
)

// `clearance login --fresh` asks the person to sign in now, which the device flow cannot (RFC 8628 has no way to say it).
// It is the authorization code flow with PKCE (S256) for a native app (RFC 8252): the system browser, prompt=login and
// max_age=0, and a listener on the loopback address that takes the one answer. The client is public: there is no secret.

// CallbackAddress is what an operator registers for the CLI's client at the IdP. The port is free at each login, which
// RFC 8252 section 7.3 asks an IdP to allow for a loopback address.
const CallbackAddress = "http://127.0.0.1/callback"

// freshWait is how long the listener waits for the person. A variable for the tests.
var freshWait = 5 * time.Minute

// callbackPage is all the browser ever sees: fixed text, nothing from the request. It cannot say "signed in": the token is
// not there yet.
const callbackPage = `<!doctype html><meta charset="utf-8"><title>Clearance</title><p>Clearance has the answer. Go back to the terminal: it says whether you are signed in. You can close this page.</p>`

func randomText() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b) // never fails (crypto/rand)
	return base64.RawURLEncoding.EncodeToString(b)
}

// withQuery adds the parameters to an endpoint. A query it already has is kept (RFC 6749 section 3.1).
func withQuery(endpoint string, params map[string]string) (string, error) {
	u, err := url.Parse(endpoint)
	if err != nil {
		return "", err
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil {
		return "", err
	}
	for k, v := range params {
		q.Set(k, v)
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}

type callback struct{ code, refused string }

// callbackHandler takes one answer: a GET of /callback on this host with this login's state. Anything else gets a 404 and
// changes nothing, and so does a second answer, also after the first was read.
func callbackHandler(host, state string, got chan<- callback) http.Handler {
	var taken atomic.Bool
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Cache-Control", "no-store")
		h.Set("Content-Security-Policy", "default-src 'none'")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Content-Type-Options", "nosniff")
		q := r.URL.Query()
		if r.Method != http.MethodGet || r.Host != host || r.URL.Path != "/callback" ||
			subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(state)) != 1 {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		a := callback{code: q.Get("code"), refused: q.Get("error")}
		if a.code == "" && a.refused == "" {
			a.refused = "the answer has no code"
		}
		if !taken.CompareAndSwap(false, true) {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		got <- a // got has room for one
		h.Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, callbackPage)
	})
}

// freshToken signs the person in in the browser and returns the ID token and the nonce it must carry.
func (e *Env) freshToken(ctx context.Context, d Discovery, clientID, scopes string) (token, nonce string, err error) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return "", "", fmt.Errorf("cannot listen on 127.0.0.1 for the browser's answer: %v", err)
	}
	host := ln.Addr().String()
	redirect := "http://" + host + "/callback"
	state, verifier := randomText(), randomText()
	nonce = randomText()
	got := make(chan callback, 1)
	srv := &http.Server{Handler: callbackHandler(host, state, got), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 5 * time.Second,
		WriteTimeout: 5 * time.Second, MaxHeaderBytes: 16 << 10}
	go func() { _ = srv.Serve(ln) }()
	// The page is sent before the listener goes; what does not end in a second is cut off.
	defer func() {
		c, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		if srv.Shutdown(c) != nil {
			_ = srv.Close()
		}
		_ = ln.Close() // Shutdown does not know a listener that Serve has not taken yet
	}()

	sum := sha256.Sum256([]byte(verifier))
	u, err := withQuery(d.AuthorizationEndpoint, map[string]string{"response_type": "code", "client_id": clientID, "redirect_uri": redirect,
		"scope": scopes, "state": state, "nonce": nonce, "code_challenge": base64.RawURLEncoding.EncodeToString(sum[:]),
		"code_challenge_method": "S256", "prompt": "login", "max_age": "0"})
	if err != nil {
		return "", "", fmt.Errorf("the provider's authorization_endpoint: %v", err)
	}
	register := fmt.Sprintf("If the identity provider refuses the address: its operator must register %s for the client %q", CallbackAddress, clientID)
	fmt.Fprintf(e.Stderr, "Sign in again in your browser. If none opens, open this address on this computer:\n%s\n%s.\n", u, register)
	if e.OpenURL != nil {
		_ = e.OpenURL(u) // the address is printed: a person without a browser here opens it
	}
	fmt.Fprintln(e.Stderr, "Waiting for you to sign in...")

	wait, cancel := context.WithTimeout(ctx, freshWait)
	defer cancel()
	var a callback
	select {
	case a = <-got:
	case <-wait.Done():
		if ctx.Err() != nil {
			return "", "", errors.New("stopped before the sign-in was done")
		}
		return "", "", fmt.Errorf("no answer from the browser in %s. %s", freshWait, register)
	}
	if a.refused != "" {
		if len(a.refused) > 100 {
			a.refused = a.refused[:100]
		}
		return "", "", fmt.Errorf("the identity provider refused the sign-in: %q", a.refused)
	}
	var r struct {
		IDToken string `json:"id_token"`
		Error   string `json:"error"`
		Desc    string `json:"error_description"`
	}
	status, err := postForm(ctx, e.HTTP, d.TokenEndpoint, url.Values{"grant_type": {"authorization_code"}, "code": {a.code},
		"redirect_uri": {redirect}, "client_id": {clientID}, "code_verifier": {verifier}}, &r)
	switch {
	case err != nil:
		return "", "", err
	case r.Error != "" || status != http.StatusOK:
		return "", "", fmt.Errorf("sign-in failed (HTTP %d): %s %s", status, r.Error, r.Desc)
	case r.IDToken == "":
		return "", "", errors.New("the IdP returned no id_token (is the openid scope allowed for this client?)")
	}
	return r.IDToken, nonce, nil
}

// checkFresh is what `--fresh` promises: the token answers this login, and the person signed in during it.
func (e *Env) checkFresh(c Claims, nonce string, took time.Duration) error {
	if c.Nonce == "" || subtle.ConstantTimeCompare([]byte(c.Nonce), []byte(nonce)) != 1 {
		return errors.New("the ID token does not answer this sign-in (its nonce is another one)")
	}
	if c.AuthTime.IsZero() || c.Iat.IsZero() {
		return fmt.Errorf("the identity provider does not say when you signed in (the ID token has no auth_time), so --fresh cannot work with it. Use `%s login`", e.prog())
	}
	if age := c.signInAge(); age > took+signInSlack {
		return fmt.Errorf("the identity provider did not ask you to sign in again: it reused your sign-in of %s ago. Sign out at the provider in your browser, then try again", age.Round(time.Second))
	}
	return nil
}

// openURL opens u in the person's browser. The URL is an https one (or http on localhost: checkURL), so no program reads it
// as an option.
func openURL(u string) error {
	name, args := "xdg-open", []string{u}
	switch runtime.GOOS {
	case "darwin":
		name = "open"
	case "windows":
		name, args = "rundll32", []string{"url.dll,FileProtocolHandler", u}
	}
	if !strings.HasPrefix(u, "https://") && !strings.HasPrefix(u, "http://") {
		return errors.New("not a web address")
	}
	cmd := exec.Command(name, args...)
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { _ = cmd.Wait() }()
	return nil
}
