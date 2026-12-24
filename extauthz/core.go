package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
)

// Core asks the core for a decision. It authenticates like any provider: the projected workload token, read again at
// every call and never held.
type Core struct {
	URL       string
	TokenFile string
	Client    *http.Client
}

// Answer is the core's reply to a foreign evaluation: a decision, always 200 once the caller is authenticated.
type Answer struct {
	Decision   bool    `json:"decision"`
	DecisionID *string `json:"decision_id"`
	Context    struct {
		Reason  string `json:"reason"`
		Rule    string `json:"rule"`
		Name    string `json:"name"`
		Message string `json:"message"`
		Hint    string `json:"hint"`
	} `json:"context"`
}

// encodeEvaluation is the JSON sent to the core, without HTML escaping: json.Marshal writes each <, > and & as six bytes,
// so arguments made of them would cost six times their size for as long as the call is held (callMemory).
func encodeEvaluation(ev Evaluation) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(ev); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// Evaluate sends one evaluation. Any error is the caller's deny: the core is unreachable, slow, refused the adapter or
// answered what is not an answer.
func (c *Core) Evaluate(ctx context.Context, ev Evaluation) (*Answer, error) {
	tok, err := os.ReadFile(c.TokenFile)
	if err != nil {
		return nil, fmt.Errorf("workload token: %w", err)
	}
	body, err := encodeEvaluation(ev)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(c.URL, "/")+"/access/v1/evaluation", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(tok)))
	resp, err := c.Client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("core: %w", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("core: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("core answered %d", resp.StatusCode)
	}
	var a Answer
	if err := json.Unmarshal(data, &a); err != nil {
		return nil, fmt.Errorf("core: unreadable answer: %w", err)
	}
	if a.Decision && (a.DecisionID == nil || *a.DecisionID == "") {
		return nil, errors.New("core allowed without a decision id")
	}
	return &a, nil
}
