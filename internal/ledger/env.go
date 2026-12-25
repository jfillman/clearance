package ledger

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/jfillman/clearance/internal/store"
)

// Minted is the configuration of the minted key source: the log key is made and kept by the core (EnsureKey), so
// Config.Log.Key is empty until the core has opened its store and resolved it.
type Minted struct {
	Origin       string
	Store        string
	SecretPrefix string
	// RotationLead is how far ahead a routine rotation's new key starts signing (default DefaultRotationLead); MaxAge, when
	// not zero, rotates the key once the one in use is older (default never). See RotateOptions.
	RotationLead time.Duration
	MaxAge       time.Duration
	// Generations, when not zero, is how many key generations the core may read back from the key store (the chart's
	// ledger.key.generations: its Role's `get` names exactly <prefix>-1 to <prefix>-N). A rotation that would make
	// generation N+1 is refused, because the core could create that Secret and never read it back. Zero: no bound but the
	// log's own (store.LedgerKeyMax).
	Generations int
}

// Bounds of CLEARANCE_LEDGER_KEY_ROTATION_LEAD.
const (
	MinRotationLead = time.Second
	MaxRotationLead = 7 * 24 * time.Hour
)

// FromEnv reads the ledger's configuration from getenv, or nil when CLEARANCE_LEDGER_DIR is unset: the ledger is
// off unless configured, and a release that adds it changes nothing in a running deployment.
//
//	CLEARANCE_LEDGER_DIR                  the Tessera volume (a mounted, writable, single-writer directory). Setting it
//	                                      turns the ledger on; the three below are then required
//	CLEARANCE_LEDGER_KEY_SOURCE           file (default) | minted: where the log's signing key comes from
//	CLEARANCE_LEDGER_KEY_FILE             source file: the log's signing key, a signed-note Ed25519 secret key, read from the file
//	CLEARANCE_LEDGER_KEY_STORE            source minted: where the core keeps the private half: secret (default), a Kubernetes
//	                                      Secret in the core's own namespace
//	CLEARANCE_LEDGER_KEY_SECRET_PREFIX    source minted, store secret: the Secrets' name prefix (required); generation N is
//	                                      <prefix>-<N>
//	CLEARANCE_LEDGER_ORIGIN               source minted: the log's name (default clearance-ledger)
//	CLEARANCE_LEDGER_KEY_ROTATION_LEAD    source minted: a Go duration, 1s to 168h (default 10m): how far ahead a routine rotation's
//	                                      new key starts signing, the window for every witness to learn it first
//	CLEARANCE_LEDGER_KEY_GENERATIONS      source minted: how many key generations the core may read back from its key store, 1 to
//	                                      1000 (default unset: no bound; the chart sets it to its Role's reach). A rotation past
//	                                      it is refused
//	CLEARANCE_LEDGER_KEY_MAX_AGE          source minted: a Go duration, 24h to 8760h (default unset: never): the core rotates the
//	                                      key once the one in use is older than this
//	CLEARANCE_LEDGER_WITNESS_POLICY_FILE  the witness policy (witness lines with the witness's cosignature vkey and
//	                                      URL, a group line per quorum, a quorum line); at least one witness
//	CLEARANCE_LEDGER_RETIRED_KEYS_FILE    vkeys of the log's retired signing keys, one per line (default none)
//	CLEARANCE_LEDGER_CHECKPOINT_INTERVAL  a Go duration, 1s to 1h (default 1m): how often a grown log is checkpointed
//	                                      and the witnesses are asked
//	CLEARANCE_LEDGER_TIER3_WAIT           true (default) | false: a tier 3 change waits while evidence cannot be
//	                                      checkpointed
//	CLEARANCE_LEDGER_STALL_AFTER          a Go duration: how long records may wait for a witnessed checkpoint before the
//	                                      ledger counts as stalled (default three intervals plus the witness timeout)
//	CLEARANCE_LEDGER_REQUIRE_WITNESS_AT_START  false (default) | true: after a start, writes are refused until every witness
//	                                      has said that it cosigned no record the chain lacks
func FromEnv(getenv func(string) string) (*Config, error) {
	dir := getenv("CLEARANCE_LEDGER_DIR")
	if dir == "" {
		for _, k := range []string{"CLEARANCE_LEDGER_KEY_FILE", "CLEARANCE_LEDGER_WITNESS_POLICY_FILE", "CLEARANCE_LEDGER_RETIRED_KEYS_FILE",
			"CLEARANCE_LEDGER_KEY_SOURCE", "CLEARANCE_LEDGER_KEY_STORE", "CLEARANCE_LEDGER_KEY_SECRET_PREFIX", "CLEARANCE_LEDGER_ORIGIN",
			"CLEARANCE_LEDGER_KEY_ROTATION_LEAD", "CLEARANCE_LEDGER_KEY_MAX_AGE", "CLEARANCE_LEDGER_KEY_GENERATIONS", "CLEARANCE_LEDGER_CHECKPOINT_INTERVAL", "CLEARANCE_LEDGER_TIER3_WAIT", "CLEARANCE_LEDGER_STALL_AFTER",
			"CLEARANCE_LEDGER_REQUIRE_WITNESS_AT_START"} {
			if getenv(k) != "" {
				return nil, fmt.Errorf("%s is set but CLEARANCE_LEDGER_DIR is not: the ledger is off without its volume", k)
			}
		}
		return nil, nil
	}
	policyFile := getenv("CLEARANCE_LEDGER_WITNESS_POLICY_FILE")
	if policyFile == "" {
		return nil, errors.New("CLEARANCE_LEDGER_DIR needs CLEARANCE_LEDGER_WITNESS_POLICY_FILE")
	}
	var key LogKey
	var minted *Minted
	switch src := getenv("CLEARANCE_LEDGER_KEY_SOURCE"); src {
	case "", SourceFile:
		for _, k := range []string{"CLEARANCE_LEDGER_KEY_STORE", "CLEARANCE_LEDGER_KEY_SECRET_PREFIX", "CLEARANCE_LEDGER_ORIGIN",
			"CLEARANCE_LEDGER_KEY_ROTATION_LEAD", "CLEARANCE_LEDGER_KEY_MAX_AGE", "CLEARANCE_LEDGER_KEY_GENERATIONS"} {
			if getenv(k) != "" {
				return nil, fmt.Errorf("%s is set but CLEARANCE_LEDGER_KEY_SOURCE is not minted: it would silently do nothing (the key file names the log, and a key read from a file is rotated by hand)", k)
			}
		}
		keyFile := getenv("CLEARANCE_LEDGER_KEY_FILE")
		if keyFile == "" {
			return nil, errors.New("CLEARANCE_LEDGER_DIR needs CLEARANCE_LEDGER_KEY_FILE (or CLEARANCE_LEDGER_KEY_SOURCE=minted)")
		}
		var err error
		if key, err = LoadLogKey(keyFile, getenv("CLEARANCE_LEDGER_RETIRED_KEYS_FILE")); err != nil {
			return nil, err
		}
	case SourceMinted:
		for _, k := range []string{"CLEARANCE_LEDGER_KEY_FILE", "CLEARANCE_LEDGER_RETIRED_KEYS_FILE"} {
			if getenv(k) != "" {
				return nil, fmt.Errorf("%s is set with CLEARANCE_LEDGER_KEY_SOURCE=minted: a minted key has one source of truth (the store's key table), not a file", k)
			}
		}
		minted = &Minted{Origin: getenv("CLEARANCE_LEDGER_ORIGIN"), Store: getenv("CLEARANCE_LEDGER_KEY_STORE"),
			SecretPrefix: getenv("CLEARANCE_LEDGER_KEY_SECRET_PREFIX")}
		if minted.Origin == "" {
			minted.Origin = DefaultOrigin
		}
		minted.RotationLead = DefaultRotationLead
		if v := getenv("CLEARANCE_LEDGER_KEY_ROTATION_LEAD"); v != "" {
			d, err := time.ParseDuration(v)
			if err != nil || d < MinRotationLead || d > MaxRotationLead {
				return nil, fmt.Errorf("CLEARANCE_LEDGER_KEY_ROTATION_LEAD: %q is not a Go duration from 1s to 168h", v)
			}
			minted.RotationLead = d
		}
		if v := getenv("CLEARANCE_LEDGER_KEY_GENERATIONS"); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 || n > store.LedgerKeyMax {
				return nil, fmt.Errorf("CLEARANCE_LEDGER_KEY_GENERATIONS: %q is not a number from 1 to %d", v, store.LedgerKeyMax)
			}
			minted.Generations = n
		}
		if v := getenv("CLEARANCE_LEDGER_KEY_MAX_AGE"); v != "" {
			d, err := time.ParseDuration(v)
			if err != nil || d < MinKeyMaxAge || d > MaxKeyMaxAge {
				return nil, fmt.Errorf("CLEARANCE_LEDGER_KEY_MAX_AGE: %q is not a Go duration from 24h to 8760h (leave it unset to never rotate on a schedule)", v)
			}
			minted.MaxAge = d
		}
		if minted.Store == "" {
			minted.Store = StoreSecret
		}
		if minted.Store != StoreSecret {
			return nil, fmt.Errorf("CLEARANCE_LEDGER_KEY_STORE: %q is not a key store (secret)", minted.Store)
		}
		if minted.SecretPrefix == "" {
			return nil, errors.New("CLEARANCE_LEDGER_KEY_SOURCE=minted with the secret store needs CLEARANCE_LEDGER_KEY_SECRET_PREFIX")
		}
		if len(minted.Origin) > store.LedgerOriginMax || strings.ContainsAny(minted.Origin, "+") || strings.IndexFunc(minted.Origin, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 {
			return nil, errors.New("CLEARANCE_LEDGER_ORIGIN is a log name: no spaces or '+', at most 128 characters")
		}
	default:
		return nil, fmt.Errorf("CLEARANCE_LEDGER_KEY_SOURCE: %q is file or minted", src)
	}
	policy, err := os.ReadFile(policyFile)
	if err != nil {
		return nil, fmt.Errorf("CLEARANCE_LEDGER_WITNESS_POLICY_FILE: %w", err)
	}
	cfg := &Config{Log: LogConfig{Dir: dir, Key: key, Policy: policy}, Minted: minted, Tier3Wait: true}
	if v := getenv("CLEARANCE_LEDGER_CHECKPOINT_INTERVAL"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d < time.Second || d > time.Hour {
			return nil, fmt.Errorf("CLEARANCE_LEDGER_CHECKPOINT_INTERVAL: %q is not a Go duration from 1s to 1h", v)
		}
		cfg.Log.CheckpointInterval = d
	}
	if v := getenv("CLEARANCE_LEDGER_STALL_AFTER"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d < time.Second {
			return nil, fmt.Errorf("CLEARANCE_LEDGER_STALL_AFTER: %q is not a Go duration of at least 1s", v)
		}
		cfg.StallAfter = d
	}
	switch strings.ToLower(getenv("CLEARANCE_LEDGER_TIER3_WAIT")) {
	case "", "true":
	case "false":
		cfg.Tier3Wait = false
	default:
		return nil, errors.New("CLEARANCE_LEDGER_TIER3_WAIT is true or false")
	}
	switch strings.ToLower(getenv("CLEARANCE_LEDGER_REQUIRE_WITNESS_AT_START")) {
	case "", "false":
	case "true":
		cfg.RequireWitnessAtStart = true
	default:
		return nil, errors.New("CLEARANCE_LEDGER_REQUIRE_WITNESS_AT_START is true or false")
	}
	return cfg, nil
}
