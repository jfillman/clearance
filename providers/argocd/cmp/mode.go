package main

import (
	"fmt"
	"strings"
)

// ModeEnv is the plugin's enforcement mode (OS-3), named with the core's own vocabulary (enforce, as in the grant-expiry
// webhook's mode and the admission policy's gate.enforce). Exactly one of:
//
//	enforce      (default, also unset) a hold syncs with the PreSync wait Job, a denial refuses the render, as always;
//	record-only  the plugin registers every render and gets the tier and the decision, and then never refuses a render
//	             and never injects the wait Job. The core records the decision it would have taken
//	             (coverage recorded-not-gated); no change is opened, so nothing is ever counted as cleared.
const ModeEnv = "CLEARANCE_CMP_MODE"

// Modes.
const (
	ModeEnforce    = "enforce"
	ModeRecordOnly = "record-only"
)

// ParseMode reads the setting's value; anything but the two exact values is an error.
func ParseMode(v string) (string, error) {
	switch strings.TrimSpace(v) {
	case "", ModeEnforce:
		return ModeEnforce, nil
	case ModeRecordOnly:
		return ModeRecordOnly, nil
	}
	return "", fmt.Errorf("%s is %q or %q, got %q", ModeEnv, ModeEnforce, ModeRecordOnly, v)
}
