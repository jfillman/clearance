package main

import (
	"fmt"

	"github.com/jfillman/clearance/internal/argosrc"
)

// GlobEngineEnv is the glob engine of a Directory source's include and exclude (CF-5). Exactly one of:
//
//	3.5  (default, also unset) Argo CD 3.2 to 3.5's matcher, gobwas/glob v0.2.3;
//	3.6  Argo CD 3.6's matcher, gobwas/glob v1.0.0.
//
// The plugin cannot reliably read the Argo CD version, so the install names it. Set it to the version of the Argo CD
// the plugin runs under; the agent chart's argocd.globEngine renders it.
const GlobEngineEnv = "CLEARANCE_ARGOCD_GLOB"

// ParseGlobEngine reads the setting's value; anything but the two exact values is an error naming the allowed ones.
func ParseGlobEngine(v string) (string, error) {
	e, err := argosrc.ParseGlobEngine(v)
	if err != nil {
		return "", fmt.Errorf("%s is %q or %q, got %q", GlobEngineEnv, argosrc.GlobEngine35, argosrc.GlobEngine36, v)
	}
	return e, nil
}
