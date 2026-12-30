//go:build linux

package main

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jfillman/clearance/internal/argosrc"
)

// Without the setting a program on PATH that the kernel refuses is reported as before: the plain error, a render error.
func TestTheShimsExecErrorIsUnchangedWithoutTheSetting(t *testing.T) {
	withNetns(t, NetnsOff)
	withFS(t, NetnsOff, "")
	dir := realTemp(t)
	otherArch(t, filepath.Join(dir, "helm"))
	t.Setenv("PATH", dir)
	_, err := OSRun(context.Background(), t.TempDir(), nil, "helm", "template", "x", ".")
	want := "helm template: the sandbox shim could not start helm: clearance-cmp sandbox: exec " + dir + "/helm: exec format error: clearance-cmp sandbox: exec " + dir + "/helm: exec format error"
	if err == nil || err.Error() != want || argosrc.IsToolStart(err) {
		t.Fatalf("got  %v\nwant %s", err, want)
	}
	if ce := classifyRender(context.Background(), renderErrf(kindHelm, "helm template: %w", err), lookupNotAsked, false); ce.Code != CodeRenderHelm {
		t.Fatalf("%v", ce)
	}
}

// Were the settings check ever passed by a directory that holds the token, the sandbox still leaves the directory out:
// the program is not started, and neither is the image's.
func TestTheSandboxLeavesOutAToolsDirectoryWithTheToken(t *testing.T) {
	withNetns(t, NetnsOff)
	_, untouched := imageTools(t)
	dir := toolsFixture(t)
	token := filepath.Join(dir, "token")
	writeFile(t, token, tokenSecret)
	withFS(t, NetnsTry, token)
	needLandlock(t)
	useToolsDir(t, dir)
	ctx, b := budgetCtx(t, DefaultLimits())
	_, err := OSRun(ctx, b.src, nil, "helm", "template", "x", ".")
	if !argosrc.IsToolStart(err) || !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("%v", err)
	}
	untouched("a directory with the token")
}

// Under the sandbox a step reads its tool's directory and cannot write to it, where this user could.
func TestAStepCannotReplaceTheTools(t *testing.T) {
	withNetns(t, NetnsOff)
	withFS(t, NetnsTry, "")
	needLandlock(t)
	dir := realTemp(t)
	writeTool(t, dir, "helm", `echo x > '`+dir+`/kustomize'`)
	useToolsDir(t, dir)
	ctx, b := budgetCtx(t, DefaultLimits())
	if _, err := OSRun(ctx, b.src, nil, "helm", "template", "x", "."); err == nil || argosrc.IsToolStart(err) {
		t.Fatalf("a step wrote into the tools directory: %v", err)
	}
}
