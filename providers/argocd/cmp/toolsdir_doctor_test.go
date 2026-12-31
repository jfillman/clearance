package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDoctorStartsTheToolsOfTheDirectory(t *testing.T) {
	_, untouched := imageTools(t)
	dir := toolsFixture(t)
	writeTool(t, dir, "helm", `echo "I am $0"`)
	writeTool(t, dir, "kustomize", `echo "I am $0"`)
	f := newDoctorFixture(t)
	f.env[ToolsDirEnv] = dir
	env := osDoctorEnv()
	env.Get, env.PluginDir, env.CmpServer = getter(f.env), f.plugin, f.server
	env.ReadVersion = func(string) (string, error) { return "3.5.12", nil }
	cs := Doctor(context.Background(), env)
	for _, n := range []string{"helm", "kustomize"} {
		p := filepath.Join(dir, n)
		doctorWant(t, cs, n, levelOK, p+" I am "+p+" (from "+ToolsDirEnv+")")
	}
	// broken: a failure that names the file, and still not the image's
	os.Remove(filepath.Join(dir, "helm"))
	otherArch(t, filepath.Join(dir, "kustomize"))
	cs = Doctor(context.Background(), env)
	doctorWant(t, cs, "helm", levelFail, filepath.Join(dir, "helm"))
	doctorWant(t, cs, "kustomize", levelFail, "exec format error")
	untouched("doctor")
}

func TestDoctorToolsDirectory(t *testing.T) {
	for _, c := range []struct {
		name, file, argo, level, says string
	}{
		{"the same version", "v3.5.13\n", "3.5.13", levelOK, "3.5.13"},
		{"with a build", "argocd: v3.5.13+1a2b3c4\n", "v3.5.13+5d6e7f8.dirty", levelOK, "3.5.13"},
		{"another patch", "v3.5.12\n", "3.5.13", levelWarn, "Argo CD 3.5.12, but Argo CD 3.5.13 runs"},
		{"another minor", "v3.4.19\n", "3.5.13", levelWarn, "but Argo CD 3.5.13 runs"},
		{"a release candidate", "v3.6.0-rc1\n", "3.6.0", levelWarn, "3.6.0-rc1"},
		{"no version in it", "latest\x1b[2J\n", "3.5.13", levelWarn, `"latest\x1b[2J\n"`},
		{"empty", "", "3.5.13", levelWarn, "no version number"},
		{"too long", strings.Repeat("3.5.13 ", 100), "3.5.13", levelWarn, "over 256 bytes"},
		{"no file", "-", "3.5.13", levelWarn, "does not exist"},
		{"the running version cannot be read", "v3.5.13\n", "", levelWarn, "not compared"},
		{"the running version has no number", "v3.5.13\n", "unknown", levelWarn, "not compared"},
	} {
		t.Run(c.name, func(t *testing.T) {
			f := newDoctorFixture(t)
			dir := toolsFixture(t)
			p := filepath.Join(dir, ToolsVersionFile)
			if os.Remove(p); c.file != "-" {
				writeFile(t, p, c.file)
			}
			f.env[ToolsDirEnv], f.argo = dir, c.argo
			cs, out, code := f.run(t)
			doctorWant(t, cs, "tools-dir", c.level, c.says)
			if len(doctorFind(cs, "tools-dir")) != 1 || code != 0 {
				t.Fatalf("exit %d\n%s", code, out)
			}
			if strings.Contains(out, "\x1b") {
				t.Fatal("a control character of the version file was printed")
			}
		})
	}
	t.Run("can be written", func(t *testing.T) {
		dir := toolsFixture(t)
		helm, kustomize := filepath.Join(dir, "helm"), filepath.Join(dir, "kustomize")
		for _, c := range []struct{ writable, says string }{{dir, dir + " can be written"}, {helm, helm + " can be written"}, {kustomize, kustomize + " can be written"}, {"", ""}} {
			f := newDoctorFixture(t)
			f.env[ToolsDirEnv], f.argo = dir, "3.5.12"
			f.canWrite = func(p string) bool { return p == c.writable }
			cs, out, code := f.run(t)
			doctorWant(t, cs, "tools-dir", levelOK, "3.5.12") // the version is still compared
			if c.says != "" {
				doctorWant(t, cs, "tools-dir", levelWarn, c.says)
			}
			if n := len(doctorFind(cs, "tools-dir")); code != 0 || (n == 2) != (c.says != "") {
				t.Fatalf("%q: exit %d\n%s", c.writable, code, out)
			}
		}
	})
	t.Run("holds the token", func(t *testing.T) {
		f := newDoctorFixture(t)
		f.env[ToolsDirEnv] = f.dir
		cs, _, code := f.run(t)
		doctorWant(t, cs, "setting", levelFail, "holds the token file")
		doctorWant(t, cs, "helm", levelFail, "not checked")
		doctorWant(t, cs, "kustomize", levelFail, "not checked")
		doctorWant(t, cs, "git", levelOK, "/usr/bin/git")
		if code != 1 {
			t.Fatalf("exit %d", code)
		}
	})
	t.Run("unset prints nothing of it", func(t *testing.T) {
		_, out, _ := newDoctorFixture(t).run(t)
		if strings.Contains(out, "tools-dir") || strings.Contains(out, ToolsDirEnv) || !strings.Contains(out, fmt.Sprintf("%-5s %-14s %s\n", "ok", "helm", "/usr/bin/helm v4.3.3")) {
			t.Fatalf("%s", out)
		}
	})
}

// The check that a real doctor run does, on real files. Root can write whatever the mode says, so as root only the first half holds.
func TestCanWrite(t *testing.T) {
	if osDoctorEnv().CanWrite == nil {
		t.Fatal("a doctor run does not look")
	}
	dir := realTemp(t)
	file := filepath.Join(dir, "helm")
	writeFile(t, file, "x")
	if !canWrite(dir) || !canWrite(file) {
		t.Fatal("this user's own directory and file cannot be written")
	}
	if canWrite(filepath.Join(dir, "missing")) {
		t.Fatal("a missing file can be written")
	}
	if os.Geteuid() == 0 {
		t.Skip("root can write without the permission")
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o755) })
	if err := errors.Join(os.Chmod(file, 0o555), os.Chmod(dir, 0o555)); err != nil {
		t.Fatal(err)
	}
	if canWrite(dir) || canWrite(file) {
		t.Fatal("without write permission they can still be written")
	}
}
