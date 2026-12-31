package main

import (
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/jfillman/clearance/internal/canon"
	"github.com/jfillman/clearance/internal/store/memory"
)

// goldDumpBytes is a dump of c.
func goldDumpBytes(t *testing.T, c *goldChain) []byte {
	t.Helper()
	mem := memory.New()
	t.Cleanup(mem.Close)
	recs, _ := goldAppend(t, mem, c)
	var b bytes.Buffer
	for _, r := range recs {
		l, err := canon.Canonical(r)
		if err != nil {
			t.Fatal(err)
		}
		b.Write(l)
		b.WriteByte('\n')
	}
	return b.Bytes()
}

// goldPipeJob starts the command on a dump that comes through a pipe, with a TMPDIR of its own.
func goldPipeJob(t *testing.T, out string, flags ...string) (cmd *exec.Cmd, w *os.File, tmp string, errs *bytes.Buffer) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("no /dev/fd")
	}
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { w.Close() })
	tmp = t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	t.Cleanup(cancel)
	cmd = exec.CommandContext(ctx, binPath, append([]string{"packet", "--file", "/dev/fd/3", "--from", goldFrom, "--to", goldTo, "--out", out}, flags...)...)
	cmd.ExtraFiles = []*os.File{r} // it is 3 in the child
	cmd.Env = []string{"TMPDIR=" + tmp, "PATH=" + os.Getenv("PATH"), "HOME=" + tmp, "CLEARANCE_PRODUCT_DOMAIN=clearance.hangar.io"}
	errs = &bytes.Buffer{}
	cmd.Stderr = errs
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	r.Close()
	return cmd, w, tmp, errs
}

// A dump may be a pipe, which can be read only once: the packet has the records it has from the file.
func TestPacketReadsAPipe(t *testing.T) {
	dump := goldDumpBytes(t, goldLong(1200))
	file, parent := filepath.Join(t.TempDir(), "chain.jsonl"), t.TempDir()
	if err := os.WriteFile(file, dump, 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, se := runCLI("packet", "--file", file, "--from", goldFrom, "--to", goldTo, "--out", filepath.Join(parent, "file")); code != 0 {
		t.Fatalf("%d %q", code, se)
	}
	cmd, w, tmp, errs := goldPipeJob(t, filepath.Join(parent, "pipe"))
	if _, err := io.Copy(w, bytes.NewReader(dump)); err != nil {
		t.Errorf("writing the pipe: %v", err)
	}
	w.Close()
	if err := cmd.Wait(); err != nil {
		t.Fatalf("%v: %s", err, errs)
	}
	for _, f := range []string{"evidence/records.jsonl", "csv/coverage.csv", "csv/policy-changes.csv", "oscal/component-definition.json"} {
		want, err := os.ReadFile(filepath.Join(parent, "file", f))
		if err != nil {
			t.Fatal(err)
		}
		if got, err := os.ReadFile(filepath.Join(parent, "pipe", f)); err != nil || !bytes.Equal(got, want) {
			t.Errorf("%s is not the file's: %v", f, err)
		}
	}
	goldNothingLeft(t, tmp)
	if ents, err := os.ReadDir(parent); err != nil || len(ents) != 2 {
		t.Errorf("beside the packets: %v, %v", ents, err)
	}
}

// A signal ends the job with exit 1, the reason "failed" and nothing left, a hangup included.
func TestPacketCommandEndedByASignalLeavesNothing(t *testing.T) {
	dump := goldDumpBytes(t, goldLong(1200))
	half := bytes.LastIndexByte(dump[:len(dump)/2], '\n') + 1
	for _, sig := range []os.Signal{os.Interrupt, syscall.SIGTERM, syscall.SIGHUP} {
		t.Run(sig.String(), func(t *testing.T) {
			parent, reason := t.TempDir(), reasonFile(t)
			cmd, w, tmp, errs := goldPipeJob(t, filepath.Join(parent, "p"), "--reason-file", reason)
			// More than a pipe holds: once it is written the job is reading, so it takes signals.
			if _, err := w.Write(dump[:half]); err != nil {
				t.Fatal(err)
			}
			if err := cmd.Process.Signal(sig); err != nil {
				t.Fatal(err)
			}
			time.Sleep(300 * time.Millisecond)
			_, _ = w.Write(dump[half:]) // where closing a pipe does not end a read of it, this does
			w.Close()
			_ = cmd.Wait()
			if code := cmd.ProcessState.ExitCode(); code != 1 || !strings.Contains(errs.String(), "context canceled") {
				t.Errorf("exit %d: %s", code, errs)
			}
			wantReason(t, reason, "failed\n")
			goldNothingLeft(t, tmp)
			goldNothingLeft(t, parent)
		})
	}
}
