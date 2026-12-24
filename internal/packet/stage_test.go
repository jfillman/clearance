package packet

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// entries are the names in dir, dir's own absence being none.
func entries(t *testing.T, dir string) []string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	var out []string
	for _, e := range ents {
		out = append(out, e.Name())
	}
	return out
}

// makePacket builds and writes the proofChain packet to out.
func makePacket(ctx context.Context, c heldChain, p Params, out string) error {
	res, err := Build(ctx, c, p)
	if err != nil {
		return err
	}
	defer res.Close()
	_, err = Write(ctx, out, res, nil, nil)
	return err
}

// A job that is told to end (a signal ends its context) at any of its points leaves nothing, after its last byte was
// written too.
func TestAnEndedJobLeavesNothing(t *testing.T) {
	c, p := proofChain(t)
	for name, prepare := range map[string]func(t *testing.T, parent string) (out string){
		"the directory is not there":              func(_ *testing.T, parent string) string { return filepath.Join(parent, "p") },
		"nor are the ones above it":               func(_ *testing.T, parent string) string { return filepath.Join(parent, "a", "b", "p") + "/" },
		"the directory is there, and it is empty": func(t *testing.T, parent string) string { return mkdir(t, filepath.Join(parent, "p")) },
	} {
		t.Run(name, func(t *testing.T) {
			ended, whole := 0, 0
			for stop := 1; ; stop++ {
				tmp, parent := t.TempDir(), t.TempDir()
				t.Setenv("TMPDIR", tmp)
				out := prepare(t, parent)
				was := entries(t, parent)
				ctx, cancel := context.WithCancel(t.Context())
				n, at := 0, ""
				err := makePacket(WithProbe(ctx, func(point string) {
					if n++; n == stop {
						at = point
						cancel()
					}
				}), c, p, out)
				cancel()
				if left := entries(t, tmp); len(left) > 0 {
					t.Errorf("ended at %q: temporary files %v", at, left)
				}
				if err != nil {
					ended++
					if !errors.Is(err, context.Canceled) {
						t.Fatalf("ended at %q: %v", at, err)
					}
					if now := entries(t, parent); strings.Join(now, " ") != strings.Join(was, " ") || len(entries(t, out)) > 0 {
						t.Fatalf("ended at %q: left %v, %v in the output", at, now, entries(t, out))
					}
					continue
				}
				if _, err := PackDir(out); err != nil {
					t.Fatalf("ended at %q: %v", at, err)
				} else if strings.Contains(strings.Join(entries(t, out), " "), stagePrefix) {
					t.Fatalf("ended at %q: the packet holds %v", at, entries(t, out))
				}
				if whole++; n < stop { // it ran to its end
					break
				}
			}
			if ended < 10 || whole != 1 { // the one that was not told to end
				t.Fatalf("%d runs ended early, %d did not", ended, whole)
			}
		})
	}
}

func mkdir(t *testing.T, dir string) string {
	t.Helper()
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	return dir
}

// The packet's directory and files have the modes they had when they were made in place.
func TestAPacketsModes(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("no modes")
	}
	c, p := proofChain(t)
	parent := t.TempDir()
	out := filepath.Join(parent, "p")
	if err := makePacket(t.Context(), c, p, out); err != nil {
		t.Fatal(err)
	}
	mode := func(path string) os.FileMode {
		st, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		return st.Mode().Perm()
	}
	file := filepath.Join(parent, "f")
	if err := os.WriteFile(file, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if got, want := mode(out), mode(mkdir(t, filepath.Join(parent, "d"))); got != want {
		t.Errorf("the directory has mode %v, want %v", got, want)
	}
	for _, f := range []string{"MANIFEST.json", FileRecords, "packet.json"} {
		if got, want := mode(filepath.Join(out, f)), mode(file); got != want {
			t.Errorf("%s has mode %v, want %v", f, got, want)
		}
	}
}

// The points a job is killed at, all while the packet is being written.
var killedAt = []string{"begin " + FileRecords, "begin " + FileProofs, "held packet.json", "begin packet.pdf", "staged", "held " + fileManifest}

const (
	killPoint = "CLEARANCE_TEST_PACKET_KILL_AT"
	killOut   = "CLEARANCE_TEST_PACKET_KILL_OUT"
)

// TestPacketJobToKill is the process TestAKilledJobLeavesNoPacket kills: it stops at its point and says so.
func TestPacketJobToKill(t *testing.T) {
	point := os.Getenv(killPoint)
	if point == "" {
		t.Skip("run by TestAKilledJobLeavesNoPacket")
	}
	c, p := proofChain(t)
	err := makePacket(WithProbe(t.Context(), func(at string) {
		if at == point {
			fmt.Println("\nstopped at the point")
			time.Sleep(time.Minute)
		}
	}), c, p, os.Getenv(killOut))
	t.Fatalf("it was not killed at %q: %v", point, err)
}

// A job killed while it writes leaves no directory that looks like a packet, and none of the records it had put aside.
func TestAKilledJobLeavesNoPacket(t *testing.T) {
	for _, made := range []bool{false, true} { // the output directory absent, then there and empty
		for _, point := range killedAt {
			t.Run(fmt.Sprintf("%s, made %v", strings.ReplaceAll(point, "/", " "), made), func(t *testing.T) {
				tmp, parent := t.TempDir(), t.TempDir()
				out := filepath.Join(parent, "p")
				in := parent
				if made {
					in = mkdir(t, out)
				}
				ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
				defer cancel()
				cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestPacketJobToKill$", "-test.v")
				cmd.Env = append(os.Environ(), killPoint+"="+point, killOut+"="+out, "TMPDIR="+tmp)
				so, err := cmd.StdoutPipe()
				if err != nil {
					t.Fatal(err)
				}
				if err := cmd.Start(); err != nil {
					t.Fatal(err)
				}
				var said strings.Builder
				stopped := false
				for sc := bufio.NewScanner(so); !stopped && sc.Scan(); {
					said.WriteString(sc.Text() + "\n")
					stopped = sc.Text() == "stopped at the point"
				}
				_ = cmd.Process.Kill()
				_, _ = io.Copy(io.Discard, so)
				_ = cmd.Wait()
				if !stopped {
					t.Fatalf("the job did not get to the point:\n%s", said.String())
				}

				for _, n := range entries(t, tmp) {
					if strings.HasPrefix(n, "clearance-packet-") {
						t.Errorf("a temporary file is left: %s", n)
					}
				}
				left := entries(t, in)
				if len(left) != 1 || !strings.HasPrefix(left[0], stagePrefix) {
					t.Fatalf("left %v, want the hidden directory only", left)
				}
				if _, err := os.Stat(filepath.Join(out, fileManifest)); !errors.Is(err, os.ErrNotExist) {
					t.Errorf("the output has a manifest: %v", err)
				}
				if _, err := ReadDir(filepath.Join(in, left[0])); err == nil {
					t.Error("what is left reads as a packet")
				}
				if !made {
					return
				}
				// The next job refuses the directory, names what is in it, and leaves it alone.
				c, p := proofChain(t)
				hidden := filepath.Join(out, left[0])
				if err := makePacket(t.Context(), c, p, out); err == nil || !strings.Contains(err.Error(), hidden) || !strings.Contains(err.Error(), "no other job is running") {
					t.Errorf("the next job: %v", err)
				}
				if err := os.WriteFile(filepath.Join(out, "other"), nil, 0o600); err != nil {
					t.Fatal(err)
				}
				if err := makePacket(t.Context(), c, p, out); err == nil || strings.Contains(err.Error(), "Delete") {
					t.Errorf("with somebody's file beside it: %v", err)
				}
				if _, err := os.Stat(hidden); err != nil {
					t.Errorf("the hidden directory was touched: %v", err)
				}
			})
		}
	}
}
