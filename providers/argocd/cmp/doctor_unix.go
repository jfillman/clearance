//go:build unix

package main

import (
	"syscall"

	"golang.org/x/sys/unix"
)

// freeBytes is the space an unprivileged writer has left on the volume holding dir.
func freeBytes(dir string) (int64, bool) {
	var st syscall.Statfs_t
	if syscall.Statfs(dir, &st) != nil {
		return 0, false
	}
	return int64(st.Bavail) * int64(st.Bsize), true
}

// canWrite is whether this user can write to path: not on a read-only mount, whatever its mode says.
func canWrite(path string) bool { return unix.Access(path, unix.W_OK) == nil }
