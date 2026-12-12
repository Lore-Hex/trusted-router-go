//go:build go1.26 && (darwin || linux || freebsd || openbsd || netbsd || dragonfly)

package trustedrouter

import (
	"os"
	"path/filepath"
	"syscall"
)

// Lock the directory, which survives the atomic replacement of a job
// file. A stopped writer leaves no lock file and no stale reservation.
func lockJobDirectory(path string) (func(), error) {
	dir, err := os.Open(filepath.Dir(path)) //nolint:gosec // G304: the caller's own directory.
	if err != nil {
		return nil, err
	}
	closeDir := func() { _ = dir.Close() } //nolint:errcheck,gosec // G104: closing releases the advisory lock.
	if err := syscall.Flock(int(dir.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		closeDir()
		return nil, err
	}
	return closeDir, nil
}

// Another writer could replace a file with a symbolic link or a pipe
// after the name check. Do not follow the link or wait for a writer.
func openJobHandle(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) //nolint:gosec // G304: compared with the caller's original regular file.
}
