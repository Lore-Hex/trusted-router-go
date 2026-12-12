//go:build go1.26 && (darwin || linux || freebsd || openbsd || netbsd || dragonfly)

package trustedrouter

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestJobHandleOpensNeitherFollowNorWait(t *testing.T) {
	dir := t.TempDir()
	target, name := filepath.Join(dir, "original"), filepath.Join(dir, "replacement")
	if err := os.WriteFile(target, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, name); err != nil {
		t.Fatal(err)
	}
	t.Run("link", func(t *testing.T) {
		if file, err := openJobHandle(name); err == nil {
			_ = file.Close()
			t.Fatal("followed changed name")
		}
	})
	if err := os.Remove(name); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(name, 0600); err != nil {
		t.Fatal(err)
	}
	t.Run("pipe", func(t *testing.T) {
		done := make(chan struct{})
		go func() {
			defer close(done)
			if file, err := openJobHandle(name); err == nil {
				_ = file.Close()
			}
		}()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			// Release a reader that would otherwise be waiting for a writer.
			if writer, err := os.OpenFile(name, os.O_RDWR|syscall.O_NONBLOCK, 0); err == nil {
				_ = writer.Close()
			}
			t.Fatal("waited on changed name")
		}
	})
}
