//go:build !go1.26

package trustedrouter

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A build with a Go older than 1.26 has no crypto/hpke: every sealed call
// refuses plainly, before anything is fetched, written or sent, and the
// unsealed calls work (batches_test.go).
func TestSealedBatchesRefuseWithAnOlderGo(t *testing.T) {
	client, seen := unsealedServer(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "a.sealed.json")
	b := client.Batches()
	_, err := b.Create(context.Background(), SealedBatchRequest{Endpoint: "/v1/chat/completions", Model: "m", JobFile: path,
		Requests: []BatchRequest{{CustomID: "a", Body: map[string]any{}}}})
	var sealedErr *SealedBatchError
	if !errors.As(err, &sealedErr) || !errors.Is(err, ErrSealedBatchesUnavailable) || sealedErr.Reason != "go_too_old" || sealedErr.JobFile != path {
		t.Fatalf("Create: %v", err)
	}
	job := &SealedBatchJob{JobFile: path}
	for name, call := range map[string]func() error{
		"Resend":  func() error { _, err := b.Resend(context.Background(), path, nil); return err },
		"Open":    func() error { _, err := b.Open(path, nil); return err },
		"State":   func() error { _, err := job.State(); return err },
		"Refresh": func() error { _, err := job.Refresh(context.Background(), nil); return err },
		"Wait":    func() error { _, err := job.Wait(context.Background(), time.Second); return err },
		"Delete":  func() error { return job.Delete(context.Background(), nil) },
		"Results": func() error {
			for _, err := range job.Results(context.Background(), nil) {
				return err
			}
			return nil
		},
		"PartialResults": func() error {
			for _, err := range job.PartialResults(context.Background(), nil) {
				return err
			}
			return nil
		},
	} {
		if err := call(); !errors.Is(err, ErrSealedBatchesUnavailable) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 || len(seen()) != 0 {
		t.Error("something was written or sent")
	}
}
