//go:build !go1.26

package trustedrouter

// batches_unavailable.go is the sealed batch API in a build with a Go older
// than 1.26: there is no crypto/hpke to seal or open with, so every sealed
// call refuses with ErrSealedBatchesUnavailable, before anything is fetched,
// written or sent. The unsealed calls (batches.go) work as everywhere.

import (
	"context"
	"iter"
	"time"
)

// sealedRuntime carries nothing in a build that cannot seal.
type sealedRuntime struct{}

func sealedUnavailable(jobFile string) error {
	return &SealedBatchError{
		Kind:    SealedErrorRequest,
		Reason:  "go_too_old",
		Message: "sealed batches need Go 1.26 or later (crypto/hpke), and this build was made with an older Go: nothing was sealed, written or sent. CreateUnsealed makes an unsealed batch",
		JobFile: jobFile,
		Index:   -1,
		Err:     ErrSealedBatchesUnavailable,
	}
}

func sealedCreate(_ context.Context, _ *Batches, req SealedBatchRequest) (*SealedBatchJob, error) {
	return nil, sealedUnavailable(req.JobFile)
}

func sealedResend(_ context.Context, _ *Batches, jobFile string, _ *SealedSendOptions) (*SealedBatchJob, error) {
	return nil, sealedUnavailable(jobFile)
}

func sealedOpen(_ *Batches, jobFile string, _ *SealedOpenOptions) (*SealedBatchJob, error) {
	return nil, sealedUnavailable(jobFile)
}

func sealedState(j *SealedBatchJob) (string, error) {
	return "", sealedUnavailable(j.JobFile)
}

func sealedRefresh(_ context.Context, j *SealedBatchJob, _ *SealedReadOptions) (*SealedBatchStatus, error) {
	return nil, sealedUnavailable(j.JobFile)
}

func sealedWait(_ context.Context, j *SealedBatchJob, _ time.Duration) (*SealedBatchStatus, error) {
	return nil, sealedUnavailable(j.JobFile)
}

func sealedResults(_ context.Context, j *SealedBatchJob, _ *SealedReadOptions, _ bool) iter.Seq2[SealedBatchResult, error] {
	return func(yield func(SealedBatchResult, error) bool) {
		yield(SealedBatchResult{}, sealedUnavailable(j.JobFile))
	}
}

func sealedDelete(_ context.Context, j *SealedBatchJob, _ *SealedReadOptions) error {
	return sealedUnavailable(j.JobFile)
}
