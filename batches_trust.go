//go:build go1.26

package trustedrouter

// batches_trust.go is the SEALING KEY CHECK of sealed batches (step 4,
// "Getting and checking the sealing key"). The checks themselves, numbered 1
// to 6, are those of package internal/sealedtrust; this file gives them to the
// sealed flows and turns their refusals into the SDK's error.
//
// A client that cannot make a check refuses to seal and says why, before
// anything is fetched, written or sent. There is no switch that turns a check
// off; CreateUnsealed is the separate, plainly named unsealed call.
//
// One of the checks needs a verifier of Sigstore bundles, which is a module
// of its own (github.com/Lore-Hex/trusted-router-go/sealed). A program that
// seals imports it for its effect, as it would a database driver.

import (
	"context"
	"crypto/ed25519"
	"errors"
	"time"

	"github.com/Lore-Hex/trusted-router-go/internal/sealedtrust"
)

// sealingKeyChecker makes every check of "Getting and checking the sealing
// key" on an answer of GET /sealing-key, and the final decision to seal, or
// refuses.
type sealingKeyChecker interface {
	// ready refuses, before anything is fetched or sealed, when a check
	// cannot be made in this program.
	ready() error
	// check makes the checks on the answer of GET /sealing-key at the
	// client's clock, and takes of the preferred epoch's keys the one of
	// the first of suites that it has. It returns once ctx has ended.
	check(ctx context.Context, answer []byte, now time.Time, suites []string) (checkedSealingKey, error)
	// decide makes the one final decision to seal with a key that check
	// returned, at a fresh reading of now, and calls seal under it. seal is
	// the encapsulation to the key alone: nothing in it may wait. When
	// decide returns an error, what seal made must not be used.
	decide(ctx context.Context, key checkedSealingKey, now func() time.Time, seal func() error) error
}

// checkedSealingKey is the sealing key after every check: the epoch it is of,
// with the epoch's result-signing key, and what was verified.
type checkedSealingKey struct {
	EpochID          string
	SealNotAfter     int64
	OpenNotAfter     int64
	ResultSigningKey ed25519.PublicKey
	Suite            string
	KeyID            string
	PublicKey        []byte
	Evidence         keyEvidence

	// checked is what productionChecker decides on.
	checked *sealedtrust.Key
}

// productionTrust makes this process's checks. There is one, so that what it
// saw of the custody lists holds for every client and every create: it never
// goes back to an older list than one it accepted.
var productionTrust = sealedtrust.New(sealedtrust.Config{})

// productionChecker is production's trust.
type productionChecker struct{ trust *sealedtrust.Checker }

func (c productionChecker) ready() error { return sealingKeyRefusal(c.trust.Ready()) }

func (c productionChecker) check(ctx context.Context, answer []byte, now time.Time, suites []string) (checkedSealingKey, error) {
	key, err := c.trust.Check(ctx, answer, now, suites)
	if err != nil {
		return checkedSealingKey{}, sealingKeyRefusal(err)
	}
	return checkedSealingKey{
		EpochID: key.Epoch.ID, SealNotAfter: key.Epoch.SealNotAfter, OpenNotAfter: key.Epoch.OpenNotAfter,
		ResultSigningKey: key.Epoch.ResultSigningKey,
		Suite:            key.Suite, KeyID: key.ID, PublicKey: key.PublicKey,
		Evidence: keyEvidence{
			Document: key.Evidence.Document, Att: key.Evidence.Token,
			CustodyList: key.Evidence.CustodyList, CustodyBundle: key.Evidence.CustodyBundle,
		},
		checked: key,
	}, nil
}

func (c productionChecker) decide(ctx context.Context, key checkedSealingKey, now func() time.Time, seal func() error) error {
	return sealingKeyRefusal(c.trust.Decide(ctx, key.checked, now, seal))
}

// sealingKeyRefusal turns a refusal of the checks into a SealedBatchError. An
// error that is not a refusal is what seal returned, and stays as it is.
func sealingKeyRefusal(err error) error {
	var refusal *sealedtrust.Refusal
	if !errors.As(err, &refusal) {
		return err
	}
	e := sealingKeyError(refusal.Step, refusal.Reason, refusal.Error()+". Nothing was sealed")
	e.Err = refusal.Err
	return e
}

// sealingKeyError is a SealedBatchError of the kind sealing_key: nothing was
// sealed.
func sealingKeyError(step int, reason, message string) *SealedBatchError {
	return &SealedBatchError{Kind: SealedErrorSealingKey, Step: step, Reason: reason, Message: message, Index: -1}
}
