//go:build go1.26

package trustedrouter

// batches_trust.go is the SEALING KEY CHECK of sealed batches (step 4,
// "Getting and checking the sealing key"), numbered as its table numbers it:
//
//  1. GET /sealing-key from the API host.
//  2. The attestation token: signature, issuer, the audience
//     trustedrouter-sealing-key-v1, the time window, the production
//     Confidential Space claims.
//  3. The token's single nonce is the binding of the exact document bytes.
//  4. A custody list from the trust hosts whose Sigstore bundle verifies for
//     the release pipeline's signer; not expired; issued not more than 5
//     minutes ahead of the client's clock or of the log's time for its
//     signature; at least as new as the list the document names.
//  5. The token's image digest is in that list.
//  6. The preferred epoch is inside its seal window, with a minute to spare.
//
// This build cannot make step 4: it neither fetches the custody list from the
// trust hosts nor verifies its Sigstore bundle. So production's checker
// refuses to seal, by name, before anything is fetched, written or sent: a
// client that cannot make a check refuses to seal and says why. There is no
// switch that turns a check off; CreateUnsealed is the separate, plainly
// named unsealed call.

import (
	"crypto/ed25519"
	"time"
)

// sealingKeyChecker makes every check of "Getting and checking the sealing
// key" on an answer of GET /sealing-key, or refuses.
type sealingKeyChecker interface {
	// ready refuses, before anything is fetched or sealed, when a check
	// cannot be made in this build.
	ready() error
	// check makes the checks on the answer of GET /sealing-key at the
	// client's clock, and takes of the preferred epoch's keys the one of
	// the first of suites that it has.
	check(envelope []byte, now time.Time, suites []string) (checkedSealingKey, error)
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
}

// productionCheckMessage says why production's checker refuses.
const productionCheckMessage = "sealing key check 4 cannot be made (custody_list_unverifiable): this build of the SDK does not yet fetch the custody list from the trust hosts or verify its Sigstore bundle, and no check is skipped, so nothing was sealed, written or sent. Sealed batches are a preview; CreateUnsealed makes an unsealed batch"

// productionChecker is production's trust. It refuses at step 4, before
// anything is fetched or sealed (see the top of this file).
type productionChecker struct{}

func (productionChecker) ready() error {
	return sealingKeyError(4, "custody_list_unverifiable", productionCheckMessage)
}

func (c productionChecker) check([]byte, time.Time, []string) (checkedSealingKey, error) {
	return checkedSealingKey{}, c.ready()
}

// sealingKeyError is a SealedBatchError of the kind sealing_key: nothing was
// sealed.
func sealingKeyError(step int, reason, message string) *SealedBatchError {
	return &SealedBatchError{Kind: SealedErrorSealingKey, Step: step, Reason: reason, Message: message, Index: -1}
}
