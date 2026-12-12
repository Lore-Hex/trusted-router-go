//go:build go1.26

package sealedfmt

// The signature checks of step 3. Every message checked here is built by
// this package (canonical.go); a key is never taken from what is checked.

import "crypto/ed25519"

// verify reports whether sig is the Ed25519 signature of message by key.
func verify(key ed25519.PublicKey, sig, message []byte) bool {
	return len(key) == ed25519.PublicKeySize && len(sig) == SignatureSize && ed25519.Verify(key, message, sig)
}

// VerifyReceipt checks a receipt with the epoch's result-signing key for the
// batch id and the header hash. A reply without a receipt that verifies is
// not an acceptance, whatever its status code says.
func VerifyReceipt(key ed25519.PublicKey, receipt []byte, batchID string, headerHash [HashSize]byte) error {
	message, err := ReceiptMessage(batchID, headerHash)
	if err != nil {
		return err
	}
	if !verify(key, receipt, message) {
		return ErrSignature
	}
	return nil
}

// VerifyRefusal checks a signed refusal's signature with the epoch's
// result-signing key, for the batch whose header hash the caller holds.
func VerifyRefusal(key ed25519.PublicKey, r Refusal, headerHash [HashSize]byte) error {
	message, err := RefusalMessage(r.BatchID, headerHash, r.Reason)
	if err != nil {
		return err
	}
	if !verify(key, r.Sig[:], message) {
		return ErrSignature
	}
	return nil
}

// VerifyAnswer checks an answer's signature with the epoch's result-signing
// key, for the batch, its header hash, its count and the run that counts for
// the answer's index.
func VerifyAnswer(key ed25519.PublicKey, a Answer, batchID string, headerHash [HashSize]byte, count int64, run string) error {
	message, err := AnswerSignatureInput(batchID, headerHash, a.Index, count, run, a.Enc, a.Ciphertext)
	if err != nil {
		return err
	}
	if !verify(key, a.Sig[:], message) {
		return ErrSignature
	}
	return nil
}

// VerifyDetail checks a validation error's detail's signature with the
// epoch's result-signing key, for the batch and its header hash.
func VerifyDetail(key ed25519.PublicKey, d Detail, batchID string, headerHash [HashSize]byte) error {
	message, err := DetailSignatureInput(batchID, headerHash, d.Enc, d.Ciphertext)
	if err != nil {
		return err
	}
	if !verify(key, d.Sig[:], message) {
		return ErrSignature
	}
	return nil
}

// VerifySummary checks a final summary's signature with the epoch's
// result-signing key: the signature in its sig field over the summary's
// stored bytes without that field, for the batch id.
func VerifySummary(key ed25519.PublicKey, stored []byte, batchID string) error {
	summary, err := ParseSummary(stored)
	if err != nil {
		return err
	}
	message, err := SummarySignatureInput(batchID, stored)
	if err != nil {
		return err
	}
	if !verify(key, summary.Sig[:], message) {
		return ErrSignature
	}
	return nil
}
