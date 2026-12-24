//go:build go1.26

package sealedfmt

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"math"
)

// The canonical structures of step 3, whole (design, Appendix C), and the key
// id and the document binding of Appendix A. Everything that an HPKE context,
// a signature or the batch id of a sealed batch is bound to is built in this
// file and nowhere else, so that the bytes can be compared with the appendix
// in one place. The encoding is step 1's (Appendix A of sealed-batches.md):
//
//	canonical(label, f1, f2, ...) = ASCII(label) || 0x00 || F(f1) || F(f2) || ...
//	F(x) = u32be(len(x)) || x
//
// Field types:
//
//	text   the ASCII bytes of a suite name, a key id, the endpoint, the model,
//	       the owner's key hash, a batch id, a run, a reason or a Pool term
//	id16   the 16 raw bytes of the seal id
//	hash   the 32 raw bytes of a SHA-256 value
//	u64    8 bytes, big-endian, unsigned; a negative value is an error
//	bytes  raw bytes: a public key, the pool block, the header, an enc
//
// Every field carries its length, so no two different lists of fields give
// the same bytes, whatever the fields hold. Each label is used for exactly
// one kind of message, so a signature made for one kind never verifies as
// another.

// The labels.
const (
	labelHeader         = "trustedrouter-sealed-v1/batch-header"
	labelHeaderPool     = "trustedrouter-sealed-v1/batch-header-pool"
	labelBatchID        = "trustedrouter-sealed-v1/batch-id"
	labelItem           = "trustedrouter-sealed-v1/batch-item"
	labelReceipt        = "trustedrouter-sealed-v1/batch-receipt"
	labelRefusal        = "trustedrouter-sealed-v1/batch-refusal"
	labelCreateError    = "trustedrouter-sealed-v1/batch-create-error"
	labelCreateErrorSig = "trustedrouter-sealed-v1/batch-create-error-sig"
	labelAnswer         = "trustedrouter-sealed-v1/batch-answer"
	labelAnswerSig      = "trustedrouter-sealed-v1/batch-answer-sig"
	labelFinal          = "trustedrouter-sealed-v1/batch-final"
	labelKeyID          = "trustedrouter-sealed-v1/key-id"
	labelDocument       = "trustedrouter-sealed-v1/sealing-key-document"
)

// canonical builds one structure. The first error sticks and encoded reports
// it, so a structure with a field that has no canonical form is never used.
type canonical struct {
	buf []byte
	bad bool
}

func newCanonical(label string, room int) *canonical {
	buf := make([]byte, 0, len(label)+1+room)
	buf = append(buf, label...)
	buf = append(buf, 0)
	return &canonical{buf: buf}
}

// length appends a field's 4-byte big-endian length.
func (c *canonical) length(n int) {
	if n < 0 || uint64(n) > math.MaxUint32 {
		c.bad = true
		return
	}
	c.buf = binary.BigEndian.AppendUint32(c.buf, uint32(n)) // #nosec G115 -- bounded by the check above.
}

// bytes appends F(b).
func (c *canonical) bytes(b []byte) *canonical {
	c.length(len(b))
	c.buf = append(c.buf, b...)
	return c
}

// text appends ASCII text as a field.
func (c *canonical) text(s string) *canonical {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			c.bad = true
			return c
		}
	}
	c.length(len(s))
	c.buf = append(c.buf, s...)
	return c
}

// hash appends the 32 raw bytes of a SHA-256 value as a field.
func (c *canonical) hash(sum [HashSize]byte) *canonical {
	return c.bytes(sum[:])
}

// u64 appends an integer as a field of exactly 8 big-endian bytes.
func (c *canonical) u64(v int64) *canonical {
	if v < 0 {
		c.bad = true
		return c
	}
	c.length(8)
	c.buf = binary.BigEndian.AppendUint64(c.buf, uint64(v)) // #nosec G115 -- v is not negative.
	return c
}

// encoded returns the canonical bytes, or ErrValue for a structure with a
// field that has no canonical form.
func (c *canonical) encoded() ([]byte, error) {
	if c.bad {
		return nil, ErrValue
	}
	return c.buf, nil
}

// splitCanonical takes a structure apart into exactly n fields, refusing any
// other label, a length that runs past the end and bytes after the last
// field.
func splitCanonical(raw []byte, label string, n int) ([][]byte, bool) {
	prefix := len(label) + 1
	if len(raw) < prefix || string(raw[:len(label)]) != label || raw[len(label)] != 0 {
		return nil, false
	}
	rest := raw[prefix:]
	fields := make([][]byte, 0, n)
	for range n {
		if len(rest) < 4 {
			return nil, false
		}
		size := binary.BigEndian.Uint32(rest[:4])
		rest = rest[4:]
		if uint64(size) > uint64(len(rest)) {
			return nil, false
		}
		fields = append(fields, rest[:size])
		rest = rest[size:]
	}
	if len(rest) != 0 {
		return nil, false
	}
	return fields, true
}

// validBatchID reports whether id is a batch id of either kind: batch_ or
// batch_pool_ and 32 lowercase hex digits.
func validBatchID(id string) bool {
	_, ok := KindOfBatchID(id)
	return ok
}

// IsPoolBatch reports whether id is a Pool job's batch id.
func IsPoolBatch(id string) bool {
	return ValidBatchID(KindPool, id)
}

// validRunFor reports whether run is the run an answer of the batch can have:
// empty exactly for a managed job, and a run's name for a Pool job.
func validRunFor(batchID, run string) bool {
	if IsPoolBatch(batchID) {
		return ValidRun(run)
	}
	return validBatchID(batchID) && run == ""
}

// ItemAAD is the additional data of sealed request i: the index as u64.
func ItemAAD(index int64) ([]byte, error) {
	if index < 0 || index >= MaxRequests {
		return nil, ErrValue
	}
	return newCanonical(labelItem, 12).u64(index).encoded()
}

// ReceiptMessage is what the epoch signs as a receipt, as it is: the batch id
// and the header hash.
func ReceiptMessage(batchID string, headerHash [HashSize]byte) ([]byte, error) {
	if !validBatchID(batchID) {
		return nil, ErrValue
	}
	return newCanonical(labelReceipt, 8+len(batchID)+HashSize).
		text(batchID).
		hash(headerHash).
		encoded()
}

// RefusalMessage is what the epoch signs as a refusal, as it is: the batch
// id, the header hash and the reason.
func RefusalMessage(batchID string, headerHash [HashSize]byte, reason string) ([]byte, error) {
	if !validBatchID(batchID) || !validRefusalReason(reason) {
		return nil, ErrValue
	}
	return newCanonical(labelRefusal, 12+len(batchID)+HashSize+len(reason)).
		text(batchID).
		hash(headerHash).
		text(reason).
		encoded()
}

// DetailInfo is the info of the HPKE message that holds a validation error's
// detail: the batch id and the header hash.
func DetailInfo(batchID string, headerHash [HashSize]byte) ([]byte, error) {
	if !validBatchID(batchID) {
		return nil, ErrValue
	}
	return newCanonical(labelCreateError, 8+len(batchID)+HashSize).
		text(batchID).
		hash(headerHash).
		encoded()
}

// DetailSignatureInput is what the epoch signs for a validation error's
// detail, as it is: the batch id, the header hash, and the SHA-256 of the
// detail's enc and of its ciphertext. The plaintext holds everything the
// detail says, so this signature covers all of it.
func DetailSignatureInput(batchID string, headerHash [HashSize]byte, enc, ciphertext []byte) ([]byte, error) {
	if !validBatchID(batchID) {
		return nil, ErrValue
	}
	return newCanonical(labelCreateErrorSig, 16+len(batchID)+3*HashSize).
		text(batchID).
		hash(headerHash).
		hash(sha256.Sum256(enc)).
		hash(sha256.Sum256(ciphertext)).
		encoded()
}

// AnswerInfo is the info of the HPKE message that holds the answer of item
// index: the batch id, the header hash, the index, the count and the run
// (empty for a managed job).
func AnswerInfo(batchID string, headerHash [HashSize]byte, index, count int64, run string) ([]byte, error) {
	if !validAnswerPlace(batchID, index, count, run) {
		return nil, ErrValue
	}
	return newCanonical(labelAnswer, 20+len(batchID)+HashSize+16+len(run)).
		text(batchID).
		hash(headerHash).
		u64(index).
		u64(count).
		text(run).
		encoded()
}

// AnswerSignatureInput is what the epoch signs for an answer, as it is: the
// batch id, the header hash, the index, the count, the run, and the SHA-256
// of the answer's enc and of its ciphertext.
func AnswerSignatureInput(batchID string, headerHash [HashSize]byte, index, count int64, run string, enc, ciphertext []byte) ([]byte, error) {
	if !validAnswerPlace(batchID, index, count, run) {
		return nil, ErrValue
	}
	return newCanonical(labelAnswerSig, 28+len(batchID)+3*HashSize+16+len(run)).
		text(batchID).
		hash(headerHash).
		u64(index).
		u64(count).
		text(run).
		hash(sha256.Sum256(enc)).
		hash(sha256.Sum256(ciphertext)).
		encoded()
}

// validAnswerPlace reports whether an answer can stand at index of a batch
// of count items under that run.
func validAnswerPlace(batchID string, index, count int64, run string) bool {
	return count >= 1 && count <= MaxRequests && index >= 0 && index < count && validRunFor(batchID, run)
}

// SummarySignatureInput is what the epoch signs for a final summary, as it
// is: the batch id and the SHA-256 of the summary's stored bytes without its
// sig field.
func SummarySignatureInput(batchID string, stored []byte) ([]byte, error) {
	if !validBatchID(batchID) {
		return nil, ErrValue
	}
	unsigned, err := SummaryUnsigned(stored)
	if err != nil {
		return nil, err
	}
	return newCanonical(labelFinal, 8+len(batchID)+HashSize).
		text(batchID).
		hash(sha256.Sum256(unsigned)).
		encoded()
}

// summarySigField is what stands before a summary's signature in its one
// spelling. A text never holds a quotation mark, so it occurs once.
const summarySigField = `,"sig":`

// SummaryUnsigned returns a summary's stored bytes without its sig field:
// the bytes before ,"sig": followed by the closing brace, as for step 2's
// side field. It refuses bytes in which the field is not there exactly once.
func SummaryUnsigned(stored []byte) ([]byte, error) {
	if len(stored) > MaxSummaryBytes {
		return nil, ErrTooLarge
	}
	at := bytes.Index(stored, []byte(summarySigField))
	if at < 0 || bytes.Count(stored, []byte(summarySigField)) != 1 {
		return nil, ErrSpelling
	}
	unsigned := make([]byte, 0, at+1)
	unsigned = append(unsigned, stored[:at]...)
	return append(unsigned, '}'), nil
}

// batchIDInput is the canonical structure behind a batch id: the header's
// bytes and the enc's bytes.
func batchIDInput(header, enc []byte) ([]byte, error) {
	return newCanonical(labelBatchID, 8+len(header)+len(enc)).
		bytes(header).
		bytes(enc).
		encoded()
}

// KeyID is Appendix A's key id of an epoch's public key: the first 16 bytes,
// in lowercase hex, of the SHA-256 of canonical(key-id, suite text, public key
// bytes). A sealing-key document names each key by it.
func KeyID(suiteName string, publicKey []byte) (string, error) {
	s, ok := suiteNamed(suiteName)
	if !ok || len(publicKey) != s.publicSize {
		return "", ErrValue
	}
	raw, err := newCanonical(labelKeyID, 8+len(suiteName)+len(publicKey)).
		text(suiteName).
		bytes(publicKey).
		encoded()
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:16]), nil
}

// DocumentBinding is Appendix A's binding of a sealing-key document: the
// SHA-256 of canonical(sealing-key-document, the document's exact bytes). The
// attestation token that vouches for a document holds it as its one nonce.
func DocumentBinding(document []byte) ([HashSize]byte, error) {
	raw, err := newCanonical(labelDocument, 4+len(document)).
		bytes(document).
		encoded()
	if err != nil {
		return [HashSize]byte{}, err
	}
	return sha256.Sum256(raw), nil
}
