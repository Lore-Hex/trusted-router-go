//go:build go1.26

package sealedfmt

import "encoding/base64"

// The small objects of Appendix C's table that a client reads: the seal object
// of the API's answers, the signed refusal and a validation error's sealed
// detail. Each has one spelling. (The stored receipt, which only the gateway
// reads, is not here.)

// The two reasons of a signed refusal.
const (
	// ReasonSealWindowClosed: the epoch's seal window closed more than two
	// minutes ago.
	ReasonSealWindowClosed = "seal_window_closed"
	// ReasonHardEndBeyondEpoch: the epoch cannot take the job's hard end.
	ReasonHardEndBeyondEpoch = "hard_end_beyond_epoch"
)

func validRefusalReason(reason string) bool {
	return reason == ReasonSealWindowClosed || reason == ReasonHardEndBeyondEpoch
}

// The lengths, while they are read, of a batch id and of a reason; their
// exact forms are checked afterwards.
const (
	maxBatchIDBytes = len("batch_pool_") + 32
	maxReasonBytes  = len(ReasonHardEndBeyondEpoch)
)

// The seal object of the API's answers:
//
//	{"epoch":"<32 hex>","header_hash":"<64 hex>","receipt":"<base64 of 64 bytes>"}
//
// in the reply to a create, in a read of a running job and in a stored
// receipt handed on. receipt is in every one.
const (
	sealObjectOpen    = `{"epoch":"`
	sealObjectHash    = `","header_hash":"`
	sealObjectReceipt = `","receipt":"`
	sealObjectClose   = `"}`
)

// SealObject is the seal object of the API's answers.
type SealObject struct {
	Epoch      EpochID
	HeaderHash [HashSize]byte
	Receipt    [SignatureSize]byte
}

// Encode returns the seal object in its one spelling.
func (s SealObject) Encode() ([]byte, error) {
	out := make([]byte, 0, 256)
	out = append(out, sealObjectOpen...)
	out = appendHex(out, s.Epoch[:])
	out = append(out, sealObjectHash...)
	out = appendHex(out, s.HeaderHash[:])
	out = append(out, sealObjectReceipt...)
	out = appendBase64(out, s.Receipt[:])
	return append(out, sealObjectClose...), nil
}

// ParseSealObject reads a seal object. It accepts the bytes Encode writes and
// nothing else.
func ParseSealObject(raw []byte) (SealObject, error) {
	if len(raw) > MaxSealObjectBytes {
		return SealObject{}, ErrTooLarge
	}
	var s SealObject
	r := newReader(raw)
	r.literal(sealObjectOpen)
	r.hex(s.Epoch[:])
	r.literal(sealObjectHash)
	r.hex(s.HeaderHash[:])
	r.literal(sealObjectReceipt)
	r.fixedBase64(s.Receipt[:])
	r.literal(sealObjectClose)
	if !r.end() {
		return SealObject{}, ErrSpelling
	}
	return s, nil
}

// A signed refusal:
//
//	{"batch_id":"..","epoch":"<32 hex>","reason":"..","sig":"<base64 of 64 bytes>"}
const (
	refusalOpenField = `{"batch_id":"`
	refusalEpoch     = `","epoch":"`
	refusalReason    = `","reason":"`
	refusalSig       = `","sig":"`
	refusalEnd       = `"}`
)

// Refusal is a signed refusal: the batch id, the epoch, the reason, and the
// epoch's signature over the batch id, the header hash and the reason.
type Refusal struct {
	BatchID string
	Epoch   EpochID
	Reason  string
	Sig     [SignatureSize]byte
}

// Encode returns the refusal in its one spelling.
func (f Refusal) Encode() ([]byte, error) {
	if !validBatchID(f.BatchID) || !validRefusalReason(f.Reason) {
		return nil, ErrValue
	}
	out := make([]byte, 0, 256)
	out = append(out, refusalOpenField...)
	out = append(out, f.BatchID...)
	out = append(out, refusalEpoch...)
	out = appendHex(out, f.Epoch[:])
	out = append(out, refusalReason...)
	out = append(out, f.Reason...)
	out = append(out, refusalSig...)
	out = appendBase64(out, f.Sig[:])
	return append(out, refusalEnd...), nil
}

// ParseRefusal reads a signed refusal. It accepts the bytes Encode writes and
// nothing else.
func ParseRefusal(raw []byte) (Refusal, error) {
	if len(raw) > MaxRefusalBytes {
		return Refusal{}, ErrTooLarge
	}
	var f Refusal
	r := newReader(raw)
	r.literal(refusalOpenField)
	f.BatchID = r.text(maxBatchIDBytes)
	r.literal(refusalEpoch)
	r.hex(f.Epoch[:])
	r.literal(refusalReason)
	f.Reason = r.text(maxReasonBytes)
	r.literal(refusalSig)
	r.fixedBase64(f.Sig[:])
	r.literal(refusalEnd)
	if !r.end() {
		return Refusal{}, ErrSpelling
	}
	if !validBatchID(f.BatchID) || !validRefusalReason(f.Reason) {
		return Refusal{}, ErrValue
	}
	return f, nil
}

// A validation error's sealed detail:
//
//	{"enc":"<base64>","ciphertext":"<base64>","sig":"<base64 of 64 bytes>"}
//
// The detail is one single-shot HPKE message to the result key with the info
// DetailInfo and empty additional data, signed by the epoch over the hashes
// of enc and of the ciphertext.
const (
	detailOpen       = `{"enc":"`
	detailCiphertext = `","ciphertext":"`
	detailSig        = `","sig":"`
	detailClose      = `"}`
)

// Detail is a validation error's sealed detail.
type Detail struct {
	Enc        []byte
	Ciphertext []byte
	Sig        [SignatureSize]byte
}

// Encode returns the detail in its one spelling.
func (d Detail) Encode() ([]byte, error) {
	if !validEnc(d.Enc) || len(d.Ciphertext) < MinSealedCiphertextBytes {
		return nil, ErrValue
	}
	out := make([]byte, 0, 128+base64.StdEncoding.EncodedLen(len(d.Enc))+base64.StdEncoding.EncodedLen(len(d.Ciphertext)))
	out = append(out, detailOpen...)
	out = appendBase64(out, d.Enc)
	out = append(out, detailCiphertext...)
	out = appendBase64(out, d.Ciphertext)
	out = append(out, detailSig...)
	out = appendBase64(out, d.Sig[:])
	out = append(out, detailClose...)
	if len(out) > MaxDetailBytes {
		return nil, ErrTooLarge
	}
	return out, nil
}

// ParseDetail reads a sealed detail. It accepts the bytes Encode writes and
// nothing else.
func ParseDetail(raw []byte) (Detail, error) {
	if len(raw) > MaxDetailBytes {
		return Detail{}, ErrTooLarge
	}
	var d Detail
	r := newReader(raw)
	r.literal(detailOpen)
	d.Enc = r.base64(MaxDetailBytes)
	r.literal(detailCiphertext)
	d.Ciphertext = r.base64(MaxDetailBytes)
	r.literal(detailSig)
	r.fixedBase64(d.Sig[:])
	r.literal(detailClose)
	if !r.end() {
		return Detail{}, ErrSpelling
	}
	if !validEnc(d.Enc) || len(d.Ciphertext) < MinSealedCiphertextBytes {
		return Detail{}, ErrValue
	}
	return d, nil
}
