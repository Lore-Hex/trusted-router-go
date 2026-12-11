//go:build go1.26

package sealedfmt

import (
	"crypto/hpke"
	"encoding/base64"
)

// An answer as the API returns it, which is the stored answer without v and
// state:
//
//	{"index":<i>,"run":"..","enc":"..","ciphertext":"..","sig":".."}
//
// An answer is one single-shot HPKE message to the result key with the info
// AnswerInfo and empty additional data, signed by the epoch over
// AnswerSignatureInput. (The stored answer, with the item's state beside it
// under the held key, only the gateway reads.)
const (
	returnedAnswerOpen  = `{"index":`
	answerRun           = `,"run":"`
	answerEnc           = `","enc":"`
	answerCiphertext    = `","ciphertext":"`
	answerSig           = `","sig":"`
	returnedAnswerClose = `"}`
	maxRunBytes         = 2*19 + 1
)

// Answer is one sealed answer: where it stands, its encapsulation, its
// ciphertext and the epoch's signature.
type Answer struct {
	// Index is the item's index.
	Index int64
	// Run is empty for a managed job, and the run that wrote the answer for
	// a Pool job.
	Run string
	// Enc is the encapsulation, of the result key's suite.
	Enc []byte
	// Ciphertext is the sealed result, with its tag.
	Ciphertext []byte
	// Sig is the epoch's signature over AnswerSignatureInput.
	Sig [SignatureSize]byte
}

func (a Answer) valid() bool {
	return validInteger(a.Index) && (a.Run == "" || ValidRun(a.Run)) && validEnc(a.Enc) &&
		len(a.Ciphertext) >= MinSealedCiphertextBytes
}

// appendFields appends the answer's fields from index to sig, without the
// closing quotation mark of sig.
func (a Answer) appendFields(out []byte) []byte {
	out = appendInteger(out, a.Index)
	out = append(out, answerRun...)
	out = append(out, a.Run...)
	out = append(out, answerEnc...)
	out = appendBase64(out, a.Enc)
	out = append(out, answerCiphertext...)
	out = appendBase64(out, a.Ciphertext)
	out = append(out, answerSig...)
	return appendBase64(out, a.Sig[:])
}

func (a Answer) size() int {
	return 64 + len(a.Run) + base64.StdEncoding.EncodedLen(len(a.Enc)) +
		base64.StdEncoding.EncodedLen(len(a.Ciphertext)) + base64.StdEncoding.EncodedLen(SignatureSize)
}

// EncodeReturned returns the answer as the API returns it, in its one
// spelling.
func (a Answer) EncodeReturned() ([]byte, error) {
	if !a.valid() {
		return nil, ErrValue
	}
	out := make([]byte, 0, a.size()+len(returnedAnswerOpen))
	out = append(out, returnedAnswerOpen...)
	out = a.appendFields(out)
	out = append(out, returnedAnswerClose...)
	if len(out) > MaxReturnedAnswerBytes {
		return nil, ErrTooLarge
	}
	return out, nil
}

// answerFields reads an answer's fields from index to sig, without the
// closing quotation mark of sig. limit bounds each base64 value.
func (r *reader) answerFields(limit int) Answer {
	var a Answer
	a.Index = r.integer()
	r.literal(answerRun)
	a.Run = r.textOrEmpty(maxRunBytes)
	r.literal(answerEnc)
	a.Enc = r.base64(limit)
	r.literal(answerCiphertext)
	a.Ciphertext = r.base64(limit)
	r.literal(answerSig)
	r.fixedBase64(a.Sig[:])
	return a
}

// ParseReturnedAnswer reads an answer as the API returns it. It accepts the
// bytes EncodeReturned writes and nothing else.
func ParseReturnedAnswer(raw []byte) (Answer, error) {
	if len(raw) > MaxReturnedAnswerBytes {
		return Answer{}, ErrTooLarge
	}
	r := newReader(raw)
	r.literal(returnedAnswerOpen)
	a := r.answerFields(MaxReturnedAnswerBytes)
	r.literal(returnedAnswerClose)
	if !r.end() {
		return Answer{}, ErrSpelling
	}
	if !a.valid() {
		return Answer{}, ErrValue
	}
	return a, nil
}

// OpenAnswer opens an answer with the result key's private half, for the
// batch, its header hash, its count and the run that counts for the answer's
// index. It checks no signature; a client checks the signature first.
func OpenAnswer(resultSuite string, resultKey hpke.PrivateKey, a Answer, batchID string, headerHash [HashSize]byte, count int64, run string) ([]byte, error) {
	info, err := AnswerInfo(batchID, headerHash, a.Index, count, run)
	if err != nil {
		return nil, err
	}
	return openSingle(resultSuite, resultKey, a.Enc, info, a.Ciphertext)
}
