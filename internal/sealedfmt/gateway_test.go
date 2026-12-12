//go:build go1.26

package sealedfmt

import (
	"bytes"
	"crypto/hpke"
	"errors"
	"strconv"
	"unicode/utf8"
)

// The gateway's side of the formats, which a client never runs, carried here
// for the tests only: opening a create, sealing and signing answers and
// validation details, signing receipts, refusals and summaries, and the
// answers that carry them. It is the gateway's own code
// (quill-cloud-proxy, enclave-go/internal/batch/sealedfmt), ported as it is,
// so that the vectors are reproduced byte for byte on both sides and what the
// client reads is what the gateway writes. Sealing here goes through
// crypto/hpke with its own randomness; the vectors' given randomness is
// sender_test.go's.

// ErrSign: the signer failed or gave a value that is not a signature.
var ErrSign = errors.New("sealedfmt: the signer gave no signature")

// SignFunc signs a message with the epoch's Ed25519 result-signing key and
// returns the 64-byte signature.
type SignFunc func(message []byte) ([]byte, error)

// sign calls the signer and requires a signature of its size.
func (sign SignFunc) sign(message []byte) ([SignatureSize]byte, error) {
	var out [SignatureSize]byte
	if sign == nil {
		return out, ErrSign
	}
	sig, err := sign(message)
	if err != nil || len(sig) != SignatureSize {
		return out, ErrSign
	}
	copy(out[:], sig)
	return out, nil
}

// SignReceipt signs the receipt of a batch.
func SignReceipt(sign SignFunc, batchID string, headerHash [HashSize]byte) ([SignatureSize]byte, error) {
	message, err := ReceiptMessage(batchID, headerHash)
	if err != nil {
		return [SignatureSize]byte{}, err
	}
	return sign.sign(message)
}

// SignRefusal returns a signed refusal in its one spelling.
func SignRefusal(sign SignFunc, batchID string, headerHash [HashSize]byte, epoch EpochID, reason string) ([]byte, error) {
	message, err := RefusalMessage(batchID, headerHash, reason)
	if err != nil {
		return nil, err
	}
	sig, err := sign.sign(message)
	if err != nil {
		return nil, err
	}
	return Refusal{BatchID: batchID, Epoch: epoch, Reason: reason, Sig: sig}.Encode()
}

// sealSingle seals plaintext as one single-shot HPKE message to a public key
// of the suite, with info and empty additional data.
func sealSingle(suiteName string, publicKey, info, plaintext []byte) (enc, ciphertext []byte, err error) {
	s, ok := suiteNamed(suiteName)
	if !ok {
		return nil, nil, ErrValue
	}
	key, err := s.publicKey(publicKey)
	if err != nil {
		return nil, nil, err
	}
	enc, sender, err := hpke.NewSender(key, hpke.HKDFSHA256(), hpke.AES256GCM(), info)
	if err != nil {
		return nil, nil, ErrResultKeyUnusable
	}
	ciphertext, err = sender.Seal(nil, plaintext)
	if err != nil {
		return nil, nil, ErrValue
	}
	return enc, ciphertext, nil
}

// SealAnswer seals the result of item index to the result key and has the
// epoch sign it.
func SealAnswer(resultSuite string, resultKey []byte, batchID string, headerHash [HashSize]byte, index, count int64, run string, plaintext []byte, sign SignFunc) (Answer, error) {
	info, err := AnswerInfo(batchID, headerHash, index, count, run)
	if err != nil {
		return Answer{}, err
	}
	enc, ciphertext, err := sealSingle(resultSuite, resultKey, info, plaintext)
	if err != nil {
		return Answer{}, err
	}
	message, err := AnswerSignatureInput(batchID, headerHash, index, count, run, enc, ciphertext)
	if err != nil {
		return Answer{}, err
	}
	sig, err := sign.sign(message)
	if err != nil {
		return Answer{}, err
	}
	return Answer{Index: index, Run: run, Enc: enc, Ciphertext: ciphertext, Sig: sig}, nil
}

// SealDetail seals a validation error's detail plaintext to the result key
// and has the epoch sign it, in its one spelling.
func SealDetail(resultSuite string, resultKey []byte, batchID string, headerHash [HashSize]byte, plaintext []byte, sign SignFunc) ([]byte, error) {
	if len(plaintext) > MaxDetailPlaintextBytes {
		return nil, ErrTooLarge
	}
	info, err := DetailInfo(batchID, headerHash)
	if err != nil {
		return nil, err
	}
	enc, ciphertext, err := sealSingle(resultSuite, resultKey, info, plaintext)
	if err != nil {
		return nil, err
	}
	message, err := DetailSignatureInput(batchID, headerHash, enc, ciphertext)
	if err != nil {
		return nil, err
	}
	sig, err := sign.sign(message)
	if err != nil {
		return nil, err
	}
	return Detail{Enc: enc, Ciphertext: ciphertext, Sig: sig}.Encode()
}

// MakeSummary has the epoch sign a summary and returns it in its one
// spelling. s.Sig is ignored.
func MakeSummary(s Summary, sign SignFunc) ([]byte, error) {
	s.Sig = [SignatureSize]byte{}
	placeholder, err := s.Encode()
	if err != nil {
		return nil, err
	}
	message, err := SummarySignatureInput(s.BatchID, placeholder)
	if err != nil {
		return nil, err
	}
	if s.Sig, err = sign.sign(message); err != nil {
		return nil, err
	}
	stored, err := s.Encode()
	if err != nil {
		return nil, err
	}
	unsignedBefore, err := SummaryUnsigned(placeholder)
	if err != nil {
		return nil, err
	}
	unsignedAfter, err := SummaryUnsigned(stored)
	if err != nil || !bytes.Equal(unsignedBefore, unsignedAfter) {
		return nil, ErrValue
	}
	return stored, nil
}

// The fixed text the gateway writes around the objects it answers with.
const (
	refusalOpen   = `{"error":{"code":"` + refusalCode + `","refusal":`
	refusalClose  = `}}`
	handedOnOpen  = `{"id":"`
	handedOnSeal  = `","sealed":true,"seal":`
	handedOnClose = `}`
	readOpen      = `{"id":"`
	readStatus    = `","status":"`
	readFinal     = `","sealed":true,"final":`
	readResults   = `,"results":[`
	readClose     = `]}`
	// maxStatusBytes bounds the status a read writes.
	maxStatusBytes = 64
)

func wrap(open string, object []byte, close string) []byte {
	out := make([]byte, 0, len(open)+len(object)+len(close))
	out = append(out, open...)
	out = append(out, object...)
	return append(out, close...)
}

// RefusalAnswer returns the body of 409 sealing_key_expired that carries a
// signed refusal.
func RefusalAnswer(refusal []byte) ([]byte, error) {
	if _, err := ParseRefusal(refusal); err != nil {
		return nil, err
	}
	return wrap(refusalOpen, refusal, refusalClose), nil
}

// RejectedAnswer returns the body of 400 sealed_request_rejected that
// carries a validation error's sealed detail.
func RejectedAnswer(detail []byte) ([]byte, error) {
	if _, err := ParseDetail(detail); err != nil {
		return nil, err
	}
	return wrap(rejectedOpen, detail, rejectedClose), nil
}

// HandedOnAnswer returns the answer of an instance that cannot use the epoch
// and hands a stored receipt on: {"id":"batch_..","sealed":true,"seal":{..}}.
func HandedOnAnswer(batchID string, seal SealObject) ([]byte, error) {
	raw, err := seal.Encode()
	if err != nil {
		return nil, err
	}
	if !validBatchID(batchID) {
		return nil, ErrValue
	}
	out := make([]byte, 0, len(handedOnOpen)+len(batchID)+len(handedOnSeal)+len(raw)+len(handedOnClose))
	out = append(out, handedOnOpen...)
	out = append(out, batchID...)
	out = append(out, handedOnSeal...)
	out = append(out, raw...)
	return append(out, handedOnClose...), nil
}

// ReadResponse returns the answer of the finished-answers branch with the
// members Appendix C names.
func ReadResponse(batchID, status string, summary []byte, answers [][]byte) ([]byte, error) {
	if !validBatchID(batchID) || !validText(status, maxStatusBytes) {
		return nil, ErrValue
	}
	if _, err := ParseSummary(summary); err != nil {
		return nil, err
	}
	out := make([]byte, 0, len(summary)+256)
	out = append(out, readOpen...)
	out = append(out, batchID...)
	out = append(out, readStatus...)
	out = append(out, status...)
	out = append(out, readFinal...)
	out = append(out, summary...)
	out = append(out, readResults...)
	for i, answer := range answers {
		if _, err := ParseReturnedAnswer(answer); err != nil {
			return nil, err
		}
		if i > 0 {
			out = append(out, ',')
		}
		out = append(out, answer...)
	}
	return append(out, readClose...), nil
}

// The plaintext of a validation error's detail, as the gateway writes it.
const (
	detailIndexOpen   = `{"index":`
	detailRuleOpen    = `,"rule":"`
	detailMessageOpen = `","message":"`
	detailEnd         = `"}`
)

// escapedLen returns how many bytes rune r takes in a JSON string as the
// gateway writes it: the quotation mark, the backslash and the control
// characters escaped, everything else as its UTF-8.
func escapedLen(r rune) int {
	switch {
	case r == '"' || r == '\\' || r == '\b' || r == '\f' || r == '\n' || r == '\r' || r == '\t':
		return 2
	case r < 0x20:
		return 6
	default:
		return utf8.RuneLen(r)
	}
}

// appendEscaped appends rune r as escapedLen counts it.
func appendEscaped(out []byte, r rune) []byte {
	switch r {
	case '"':
		return append(out, '\\', '"')
	case '\\':
		return append(out, '\\', '\\')
	case '\b':
		return append(out, '\\', 'b')
	case '\f':
		return append(out, '\\', 'f')
	case '\n':
		return append(out, '\\', 'n')
	case '\r':
		return append(out, '\\', 'r')
	case '\t':
		return append(out, '\\', 't')
	}
	if r < 0x20 {
		const digits = "0123456789abcdef"
		return append(out, '\\', 'u', '0', '0', digits[r>>4], digits[r&0xf])
	}
	return utf8.AppendRune(out, r)
}

// EncodeDetailPlaintext writes the plaintext of a validation error's detail,
// message cut at a character boundary to fit.
func EncodeDetailPlaintext(index int64, rule, message string) ([]byte, error) {
	if index < 0 || index >= MaxRequests || !validRule(rule) {
		return nil, ErrValue
	}
	out := make([]byte, 0, MaxDetailPlaintextBytes)
	out = append(out, detailIndexOpen...)
	out = strconv.AppendInt(out, index, 10)
	out = append(out, detailRuleOpen...)
	out = append(out, rule...)
	out = append(out, detailMessageOpen...)
	room := MaxDetailPlaintextBytes - len(out) - len(detailEnd)
	kept := 0
	for i := 0; i < len(message); {
		r, size := utf8.DecodeRuneInString(message[i:])
		if r == utf8.RuneError && size <= 1 {
			r, size = utf8.RuneError, 1
		}
		i += size
		if kept+utf8.RuneLen(r) > MaxDetailMessageBytes || escapedLen(r) > room {
			break
		}
		kept += utf8.RuneLen(r)
		room -= escapedLen(r)
		out = appendEscaped(out, r)
	}
	return append(out, detailEnd...), nil
}

// Opener is the receiving side of a create's HPKE context.
type Opener interface {
	Open(aad, ciphertext []byte) ([]byte, error)
}

// NewCreateRecipient opens the receiving side of a create's HPKE context
// with crypto/hpke, as the gateway does.
func NewCreateRecipient(suiteName string, privateKey hpke.PrivateKey, enc, header []byte) (*hpke.Recipient, error) {
	s, ok := suiteNamed(suiteName)
	if !ok || !s.sameKEM(privateKey) || len(enc) != s.encSize {
		return nil, ErrOpen
	}
	recipient, err := hpke.NewRecipient(enc, privateKey, hpke.HKDFSHA256(), hpke.AES256GCM(), header)
	if err != nil {
		return nil, ErrOpen
	}
	return recipient, nil
}

// RequestError is the refusal of a create whose request at Index does not
// open: 400 sealed_request_invalid with that index.
type RequestError struct {
	Index  int
	Opener error
}

func (e *RequestError) Error() string {
	return "sealedfmt: a sealed request does not open"
}

// Unwrap gives ErrOpen, and what the opener said.
func (e *RequestError) Unwrap() []error {
	if e.Opener == nil {
		return []error{ErrOpen}
	}
	return []error{ErrOpen, e.Opener}
}

// OpenRequests opens a create's requests in order, as the gateway does.
func OpenRequests(opener Opener, requests [][]byte) ([][]byte, error) {
	if opener == nil || len(requests) == 0 || len(requests) > MaxRequests {
		return nil, ErrRequest
	}
	opened := make([][]byte, 0, len(requests))
	for i, ciphertext := range requests {
		aad, err := ItemAAD(int64(i))
		if err != nil {
			return nil, err
		}
		plaintext, err := opener.Open(aad, ciphertext)
		if err != nil {
			for _, done := range opened {
				clear(done)
			}
			return nil, &RequestError{Index: i, Opener: err}
		}
		opened = append(opened, plaintext)
	}
	return opened, nil
}

// encodeCreate writes a whole sealed create in memory through WriteCreate,
// sealing with sender.
func encodeCreate(endpoint, model string, block SealBlock, pool []byte, sender ItemSealer, plaintexts [][]byte) ([]byte, error) {
	var body []byte
	err := WriteCreate(func(part []byte) error {
		body = append(body, part...)
		return nil
	}, endpoint, model, block, pool, sender, plaintexts)
	return body, err
}

// SealCreate seals a create's requests with the client's NewCreateSender and
// returns the context's enc and the ciphertexts, as the gateway's tests take
// them.
func SealCreate(header Header, sealingKey []byte, requests [][]byte) (enc []byte, ciphertexts [][]byte, err error) {
	if int64(len(requests)) != header.Count {
		return nil, nil, ErrCount
	}
	enc, sender, err := NewCreateSender(header, sealingKey)
	if err != nil {
		return nil, nil, err
	}
	for i, request := range requests {
		aad, err := ItemAAD(int64(i))
		if err != nil {
			return nil, nil, err
		}
		ciphertext, err := sender.Seal(aad, request)
		if err != nil {
			return nil, nil, ErrValue
		}
		ciphertexts = append(ciphertexts, ciphertext)
	}
	return enc, ciphertexts, nil
}

// EncodeCreate writes a sealed create of given ciphertexts in compact JSON,
// as the gateway's tests take it.
func EncodeCreate(endpoint, model string, seal SealBlock, pool []byte, requests [][]byte) ([]byte, error) {
	if seal.Count != int64(len(requests)) {
		return nil, ErrCount
	}
	out, err := createPrefix(endpoint, model, seal, pool)
	if err != nil {
		return nil, err
	}
	for i, ciphertext := range requests {
		element, err := EncodeSealedRequest(ciphertext)
		if err != nil {
			return nil, err
		}
		if i > 0 {
			out = append(out, ',')
		}
		out = append(out, element...)
		if len(out) > MaxCreateBytes {
			return nil, ErrTooLarge
		}
	}
	out = append(out, createSuffix...)
	if len(out) > MaxCreateBytes {
		return nil, ErrTooLarge
	}
	return out, nil
}
