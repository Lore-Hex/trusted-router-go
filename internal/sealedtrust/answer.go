//go:build go1.26

package sealedtrust

import (
	"bufio"
	"compress/gzip"
	"compress/zlib"
	"errors"
	"fmt"
	"io"
	"strings"
)

const (
	// maxAnswerBytes is the most that an answer of GET /sealing-key may be
	// once decoded, and maxAnswerSentBytes the most it may be as sent: a
	// compressed answer that decodes to little is still not read without
	// end.
	maxAnswerBytes     = 1 << 20
	maxAnswerSentBytes = 2 * maxAnswerBytes

	// AnswerCodings is what the request for the sealing key says it accepts:
	// the content codings that ReadAnswer reads, and no other.
	AnswerCodings = "identity, gzip, deflate"

	attestationKind = "gcp-cs-jwt"
)

// ErrAnswerBrokeOff is ReadAnswer's error where the body could not be read to
// its end. It holds no detail of the connection.
var ErrAnswerBrokeOff = errors.New("the answer broke off")

var errTooMuchSent = errors.New("the answer is over its limit as sent")

var answerForm = rule{1, "invalid_envelope"}

// ReadAnswer reads the body of a 200 answer to GET /sealing-key, decoded from
// the content coding its header names. An answer that is over a limit, that
// does not decode or whose compressed stream ends early is refused (check 1),
// as soon as that is known.
func ReadAnswer(body io.Reader, contentCoding string) ([]byte, error) {
	sent := &sentBytes{from: body, left: maxAnswerSentBytes}
	buffered := bufio.NewReader(sent)
	decoded, err := decoder(buffered, contentCoding)
	if err != nil {
		return nil, sent.failure(err)
	}
	// One byte past the limit is enough to know that it is too much.
	answer, err := io.ReadAll(io.LimitReader(decoded, maxAnswerBytes+1))
	if err != nil {
		return nil, sent.failure(err)
	}
	if len(answer) > maxAnswerBytes {
		return nil, answerForm.refuse(fmt.Sprintf("the /sealing-key answer exceeds %d bytes", maxAnswerBytes))
	}
	// Nothing may follow the compressed stream. When something does, err is
	// nil here, and failure says that the answer does not decode.
	if _, err := buffered.ReadByte(); !errors.Is(err, io.EOF) {
		return nil, sent.failure(err)
	}
	return answer, nil
}

func decoder(body *bufio.Reader, contentCoding string) (io.Reader, error) {
	switch strings.ToLower(strings.TrimSpace(contentCoding)) {
	case "", "identity":
		return body, nil
	case "gzip", "x-gzip":
		reader, err := gzip.NewReader(body)
		if err != nil {
			return nil, err
		}
		reader.Multistream(false)
		return reader, nil
	case "deflate":
		return zlib.NewReader(body)
	}
	return nil, answerForm.refuse("the answer is in a content coding this client does not read")
}

// sentBytes counts a body's bytes as they were sent, and remembers a failure
// of the body itself, which a decoder may report as its own.
type sentBytes struct {
	from io.Reader
	left int64
	err  error
}

func (s *sentBytes) Read(p []byte) (int, error) {
	if s.err != nil {
		return 0, s.err
	}
	n, err := s.from.Read(p)
	if s.left -= int64(n); s.left < 0 {
		n, err = 0, errTooMuchSent
	}
	if err != nil && !errors.Is(err, io.EOF) {
		s.err = err
	}
	return n, err
}

// failure says what an error on the way from the body means: the body's own
// failure first, then the decoder's.
func (s *sentBytes) failure(err error) error {
	switch {
	case errors.Is(s.err, errTooMuchSent):
		return answerForm.refuse(fmt.Sprintf("the /sealing-key answer exceeds %d bytes as sent", maxAnswerSentBytes))
	case s.err != nil:
		return ErrAnswerBrokeOff
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		return answerForm.refuse("the answer's compressed stream is cut short")
	}
	if refusal, ok := asRefusal(err); ok {
		return refusal
	}
	return answerForm.refuse("the answer does not decode")
}

// An envelope is an answer of GET /sealing-key in its form.
type envelope struct {
	document []byte
	token    string
}

// readEnvelope is check 1's reading of
// {"document":"<base64>","att":"<token>","att_kind":"gcp-cs-jwt"}.
func readEnvelope(raw []byte) (envelope, error) {
	object, err := answerForm.object(raw, maxAnswerBytes, "the /sealing-key answer")
	if err != nil {
		return envelope{}, err
	}
	if !exactly(object, "document", "att", "att_kind") {
		return envelope{}, answerForm.refuse("the answer must hold exactly document, att, att_kind")
	}
	if !isText(object["att_kind"], attestationKind) {
		return envelope{}, refuse(1, "invalid_att_kind", "att_kind must be "+attestationKind)
	}
	token, err := answerForm.text(object["att"], "att")
	if err != nil {
		return envelope{}, err
	}
	document, err := answerForm.base64(object["document"], "document")
	if err != nil {
		return envelope{}, err
	}
	return envelope{document: document, token: token}, nil
}
