//go:build go1.26

package sealedfmt

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"slices"
	"unicode/utf8"
)

// A sealed create:
//
//	{"endpoint":"..","model":"..",
//	 "seal":{"v":1,"suite":"..","key_id":"<32 hex>","enc":"<base64>",
//	         "seal_id":"<32 hex>","result_key":{"suite":"..","public_key":"<base64>"},
//	         "count":2},
//	 "pool":{..},
//	 "requests":["<base64 ciphertext 0>","<base64 ciphertext 1>"]}
//
// The top-level members are endpoint, model, seal, pool if there is one, and
// requests, in that order and with exactly those names, each once. White
// space between the create's tokens is as today's. The seal block is in its
// one spelling wherever it sits. Every element of requests is a JSON string,
// the base64 of one ciphertext with no escape in it.
const (
	sealOpen        = `{"v":1,"suite":"`
	sealKeyID       = `","key_id":"`
	sealEnc         = `","enc":"`
	sealSealID      = `","seal_id":"`
	sealResultSuite = `","result_key":{"suite":"`
	sealPublicKey   = `","public_key":"`
	sealCount       = `"},"count":`
	sealClose       = `}`

	// maxSuiteBytes bounds a suite name while it is read; the name itself is
	// checked afterwards.
	maxSuiteBytes = len(SuiteX25519)
)

// SealBlock is the seal block of a create: everything about the sealing that
// is sent in the clear.
type SealBlock struct {
	// Suite and KeyID name the sealing key.
	Suite string
	KeyID string
	// Enc is the encapsulation of the create's HPKE context, of the suite's
	// size.
	Enc []byte
	// SealID is the 16 random bytes the client chose.
	SealID [SealIDSize]byte
	// ResultSuite and ResultKey are the result key's suite and public key,
	// of that suite's size.
	ResultSuite string
	ResultKey   []byte
	// Count is the number of requests, at least 1.
	Count int64
}

func (b SealBlock) valid() bool {
	sealing, ok := suiteNamed(b.Suite)
	if !ok || len(b.Enc) != sealing.encSize {
		return false
	}
	result, ok := suiteNamed(b.ResultSuite)
	return ok && len(b.ResultKey) == result.publicSize && validHex(b.KeyID, 32) &&
		b.Count >= 1 && validInteger(b.Count)
}

// Encode returns the seal block in its one spelling.
func (b SealBlock) Encode() ([]byte, error) {
	if !b.valid() {
		return nil, ErrValue
	}
	out := make([]byte, 0, 256+base64.StdEncoding.EncodedLen(len(b.Enc))+base64.StdEncoding.EncodedLen(len(b.ResultKey)))
	out = append(out, sealOpen...)
	out = append(out, b.Suite...)
	out = append(out, sealKeyID...)
	out = append(out, b.KeyID...)
	out = append(out, sealEnc...)
	out = appendBase64(out, b.Enc)
	out = append(out, sealSealID...)
	out = appendHex(out, b.SealID[:])
	out = append(out, sealResultSuite...)
	out = append(out, b.ResultSuite...)
	out = append(out, sealPublicKey...)
	out = appendBase64(out, b.ResultKey)
	out = append(out, sealCount...)
	out = appendInteger(out, b.Count)
	out = append(out, sealClose...)
	if len(out) > MaxSealBlockBytes {
		return nil, ErrTooLarge
	}
	return out, nil
}

// ParseSealBlock reads a seal block. It accepts the bytes Encode writes and
// nothing else.
func ParseSealBlock(raw []byte) (SealBlock, error) {
	if len(raw) > MaxSealBlockBytes {
		return SealBlock{}, ErrTooLarge
	}
	var b SealBlock
	r := newReader(raw)
	r.literal(sealOpen)
	b.Suite = r.text(maxSuiteBytes)
	r.literal(sealKeyID)
	b.KeyID = r.text(32)
	r.literal(sealEnc)
	b.Enc = r.base64(MaxSealBlockBytes)
	r.literal(sealSealID)
	r.hex(b.SealID[:])
	r.literal(sealResultSuite)
	b.ResultSuite = r.text(maxSuiteBytes)
	r.literal(sealPublicKey)
	b.ResultKey = r.base64(MaxSealBlockBytes)
	r.literal(sealCount)
	b.Count = r.integer()
	r.literal(sealClose)
	if !r.end() {
		return SealBlock{}, ErrSpelling
	}
	if !b.valid() {
		return SealBlock{}, ErrValue
	}
	return b, nil
}

// EncodeSealedRequest returns one element of a sealed create's requests: the
// base64 of the ciphertext as a JSON string.
func EncodeSealedRequest(ciphertext []byte) ([]byte, error) {
	if len(ciphertext) < MinSealedCiphertextBytes {
		return nil, ErrRequest
	}
	out := make([]byte, 0, 2+base64.StdEncoding.EncodedLen(len(ciphertext)))
	out = append(out, '"')
	out = appendBase64(out, ciphertext)
	return append(out, '"'), nil
}

// ParseSealedRequest reads one element of a sealed create's requests: a JSON
// string with no escape, holding the base64 of a ciphertext of at least 17
// bytes.
func ParseSealedRequest(raw []byte) ([]byte, error) {
	if len(raw) < 2 || raw[0] != '"' || raw[len(raw)-1] != '"' {
		return nil, ErrRequest
	}
	ciphertext, ok := decodeBase64(raw[1 : len(raw)-1])
	if !ok || len(ciphertext) < MinSealedCiphertextBytes {
		return nil, ErrRequest
	}
	return ciphertext, nil
}

// Create is a sealed create as read.
type Create struct {
	// Endpoint and Model are the create's JSON strings as decoded.
	Endpoint string
	Model    string
	// Seal is the seal block.
	Seal SealBlock
	// Pool holds the Pool terms the header binds, for a Pool job, and
	// PoolObject the create's pool object as sent, for the rules of today's
	// Pool create. Both are nil for a managed job.
	Pool       *PoolTerms
	PoolObject []byte
	// Requests are the ciphertexts, in the order of the create.
	Requests [][]byte
}

// createMembers returns the members of a sealed create, in their order.
func createMembers(withPool bool) []string {
	if withPool {
		return []string{"endpoint", "model", "seal", "pool", "requests"}
	}
	return []string{"endpoint", "model", "seal", "requests"}
}

// ParseCreate reads a create that has a seal block, strictly: its size; one
// JSON value of valid UTF-8 in which no object gives a member twice; the
// top-level members in their order; the endpoint and the model as texts; the
// seal block in its one spelling; a result key that the suite can seal to;
// the Pool terms if there are any; every request a JSON string of base64
// without an escape; and as many requests as the seal block counts. It opens
// nothing and needs no key.
func ParseCreate(body []byte) (Create, error) {
	if len(body) > MaxCreateBytes {
		return Create{}, ErrTooLarge
	}
	if !utf8.Valid(body) || !json.Valid(body) {
		return Create{}, ErrNotJSON
	}
	if err := checkNoDuplicates(body); err != nil {
		return Create{}, err
	}
	names, values, err := orderedMembers(body)
	if err != nil {
		return Create{}, err
	}
	withPool := slices.Contains(names, "pool")
	if !slices.Equal(names, createMembers(withPool)) {
		return Create{}, ErrFields
	}
	var c Create
	if c.Endpoint, err = decodeText(values[0], MaxEndpointBytes); err != nil {
		return Create{}, err
	}
	if c.Model, err = decodeText(values[1], MaxModelBytes); err != nil {
		return Create{}, err
	}
	if c.Seal, err = ParseSealBlock(values[2]); err != nil {
		return Create{}, err
	}
	if err := CheckResultKey(c.Seal.ResultSuite, c.Seal.ResultKey); err != nil {
		return Create{}, err
	}
	requests := values[len(values)-1]
	if withPool {
		terms, err := PoolTermsFromCreate(values[3])
		if err != nil {
			return Create{}, err
		}
		c.Pool = &terms
		c.PoolObject = bytes.Clone(values[3])
	}
	if requests[0] != '[' {
		return Create{}, ErrFields
	}
	var elements []json.RawMessage
	if err := json.Unmarshal(requests, &elements); err != nil {
		return Create{}, ErrNotJSON
	}
	for _, element := range elements {
		if element[0] != '"' {
			return Create{}, ErrRequest
		}
	}
	c.Requests = make([][]byte, 0, len(elements))
	for _, element := range elements {
		ciphertext, err := ParseSealedRequest(element)
		if err != nil {
			return Create{}, err
		}
		c.Requests = append(c.Requests, ciphertext)
	}
	if len(c.Requests) < 1 || len(c.Requests) > MaxRequests {
		return Create{}, ErrRequest
	}
	if c.Seal.Count != int64(len(c.Requests)) {
		return Create{}, ErrCount
	}
	return c, nil
}

// decodeText reads a JSON string and requires it to be a text of 1 to limit
// bytes.
func decodeText(raw []byte, limit int) (string, error) {
	var value string
	if len(raw) == 0 || raw[0] != '"' || json.Unmarshal(raw, &value) != nil {
		return "", ErrValue
	}
	if !validText(value, limit) {
		return "", ErrValue
	}
	return value, nil
}

// Header builds the header of the create for the caller whose key hash is
// owner. The gateway computes the owner from the caller's API key; it is not
// sent.
func (c Create) Header(owner string) (Header, error) {
	h := Header{
		Suite:       c.Seal.Suite,
		KeyID:       c.Seal.KeyID,
		Endpoint:    c.Endpoint,
		Model:       c.Model,
		Count:       c.Seal.Count,
		Owner:       owner,
		SealID:      c.Seal.SealID,
		ResultSuite: c.Seal.ResultSuite,
		ResultKey:   bytes.Clone(c.Seal.ResultKey),
		Pool:        c.Pool,
	}
	if !h.valid() {
		return Header{}, ErrValue
	}
	return h, nil
}

// createSuffix closes a create's body: the end of requests and of the object.
const createSuffix = "]}"

// SealedRequestSize is the number of bytes one request takes in a sealed
// create's body: the base64 of its ciphertext, which is the plaintext and
// AES-256-GCM's tag, between quotation marks.
func SealedRequestSize(plaintextBytes int) int {
	return 2 + base64.StdEncoding.EncodedLen(plaintextBytes+SealTagBytes)
}

// CreateSizeError refuses a create whose body would be over MaxCreateBytes.
// Fit is the number of requests, from the first, whose body would be within
// the limit; Count is the number of requests.
type CreateSizeError struct {
	Fit   int
	Count int
}

func (e *CreateSizeError) Error() string {
	return "sealedfmt: the sealed body would be over the create's 10 MiB"
}

// Unwrap gives ErrTooLarge.
func (e *CreateSizeError) Unwrap() error { return ErrTooLarge }

// createPrefix is a sealed create's body up to its first request:
// {"endpoint":..,"model":..,"seal":{..}[,"pool":{..}],"requests":[ in compact
// JSON. The endpoint and the model are texts, which need no escape; the seal
// block is in its one spelling; the pool object is the create's as given, a
// compact JSON object whose terms PoolTermsFromCreate reads.
func createPrefix(endpoint, model string, block SealBlock, pool []byte) ([]byte, error) {
	if !validText(endpoint, MaxEndpointBytes) || !validText(model, MaxModelBytes) {
		return nil, ErrValue
	}
	sealBlock, err := block.Encode()
	if err != nil {
		return nil, err
	}
	if pool != nil {
		if _, err := PoolTermsFromCreate(pool); err != nil {
			return nil, err
		}
		if !json.Valid(pool) || bytes.ContainsAny(pool, " \t\r\n") {
			return nil, ErrValue
		}
	}
	out := make([]byte, 0, 64+len(endpoint)+len(model)+len(sealBlock)+len(pool))
	out = append(out, `{"endpoint":"`...)
	out = append(out, endpoint...)
	out = append(out, `","model":"`...)
	out = append(out, model...)
	out = append(out, `","seal":`...)
	out = append(out, sealBlock...)
	if pool != nil {
		out = append(out, `,"pool":`...)
		out = append(out, pool...)
	}
	return append(out, `,"requests":[`...), nil
}

// WriteCreate seals a create's requests and writes its body through write, in
// compact JSON: the endpoint, the model, the seal block, the pool object as
// given (nil for a managed job) and the requests, request i sealed as the
// sender's i-th message with ItemAAD(i). The sender is the create's HPKE
// context (NewCreateSender), whose enc the seal block carries. It checks the
// body's size before it seals or writes anything, and refuses a body over
// MaxCreateBytes with a *CreateSizeError that says how many requests fit; the
// body goes out request by request, so it is never whole in memory beside
// the requests. It is the client's side; the gateway reads creates
// (ParseCreate).
func WriteCreate(write func([]byte) error, endpoint, model string, block SealBlock, pool []byte, sender ItemSealer, plaintexts [][]byte) error {
	if sender == nil || write == nil {
		return ErrValue
	}
	if block.Count != int64(len(plaintexts)) {
		return ErrCount
	}
	prefix, err := createPrefix(endpoint, model, block, pool)
	if err != nil {
		return err
	}
	size := len(prefix) + len(createSuffix)
	for i, plaintext := range plaintexts {
		size += SealedRequestSize(len(plaintext))
		if i > 0 {
			size++
		}
		if len(plaintext) > MaxCreateBytes || size > MaxCreateBytes {
			return &CreateSizeError{Fit: i, Count: len(plaintexts)}
		}
	}
	if err := write(prefix); err != nil {
		return err
	}
	for i, plaintext := range plaintexts {
		if err := writeItem(write, sender, i, plaintext); err != nil {
			return err
		}
	}
	return write([]byte(createSuffix))
}

// WriteCreateItems consumes one plaintext at a time. The caller writes
// into a private temporary file and publishes it only after success.
// Each next call transfers its bytes to this function for clearing.
func WriteCreateItems(write func([]byte) error, endpoint, model string, block SealBlock, pool []byte, sender ItemSealer, next func(int) ([]byte, error)) error {
	if sender == nil || write == nil || next == nil {
		return ErrValue
	}
	if block.Count < 1 || block.Count > MaxRequests {
		return ErrCount
	}
	prefix, err := createPrefix(endpoint, model, block, pool)
	if err != nil {
		return err
	}
	if err := write(prefix); err != nil {
		return err
	}
	size := len(prefix) + len(createSuffix)
	for i := 0; i < int(block.Count); i++ {
		plaintext, err := next(i)
		if err != nil {
			return err
		}
		if i > 0 {
			size++
		}
		size += SealedRequestSize(len(plaintext))
		if len(plaintext) > MaxCreateBytes || size > MaxCreateBytes {
			clear(plaintext)
			return &CreateSizeError{Fit: i, Count: int(block.Count)}
		}
		err = writeItem(write, sender, i, plaintext)
		clear(plaintext)
		if err != nil {
			return err
		}
	}
	return write([]byte(createSuffix))
}

func writeItem(write func([]byte) error, sender ItemSealer, i int, plaintext []byte) error {
	aad, err := ItemAAD(int64(i))
	if err != nil {
		return err
	}
	ciphertext, err := sender.Seal(aad, plaintext)
	if err != nil {
		return ErrValue
	}
	if len(ciphertext) != len(plaintext)+SealTagBytes {
		return ErrValue
	}
	element, err := EncodeSealedRequest(ciphertext)
	if err != nil {
		return err
	}
	if i > 0 {
		element = append([]byte{','}, element...)
	}
	if err := write(element); err != nil {
		return err
	}
	return nil
}
