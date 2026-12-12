//go:build go1.26

package sealedfmt

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
)

// The header of a sealed batch: the canonical bytes of what must never change
// about it, used as they are as the info of the create's HPKE context
// (Appendix C):
//
//	canonical(batch-header, v u64 (1), suite text, key id text, endpoint text,
//	          model text, count u64, owner text, seal_id id16, result suite
//	          text, result public key bytes, the pool block as bytes)
//
// with the pool block empty for a managed job, and for a Pool job
//
//	canonical(batch-header-pool, max_price text, finish_within text,
//	          on_deadline text, min_privacy text)

// The Pool terms that a create may leave out, and what they are then.
const (
	DefaultOnDeadline = "spot"
	DefaultMinPrivacy = "confidential"
)

// PoolTerms are the four Pool terms the header binds, each exactly as the
// create sends it, with on_deadline and min_privacy written out when the
// create leaves them out. finish_within "instant" stays "instant", although
// the manifest keeps "60s". This package checks their form only; what a term
// may say is the batch service's rule.
type PoolTerms struct {
	MaxPrice     string
	FinishWithin string
	OnDeadline   string
	MinPrivacy   string
}

func (p PoolTerms) valid() bool {
	for _, term := range []string{p.MaxPrice, p.FinishWithin, p.OnDeadline, p.MinPrivacy} {
		if !validText(term, MaxPoolTermBytes) {
			return false
		}
	}
	return true
}

// block returns the pool block's canonical bytes.
func (p PoolTerms) block() ([]byte, error) {
	if !p.valid() {
		return nil, ErrValue
	}
	return newCanonical(labelHeaderPool, 16+len(p.MaxPrice)+len(p.FinishWithin)+len(p.OnDeadline)+len(p.MinPrivacy)).
		text(p.MaxPrice).
		text(p.FinishWithin).
		text(p.OnDeadline).
		text(p.MinPrivacy).
		encoded()
}

// PoolTermsFromCreate reads the create's pool object: a JSON object with the
// strings max_price and finish_within, and on_deadline and min_privacy if the
// create gives them, in any order and each once, as today's Pool create
// takes it. A text of the header is the JSON string as decoded, and has to be
// a text of at most 128 bytes.
func PoolTermsFromCreate(pool []byte) (PoolTerms, error) {
	members, err := objectMembers(pool, true)
	if err != nil {
		return PoolTerms{}, err
	}
	terms := PoolTerms{OnDeadline: DefaultOnDeadline, MinPrivacy: DefaultMinPrivacy}
	fields := map[string]*string{
		"max_price":     &terms.MaxPrice,
		"finish_within": &terms.FinishWithin,
		"on_deadline":   &terms.OnDeadline,
		"min_privacy":   &terms.MinPrivacy,
	}
	for name := range members {
		if fields[name] == nil {
			return PoolTerms{}, ErrFields
		}
	}
	for _, name := range []string{"max_price", "finish_within"} {
		if _, ok := members[name]; !ok {
			return PoolTerms{}, ErrFields
		}
	}
	for name, raw := range members {
		if raw[0] != '"' || json.Unmarshal(raw, fields[name]) != nil {
			return PoolTerms{}, ErrValue
		}
	}
	if !terms.valid() {
		return PoolTerms{}, ErrValue
	}
	return terms, nil
}

// Header is the header of a sealed batch. Whatever it holds is bound by the
// create's HPKE context, by the batch id and by every signature over the
// header's hash.
type Header struct {
	// Suite and KeyID name the sealing key the create was sealed to.
	Suite string
	KeyID string
	// Endpoint and Model are the create's, each a text as decoded from the
	// create's JSON string.
	Endpoint string
	Model    string
	// Count is the number of requests.
	Count int64
	// Owner is step 2's owner: the SHA-256, in lowercase hex, of the API key
	// as the gateway takes it from the request.
	Owner string
	// SealID is 16 random bytes that the client chose, so that two batches
	// of the same content are two batches.
	SealID [SealIDSize]byte
	// ResultSuite and ResultKey are the result key's suite and public key.
	ResultSuite string
	ResultKey   []byte
	// Pool is present exactly for a Pool job.
	Pool *PoolTerms
}

// Kind returns the kind of job the header is for: KindManaged or KindPool.
func (h Header) Kind() string {
	if h.Pool != nil {
		return KindPool
	}
	return KindManaged
}

func (h Header) valid() bool {
	result, ok := suiteNamed(h.ResultSuite)
	return validSuite(h.Suite) && validHex(h.KeyID, 32) &&
		validText(h.Endpoint, MaxEndpointBytes) && validText(h.Model, MaxModelBytes) &&
		h.Count >= 1 && h.Count <= MaxRequests && ValidOwner(h.Owner) &&
		ok && len(h.ResultKey) == result.publicSize &&
		(h.Pool == nil || h.Pool.valid())
}

// Encode returns the header's canonical bytes, or ErrValue for a header that
// cannot be built: a field that is not of its form, or a result key that is
// not of its suite's length.
func (h Header) Encode() ([]byte, error) {
	if !h.valid() {
		return nil, ErrValue
	}
	var pool []byte
	if h.Pool != nil {
		block, err := h.Pool.block()
		if err != nil {
			return nil, err
		}
		pool = block
	}
	raw, err := newCanonical(labelHeader, 512+len(h.Endpoint)+len(h.Model)+len(h.ResultKey)+len(pool)).
		u64(headerVersion).
		text(h.Suite).
		text(h.KeyID).
		text(h.Endpoint).
		text(h.Model).
		u64(h.Count).
		text(h.Owner).
		bytes(h.SealID[:]).
		text(h.ResultSuite).
		bytes(h.ResultKey).
		bytes(pool).
		encoded()
	if err != nil {
		return nil, err
	}
	if len(raw) > MaxHeaderBytes {
		return nil, ErrTooLarge
	}
	return raw, nil
}

// ParseHeader reads a header's canonical bytes. It accepts the bytes Encode
// writes and nothing else: ErrTooLarge over the limit, ErrSpelling for bytes
// that are not the structure, and ErrValue for a structure whose fields are
// not of their forms.
func ParseHeader(raw []byte) (Header, error) {
	if len(raw) > MaxHeaderBytes {
		return Header{}, ErrTooLarge
	}
	fields, ok := splitCanonical(raw, labelHeader, 11)
	if !ok || len(fields[0]) != 8 || len(fields[5]) != 8 || len(fields[7]) != SealIDSize {
		return Header{}, ErrSpelling
	}
	if binary.BigEndian.Uint64(fields[0]) != headerVersion {
		return Header{}, ErrValue
	}
	count := binary.BigEndian.Uint64(fields[5])
	if count > MaxRequests {
		return Header{}, ErrValue
	}
	h := Header{
		Suite:       string(fields[1]),
		KeyID:       string(fields[2]),
		Endpoint:    string(fields[3]),
		Model:       string(fields[4]),
		Count:       int64(count), // #nosec G115 -- at most MaxRequests, checked above.
		Owner:       string(fields[6]),
		ResultSuite: string(fields[8]),
		ResultKey:   bytes.Clone(fields[9]),
	}
	copy(h.SealID[:], fields[7])
	if len(fields[10]) > 0 {
		terms, ok := splitCanonical(fields[10], labelHeaderPool, 4)
		if !ok {
			return Header{}, ErrSpelling
		}
		h.Pool = &PoolTerms{
			MaxPrice:     string(terms[0]),
			FinishWithin: string(terms[1]),
			OnDeadline:   string(terms[2]),
			MinPrivacy:   string(terms[3]),
		}
	}
	again, err := h.Encode()
	if err != nil {
		return Header{}, err
	}
	if !bytes.Equal(again, raw) {
		return Header{}, ErrSpelling
	}
	return h, nil
}

// HeaderHash is the SHA-256 of the header's bytes, which the manifest, the
// receipt, the refusal, every answer and the summary name.
func HeaderHash(header []byte) [HashSize]byte {
	return sha256.Sum256(header)
}

// BatchID is the id of the sealed batch whose header and encapsulation these
// are: batch_ (batch_pool_ for a Pool job) and the first 16 bytes, in hex, of
// the SHA-256 of canonical(batch-id, header bytes, enc bytes). It needs no
// key. The header names the suite, whose encapsulation enc has to be.
func BatchID(header, enc []byte) (string, error) {
	h, err := ParseHeader(header)
	if err != nil {
		return "", err
	}
	return batchIDOf(h, header, enc)
}

func batchIDOf(h Header, header, enc []byte) (string, error) {
	s, _ := suiteNamed(h.Suite)
	if len(enc) != s.encSize {
		return "", ErrValue
	}
	input, err := batchIDInput(header, enc)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(input)
	prefix := "batch_"
	if h.Pool != nil {
		prefix = "batch_pool_"
	}
	return prefix + hex.EncodeToString(digest[:16]), nil
}

// Batch is a sealed batch as its header and its encapsulation fix it: its id
// and its header's hash follow from the two, with no key. It is what a client
// keeps of its create, and what a read of a sealed job carries in its two
// request headers.
type Batch struct {
	Header     Header
	HeaderRaw  []byte
	Enc        []byte
	ID         string
	HeaderHash [HashSize]byte
}

// NewBatch reads a header and an encapsulation, and computes the batch id and
// the header hash.
func NewBatch(header, enc []byte) (Batch, error) {
	h, err := ParseHeader(header)
	if err != nil {
		return Batch{}, err
	}
	id, err := batchIDOf(h, header, enc)
	if err != nil {
		return Batch{}, err
	}
	return Batch{
		Header:     h,
		HeaderRaw:  bytes.Clone(header),
		Enc:        bytes.Clone(enc),
		ID:         id,
		HeaderHash: HeaderHash(header),
	}, nil
}

// BatchFromReadHeaders reads the values of a read's TR-Sealed-Header and
// TR-Sealed-Enc: the standard base64 of the header and of enc, at most 8 KiB
// together.
func BatchFromReadHeaders(header, enc string) (Batch, error) {
	if len(header)+len(enc) > MaxReadHeadersBytes {
		return Batch{}, ErrTooLarge
	}
	headerRaw, ok := decodeBase64([]byte(header))
	if !ok {
		return Batch{}, ErrSpelling
	}
	encRaw, ok := decodeBase64([]byte(enc))
	if !ok {
		return Batch{}, ErrSpelling
	}
	return NewBatch(headerRaw, encRaw)
}

// ReadHeaders returns the values of TR-Sealed-Header and TR-Sealed-Enc for a
// read of the batch.
func (b Batch) ReadHeaders() (header, enc string) {
	return base64.StdEncoding.EncodeToString(b.HeaderRaw), base64.StdEncoding.EncodeToString(b.Enc)
}
