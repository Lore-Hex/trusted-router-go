//go:build go1.26

package sealedfmt

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

// header-and-id.json: the header's canonical bytes, its hash and the batch
// id, for managed and Pool jobs of both suites; and header inputs that must
// be refused.

type headerFile struct {
	Set           string               `json:"set"`
	About         string               `json:"about"`
	Cases         []headerCase         `json:"cases"`
	RefusedInputs []refusedHeaderInput `json:"refused_inputs"`
}

type headerInputs struct {
	Suite           string          `json:"suite"`
	KeyID           string          `json:"key_id"`
	Endpoint        string          `json:"endpoint"`
	Model           string          `json:"model"`
	Count           int64           `json:"count"`
	APIKeyPreimage  string          `json:"api_key_preimage"`
	Owner           string          `json:"owner"`
	SealID          string          `json:"seal_id"`
	ResultSuite     string          `json:"result_suite"`
	ResultPublicB64 string          `json:"result_public_b64"`
	PoolAsSent      json.RawMessage `json:"pool_as_sent"`
}

type poolTermsVector struct {
	MaxPrice     string `json:"max_price"`
	FinishWithin string `json:"finish_within"`
	OnDeadline   string `json:"on_deadline"`
	MinPrivacy   string `json:"min_privacy"`
}

type headerCase struct {
	Name                  string           `json:"name"`
	Kind                  string           `json:"kind"`
	Inputs                headerInputs     `json:"inputs"`
	PoolTerms             *poolTermsVector `json:"pool_terms"`
	PoolBlockHex          string           `json:"pool_block_hex"`
	HeaderHex             string           `json:"header_hex"`
	HeaderB64             string           `json:"header_b64"`
	HeaderHashHex         string           `json:"header_hash_hex"`
	EncB64                string           `json:"enc_b64"`
	BatchIDInputSHA256Hex string           `json:"batch_id_input_sha256_hex"`
	BatchID               string           `json:"batch_id"`
}

type refusedHeaderInput struct {
	Variant string       `json:"variant"`
	Inputs  headerInputs `json:"inputs"`
	Expect  string       `json:"expect"`
}

// poolObject is the create's pool object as the vectors give it, in compact
// JSON with its members in their order, or nil for a managed job.
func poolObject(t *testing.T, raw json.RawMessage) []byte {
	t.Helper()
	if string(raw) == "null" {
		return nil
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, raw); err != nil {
		t.Fatal(err)
	}
	return compact.Bytes()
}

// headerOf builds the header of a vector's inputs, as the gateway builds it
// from a create: the Pool terms from the create's pool object.
func headerOf(t *testing.T, in headerInputs) (Header, error) {
	t.Helper()
	h := Header{
		Suite:       in.Suite,
		KeyID:       in.KeyID,
		Endpoint:    in.Endpoint,
		Model:       in.Model,
		Count:       in.Count,
		Owner:       in.Owner,
		ResultSuite: in.ResultSuite,
		ResultKey:   unb64(t, in.ResultPublicB64),
	}
	copy(h.SealID[:], unhex(t, in.SealID))
	if len(unhex(t, in.SealID)) != SealIDSize {
		t.Fatalf("a seal id of %d bytes", len(unhex(t, in.SealID)))
	}
	if pool := poolObject(t, in.PoolAsSent); pool != nil {
		terms, err := PoolTermsFromCreate(pool)
		if err != nil {
			return Header{}, err
		}
		h.Pool = &terms
	}
	return h, nil
}

func TestHeaderAndIDVectors(t *testing.T) {
	var file headerFile
	loadVector(t, "header-and-id.json", &file)
	if file.Set != "header and id" || len(file.Cases) == 0 || len(file.RefusedInputs) == 0 {
		t.Fatalf("header-and-id.json: set %q, %d cases, %d refused", file.Set, len(file.Cases), len(file.RefusedInputs))
	}
	epoch := loadEpochs(t)["epoch"]
	kinds := map[string]bool{}
	for _, c := range file.Cases {
		t.Run(c.Name, func(t *testing.T) {
			in := c.Inputs
			owner := sha256.Sum256([]byte(in.APIKeyPreimage))
			if hex.EncodeToString(owner[:]) != in.Owner {
				t.Errorf("the owner is not the SHA-256 of the API key")
			}
			if epoch.keyIDs[in.Suite] != in.KeyID {
				t.Errorf("the key id is not the epoch's for %s", in.Suite)
			}
			h := must[Header](t)(headerOf(t, in))
			if (h.Pool == nil) != (c.PoolTerms == nil) {
				t.Fatalf("the Pool terms are %v, want %v", h.Pool, c.PoolTerms)
			}
			if c.PoolTerms != nil {
				want := PoolTerms{MaxPrice: c.PoolTerms.MaxPrice, FinishWithin: c.PoolTerms.FinishWithin,
					OnDeadline: c.PoolTerms.OnDeadline, MinPrivacy: c.PoolTerms.MinPrivacy}
				if *h.Pool != want {
					t.Errorf("the Pool terms are %+v, want %+v", *h.Pool, want)
				}
				mustEqual(t, "pool block", must[[]byte](t)(h.Pool.block()), unhex(t, c.PoolBlockHex))
			} else if c.PoolBlockHex != "" {
				t.Errorf("a managed job with a pool block")
			}
			if h.Kind() != c.Kind {
				t.Errorf("kind %s, want %s", h.Kind(), c.Kind)
			}
			header := must[[]byte](t)(h.Encode())
			mustEqual(t, "header", header, unhex(t, c.HeaderHex))
			mustEqual(t, "header base64", header, unb64(t, c.HeaderB64))
			if base64.StdEncoding.EncodeToString(header) != c.HeaderB64 {
				t.Errorf("the header's base64 is not in its one spelling")
			}
			hash := HeaderHash(header)
			mustEqual(t, "header hash", hash[:], unhex(t, c.HeaderHashHex))
			enc := unb64(t, c.EncB64)
			input := must[[]byte](t)(batchIDInput(header, enc))
			inputHash := sha256.Sum256(input)
			mustEqual(t, "batch id input hash", inputHash[:], unhex(t, c.BatchIDInputSHA256Hex))
			if id := must[string](t)(BatchID(header, enc)); id != c.BatchID {
				t.Errorf("batch id %s, want %s", id, c.BatchID)
			}
			kind, ok := KindOfBatchID(c.BatchID)
			if !ok || kind != c.Kind || !strings.HasSuffix(c.BatchID, hex.EncodeToString(inputHash[:16])) {
				t.Errorf("the batch id %s is not of its kind's form", c.BatchID)
			}
			parsed := must[Header](t)(ParseHeader(header))
			if !reflect.DeepEqual(parsed, h) {
				t.Errorf("the header reads back as %+v, want %+v", parsed, h)
			}
			batch := must[Batch](t)(NewBatch(header, enc))
			if batch.ID != c.BatchID || batch.HeaderHash != hash || !reflect.DeepEqual(batch.Header, h) {
				t.Errorf("the batch is %+v", batch)
			}
			headerValue, encValue := batch.ReadHeaders()
			again := must[Batch](t)(BatchFromReadHeaders(headerValue, encValue))
			if again.ID != c.BatchID {
				t.Errorf("the read's two headers give %s", again.ID)
			}
			if _, err := BatchID(header, enc[1:]); err == nil {
				t.Errorf("an enc of another length gives a batch id")
			}
			kinds[c.Kind+" "+in.Suite+" "+in.ResultSuite] = true
		})
	}
	for _, want := range []string{
		"managed " + SuiteX25519 + " " + SuiteX25519, "managed " + SuiteXWing + " " + SuiteXWing,
		"pool " + SuiteX25519 + " " + SuiteX25519, "pool " + SuiteXWing + " " + SuiteXWing,
		"managed " + SuiteXWing + " " + SuiteX25519,
	} {
		if !kinds[want] {
			t.Errorf("no case of %s", want)
		}
	}
	for _, r := range file.RefusedInputs {
		t.Run("refused/"+r.Variant, func(t *testing.T) {
			if r.Expect != "refused" {
				t.Fatalf("expect %q", r.Expect)
			}
			h, err := headerOf(t, r.Inputs)
			if err == nil {
				_, err = h.Encode()
			}
			if err == nil {
				t.Fatal("the header was built")
			}
			if !errorsIsAny(err, ErrValue, ErrFields, ErrTooLarge) {
				t.Fatalf("refused with %v", err)
			}
		})
	}
}
