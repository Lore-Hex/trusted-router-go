//go:build go1.26

package sealedfmt

import (
	"bytes"
	"crypto/hpke"
	"errors"
	"testing"
)

// testItemSealer is the test sender as the client's WriteCreate takes a
// sender.
type testItemSealer struct{ context *testContext }

func (s testItemSealer) Seal(aad, plaintext []byte) ([]byte, error) {
	return s.context.seal(aad, plaintext), nil
}

// must2 is must for a function of two results.
func must2[A, B any](t *testing.T) func(A, B, error) (A, B) {
	return func(a A, b B, err error) (A, B) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return a, b
	}
}

// sealing.json: one HPKE sender context per create to the epoch's key of the
// case's suite, with the header as info; request i is the context's i-th
// message with ItemAAD(i). The test sender reproduces every ciphertext from
// the given randomness, and the client's own WriteCreate, driven by it,
// writes the create's body byte for byte; the gateway's side (crypto/hpke
// through NewCreateRecipient and OpenRequests, gateway_test.go) opens every
// create, and opens none of the bodies that must not open past the index
// they give. The client's NewCreateSender, which draws its own randomness,
// seals the same requests into a create that the gateway's side opens too.

type sealingFile struct {
	Set                  string        `json:"set"`
	About                string        `json:"about"`
	Cases                []sealingCase `json:"cases"`
	BodiesThatAreRefused []refusedBody `json:"bodies_that_are_refused"`
}

type sealingCase struct {
	Name                  string                `json:"name"`
	Recipient             recipientVector       `json:"recipient"`
	SenderRandomness      senderRandomness      `json:"sender_randomness"`
	Owner                 string                `json:"owner"`
	InfoHex               string                `json:"info_hex"`
	EncB64                string                `json:"enc_b64"`
	KeySchedule           keyScheduleVector     `json:"key_schedule"`
	Requests              []sealedRequestVector `json:"requests"`
	SealBlockJSON         string                `json:"seal_block_json"`
	CreateBodyJSON        string                `json:"create_body_json"`
	BatchID               string                `json:"batch_id"`
	HeaderHashHex         string                `json:"header_hash_hex"`
	BodiesThatMustNotOpen []bodyNotOpening      `json:"bodies_that_must_not_open"`
}

type recipientVector struct {
	Suite      string `json:"suite"`
	Epoch      string `json:"epoch"`
	KeyID      string `json:"key_id"`
	PrivateHex string `json:"private_hex"`
	PublicB64  string `json:"public_b64"`
}

type sealedRequestVector struct {
	Index         int64  `json:"index"`
	Plaintext     string `json:"plaintext"`
	AADHex        string `json:"aad_hex"`
	NonceHex      string `json:"nonce_hex"`
	CiphertextB64 string `json:"ciphertext_b64"`
}

type bodyNotOpening struct {
	Variant  string `json:"variant"`
	Owner    string `json:"owner"`
	BodyJSON string `json:"body_json"`
	Expect   struct {
		Opens             bool `json:"opens"`
		FirstFailingIndex int  `json:"first_failing_index"`
	} `json:"expect"`
}

type refusedBody struct {
	Variant  string `json:"variant"`
	Case     string `json:"case"`
	Owner    string `json:"owner"`
	BodyJSON string `json:"body_json"`
	Expect   struct {
		Refused string `json:"refused"`
	} `json:"expect"`
}

// headerCases returns header-and-id.json's cases by name.
func headerCases(t *testing.T) map[string]headerCase {
	t.Helper()
	var file headerFile
	loadVector(t, "header-and-id.json", &file)
	out := map[string]headerCase{}
	for _, c := range file.Cases {
		out[c.Name] = c
	}
	return out
}

// openCreate is what the gateway does with a sealed create, steps 2, 3, 5
// and 6, with the epoch's private key of the create's suite in place of the
// keyring: it reads the create, builds the header for the caller, opens the
// recipient context and the requests in order. A context that cannot be
// opened fails at the first request.
func openCreate(t *testing.T, body []byte, owner string, epoch testEpoch) (Create, []byte, [][]byte, error) {
	t.Helper()
	c, err := ParseCreate(body)
	if err != nil {
		return Create{}, nil, nil, err
	}
	h, err := c.Header(owner)
	if err != nil {
		t.Fatalf("a create that was read has no header: %v", err)
	}
	header := must[[]byte](t)(h.Encode())
	if epoch.keyIDs[c.Seal.Suite] != c.Seal.KeyID {
		t.Fatalf("the create names another key than the epoch's")
	}
	recipient, err := NewCreateRecipient(c.Seal.Suite, epoch.private[c.Seal.Suite], c.Seal.Enc, header)
	if err != nil {
		return c, header, nil, &RequestError{Index: 0}
	}
	opened, err := OpenRequests(recipient, c.Requests)
	return c, header, opened, err
}

func TestSealingVectors(t *testing.T) {
	var file sealingFile
	loadVector(t, "sealing.json", &file)
	if file.Set != "sealing" || len(file.Cases) == 0 || len(file.BodiesThatAreRefused) == 0 {
		t.Fatalf("sealing.json: set %q", file.Set)
	}
	epochs := loadEpochs(t)
	headers := headerCases(t)
	for _, c := range file.Cases {
		t.Run(c.Name, func(t *testing.T) {
			epoch, ok := epochs[c.Recipient.Epoch]
			if !ok {
				t.Fatalf("no epoch %q", c.Recipient.Epoch)
			}
			suiteName := c.Recipient.Suite
			if epoch.keyIDs[suiteName] != c.Recipient.KeyID {
				t.Errorf("the recipient's key id is not the epoch's")
			}
			mustEqual(t, "the recipient's public key", epoch.publicKeys[suiteName], unb64(t, c.Recipient.PublicB64))
			recipientKey := privateKeyOf(t, suiteName, unhex(t, c.Recipient.PrivateHex))
			mustEqual(t, "the recipient's private key", recipientKey.PublicKey().Bytes(), epoch.publicKeys[suiteName])
			hc, ok := headers[c.Name]
			if !ok {
				t.Fatalf("no header case %q", c.Name)
			}
			header := unhex(t, c.InfoHex)
			mustEqual(t, "info is the header", header, unhex(t, hc.HeaderHex))
			enc := unb64(t, c.EncB64)
			mustEqual(t, "enc", enc, unb64(t, hc.EncB64))

			// The sending side, from the given randomness.
			ikmE := checkRandomness(t, suiteName, c.SenderRandomness, enc)
			sentEnc, sender := testSender(t, suiteName, epoch.publicKeys[suiteName], header, ikmE)
			mustEqual(t, "the sender's enc", sentEnc, enc)
			checkSchedule(t, "the create's context", sender.schedule, c.KeySchedule)
			ciphertexts := make([][]byte, 0, len(c.Requests))
			for i, r := range c.Requests {
				if r.Index != int64(i) {
					t.Fatalf("request %d has index %d", i, r.Index)
				}
				aad := must[[]byte](t)(ItemAAD(r.Index))
				mustEqual(t, "aad", aad, unhex(t, r.AADHex))
				mustEqual(t, "nonce", sender.nonce(), unhex(t, r.NonceHex))
				ciphertext := sender.seal(aad, []byte(r.Plaintext))
				mustEqual(t, "ciphertext", ciphertext, unb64(t, r.CiphertextB64))
				ciphertexts = append(ciphertexts, ciphertext)
			}

			// The create's body and its seal block, byte for byte, written by
			// the client's WriteCreate with a sender of the same randomness.
			h := must[Header](t)(ParseHeader(header))
			block := SealBlock{Suite: h.Suite, KeyID: h.KeyID, Enc: enc, SealID: h.SealID,
				ResultSuite: h.ResultSuite, ResultKey: h.ResultKey, Count: h.Count}
			mustEqual(t, "seal block", must[[]byte](t)(block.Encode()), []byte(c.SealBlockJSON))
			plaintexts := make([][]byte, 0, len(c.Requests))
			for _, r := range c.Requests {
				plaintexts = append(plaintexts, []byte(r.Plaintext))
			}
			_, again := testSender(t, suiteName, epoch.publicKeys[suiteName], header, ikmE)
			body := must[[]byte](t)(encodeCreate(h.Endpoint, h.Model, block, poolObject(t, hc.Inputs.PoolAsSent), testItemSealer{again}, plaintexts))
			mustEqual(t, "create body", body, []byte(c.CreateBodyJSON))
			parsedCreate := must[Create](t)(ParseCreate(body))
			if len(parsedCreate.Requests) != len(ciphertexts) {
				t.Fatalf("the body holds %d requests", len(parsedCreate.Requests))
			}
			for i := range ciphertexts {
				mustEqual(t, "a request in the body", parsedCreate.Requests[i], ciphertexts[i])
			}

			// The client's own sealing, with crypto/hpke's randomness, gives
			// a create of the same header that the gateway's side opens.
			freshEnc, fresh := must2[[]byte, *hpke.Sender](t)(NewCreateSender(h, epoch.publicKeys[suiteName]))
			if bytes.Equal(freshEnc, enc) {
				t.Error("NewCreateSender sealed with the vector's randomness")
			}
			freshBlock := block
			freshBlock.Enc = freshEnc
			freshBody := must[[]byte](t)(encodeCreate(h.Endpoint, h.Model, freshBlock, poolObject(t, hc.Inputs.PoolAsSent), fresh, plaintexts))
			_, _, freshOpened, err := openCreate(t, freshBody, c.Owner, epoch)
			if err != nil {
				t.Fatalf("the client's own create does not open: %v", err)
			}
			for i := range plaintexts {
				mustEqual(t, "a request the client sealed", freshOpened[i], plaintexts[i])
			}

			// The gateway's side opens it.
			create, built, opened, err := openCreate(t, []byte(c.CreateBodyJSON), c.Owner, epoch)
			if err != nil {
				t.Fatalf("the create does not open: %v", err)
			}
			mustEqual(t, "the gateway's header", built, header)
			for i, r := range c.Requests {
				mustEqual(t, "opened request", opened[i], []byte(r.Plaintext))
			}
			if id := must[string](t)(BatchID(built, create.Seal.Enc)); id != c.BatchID || id != hc.BatchID {
				t.Errorf("batch id %s, want %s", id, c.BatchID)
			}
			hash := HeaderHash(built)
			mustEqual(t, "header hash", hash[:], unhex(t, c.HeaderHashHex))
			if create.Pool == nil {
				if hc.PoolTerms != nil || create.PoolObject != nil {
					t.Error("the Pool terms are lost")
				}
			} else {
				mustEqual(t, "the pool object as sent", create.PoolObject, poolObject(t, hc.Inputs.PoolAsSent))
			}

			for _, v := range c.BodiesThatMustNotOpen {
				if v.Expect.Opens {
					t.Fatalf("%s: a body that must not open says it opens", v.Variant)
				}
				_, _, _, err := openCreate(t, []byte(v.BodyJSON), v.Owner, epoch)
				var requestErr *RequestError
				if !errors.As(err, &requestErr) {
					t.Errorf("%s: %v, want a request that does not open", v.Variant, err)
					continue
				}
				if requestErr.Index != v.Expect.FirstFailingIndex {
					t.Errorf("%s: request %d does not open, want %d", v.Variant, requestErr.Index, v.Expect.FirstFailingIndex)
				}
				if !errors.Is(err, ErrOpen) {
					t.Errorf("%s: the refusal is not ErrOpen", v.Variant)
				}
			}
		})
	}
	cases := map[string]bool{}
	for _, c := range file.Cases {
		cases[c.Name] = true
	}
	for _, r := range file.BodiesThatAreRefused {
		t.Run("refused/"+r.Variant, func(t *testing.T) {
			if !cases[r.Case] {
				t.Fatalf("no case %q", r.Case)
			}
			_, err := ParseCreate([]byte(r.BodyJSON))
			checkReason(t, r.Variant, err, r.Expect.Refused)
			// Refused before anything is opened: no key is asked for.
			if _, _, _, err := openCreate(t, []byte(r.BodyJSON), r.Owner, epochs["epoch"]); err == nil {
				t.Errorf("%s: a refused body opened", r.Variant)
			}
		})
	}
}
