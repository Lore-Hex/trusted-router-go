//go:build go1.26

package sealedfmt

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hpke"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

// What the client adds to the gateway's formats: the reply to a create read
// with its limits, the answers of a job given up checked one by one, the
// create's body written with its size checked first, the result key made
// from its seed, and the code and the field of an error answer.

// managedCase returns the managed X25519 case of answers.json with its batch,
// result key, answers as returned and the epoch that signed them.
func managedCase(t *testing.T) (answersCase, Batch, testResultKey, [][]byte, testEpoch) {
	t.Helper()
	c, batch, result, returned := answersCaseNamed(t, "managed-x25519")
	return c, batch, result, returned, loadEpochs(t)["epoch"]
}

func TestCheckCreateReplyReadsTheReplyWithinItsLimits(t *testing.T) {
	_, batch, _, _, epoch := managedCase(t)
	receipt := must[[SignatureSize]byte](t)(SignReceipt(epoch.sign, batch.ID, batch.HeaderHash))
	seal := string(must[[]byte](t)(SealObject{Epoch: epoch.id, HeaderHash: batch.HeaderHash, Receipt: receipt}.Encode()))
	object := `{"id":"` + batch.ID + `","object":"batch","status":"validating","sealed":true,"seal":` + seal + `}`
	if got, err := CheckCreateReply([]byte(object), batch, epoch.public); err != nil || got != receipt {
		t.Fatalf("a batch object with its receipt: %v", err)
	}
	padded := strings.Replace(object, `"object":"batch"`, `"object":"batch","note":"`+strings.Repeat("x", MaxHandedOnBytes)+`"`, 1)
	if _, err := CheckCreateReply([]byte(padded), batch, epoch.public); err != nil {
		t.Errorf("a batch object over 4 KiB with its status: %v", err)
	}
	handedOn := strings.Replace(padded, `"status":"validating",`, ``, 1)
	if _, err := CheckCreateReply([]byte(handedOn), batch, epoch.public); !errors.Is(err, ErrTooLarge) {
		t.Errorf("a handed-on receipt over 4 KiB: %v", err)
	}
	over := strings.Replace(object, `"object":"batch"`, `"object":"batch","note":"`+strings.Repeat("x", MaxCreateReplyBytes)+`"`, 1)
	if _, err := CheckCreateReply([]byte(over), batch, epoch.public); !errors.Is(err, ErrTooLarge) {
		t.Errorf("a reply over 64 KiB: %v", err)
	}
	// Refused unread: bytes over the limit that are not even JSON are too
	// large, not malformed.
	if _, err := CheckCreateReply(bytes.Repeat([]byte{0xff}, MaxCreateReplyBytes+1), batch, epoch.public); !errors.Is(err, ErrTooLarge) {
		t.Errorf("bytes over 64 KiB: %v", err)
	}
	for name, c := range map[string]struct {
		body string
		want error
	}{
		"another batch's id":        {strings.Replace(object, batch.ID, "batch_"+strings.Repeat("0", 32), 1), ErrBatchID},
		"sealed false":              {strings.Replace(object, `"sealed":true`, `"sealed":false`, 1), ErrNotSealed},
		"no seal object":            {strings.Replace(object, `,"seal":`+seal, ``, 1), ErrValue},
		"a receipt of another kind": {strings.Replace(object, seal, strings.Replace(seal, `"receipt":"`, `"receipt":"A`, 1), 1), ErrSpelling},
	} {
		if _, err := CheckCreateReply([]byte(c.body), batch, epoch.public); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
}

func TestCheckReceiptForEpochSharesLimitsAndChecks(t *testing.T) {
	_, batch, _, _, epoch := managedCase(t)
	other := loadEpochs(t)["other-epoch"]
	receipt := must[[SignatureSize]byte](t)(SignReceipt(epoch.sign, batch.ID, batch.HeaderHash))
	seal := string(must[[]byte](t)(SealObject{Epoch: epoch.id, HeaderHash: batch.HeaderHash, Receipt: receipt}.Encode()))
	wrongEpochSeal := string(must[[]byte](t)(SealObject{Epoch: other.id, HeaderHash: batch.HeaderHash, Receipt: receipt}.Encode()))

	object := `{"id":"` + batch.ID + `","object":"batch","status":"validating","sealed":true,"seal":` + seal + `}`
	handed := `{"id":"` + batch.ID + `","sealed":true,"seal":` + seal + `}`

	// Matching epoch succeeds at the exact 64 KiB create-reply and 4 KiB handed-on limits.
	exactCreate := []byte(object[:len(object)-1] + strings.Repeat(" ", MaxCreateReplyBytes-len(object)) + "}")
	if got, err := CheckCreateReplyForEpoch(exactCreate, batch, epoch.id, epoch.public); err != nil || got != receipt {
		t.Fatalf("CheckCreateReplyForEpoch at exact 64 KiB: err=%v", err)
	}
	overCreate := []byte(object[:len(object)-1] + strings.Repeat(" ", MaxCreateReplyBytes-len(object)+1) + "}")
	if _, err := CheckCreateReplyForEpoch(overCreate, batch, epoch.id, epoch.public); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("CheckCreateReplyForEpoch at 64 KiB + 1: %v, want %v", err, ErrTooLarge)
	}
	exactHanded := []byte(handed[:len(handed)-1] + strings.Repeat(" ", MaxHandedOnBytes-len(handed)) + "}")
	if got, err := CheckCreateReplyForEpoch(exactHanded, batch, epoch.id, epoch.public); err != nil || got != receipt {
		t.Fatalf("CheckCreateReplyForEpoch handed-on at exact 4 KiB: err=%v", err)
	}
	overHanded := []byte(handed[:len(handed)-1] + strings.Repeat(" ", MaxHandedOnBytes-len(handed)+1) + "}")
	if _, err := CheckCreateReplyForEpoch(overHanded, batch, epoch.id, epoch.public); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("CheckCreateReplyForEpoch handed-on at 4 KiB + 1: %v, want %v", err, ErrTooLarge)
	}

	// Valid signature with wrong epoch label: lower-level primitives accept;
	// epoch-bound checks refuse with ErrEpoch.
	wrongObject := []byte(strings.Replace(object, seal, wrongEpochSeal, 1))
	wrongHanded := []byte(strings.Replace(handed, seal, wrongEpochSeal, 1))
	if got, err := CheckCreateReply(wrongObject, batch, epoch.public); err != nil || got != receipt {
		t.Fatalf("lower-level CheckCreateReply on wrong epoch label: %v", err)
	}
	if _, err := CheckCreateReplyForEpoch(wrongObject, batch, epoch.id, epoch.public); !errors.Is(err, ErrEpoch) {
		t.Fatalf("CheckCreateReplyForEpoch (202) wrong epoch label: %v, want %v", err, ErrEpoch)
	}
	if _, err := CheckCreateReplyForEpoch(wrongHanded, batch, epoch.id, epoch.public); !errors.Is(err, ErrEpoch) {
		t.Fatalf("CheckCreateReplyForEpoch (200) wrong epoch label: %v, want %v", err, ErrEpoch)
	}
	doc := must[map[string]json.RawMessage](t)(ReadAnswer(wrongObject, 0))
	if got, err := CheckBatchObject(doc, batch, epoch.public); err != nil || got != receipt {
		t.Fatalf("lower-level CheckBatchObject on wrong epoch label: %v", err)
	}
	if _, err := CheckBatchObjectForEpoch(doc, batch, epoch.id, epoch.public); !errors.Is(err, ErrEpoch) {
		t.Fatalf("CheckBatchObjectForEpoch wrong epoch label: %v, want %v", err, ErrEpoch)
	}
	goodDoc := must[map[string]json.RawMessage](t)(ReadAnswer([]byte(object), 0))
	if got, err := CheckBatchObjectForEpoch(goodDoc, batch, epoch.id, epoch.public); err != nil || got != receipt {
		t.Fatalf("CheckBatchObjectForEpoch matching epoch: %v", err)
	}

	// Header hash and signature checks keep their error precedence over epoch.
	otherSig := must[[SignatureSize]byte](t)(SignReceipt(other.sign, batch.ID, batch.HeaderHash))
	badSigSeal := string(must[[]byte](t)(SealObject{Epoch: other.id, HeaderHash: batch.HeaderHash, Receipt: otherSig}.Encode()))
	badSigObject := []byte(strings.Replace(object, seal, badSigSeal, 1))
	if _, err := CheckCreateReplyForEpoch(badSigObject, batch, epoch.id, epoch.public); !errors.Is(err, ErrSignature) {
		t.Fatalf("CheckCreateReplyForEpoch wrong signature and epoch: %v, want %v", err, ErrSignature)
	}
	wrongHash := batch.HeaderHash
	wrongHash[0] ^= 0xff
	badHashSeal := string(must[[]byte](t)(SealObject{Epoch: other.id, HeaderHash: wrongHash, Receipt: receipt}.Encode()))
	badHashObject := []byte(strings.Replace(object, seal, badHashSeal, 1))
	if _, err := CheckCreateReplyForEpoch(badHashObject, batch, epoch.id, epoch.public); !errors.Is(err, ErrHeaderHash) {
		t.Fatalf("CheckCreateReplyForEpoch wrong header_hash and epoch: %v, want %v", err, ErrHeaderHash)
	}
}

func TestPartialAnswersAreCheckedOneByOne(t *testing.T) {
	_, batch, result, returned, epoch := managedCase(t)
	other := loadEpochs(t)["other-epoch"]
	// Every answer that verifies on its own, in index order, whatever order
	// they come in.
	got := CheckPartialAnswers([][]byte{returned[2], returned[0]}, batch, epoch.public)
	if len(got) != 2 || got[0].Answer.Index != 0 || got[1].Answer.Index != 2 {
		t.Fatalf("the partial answers are %+v", got)
	}
	for _, p := range got {
		if _, err := OpenPlacedAnswer(p, batch, result.private); err != nil {
			t.Errorf("answer %d does not open: %v", p.Answer.Index, err)
		}
	}
	// Signed by another epoch, beyond the count, of another kind, an enc of
	// another length, not in its spelling: each is left out.
	answer := must[Answer](t)(ParseReturnedAnswer(returned[1]))
	forged := must[Answer](t)(SealAnswer(result.suite, result.public, batch.ID, batch.HeaderHash, 1, batch.Header.Count, "", []byte(`{"x":1}`), other.sign))
	withRun := answer
	withRun.Run = "9-1"
	withLongEnc := answer
	withLongEnc.Enc = make([]byte, 1120)
	for name, raw := range map[string][]byte{
		"signed by another epoch": must[[]byte](t)(forged.EncodeReturned()),
		"with a run":              must[[]byte](t)(withRun.EncodeReturned()),
		"an enc of X-Wing's size": must[[]byte](t)(withLongEnc.EncodeReturned()),
		"not in its spelling":     []byte(strings.Replace(string(returned[1]), `"index":1`, `"index":01`, 1)),
		"at the count":            withIndex(t, returned[1], batch.Header.Count),
	} {
		if got := CheckPartialAnswers([][]byte{raw}, batch, epoch.public); len(got) != 0 {
			t.Errorf("%s: kept %+v", name, got)
		}
	}
	// Of two for an index, the first that verifies.
	got = CheckPartialAnswers([][]byte{must[[]byte](t)(forged.EncodeReturned()), returned[1], returned[1]}, batch, epoch.public)
	if len(got) != 1 || !bytes.Equal(got[0].Answer.Ciphertext, answer.Ciphertext) {
		t.Errorf("of two for an index: %+v", got)
	}
	// A batch that is not of its form checks nothing.
	if got := CheckPartialAnswers(returned, Batch{}, epoch.public); got != nil {
		t.Errorf("no batch: %+v", got)
	}
}

func TestCheck4IsOpeningUnderTheResultKey(t *testing.T) {
	c, batch, _, returned, epoch := managedCase(t)
	set := must[CheckedSet](t)(CheckAnswers([]byte(c.Summary.JSON), returned, batch, epoch.id, epoch.public))
	another := must[hpke.PrivateKey](t)(hpke.DHKEM(ecdh.X25519()).GenerateKey())
	_, err := OpenPlacedAnswer(set.Answers[0], batch, another)
	var checkErr *CheckError
	if !errors.As(err, &checkErr) || checkErr.Check != 4 || checkErr.Index != 0 || !errors.Is(err, ErrOpen) {
		t.Errorf("an answer opened under another key: %v", err)
	}
}

func TestWriteCreateChecksTheSizeBeforeItWritesAnything(t *testing.T) {
	h, sealingKey, _ := testHeader(t, SuiteX25519, SuiteX25519, 3)
	enc, sender := must2[[]byte, *hpke.Sender](t)(NewCreateSender(h, sealingKey.PublicKey().Bytes()))
	block := SealBlock{Suite: h.Suite, KeyID: h.KeyID, Enc: enc, SealID: h.SealID, ResultSuite: h.ResultSuite, ResultKey: h.ResultKey, Count: 3}
	third := (MaxCreateBytes / 4) * 3 / 3
	plaintexts := [][]byte{make([]byte, third), make([]byte, third), make([]byte, third)}
	writes := 0
	err := WriteCreate(func([]byte) error { writes++; return nil }, h.Endpoint, h.Model, block, nil, sender, plaintexts)
	var sizeErr *CreateSizeError
	if !errors.As(err, &sizeErr) || sizeErr.Fit != 2 || sizeErr.Count != 3 || !errors.Is(err, ErrTooLarge) {
		t.Fatalf("a body over 10 MiB: %v", err)
	}
	if writes != 0 {
		t.Errorf("%d writes before the size was refused", writes)
	}
	// The body's size is what WriteCreate counts: the prefix, each request
	// and a comma between two, and the suffix.
	prefix := must[[]byte](t)(createPrefix(h.Endpoint, h.Model, block, nil))
	small := [][]byte{[]byte("a"), make([]byte, 100), make([]byte, 1000)}
	var body bytes.Buffer
	_, fresh := must2[[]byte, *hpke.Sender](t)(NewCreateSender(h, sealingKey.PublicKey().Bytes()))
	if err := WriteCreate(func(part []byte) error { body.Write(part); return nil }, h.Endpoint, h.Model, block, nil, fresh, small); err != nil {
		t.Fatal(err)
	}
	if want := len(prefix) + SealedRequestSize(1) + SealedRequestSize(100) + SealedRequestSize(1000) + 2 + len(createSuffix); body.Len() != want {
		t.Errorf("the body is %d bytes, counted %d", body.Len(), want)
	}
	if c, err := ParseCreate(body.Bytes()); err != nil || len(c.Requests) != 3 {
		t.Errorf("the body does not read: %v", err)
	}
	// The largest body within 10 MiB passes the size check (and goes on to
	// a sender that stops it, so that 10 MiB need not be sealed here), and
	// one byte of request more is refused, with two of the three requests
	// that fit, before anything is written.
	fixed := len(prefix) + len(createSuffix) + 2*SealedRequestSize(1) + 2
	last := (MaxCreateBytes-fixed)/4*3 - SealTagBytes
	for fixed+SealedRequestSize(last+1) <= MaxCreateBytes {
		last++
	}
	for fixed+SealedRequestSize(last) > MaxCreateBytes {
		last--
	}
	exact := [][]byte{make([]byte, 1), make([]byte, 1), make([]byte, last)}
	writes = 0
	err = WriteCreate(func([]byte) error { writes++; return nil }, h.Endpoint, h.Model, block, nil, stoppingSealer{}, exact)
	if !errors.Is(err, ErrValue) || errors.As(err, &sizeErr) || writes != 1 {
		t.Errorf("the largest body within 10 MiB: %v after %d writes", err, writes)
	}
	exact[2] = make([]byte, last+1)
	writes = 0
	err = WriteCreate(func([]byte) error { writes++; return nil }, h.Endpoint, h.Model, block, nil, stoppingSealer{}, exact)
	if !errors.As(err, &sizeErr) || sizeErr.Fit != 2 || writes != 0 {
		t.Errorf("one byte more: %v after %d writes", err, writes)
	}
}

// stoppingSealer refuses to seal: what WriteCreate does before it seals is
// all that happens.
type stoppingSealer struct{}

func (stoppingSealer) Seal([]byte, []byte) ([]byte, error) { return nil, errors.New("stopped") }

func TestWriteCreateRefusesWhatItCannotWrite(t *testing.T) {
	h, sealingKey, _ := testHeader(t, SuiteX25519, SuiteX25519, 1)
	enc, sender := must2[[]byte, *hpke.Sender](t)(NewCreateSender(h, sealingKey.PublicKey().Bytes()))
	block := SealBlock{Suite: h.Suite, KeyID: h.KeyID, Enc: enc, SealID: h.SealID, ResultSuite: h.ResultSuite, ResultKey: h.ResultKey, Count: 1}
	write := func([]byte) error { return nil }
	one := [][]byte{[]byte("a request")}
	for name, err := range map[string]error{
		"no sender":                WriteCreate(write, h.Endpoint, h.Model, block, nil, nil, one),
		"no writer":                WriteCreate(nil, h.Endpoint, h.Model, block, nil, sender, one),
		"a count that is not one":  WriteCreate(write, h.Endpoint, h.Model, block, nil, sender, [][]byte{one[0], one[0]}),
		"a model with a quotation": WriteCreate(write, h.Endpoint, `a"b`, block, nil, sender, one),
		"a pool with white space":  WriteCreate(write, h.Endpoint, h.Model, block, []byte(`{"max_price":"1%", "finish_within":"1d"}`), sender, one),
		"a pool with a member more": WriteCreate(write, h.Endpoint, h.Model, block,
			[]byte(`{"max_price":"1%","finish_within":"1d","x":"y"}`), sender, one),
	} {
		if err == nil {
			t.Errorf("%s: written", name)
		}
	}
	failing := errors.New("the disk is full")
	if err := WriteCreate(func([]byte) error { return failing }, h.Endpoint, h.Model, block, nil, sender, one); !errors.Is(err, failing) {
		t.Errorf("a writer that fails: %v", err)
	}
}

func TestTheResultKeyIsMadeFromItsSeed(t *testing.T) {
	var file answersFile
	loadVector(t, "answers.json", &file)
	suites := map[string]bool{}
	for _, c := range file.Cases {
		key, public, err := DeriveResultKey(c.ResultKey.Suite, unhex(t, c.ResultKey.SeedHex))
		if err != nil {
			t.Fatalf("%s: %v", c.Name, err)
		}
		mustEqual(t, c.Name+": the public key", public, unb64(t, c.ResultKey.PublicB64))
		if !ResultKeyMatches(c.ResultKey.Suite, key, public) {
			t.Errorf("%s: the key does not match its public key", c.Name)
		}
		other := SuiteX25519
		if c.ResultKey.Suite == SuiteX25519 {
			other = SuiteXWing
		}
		if ResultKeyMatches(other, key, public) || ResultKeyMatches(c.ResultKey.Suite, key, append([]byte{1}, public[1:]...)) {
			t.Errorf("%s: the key matches what it is not", c.Name)
		}
		suites[c.ResultKey.Suite] = true
	}
	if !suites[SuiteX25519] || !suites[SuiteXWing] {
		t.Fatalf("the vectors' result keys are of %v", suites)
	}
	for name, seed := range map[string][]byte{"31 bytes": make([]byte, 31), "33 bytes": make([]byte, 33), "none": nil} {
		if _, _, err := DeriveResultKey(SuiteX25519, seed); !errors.Is(err, ErrValue) {
			t.Errorf("a seed of %s: %v", name, err)
		}
	}
	if _, _, err := DeriveResultKey(unknownSuite, make([]byte, 32)); !errors.Is(err, ErrValue) {
		t.Errorf("an unknown suite: %v", err)
	}
}

func TestTheCodeAndTheFieldOfAnErrorAnswer(t *testing.T) {
	// Today's answer to a create with a field the gateway does not know.
	unknown := `{"error":{"code":"bad_request","message":"unknown field \"seal\"","param":"seal","source":"router","type":"invalid_request_error"}}`
	document := must[map[string]json.RawMessage](t)(ReadAnswer([]byte(unknown), 0))
	if code, ok := ErrorCode(document); !ok || code != "bad_request" {
		t.Errorf("code %q %v", code, ok)
	}
	if param, ok := ErrorParam(document); !ok || param != "seal" {
		t.Errorf("param %q %v", param, ok)
	}
	for _, body := range []string{`{"error":{"code":1}}`, `{"error":"x"}`, `{"Error":{"code":"a"}}`, `{"error":{"Code":"a"}}`, `{}`} {
		document := must[map[string]json.RawMessage](t)(ReadAnswer([]byte(body), 0))
		if code, ok := ErrorCode(document); ok {
			t.Errorf("%s: code %q", body, code)
		}
	}
	escaped := `{"error":{"co` + "\\" + `u0064e":"sealing_key_expired"}}`
	document = must[map[string]json.RawMessage](t)(ReadAnswer([]byte(escaped), 0))
	if code, ok := ErrorCode(document); !ok || code != "sealing_key_expired" {
		t.Errorf("a name with an escape: %q %v", code, ok)
	}
	if _, err := ReadAnswer([]byte(`{"error":{}}`), 5); !errors.Is(err, ErrTooLarge) {
		t.Errorf("an answer over its limit: %v", err)
	}
	if _, err := ReadAnswer([]byte(`[1]`), 0); !errors.Is(err, ErrAnswer) {
		t.Errorf("an answer that is no object: %v", err)
	}
}

func TestWhatAClientKeepsIsReadStrictly(t *testing.T) {
	if members, err := StrictMembers([]byte(`{"a":{"b":[1,{"c":2}]},"d":"e"}`)); err != nil || len(members) != 2 {
		t.Errorf("an object: %v %v", members, err)
	}
	for name, c := range map[string]struct {
		doc  string
		want error
	}{
		"a member twice at the top":   {`{"a":1,"a":1}`, ErrDuplicate},
		"a member twice deep inside":  {`{"a":[{"b":1,"b":2}]}`, ErrDuplicate},
		"a member twice by an escape": {`{"a":1,"` + "\\" + `u0061":1}`, ErrDuplicate},
		"not UTF-8":                   {"{\"a\":\"\xff\"}", ErrNotUTF8},
		"two values":                  {`{} {}`, ErrNotJSON},
		"a list":                      {`[1]`, ErrValue},
	} {
		if _, err := StrictMembers([]byte(c.doc)); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
	if raw, ok := DecodeBase64("AAEC"); !ok || !bytes.Equal(raw, []byte{0, 1, 2}) {
		t.Errorf("base64: %x %v", raw, ok)
	}
	for _, text := range []string{"", "AAE", "AAE=\n", "AAF=", "AA-_", "AAEC "} {
		if _, ok := DecodeBase64(text); ok {
			t.Errorf("%q was read", text)
		}
	}
}
