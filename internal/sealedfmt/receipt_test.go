//go:build go1.26

package sealedfmt

import (
	"bytes"
	"crypto/ed25519"
	"crypto/hpke"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"testing"
)

// receipt-refusal-detail.json: the receipt, the seal object, the stored
// receipt and the answer that hands it on, the signed refusals and the body
// of their 409, a validation error's sealed detail and the body of its 400;
// the ones that must not verify or be accepted; the plaintexts of a detail as
// a JSON parser reads them; and the 409, handed-on and 400 bodies as a client
// may receive them. Everything the gateway writes is reproduced byte for
// byte; everything a client reads is judged as the vector says.

type receiptFile struct {
	Set               string                  `json:"set"`
	About             string                  `json:"about"`
	Cases             []receiptCase           `json:"cases"`
	DetailPlaintexts  []detailPlaintextVector `json:"detail_plaintexts"`
	AnswersAsReceived []answerAsReceived      `json:"answers_as_received"`
	// Checked by the SDK against the shared job files.
	RepliesAsReceived []struct {
		Variant string `json:"variant"`
		Case    string `json:"case"`
		Status  int    `json:"status"`
		Answer  string `json:"answer"`
		Body    string `json:"body_b64"`
		Expect  struct {
			Accepted bool   `json:"accepted"`
			Reason   string `json:"reason"`
			Code     string `json:"code"`
		} `json:"expect"`
	} `json:"replies_as_received"`
}

type batchVector struct {
	BatchID       string `json:"batch_id"`
	HeaderB64     string `json:"header_b64"`
	EncB64        string `json:"enc_b64"`
	HeaderHashHex string `json:"header_hash_hex"`
}

type acceptance struct {
	Accepted bool   `json:"accepted"`
	Reason   string `json:"reason"`
}

type receiptCase struct {
	Name         string      `json:"name"`
	ThisBatch    batchVector `json:"this_batch"`
	AnotherBatch batchVector `json:"another_batch"`
	Epoch        string      `json:"epoch"`
	Receipt      struct {
		MessageHex string `json:"message_hex"`
		ReceiptB64 string `json:"receipt_b64"`
	} `json:"receipt"`
	ReceiptsThatMustNotVerify []struct {
		Variant       string `json:"variant"`
		BatchID       string `json:"batch_id"`
		HeaderHashHex string `json:"header_hash_hex"`
		SigningKey    string `json:"signing_key"`
		ReceiptB64    string `json:"receipt_b64"`
	} `json:"receipts_that_must_not_verify"`
	APISealJSON   string `json:"api_seal_json"`
	StoredReceipt struct {
		Name                   string `json:"name"`
		JSON                   string `json:"json"`
		HandedOnJSON           string `json:"handed_on_json"`
		HandedOnOutOfOrderJSON string `json:"handed_on_out_of_order_json"`
	} `json:"stored_receipt"`
	HandedOnThatMustNotBeAccepted []struct {
		Variant      string     `json:"variant"`
		HandedOnJSON string     `json:"handed_on_json"`
		Expect       acceptance `json:"expect"`
	} `json:"handed_on_that_must_not_be_accepted"`
	AnswersWithAMemberGivenTwice []struct {
		Variant string     `json:"variant"`
		Answer  string     `json:"answer"`
		JSON    string     `json:"json"`
		Expect  acceptance `json:"expect"`
	} `json:"answers_with_a_member_given_twice"`
	Refusals []struct {
		Reason                  string `json:"reason"`
		MessageHex              string `json:"message_hex"`
		JSON                    string `json:"json"`
		Answer409JSON           string `json:"answer_409_json"`
		Answer409OutOfOrderJSON string `json:"answer_409_out_of_order_json"`
		JobFileRefusalB64       string `json:"job_file_refusal_b64"`
	} `json:"refusals"`
	RefusalSignaturesThatMustNotVerify []struct {
		Variant       string `json:"variant"`
		BatchID       string `json:"batch_id"`
		HeaderHashHex string `json:"header_hash_hex"`
		Reason        string `json:"reason"`
		SigningKey    string `json:"signing_key"`
		SigB64        string `json:"sig_b64"`
	} `json:"refusal_signatures_that_must_not_verify"`
	RefusalsThatMustNotBeAccepted []struct {
		Variant    string     `json:"variant"`
		JSON       string     `json:"json"`
		SigningKey string     `json:"signing_key"`
		Expect     acceptance `json:"expect"`
	} `json:"refusals_that_must_not_be_accepted"`
	ValidationDetail validationDetail `json:"validation_detail"`
}

type validationDetail struct {
	Plaintext                 string           `json:"plaintext"`
	Index                     int64            `json:"index"`
	Rule                      string           `json:"rule"`
	Message                   string           `json:"message"`
	InfoHex                   string           `json:"info_hex"`
	SenderRandomness          senderRandomness `json:"sender_randomness"`
	HPKE                      hpkeVector       `json:"hpke"`
	DetailJSON                string           `json:"detail_json"`
	Answer400JSON             string           `json:"answer_400_json"`
	Answer400OutOfOrderJSON   string           `json:"answer_400_out_of_order_json"`
	SignatureMessageHex       string           `json:"signature_message_hex"`
	DetailsThatMustNotBeShown []struct {
		Variant    string `json:"variant"`
		DetailJSON string `json:"detail_json"`
		CheckedBy  string `json:"checked_by"`
		Expect     struct {
			Shown  bool   `json:"shown"`
			Reason string `json:"reason"`
		} `json:"expect"`
		HPKE *hpkeVector `json:"hpke"`
	} `json:"details_that_must_not_be_shown"`
}

type detailPlaintextVector struct {
	Variant      string `json:"variant"`
	Count        int64  `json:"count"`
	PlaintextB64 string `json:"plaintext_b64"`
	Expect       struct {
		Shown   bool    `json:"shown"`
		Index   *int64  `json:"index"`
		Rule    *string `json:"rule"`
		Message *string `json:"message"`
	} `json:"expect"`
}

type answerAsReceived struct {
	Variant string     `json:"variant"`
	Answer  string     `json:"answer"`
	BodyB64 string     `json:"body_b64"`
	Expect  acceptance `json:"expect"`
	Case    string     `json:"case"`
}

// batchOf reads a vector's batch, and checks its id and its header hash.
func batchOf(t *testing.T, v batchVector) Batch {
	t.Helper()
	b := must[Batch](t)(NewBatch(unb64(t, v.HeaderB64), unb64(t, v.EncB64)))
	if b.ID != v.BatchID {
		t.Fatalf("batch id %s, want %s", b.ID, v.BatchID)
	}
	mustEqual(t, "header hash", b.HeaderHash[:], unhex(t, v.HeaderHashHex))
	return b
}

// resultKeys returns each case's result key from answers.json: its suite,
// its private half as crypto/hpke takes it, and its public key. The seed
// gives both, by the suite's DeriveKeyPair.
func resultKeys(t *testing.T) map[string]testResultKey {
	t.Helper()
	var file answersFile
	loadVector(t, "answers.json", &file)
	out := map[string]testResultKey{}
	for _, c := range file.Cases {
		out[c.Name] = resultKeyOf(t, c.ResultKey)
	}
	return out
}

type testResultKey struct {
	suite   string
	private hpke.PrivateKey
	public  []byte
}

func resultKeyOf(t *testing.T, v resultKeyVector) testResultKey {
	t.Helper()
	s, ok := suiteNamed(v.Suite)
	if !ok {
		t.Fatalf("unknown suite %q", v.Suite)
	}
	derived := must[hpke.PrivateKey](t)(s.kem.DeriveKeyPair(unhex(t, v.SeedHex)))
	mustEqual(t, "the result key's public half", derived.PublicKey().Bytes(), unb64(t, v.PublicB64))
	private := unhex(t, v.PrivateHex)
	if v.Suite == SuiteX25519 {
		mustEqual(t, "the result key's private half", testDeriveX25519(t, unhex(t, v.SeedHex)), private)
	} else {
		mustEqual(t, "the result key's private half", must[[]byte](t)(derived.Bytes()), private)
	}
	return testResultKey{suite: v.Suite, private: privateKeyOf(t, v.Suite, private), public: unb64(t, v.PublicB64)}
}

// signingKeys are the epochs' result-signing keys by the name a vector uses.
func signingKeys(epochs map[string]testEpoch) map[string]ed25519.PublicKey {
	out := map[string]ed25519.PublicKey{}
	for name, e := range epochs {
		out[name] = e.public
	}
	return out
}

func TestReceiptRefusalDetailVectors(t *testing.T) {
	var file receiptFile
	loadVector(t, "receipt-refusal-detail.json", &file)
	if file.Set != "receipt, refusal, detail" || len(file.Cases) == 0 {
		t.Fatalf("receipt-refusal-detail.json: set %q", file.Set)
	}
	if len(file.RepliesAsReceived) < 8 {
		t.Fatal("missing replies_as_received cases")
	}
	epochs := loadEpochs(t)
	epoch := epochs["epoch"]
	keys := signingKeys(epochs)
	results := resultKeys(t)
	batches := map[string]Batch{}
	for _, c := range file.Cases {
		t.Run(c.Name, func(t *testing.T) {
			this, another := batchOf(t, c.ThisBatch), batchOf(t, c.AnotherBatch)
			batches[c.Name] = this
			byName := map[string]Batch{"this_batch": this, "another_batch": another}
			if epochID(t, c.Epoch) != epoch.id {
				t.Fatalf("the case's epoch is not epochs.json's")
			}
			result, ok := results[c.Name]
			if !ok || result.suite != this.Header.ResultSuite {
				t.Fatalf("no result key of the case's suite")
			}
			checkReceipts(t, c, this, epoch, keys)
			checkRefusals(t, c, this, epoch, keys)
			checkDetail(t, c.ValidationDetail, this, byName, result, epoch)
		})
	}

	for _, v := range file.DetailPlaintexts {
		t.Run("plaintext/"+v.Variant, func(t *testing.T) {
			got, err := ParseDetailPlaintext(unb64(t, v.PlaintextB64), v.Count)
			if !v.Expect.Shown {
				if err == nil {
					t.Fatalf("shown: %+v", got)
				}
				if v.Expect.Index != nil || v.Expect.Rule != nil || v.Expect.Message != nil {
					t.Fatal("a refused plaintext with what it shows")
				}
				return
			}
			if err != nil {
				t.Fatalf("refused: %v", err)
			}
			if v.Expect.Index == nil || v.Expect.Rule == nil || v.Expect.Message == nil {
				t.Fatal("a shown plaintext without what it shows")
			}
			if got.Index != *v.Expect.Index || got.Rule != *v.Expect.Rule || got.Message != *v.Expect.Message {
				t.Errorf("shows %+v, want %d %q %q", got, *v.Expect.Index, *v.Expect.Rule, *v.Expect.Message)
			}
		})
	}

	for _, v := range file.AnswersAsReceived {
		t.Run("received/"+v.Case+"/"+v.Variant, func(t *testing.T) {
			batch, ok := batches[v.Case]
			if !ok {
				t.Fatalf("no case %q", v.Case)
			}
			err := judgeAnswer(t, v.Answer, unb64(t, v.BodyB64), batch, results[v.Case], epoch.public)
			checkAcceptance(t, v.Variant, err, v.Expect)
		})
	}
}

// judgeAnswer is what a client makes of a 409 body, a handed-on answer or a
// 400 body it receives.
func judgeAnswer(t *testing.T, kind string, body []byte, batch Batch, result testResultKey, key ed25519.PublicKey) error {
	t.Helper()
	switch kind {
	case "409":
		refusal, err := RefusalFromAnswer(body)
		if err != nil {
			return err
		}
		_, err = CheckRefusal(refusal, batch, key)
		return err
	case "handed_on":
		_, err := CheckHandedOn(body, batch, key)
		return err
	case "400":
		detail, err := DetailFromAnswer(body)
		if err != nil {
			return err
		}
		_, err = OpenValidationDetail(detail, batch, result.private, key)
		return err
	default:
		t.Fatalf("an answer of a kind the tests do not know: %q", kind)
		return nil
	}
}

func checkAcceptance(t *testing.T, what string, err error, want acceptance) {
	t.Helper()
	if want.Accepted {
		if err != nil || want.Reason != "" {
			t.Errorf("%s: refused with %v, want accepted", what, err)
		}
		return
	}
	checkReason(t, what, err, want.Reason)
}

func checkReceipts(t *testing.T, c receiptCase, this Batch, epoch testEpoch, keys map[string]ed25519.PublicKey) {
	t.Helper()
	message := must[[]byte](t)(ReceiptMessage(this.ID, this.HeaderHash))
	mustEqual(t, "receipt message", message, unhex(t, c.Receipt.MessageHex))
	receipt := must[[SignatureSize]byte](t)(SignReceipt(epoch.sign, this.ID, this.HeaderHash))
	mustEqual(t, "receipt", receipt[:], unb64(t, c.Receipt.ReceiptB64))
	if err := VerifyReceipt(epoch.public, receipt[:], this.ID, this.HeaderHash); err != nil {
		t.Errorf("the receipt does not verify: %v", err)
	}
	if len(c.ReceiptsThatMustNotVerify) == 0 {
		t.Error("no receipt that must not verify")
	}
	for _, v := range c.ReceiptsThatMustNotVerify {
		key, ok := keys[v.SigningKey]
		if !ok {
			t.Fatalf("%s: no key %q", v.Variant, v.SigningKey)
		}
		err := VerifyReceipt(key, unb64(t, v.ReceiptB64), v.BatchID, hash32(t, v.HeaderHashHex))
		if !errors.Is(err, ErrSignature) {
			t.Errorf("%s: %v, want ErrSignature", v.Variant, err)
		}
	}

	seal := SealObject{Epoch: epoch.id, HeaderHash: this.HeaderHash, Receipt: receipt}
	sealBytes := must[[]byte](t)(seal.Encode())
	mustEqual(t, "seal object", sealBytes, []byte(c.APISealJSON))
	if got := must[SealObject](t)(ParseSealObject(sealBytes)); got != seal {
		t.Errorf("the seal object reads as %+v", got)
	}
	if got := must[[SignatureSize]byte](t)(CheckSealObject([]byte(c.APISealJSON), this, epoch.public)); got != receipt {
		t.Errorf("the seal object's receipt is %x", got)
	}

	// The stored receipt is an object of the gateway's bucket, which a
	// client never reads; its values are the seal object's, and an instance
	// without the epoch hands them on as the seal object of its answer.
	if c.StoredReceipt.Name != "accepted/"+this.ID+".json" {
		t.Errorf("stored receipt's name %s", c.StoredReceipt.Name)
	}
	storedJSON := `{"v":1,"batch_id":"` + this.ID + `","header_hash":"` + hex.EncodeToString(this.HeaderHash[:]) +
		`","epoch":"` + epoch.id.String() + `","receipt":"` + base64.StdEncoding.EncodeToString(receipt[:]) + `"}`
	mustEqual(t, "stored receipt", []byte(storedJSON), []byte(c.StoredReceipt.JSON))
	mustEqual(t, "handed-on answer", must[[]byte](t)(HandedOnAnswer(this.ID, seal)), []byte(c.StoredReceipt.HandedOnJSON))
	for _, body := range []string{c.StoredReceipt.HandedOnJSON, c.StoredReceipt.HandedOnOutOfOrderJSON} {
		if got, err := CheckCreateReply([]byte(body), this, epoch.public); err != nil || got != receipt {
			t.Errorf("a handed-on answer as the reply to a create is refused (%v) or gives the receipt %x", err, got)
		}
	}
	for _, body := range []string{c.StoredReceipt.HandedOnJSON, c.StoredReceipt.HandedOnOutOfOrderJSON} {
		if got, err := CheckHandedOn([]byte(body), this, epoch.public); err != nil || got != receipt {
			t.Errorf("a handed-on answer is refused (%v) or gives the receipt %x", err, got)
		}
	}
	if c.StoredReceipt.HandedOnOutOfOrderJSON == c.StoredReceipt.HandedOnJSON {
		t.Error("the out-of-order answer is the same bytes")
	}
	if len(c.HandedOnThatMustNotBeAccepted) == 0 {
		t.Error("no handed-on answer that must not be accepted")
	}
	for _, v := range c.HandedOnThatMustNotBeAccepted {
		_, err := CheckHandedOn([]byte(v.HandedOnJSON), this, epoch.public)
		if v.Expect.Accepted {
			t.Fatalf("%s: a handed-on answer that must not be accepted says accepted", v.Variant)
		}
		checkReason(t, v.Variant, err, v.Expect.Reason)
	}
}

func checkRefusals(t *testing.T, c receiptCase, this Batch, epoch testEpoch, keys map[string]ed25519.PublicKey) {
	t.Helper()
	reasons := map[string]bool{}
	for _, r := range c.Refusals {
		reasons[r.Reason] = true
		message := must[[]byte](t)(RefusalMessage(this.ID, this.HeaderHash, r.Reason))
		mustEqual(t, r.Reason+": message", message, unhex(t, r.MessageHex))
		refusal := must[[]byte](t)(SignRefusal(epoch.sign, this.ID, this.HeaderHash, epoch.id, r.Reason))
		mustEqual(t, r.Reason+": refusal", refusal, []byte(r.JSON))
		mustEqual(t, r.Reason+": the job file's refusal", []byte(base64.StdEncoding.EncodeToString(refusal)), []byte(r.JobFileRefusalB64))
		answer := must[[]byte](t)(RefusalAnswer(refusal))
		mustEqual(t, r.Reason+": 409 body", answer, []byte(r.Answer409JSON))
		for _, body := range []string{r.Answer409JSON, r.Answer409OutOfOrderJSON} {
			got := must[[]byte](t)(RefusalFromAnswer([]byte(body)))
			mustEqual(t, r.Reason+": the refusal a client reads", got, refusal)
			if reason := must[string](t)(CheckRefusal(got, this, epoch.public)); reason != r.Reason {
				t.Errorf("the refusal says %q, want %q", reason, r.Reason)
			}
		}
	}
	if !reasons[ReasonSealWindowClosed] || !reasons[ReasonHardEndBeyondEpoch] || len(reasons) != 2 {
		t.Errorf("the refusals' reasons are %v", reasons)
	}
	for _, v := range c.RefusalSignaturesThatMustNotVerify {
		key, ok := keys[v.SigningKey]
		if !ok {
			t.Fatalf("%s: no key %q", v.Variant, v.SigningKey)
		}
		r := Refusal{BatchID: v.BatchID, Epoch: epoch.id, Reason: v.Reason, Sig: sig64(t, v.SigB64)}
		if err := VerifyRefusal(key, r, hash32(t, v.HeaderHashHex)); !errors.Is(err, ErrSignature) {
			t.Errorf("%s: %v, want ErrSignature", v.Variant, err)
		}
	}
	for _, v := range c.RefusalsThatMustNotBeAccepted {
		key, ok := keys[v.SigningKey]
		if !ok || v.Expect.Accepted {
			t.Fatalf("%s: key %q, expect %+v", v.Variant, v.SigningKey, v.Expect)
		}
		_, err := CheckRefusal([]byte(v.JSON), this, key)
		checkReason(t, v.Variant, err, v.Expect.Reason)
	}
	for _, v := range c.AnswersWithAMemberGivenTwice {
		err := judgeAnswer(t, v.Answer, []byte(v.JSON), this, testResultKey{}, epoch.public)
		checkAcceptance(t, v.Variant, err, v.Expect)
	}
	if len(c.RefusalSignaturesThatMustNotVerify) == 0 || len(c.RefusalsThatMustNotBeAccepted) == 0 || len(c.AnswersWithAMemberGivenTwice) == 0 {
		t.Error("a list of refusals that must not be accepted is empty")
	}
}

func checkDetail(t *testing.T, v validationDetail, this Batch, byName map[string]Batch, result testResultKey, epoch testEpoch) {
	t.Helper()
	plaintext := must[[]byte](t)(EncodeDetailPlaintext(v.Index, v.Rule, v.Message))
	mustEqual(t, "detail plaintext", plaintext, []byte(v.Plaintext))
	info := must[[]byte](t)(DetailInfo(this.ID, this.HeaderHash))
	mustEqual(t, "detail info", info, unhex(t, v.InfoHex))

	// The sealed detail, byte for byte, from the given randomness.
	ikmE := checkRandomness(t, result.suite, v.SenderRandomness, unb64(t, v.HPKE.EncB64))
	enc, sender := testSender(t, result.suite, result.public, info, ikmE)
	mustEqual(t, "detail enc", enc, unb64(t, v.HPKE.EncB64))
	checkSchedule(t, "the detail's context", sender.schedule, v.HPKE.keyScheduleVector)
	ciphertext := sender.seal(nil, plaintext)
	message := must[[]byte](t)(DetailSignatureInput(this.ID, this.HeaderHash, enc, ciphertext))
	mustEqual(t, "detail signature input", message, unhex(t, v.SignatureMessageHex))
	sig := must[[SignatureSize]byte](t)(SignFunc(epoch.sign).sign(message))
	detail := must[[]byte](t)(Detail{Enc: enc, Ciphertext: ciphertext, Sig: sig}.Encode())
	mustEqual(t, "detail", detail, []byte(v.DetailJSON))
	answer := must[[]byte](t)(RejectedAnswer(detail))
	mustEqual(t, "400 body", answer, []byte(v.Answer400JSON))
	if len(answer) != len(rejectedOpen)+len(detail)+len(rejectedClose) || MaxRejectedAnswerBytes != 16438 {
		t.Errorf("the 400 body is not the detail and the 54 bytes around it")
	}
	for _, body := range []string{v.Answer400JSON, v.Answer400OutOfOrderJSON} {
		mustEqual(t, "the detail a client reads", must[[]byte](t)(DetailFromAnswer([]byte(body))), detail)
	}
	shown := must[DetailPlaintext](t)(OpenValidationDetail(detail, this, result.private, epoch.public))
	if shown.Index != v.Index || shown.Rule != v.Rule || shown.Message != v.Message {
		t.Errorf("the detail shows %+v", shown)
	}

	// The gateway's SealDetail, with crypto/hpke's randomness, gives a detail
	// that a client opens in the same way.
	sealed := must[[]byte](t)(SealDetail(result.suite, result.public, this.ID, this.HeaderHash, plaintext, epoch.sign))
	if again := must[DetailPlaintext](t)(OpenValidationDetail(sealed, this, result.private, epoch.public)); again != shown {
		t.Errorf("SealDetail's detail shows %+v", again)
	}
	if bytes.Equal(sealed, detail) {
		t.Error("SealDetail sealed with the vector's randomness")
	}

	for _, d := range v.DetailsThatMustNotBeShown {
		target, ok := byName[d.CheckedBy]
		if !ok || d.Expect.Shown {
			t.Fatalf("%s: checked by %q, expect %+v", d.Variant, d.CheckedBy, d.Expect)
		}
		_, err := OpenValidationDetail([]byte(d.DetailJSON), target, result.private, epoch.public)
		checkReason(t, d.Variant, err, d.Expect.Reason)
		if d.HPKE != nil {
			checkDecoyDetail(t, d.Variant, []byte(d.DetailJSON), *d.HPKE, byName, result)
		}
	}
}

// checkDecoyDetail checks the key schedule of a detail that was sealed
// afresh for a vector that must not be shown: its enc is the detail's, the
// schedule follows from its shared secret and the info of one of the two
// batches, and its ciphertext opens under that schedule.
func checkDecoyDetail(t *testing.T, variant string, raw []byte, v hpkeVector, byName map[string]Batch, result testResultKey) {
	t.Helper()
	detail := must[Detail](t)(ParseDetail(raw))
	mustEqual(t, variant+": enc", detail.Enc, unb64(t, v.EncB64))
	kemID := testKEMOf(t, result.suite)
	matched := 0
	for _, b := range byName {
		info := must[[]byte](t)(DetailInfo(b.ID, b.HeaderHash))
		schedule := testKeySchedule(t, kemID, testKDFSHA256, testAEADAES256, unhex(t, v.SharedSecretHex), info)
		if !bytes.Equal(schedule.key, unhex(t, v.KeyHex)) {
			continue
		}
		matched++
		checkSchedule(t, variant, schedule, v.keyScheduleVector)
		if _, ok := newTestContext(t, schedule).open(nil, detail.Ciphertext); !ok {
			t.Errorf("%s: the ciphertext does not open under its schedule", variant)
		}
	}
	if matched != 1 {
		t.Errorf("%s: the schedule is that of %d batches, want one", variant, matched)
	}
}
