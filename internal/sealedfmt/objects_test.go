//go:build go1.26

package sealedfmt

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"unicode/utf8"
)

// The objects beyond the vectors: the rules a writer keeps, the readers'
// limits, the detail's plaintext cut to fit, kept and run names, the signer,
// and the answers of the API read as ordinary JSON. (The gateway's copy also
// tests the manifest of schema 2 and the deletion marker, which only the
// gateway reads.)

const (
	testManagedID = "batch_00112233445566778899aabbccddeeff"
	testPoolID    = "batch_pool_ffeeddccbbaa99887766554433221100"
)

var testSigningKey = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32))

func testSign(message []byte) ([]byte, error) { return ed25519.Sign(testSigningKey, message), nil }

func testSummary(batchID string) Summary {
	s := Summary{
		BatchID: batchID, Status: StatusCompleted, Count: 3, Completed: 2, Failed: 1,
		CreatedAt: 1800000000, FinalizedAt: 1800001800, EndedAt: 1800001800,
		Usage: Usage{PromptTokens: 30, CompletionTokens: 9, CostMicrodollars: 1000},
	}
	s.HeaderHash[0] = 1
	s.Epoch[0] = 2
	if IsPoolBatch(batchID) {
		s.Kept = []Kept{{Run: "9-1", Items: "0-1"}, {Run: "10-1", Items: "2"}}
	}
	return s
}

func TestSummaryKeepsItsRules(t *testing.T) {
	for _, id := range []string{testManagedID, testPoolID} {
		stored := must[[]byte](t)(MakeSummary(testSummary(id), testSign))
		if err := VerifySummary(testSigningKey.Public().(ed25519.PublicKey), stored, id); err != nil {
			t.Errorf("%s: %v", id, err)
		}
		changed := bytes.Replace(stored, []byte(`"failed":1`), []byte(`"failed":0`), 1)
		if err := VerifySummary(testSigningKey.Public().(ed25519.PublicKey), changed, id); !errors.Is(err, ErrSignature) {
			t.Errorf("%s: a changed summary: %v", id, err)
		}
	}
	for name, change := range map[string]func(*Summary){
		"ended after finalized":       func(s *Summary) { s.EndedAt = s.FinalizedAt + 1 },
		"kept for a managed job":      func(s *Summary) { s.Kept = []Kept{{Run: "1-1", Items: "0-2"}} },
		"an unknown status":           func(s *Summary) { s.Status = "done" },
		"a count above 2^53":          func(s *Summary) { s.Count = maxInteger + 1 },
		"a negative cost":             func(s *Summary) { s.Usage.CostMicrodollars = -1 },
		"an id that is no batch's id": func(s *Summary) { s.BatchID = "batch_ABC" },
	} {
		s := testSummary(testManagedID)
		change(&s)
		if _, err := MakeSummary(s, testSign); !errors.Is(err, ErrValue) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, change := range map[string]func(*Summary){
		"no kept for a Pool job":           func(s *Summary) { s.Kept = nil },
		"an empty kept":                    func(s *Summary) { s.Kept = []Kept{} },
		"kept out of its order":            func(s *Summary) { s.Kept[0], s.Kept[1] = s.Kept[1], s.Kept[0] },
		"a run named twice":                func(s *Summary) { s.Kept[1].Run = s.Kept[0].Run },
		"a run with a leading zero":        func(s *Summary) { s.Kept[0].Run = "09-1" },
		"items that are adjacent":          func(s *Summary) { s.Kept[0].Items = "0,1" },
		"kept beside a run of no items":    func(s *Summary) { s.Kept[1].Items = "" },
		"two entries whose first is equal": func(s *Summary) { s.Kept[1].Items = "0" },
	} {
		s := testSummary(testPoolID)
		change(&s)
		if _, err := MakeSummary(s, testSign); !errors.Is(err, ErrValue) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The signer's failures are the signer's.
	if _, err := MakeSummary(testSummary(testManagedID), func([]byte) ([]byte, error) { return nil, errors.New("down") }); !errors.Is(err, ErrSign) {
		t.Errorf("a signer that fails: %v", err)
	}
	if _, err := MakeSummary(testSummary(testManagedID), func([]byte) ([]byte, error) { return make([]byte, 63), nil }); !errors.Is(err, ErrSign) {
		t.Errorf("a signer that gives 63 bytes: %v", err)
	}
	if _, err := SummaryUnsigned([]byte(`{"v":1,"x":{"sig":"b"}}`)); !errors.Is(err, ErrSpelling) {
		t.Errorf("a summary without its sig field: %v", err)
	}
	if _, err := SummaryUnsigned([]byte(`{"a":1,"sig":"x","b":2,"sig":"y"}`)); !errors.Is(err, ErrSpelling) {
		t.Errorf("a summary with two sig fields: %v", err)
	}
}

func TestKeptAndRuns(t *testing.T) {
	for _, c := range []struct {
		items string
		ok    bool
	}{
		{"0", true}, {"0-1,3", true}, {"0-41,43,50-51", true}, {"9999999999999999", true},
		{"", false}, {"0,1", false}, {"1-1", false}, {"2-1", false}, {"01", false}, {"0-01", false},
		{"1,0", false}, {"0-2,1", false}, {"0-2,3", false}, {"0,", false}, {",0", false}, {"0-", false},
		{"-1", false}, {"+1", false}, {"0 ", false}, {"10000000000000000", false}, {"0--1", false},
	} {
		if _, err := ParseKeptItems(c.items); (err == nil) != c.ok {
			t.Errorf("items %q: %v", c.items, err)
		}
	}
	runs := must[[]string](t)(KeptRuns([]Kept{{Run: "1-1", Items: "0-1,3"}, {Run: "2-1", Items: "2"}}, 4))
	if strings.Join(runs, " ") != "1-1 1-1 2-1 1-1" {
		t.Errorf("runs %q", runs)
	}
	for name, kept := range map[string][]Kept{
		"an index left out":    {{Run: "1-1", Items: "0-1"}},
		"an index named twice": {{Run: "1-1", Items: "0-2"}, {Run: "2-1", Items: "2-3"}},
		"an index beyond":      {{Run: "1-1", Items: "0-4"}},
		"a run not a run":      {{Run: "1-0", Items: "0-3"}},
	} {
		if _, err := KeptRuns(kept, 4); !errors.Is(err, ErrKept) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestDetailPlaintextIsCutToFit(t *testing.T) {
	for name, message := range map[string]string{
		"short":                    "custom_id \"a\" is used twice",
		"4096 bytes and one more":  strings.Repeat("é", 2048) + "x",
		"a character across 4096":  strings.Repeat("x", 4095) + "é",
		"control characters":       strings.Repeat("\x01", 4096),
		"quotation marks":          strings.Repeat("\"", 5000),
		"bytes that are not UTF-8": "a\xffb\xc3" + strings.Repeat("\xed\xa0\x80", 2000),
		"line separators":          strings.Repeat(" \n\t", 3000),
	} {
		raw := must[[]byte](t)(EncodeDetailPlaintext(12, "duplicate_custom_id", message))
		if len(raw) > MaxDetailPlaintextBytes || !utf8.Valid(raw) {
			t.Errorf("%s: %d bytes, UTF-8 %v", name, len(raw), utf8.Valid(raw))
			continue
		}
		shown := must[DetailPlaintext](t)(ParseDetailPlaintext(raw, 13))
		if shown.Index != 12 || shown.Rule != "duplicate_custom_id" || len(shown.Message) > MaxDetailMessageBytes {
			t.Errorf("%s: shows %d %q and %d bytes", name, shown.Index, shown.Rule, len(shown.Message))
		}
		valid := strings.ToValidUTF8(message, "")
		if utf8.ValidString(message) && !strings.HasPrefix(valid, shown.Message) {
			t.Errorf("%s: the message is not cut from its end", name)
		}
	}
	for _, rule := range []string{"", "Upper", "a-b", strings.Repeat("r", 65)} {
		if _, err := EncodeDetailPlaintext(0, rule, "m"); !errors.Is(err, ErrValue) {
			t.Errorf("rule %q: %v", rule, err)
		}
	}
	if _, err := EncodeDetailPlaintext(MaxRequests, "r", "m"); !errors.Is(err, ErrValue) {
		t.Errorf("an index of 50,000: %v", err)
	}
}

// The answers of the API are ordinary JSON: members in any order, white
// space, a member given twice (the last counts), and integers by their
// binary64 value; the objects a client checks are written again in their one
// spelling, and what cannot be is refused.
func TestAnswersOfTheAPIAreReadAsOrdinaryJSON(t *testing.T) {
	refusal := must[[]byte](t)(SignRefusal(testSign, testManagedID, [32]byte{1}, EpochID{2}, ReasonSealWindowClosed))
	body := string(must[[]byte](t)(RefusalAnswer(refusal)))
	mustEqual(t, "the refusal read back", must[[]byte](t)(RefusalFromAnswer([]byte(body))), refusal)
	escape := "\\" + "u00"
	for name, c := range map[string]struct {
		body string
		want error
	}{
		"another code":                 {strings.Replace(body, refusalCode, "sealing_key_unknown", 1), ErrAnswer},
		"the code in another case":     {strings.Replace(body, `"code"`, `"Code"`, 1), ErrAnswer},
		"no refusal":                   {strings.Replace(body, `"refusal"`, `"refused"`, 1), ErrAnswer},
		"a refusal that is null":       {`{"error":{"code":"sealing_key_expired","refusal":null}}`, ErrValue},
		"an array":                     {`[` + body + `]`, ErrAnswer},
		"a refusal with a member more": {strings.Replace(body, `"sig":`, `"x":1,"sig":`, 1), ErrFields},
		"a reason that is a number":    {strings.Replace(body, `"seal_window_closed"`, `1`, 1), ErrValue},
		"a reason that is no reason":   {strings.Replace(body, `"seal_window_closed"`, `"closed"`, 1), ErrValue},
		"a code escaped":               {strings.Replace(body, `"sealing_key_expired"`, `"sealing_key_expir`+escape+`65d"`, 1), nil},
		"a value escaped":              {strings.Replace(body, `"seal_window_closed"`, `"seal_window_close`+escape+`64"`, 1), nil},
		"another member beside":        {strings.Replace(body, `{"error":`, `{"x":[1e400,{"y":null}],"error":`, 1), nil},
		"white space":                  {strings.ReplaceAll(body, `,`, " ,\n\t"), nil},
		"over 4 KiB":                   {body[:1] + strings.Repeat(" ", MaxRefusalAnswerBytes) + body[1:], ErrTooLarge},
	} {
		got, err := RefusalFromAnswer([]byte(c.body))
		if c.want == nil {
			if err != nil || !bytes.Equal(got, refusal) {
				t.Errorf("%s: %v %q", name, err, got)
			}
		} else if !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}

	// Integers by their binary64 value, in a rebuilt object.
	answer := Answer{Index: 3, Enc: bytes.Repeat([]byte{1}, 32), Ciphertext: bytes.Repeat([]byte{2}, 17), Sig: [64]byte{3}}
	returned := string(must[[]byte](t)(answer.EncodeReturned()))
	for form, ok := range map[string]bool{
		"3": true, "3.0": true, "3e0": true, "30e-1": true, "0.3e1": true, "3.0000000000000001": true,
		"3.5": false, "-3": false, "1e400": false, "true": false, `"3"`: false, "null": false,
	} {
		read := `{"id":"` + testManagedID + `","sealed":true,"final":` + string(must[[]byte](t)(MakeSummary(testSummary(testManagedID), testSign))) +
			`,"results":[` + strings.Replace(returned, `"index":3`, `"index":`+form, 1) + `]}`
		_, answers, err := ReadResponseParts([]byte(read))
		if ok != (err == nil) {
			t.Errorf("index %s: %v", form, err)
			continue
		}
		if ok && string(answers[0]) != returned {
			t.Errorf("index %s: written again as %q", form, answers[0])
		}
	}
	for name, value := range map[string]int64{"0": 0, "-0": 0, "0e0": 0, "1e-400": 0, "9007199254740992": maxInteger} {
		got, ok := binary64Integer(json.RawMessage(name))
		if !ok || got != value {
			t.Errorf("%s: %d %v", name, got, ok)
		}
	}
}

func TestObjectsRefuseWhatTheyCannotHold(t *testing.T) {
	if _, err := (Detail{Enc: make([]byte, 31), Ciphertext: make([]byte, 17)}).Encode(); !errors.Is(err, ErrValue) {
		t.Errorf("a detail with an enc of no suite: %v", err)
	}
	if _, err := (Detail{Enc: make([]byte, 32), Ciphertext: make([]byte, 16)}).Encode(); !errors.Is(err, ErrValue) {
		t.Errorf("a detail without a byte of plaintext: %v", err)
	}
	if _, err := (Detail{Enc: make([]byte, 32), Ciphertext: make([]byte, MaxDetailBytes)}).Encode(); !errors.Is(err, ErrTooLarge) {
		t.Errorf("a detail over its limit: %v", err)
	}
	if _, err := (Refusal{BatchID: testManagedID, Reason: "closed"}).Encode(); !errors.Is(err, ErrValue) {
		t.Errorf("a refusal of no reason: %v", err)
	}
	if _, err := (Answer{Index: 0, Run: "01-1", Enc: make([]byte, 32), Ciphertext: make([]byte, 17)}).EncodeReturned(); !errors.Is(err, ErrValue) {
		t.Errorf("an answer of a run of no form: %v", err)
	}
	if _, err := (SealBlock{Suite: SuiteX25519, KeyID: strings.Repeat("a", 32), Enc: make([]byte, 1120),
		ResultSuite: SuiteX25519, ResultKey: make([]byte, 32), Count: 1}).Encode(); !errors.Is(err, ErrValue) {
		t.Errorf("a seal block with an enc of the other suite: %v", err)
	}
	if _, err := ParseSealBlock(make([]byte, MaxSealBlockBytes+1)); !errors.Is(err, ErrTooLarge) {
		t.Errorf("a seal block over its limit: %v", err)
	}
	if _, err := ReadResponse(testManagedID, "a\"b", nil, nil); !errors.Is(err, ErrValue) {
		t.Errorf("a read with a status that is no text: %v", err)
	}
	if _, err := EncodeSealedRequest(make([]byte, 16)); !errors.Is(err, ErrRequest) {
		t.Errorf("a request without a byte of plaintext: %v", err)
	}
	if _, err := ItemAAD(MaxRequests); !errors.Is(err, ErrValue) {
		t.Errorf("the item at 50,000: %v", err)
	}
	for name, f := range map[string]func() ([]byte, error){
		"a receipt for no batch": func() ([]byte, error) { return ReceiptMessage("batch", [32]byte{}) },
		"an answer beyond count": func() ([]byte, error) { return AnswerInfo(testManagedID, [32]byte{}, 3, 3, "") },
		"an answer with a run":   func() ([]byte, error) { return AnswerInfo(testManagedID, [32]byte{}, 0, 3, "1-1") },
		"a Pool answer, no run":  func() ([]byte, error) { return AnswerSignatureInput(testPoolID, [32]byte{}, 0, 3, "", nil, nil) },
		"a count of 50,001":      func() ([]byte, error) { return AnswerInfo(testManagedID, [32]byte{}, 0, MaxRequests+1, "") },
		"a refusal of no reason": func() ([]byte, error) { return RefusalMessage(testManagedID, [32]byte{}, "late") },
	} {
		if _, err := f(); !errors.Is(err, ErrValue) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Each label is for one kind of message: no signature made for one kind
// verifies as another, over the same batch and header.
func TestSignaturesDoNotVerifyAsAnotherKind(t *testing.T) {
	var hash [HashSize]byte
	hash[5] = 5
	public := testSigningKey.Public().(ed25519.PublicKey)
	receipt := must[[SignatureSize]byte](t)(SignReceipt(testSign, testManagedID, hash))
	refusal := must[Refusal](t)(ParseRefusal(must[[]byte](t)(SignRefusal(testSign, testManagedID, hash, EpochID{}, ReasonSealWindowClosed))))
	if err := VerifyRefusal(public, Refusal{BatchID: testManagedID, Reason: ReasonSealWindowClosed, Sig: receipt}, hash); !errors.Is(err, ErrSignature) {
		t.Errorf("a receipt as a refusal: %v", err)
	}
	if err := VerifyReceipt(public, refusal.Sig[:], testManagedID, hash); !errors.Is(err, ErrSignature) {
		t.Errorf("a refusal as a receipt: %v", err)
	}
	if err := VerifyRefusal(public, Refusal{BatchID: testManagedID, Reason: ReasonHardEndBeyondEpoch, Sig: refusal.Sig}, hash); !errors.Is(err, ErrSignature) {
		t.Errorf("a refusal with another reason: %v", err)
	}
	answer := Answer{Index: 0, Enc: make([]byte, 32), Ciphertext: make([]byte, 17), Sig: receipt}
	if err := VerifyAnswer(public, answer, testManagedID, hash, 1, ""); !errors.Is(err, ErrSignature) {
		t.Errorf("a receipt as an answer: %v", err)
	}
	if err := VerifyDetail(public, Detail{Enc: answer.Enc, Ciphertext: answer.Ciphertext, Sig: receipt}, testManagedID, hash); !errors.Is(err, ErrSignature) {
		t.Errorf("a receipt as a detail: %v", err)
	}
	if err := VerifyReceipt(public[:31], receipt[:], testManagedID, hash); !errors.Is(err, ErrSignature) {
		t.Errorf("a key of 31 bytes: %v", err)
	}
}

// A byte order mark is refused for what it is, before any JSON is read:
// in an answer of the API and in a detail's plaintext alike.
func TestAByteOrderMarkIsRefusedBeforeTheJSON(t *testing.T) {
	refusal := must[[]byte](t)(SignRefusal(testSign, testManagedID, [32]byte{1}, EpochID{2}, ReasonSealWindowClosed))
	body := must[[]byte](t)(RefusalAnswer(refusal))
	mark := []byte(byteOrderMark)
	if _, err := RefusalFromAnswer(append(bytes.Clone(mark), body...)); !errors.Is(err, ErrByteOrderMark) {
		t.Errorf("a 409 body: %v", err)
	}
	plaintext := must[[]byte](t)(EncodeDetailPlaintext(0, "r", "m"))
	if _, err := ParseDetailPlaintext(append(bytes.Clone(mark), plaintext...), 1); !errors.Is(err, ErrByteOrderMark) {
		t.Errorf("a detail's plaintext: %v", err)
	}
	if _, _, err := ReadResponseParts(append(bytes.Clone(mark), `{"sealed":true}`...)); !errors.Is(err, ErrByteOrderMark) {
		t.Errorf("a read: %v", err)
	}
	// Not UTF-8 comes first.
	if _, err := ParseDetailPlaintext(append(bytes.Clone(mark), 0xff), 1); !errors.Is(err, ErrNotUTF8) {
		t.Errorf("a plaintext that is not UTF-8: %v", err)
	}
}

// A member given twice in a create is refused at any depth, its names
// compared after JSON's escapes are read.
func TestACreateGivesNoMemberTwice(t *testing.T) {
	escape := "\\" + "u0065"
	for name, doc := range map[string]string{
		"at the top":           `{"endpoint":"a","` + escape + `ndpoint":"b"}`,
		"in an object":         `{"a":{"b":1,"b":2}}`,
		"in an array's object": `{"a":[1,{"b":1,"c":[],"b":2}]}`,
	} {
		if err := checkNoDuplicates([]byte(doc)); !errors.Is(err, ErrDuplicate) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, doc := range map[string]string{
		"names in two objects": `{"a":{"b":1},"c":{"b":2}}`,
		"a name as a value":    `{"a":"a","b":["a","a"]}`,
		"after an array":       `{"a":[{"b":1}],"b":1}`,
	} {
		if err := checkNoDuplicates([]byte(doc)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}
