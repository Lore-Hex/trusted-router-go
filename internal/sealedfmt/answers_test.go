//go:build go1.26

package sealedfmt

import (
	"bytes"
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// answers.json: the stored answers of each case (with their names, infos,
// key schedules and signature inputs), the answers as returned, the final
// summary, a read of the finished job (in its members' order, in another
// order, with a member given twice, and as a client may receive it), the
// client's checks on the valid set and on sets that each break one rule, and
// Pool run names at the bound of int64's range.

type answersFile struct {
	Set             string           `json:"set"`
	About           string           `json:"about"`
	Cases           []answersCase    `json:"cases"`
	RunNames        []runNameVector  `json:"run_names"`
	ReadsAsReceived []readAsReceived `json:"reads_as_received"`
	// Checked by the SDK against the shared job files.
	PartialRead struct {
		Case   string `json:"case"`
		Status int    `json:"status"`
		Read   string `json:"read_json"`
		Expect struct {
			Opened []struct {
				Index     int64  `json:"index"`
				Run       string `json:"run"`
				Plaintext string `json:"plaintext"`
			} `json:"opened"`
			Reported []struct {
				Position int    `json:"position"`
				Index    int64  `json:"index"`
				Check    int    `json:"check"`
				Reason   string `json:"reason"`
			} `json:"reported"`
			Accepted bool `json:"evidence_of_acceptance"`
		} `json:"expect"`
	} `json:"partial_read"`
}

type resultKeyVector struct {
	Suite      string `json:"suite"`
	SeedHex    string `json:"seed_hex"`
	PrivateHex string `json:"private_hex"`
	PublicB64  string `json:"public_b64"`
}

type answersCase struct {
	Name          string               `json:"name"`
	Kind          string               `json:"kind"`
	BatchID       string               `json:"batch_id"`
	HeaderB64     string               `json:"header_b64"`
	EncB64        string               `json:"enc_b64"`
	HeaderHashHex string               `json:"header_hash_hex"`
	Count         int64                `json:"count"`
	Epoch         string               `json:"epoch"`
	SigningKey    string               `json:"signing_key"`
	ResultKey     resultKeyVector      `json:"result_key"`
	Answers       []storedAnswerVector `json:"answers"`
	Summary       struct {
		Name                string `json:"name"`
		JSON                string `json:"json"`
		UnsignedJSON        string `json:"unsigned_json"`
		SignatureMessageHex string `json:"signature_message_hex"`
	} `json:"summary"`
	ReadResponseJSON           string `json:"read_response_json"`
	ReadResponseOutOfOrderJSON string `json:"read_response_out_of_order_json"`
	ReadsWithAMemberGivenTwice []struct {
		Variant string      `json:"variant"`
		JSON    string      `json:"json"`
		Expect  checkExpect `json:"expect"`
	} `json:"reads_with_a_member_given_twice"`
	ExtraSummaries   map[string]string     `json:"extra_summaries"`
	ExtraAnswers     map[string]string     `json:"extra_answers"`
	ExtraAnswersHPKE map[string]hpkeVector `json:"extra_answers_hpke"`
	ClientChecks     []struct {
		Variant string      `json:"variant"`
		Summary string      `json:"summary"`
		Answers []string    `json:"answers"`
		Expect  checkExpect `json:"expect"`
	} `json:"client_checks"`
}

type storedAnswerVector struct {
	Index               int64            `json:"index"`
	Run                 string           `json:"run"`
	Plaintext           string           `json:"plaintext"`
	InfoHex             string           `json:"info_hex"`
	SenderRandomness    senderRandomness `json:"sender_randomness"`
	HPKE                hpkeVector       `json:"hpke"`
	SignatureMessageHex string           `json:"signature_message_hex"`
	Name                string           `json:"name"`
	StoredJSON          string           `json:"stored_json"`
	ReturnedJSON        string           `json:"returned_json"`
}

type checkExpect struct {
	Accepted bool   `json:"accepted"`
	Check    int    `json:"check"`
	Reason   string `json:"reason"`
	Index    *int64 `json:"index"`
}

type runNameVector struct {
	Variant string `json:"variant"`
	Run     string `json:"run"`
	Expect  struct {
		Accepted bool `json:"accepted"`
	} `json:"expect"`
}

type readAsReceived struct {
	Variant string      `json:"variant"`
	BodyB64 string      `json:"body_b64"`
	Expect  checkExpect `json:"expect"`
	Case    string      `json:"case"`
}

// keptOf is the kept list of a Pool job whose index i counts the answer of
// runs[i], in the record's order: by the first index each entry names, the
// indexes as ascending ranges.
func keptOf(runs []string) []Kept {
	var order []string
	indexes := map[string][]int{}
	for i, run := range runs {
		if _, ok := indexes[run]; !ok {
			order = append(order, run)
		}
		indexes[run] = append(indexes[run], i)
	}
	kept := make([]Kept, 0, len(order))
	for _, run := range order {
		var parts []string
		list := indexes[run]
		for i := 0; i < len(list); {
			j := i
			for j+1 < len(list) && list[j+1] == list[j]+1 {
				j++
			}
			part := strconv.Itoa(list[i])
			if j > i {
				part += "-" + strconv.Itoa(list[j])
			}
			parts = append(parts, part)
			i = j + 1
		}
		kept = append(kept, Kept{Run: run, Items: strings.Join(parts, ",")})
	}
	return kept
}

// checkFinishedExpect judges the outcome of the client's checks as a vector
// says it.
func checkFinishedExpect(t *testing.T, what string, opened []OpenedAnswer, err error, want checkExpect, plaintexts [][]byte) {
	t.Helper()
	if want.Accepted {
		if err != nil {
			t.Errorf("%s: refused with %v, want accepted", what, err)
			return
		}
		if len(opened) != len(plaintexts) {
			t.Errorf("%s: %d answers opened, want %d", what, len(opened), len(plaintexts))
			return
		}
		for i, o := range opened {
			if o.Index != int64(i) || !bytes.Equal(o.Plaintext, plaintexts[i]) {
				t.Errorf("%s: answer %d opened as %d %q", what, i, o.Index, o.Plaintext)
			}
		}
		return
	}
	checkReason(t, what, err, want.Reason)
	var checkErr *CheckError
	if want.Check == 0 {
		if errors.As(err, &checkErr) {
			t.Errorf("%s: refused by check %d, want before the checks", what, checkErr.Check)
		}
		return
	}
	if !errors.As(err, &checkErr) {
		t.Errorf("%s: %v is not a refusal of a check", what, err)
		return
	}
	if checkErr.Check != want.Check {
		t.Errorf("%s: refused by check %d, want %d", what, checkErr.Check, want.Check)
	}
	wantIndex := int64(-1)
	if want.Index != nil {
		wantIndex = *want.Index
	}
	if checkErr.Index != wantIndex {
		t.Errorf("%s: refused at index %d, want %d", what, checkErr.Index, wantIndex)
	}
}

func TestAnswersVectors(t *testing.T) {
	var file answersFile
	loadVector(t, "answers.json", &file)
	if file.Set != "answers" || len(file.Cases) == 0 || len(file.RunNames) == 0 || len(file.ReadsAsReceived) == 0 {
		t.Fatalf("answers.json: set %q", file.Set)
	}
	if file.PartialRead.Case == "" || len(file.PartialRead.Expect.Opened) == 0 || len(file.PartialRead.Expect.Reported) == 0 {
		t.Fatal("missing partial_read cases")
	}
	epochs := loadEpochs(t)
	epoch := epochs["epoch"]
	siblings := siblingBatches(t)
	type caseState struct {
		batch      Batch
		result     testResultKey
		plaintexts [][]byte
	}
	states := map[string]caseState{}
	for _, c := range file.Cases {
		t.Run(c.Name, func(t *testing.T) {
			batch := batchOf(t, batchVector{BatchID: c.BatchID, HeaderB64: c.HeaderB64, EncB64: c.EncB64, HeaderHashHex: c.HeaderHashHex})
			if batch.Header.Kind() != c.Kind || batch.Header.Count != c.Count {
				t.Fatalf("the case is a %s job of %d, its header a %s job of %d", c.Kind, c.Count, batch.Header.Kind(), batch.Header.Count)
			}
			if c.SigningKey != "epoch" || epochID(t, c.Epoch) != epoch.id {
				t.Fatalf("the case is signed by %q, epoch %s", c.SigningKey, c.Epoch)
			}
			result := resultKeyOf(t, c.ResultKey)
			if result.suite != batch.Header.ResultSuite || !bytes.Equal(result.public, batch.Header.ResultKey) {
				t.Fatal("the result key is not the header's")
			}
			if int64(len(c.Answers)) != c.Count {
				t.Fatalf("%d answers for %d items", len(c.Answers), c.Count)
			}

			runs := make([]string, 0, c.Count)
			returned := make([][]byte, 0, c.Count)
			plaintexts := make([][]byte, 0, c.Count)
			for i, a := range c.Answers {
				if a.Index != int64(i) {
					t.Fatalf("answer %d has index %d", i, a.Index)
				}
				runs = append(runs, a.Run)
				returned = append(returned, checkStoredAnswer(t, a, batch, result, epoch))
				plaintexts = append(plaintexts, []byte(a.Plaintext))
			}
			if batch.Header.Pool == nil && slices.ContainsFunc(runs, func(run string) bool { return run != "" }) {
				t.Fatal("a managed job's answer has a run")
			}

			summary := checkSummary(t, c, batch, runs, epoch)

			// The read of the finished job, byte for byte, and as a client
			// reads it in either order.
			status := must[Summary](t)(ParseSummary(summary)).Status
			read := must[[]byte](t)(ReadResponse(batch.ID, status, summary, returned))
			mustEqual(t, "read", read, []byte(c.ReadResponseJSON))
			for _, body := range []string{c.ReadResponseJSON, c.ReadResponseOutOfOrderJSON} {
				gotSummary, gotAnswers, err := ReadResponseParts([]byte(body))
				if err != nil {
					t.Fatalf("a read is refused: %v", err)
				}
				mustEqual(t, "the summary a client reads", gotSummary, summary)
				if len(gotAnswers) != len(returned) {
					t.Fatalf("%d answers read", len(gotAnswers))
				}
				for i := range returned {
					mustEqual(t, "an answer a client reads", gotAnswers[i], returned[i])
				}
				opened, err := CheckFinished(gotSummary, gotAnswers, batch, epoch.id, result.private, epoch.public)
				checkFinishedExpect(t, "a read", opened, err, checkExpect{Accepted: true}, plaintexts)
			}
			for _, v := range c.ReadsWithAMemberGivenTwice {
				opened, err := readAndCheck([]byte(v.JSON), batch, epoch, result)
				checkFinishedExpect(t, v.Variant, opened, err, v.Expect, plaintexts)
			}

			// The client's checks, each on a set that breaks one rule.
			summaries := map[string][]byte{"summary": summary}
			for name, raw := range c.ExtraSummaries {
				summaries[name] = []byte(raw)
			}
			answers := map[string][]byte{}
			for i, raw := range returned {
				answers["answer-"+strconv.Itoa(i)] = raw
			}
			for name, raw := range c.ExtraAnswers {
				answers[name] = []byte(raw)
			}
			used := map[string]bool{}
			variants := map[string]bool{}
			for _, check := range c.ClientChecks {
				variants[check.Variant] = true
				s, ok := summaries[check.Summary]
				if !ok {
					t.Fatalf("%s: no summary %q", check.Variant, check.Summary)
				}
				used[check.Summary] = true
				set := make([][]byte, 0, len(check.Answers))
				for _, name := range check.Answers {
					raw, ok := answers[name]
					if !ok {
						t.Fatalf("%s: no answer %q", check.Variant, name)
					}
					used[name] = true
					set = append(set, raw)
				}
				opened, err := CheckFinished(s, set, batch, epoch.id, result.private, epoch.public)
				checkFinishedExpect(t, check.Variant, opened, err, check.Expect, plaintexts)
			}
			for name := range summaries {
				if !used[name] {
					t.Errorf("the summary %q is in no check", name)
				}
			}
			for name := range answers {
				if !used[name] {
					t.Errorf("the answer %q is in no check", name)
				}
			}
			if !variants["valid"] || !variants["answers_in_another_order"] {
				t.Errorf("the checks do not include the valid set in both orders")
			}

			// The answers sealed afresh for the checks: each one's key
			// schedule, and that none carries a real answer's plaintext.
			sibling, ok := siblings[c.Name]
			if !ok {
				t.Fatalf("no sibling batch for %s", c.Name)
			}
			for name, v := range c.ExtraAnswersHPKE {
				raw, ok := c.ExtraAnswers[name]
				if !ok {
					t.Fatalf("%s: an HPKE schedule without its answer", name)
				}
				checkDecoyAnswer(t, name, []byte(raw), v, []Batch{batch, sibling}, result, plaintexts)
			}

			// The gateway's SealAnswer, with crypto/hpke's randomness, gives
			// answers that pass every check.
			resealed := make([][]byte, 0, c.Count)
			for i, a := range c.Answers {
				fresh := must[Answer](t)(SealAnswer(result.suite, result.public, batch.ID, batch.HeaderHash, int64(i), c.Count, a.Run, []byte(a.Plaintext), epoch.sign))
				resealed = append(resealed, must[[]byte](t)(fresh.EncodeReturned()))
			}
			opened, err := CheckFinished(summary, resealed, batch, epoch.id, result.private, epoch.public)
			checkFinishedExpect(t, "SealAnswer's answers", opened, err, checkExpect{Accepted: true}, plaintexts)

			states[c.Name] = caseState{batch: batch, result: result, plaintexts: plaintexts}
		})
	}

	poolID := ""
	for _, s := range states {
		if s.batch.Header.Pool != nil {
			poolID = s.batch.ID
		}
	}
	for _, v := range file.RunNames {
		t.Run("run/"+v.Variant, func(t *testing.T) {
			if ValidRun(v.Run) != v.Expect.Accepted {
				t.Errorf("run %q: ValidRun says %v", v.Run, !v.Expect.Accepted)
			}
			if poolID != "" && validRunFor(poolID, v.Run) != v.Expect.Accepted {
				t.Errorf("run %q: a Pool answer's run is read as %v", v.Run, !v.Expect.Accepted)
			}
			if _, err := KeptRuns([]Kept{{Run: v.Run, Items: "0"}}, 1); (err == nil) != v.Expect.Accepted {
				t.Errorf("run %q: KeptRuns says %v", v.Run, err)
			}
			answer := `{"index":0,"run":"` + v.Run + `","enc":"` + strings.Repeat("A", 43) + `=","ciphertext":"` +
				strings.Repeat("A", 24) + `","sig":"` + strings.Repeat("A", 86) + `=="}`
			if _, err := ParseReturnedAnswer([]byte(answer)); (err == nil) != (v.Expect.Accepted || v.Run == "") {
				t.Errorf("run %q: an answer with it reads as %v", v.Run, err)
			}
		})
	}

	for _, v := range file.ReadsAsReceived {
		t.Run("received/"+v.Case+"/"+v.Variant, func(t *testing.T) {
			s, ok := states[v.Case]
			if !ok {
				t.Fatalf("no case %q", v.Case)
			}
			opened, err := readAndCheck(unb64(t, v.BodyB64), s.batch, epoch, s.result)
			checkFinishedExpect(t, v.Variant, opened, err, v.Expect, s.plaintexts)
		})
	}
}

// readAndCheck is a client's read of a finished job: the read's answer as
// received, then the four checks.
func readAndCheck(body []byte, batch Batch, epoch testEpoch, result testResultKey) ([]OpenedAnswer, error) {
	summary, answers, err := ReadResponseParts(body)
	if err != nil {
		return nil, err
	}
	return CheckFinished(summary, answers, batch, epoch.id, result.private, epoch.public)
}

// siblingBatches returns, by case, the other batch of the same requests that
// receipt-refusal-detail.json names, of which some answers that must be
// refused are.
func siblingBatches(t *testing.T) map[string]Batch {
	t.Helper()
	var file receiptFile
	loadVector(t, "receipt-refusal-detail.json", &file)
	out := map[string]Batch{}
	for _, c := range file.Cases {
		out[c.Name] = batchOf(t, c.AnotherBatch)
	}
	return out
}

// checkStoredAnswer reproduces one stored answer from its randomness, byte
// for byte, and returns it as the API returns it.
func checkStoredAnswer(t *testing.T, a storedAnswerVector, batch Batch, result testResultKey, epoch testEpoch) []byte {
	t.Helper()
	count := batch.Header.Count
	info := must[[]byte](t)(AnswerInfo(batch.ID, batch.HeaderHash, a.Index, count, a.Run))
	mustEqual(t, "answer info", info, unhex(t, a.InfoHex))
	ikmE := checkRandomness(t, result.suite, a.SenderRandomness, unb64(t, a.HPKE.EncB64))
	enc, sender := testSender(t, result.suite, result.public, info, ikmE)
	mustEqual(t, "answer enc", enc, unb64(t, a.HPKE.EncB64))
	checkSchedule(t, "the answer's context", sender.schedule, a.HPKE.keyScheduleVector)
	ciphertext := sender.seal(nil, []byte(a.Plaintext))
	message := must[[]byte](t)(AnswerSignatureInput(batch.ID, batch.HeaderHash, a.Index, count, a.Run, enc, ciphertext))
	mustEqual(t, "answer signature input", message, unhex(t, a.SignatureMessageHex))
	sig := must[[SignatureSize]byte](t)(SignFunc(epoch.sign).sign(message))
	answer := Answer{Index: a.Index, Run: a.Run, Enc: enc, Ciphertext: ciphertext, Sig: sig}

	// The name and the stored answer are the gateway's bucket's, which a
	// client never reads. The answer as returned is the stored one without
	// v and state.
	digits := strconv.FormatInt(a.Index, 10)
	wantName := "artifacts/" + batch.ID + "/answers/" + strings.Repeat("0", 8-len(digits)) + digits + ".json"
	if batch.Header.Pool != nil {
		wantName = batch.ID + "/answers/" + strings.Repeat("0", 8-len(digits)) + digits + "/" + a.Run + ".json"
	}
	if a.Name != wantName {
		t.Errorf("answer name %s, want %s", a.Name, wantName)
	}
	returned := must[[]byte](t)(answer.EncodeReturned())
	mustEqual(t, "returned answer", returned, []byte(a.ReturnedJSON))
	stateAt := strings.Index(a.StoredJSON, `,"state":{`)
	if !strings.HasPrefix(a.StoredJSON, `{"v":1,`) || stateAt < 0 || !strings.HasSuffix(a.StoredJSON, "}}") {
		t.Fatalf("the stored answer is not in its form")
	}
	mustEqual(t, "returned from stored", []byte("{"+a.StoredJSON[len(`{"v":1,`):stateAt]+"}"), returned)
	opened := must[[]byte](t)(OpenAnswer(result.suite, result.private, answer, batch.ID, batch.HeaderHash, count, a.Run))
	mustEqual(t, "opened answer", opened, []byte(a.Plaintext))
	if err := VerifyAnswer(epoch.public, answer, batch.ID, batch.HeaderHash, count, a.Run); err != nil {
		t.Errorf("the answer does not verify: %v", err)
	}
	return returned
}

// checkSummary reproduces the summary, byte for byte, and returns it.
func checkSummary(t *testing.T, c answersCase, batch Batch, runs []string, epoch testEpoch) []byte {
	t.Helper()
	parsed := must[Summary](t)(ParseSummary([]byte(c.Summary.JSON)))
	want := parsed
	want.BatchID, want.HeaderHash, want.Epoch, want.Count = batch.ID, batch.HeaderHash, epoch.id, batch.Header.Count
	want.Kept = nil
	if batch.Header.Pool != nil {
		want.Kept = keptOf(runs)
	}
	completed, failed := int64(0), int64(0)
	for _, a := range c.Answers {
		if strings.Contains(a.Plaintext, `"error":null`) {
			completed++
		} else {
			failed++
		}
	}
	want.Completed, want.Failed = completed, failed
	if !summariesAgree(parsed, want) {
		t.Errorf("the summary says %+v, want %+v", parsed, want)
	}
	summary := must[[]byte](t)(MakeSummary(want, epoch.sign))
	mustEqual(t, "summary", summary, []byte(c.Summary.JSON))
	mustEqual(t, "summary without sig", must[[]byte](t)(SummaryUnsigned(summary)), []byte(c.Summary.UnsignedJSON))
	mustEqual(t, "summary signature input", must[[]byte](t)(SummarySignatureInput(batch.ID, summary)), unhex(t, c.Summary.SignatureMessageHex))
	if err := VerifySummary(epoch.public, summary, batch.ID); err != nil {
		t.Errorf("the summary does not verify: %v", err)
	}
	if c.Summary.Name != "final/"+batch.ID+".json" {
		t.Errorf("summary name %s", c.Summary.Name)
	}
	return summary
}

func summariesAgree(a, b Summary) bool {
	return a.BatchID == b.BatchID && a.HeaderHash == b.HeaderHash && a.Epoch == b.Epoch && a.Status == b.Status &&
		a.Count == b.Count && a.Completed == b.Completed && a.Failed == b.Failed && a.CreatedAt == b.CreatedAt &&
		a.FinalizedAt == b.FinalizedAt && a.EndedAt == b.EndedAt && a.Usage == b.Usage && slices.Equal(a.Kept, b.Kept)
}

// checkDecoyAnswer checks an answer that was sealed afresh for a check that
// must refuse it: its enc is the answer's, its schedule follows from its
// shared secret and the info of the answer's place in exactly one of the
// batches, its ciphertext opens under that schedule, and what it holds is no
// real answer's plaintext.
func checkDecoyAnswer(t *testing.T, name string, raw []byte, v hpkeVector, batches []Batch, result testResultKey, real [][]byte) {
	t.Helper()
	answer := must[Answer](t)(ParseReturnedAnswer(raw))
	mustEqual(t, name+": enc", answer.Enc, unb64(t, v.EncB64))
	kemID := testKEMOf(t, result.suite)
	matched := 0
	for _, b := range batches {
		info, err := AnswerInfo(b.ID, b.HeaderHash, answer.Index, b.Header.Count, answer.Run)
		if err != nil {
			continue
		}
		schedule := testKeySchedule(t, kemID, testKDFSHA256, testAEADAES256, unhex(t, v.SharedSecretHex), info)
		if !bytes.Equal(schedule.key, unhex(t, v.KeyHex)) {
			continue
		}
		matched++
		checkSchedule(t, name, schedule, v.keyScheduleVector)
		plaintext, ok := newTestContext(t, schedule).open(nil, answer.Ciphertext)
		if !ok {
			t.Errorf("%s: the ciphertext does not open under its schedule", name)
			continue
		}
		for _, r := range real {
			if bytes.Equal(plaintext, r) {
				t.Errorf("%s: it carries a real answer's plaintext", name)
			}
		}
	}
	if matched != 1 {
		t.Errorf("%s: the schedule is that of %d places, want one", name, matched)
	}
}
