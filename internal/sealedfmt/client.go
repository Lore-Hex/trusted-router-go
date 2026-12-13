//go:build go1.26

package sealedfmt

import (
	"crypto/ed25519"
	"crypto/hpke"
	"encoding/json"
	"slices"
	"strconv"
)

// The client's checks (step 3, "What the client checks", and "What an answer
// proves"), with nothing but what a client keeps of its batch: the header,
// enc, the epoch's id and result-signing key, and the result key's private
// half. No check rests on storage or on TLS, and no key or statement is ever
// taken from what is checked.

// CheckSealObject checks the seal object of a reply, in its one spelling: it
// names the batch's header hash, and its receipt verifies with the epoch's
// result-signing key for the batch id and that hash. It returns the receipt,
// the one part of the object that verified. The object's epoch is neither
// checked nor returned: the receipt's signature does not cover it, and the
// key it verifies with is the client's own epoch's.
func CheckSealObject(raw []byte, batch Batch, signingKey ed25519.PublicKey) ([SignatureSize]byte, error) {
	return checkSealObject(raw, batch, nil, signingKey)
}

func checkSealObject(raw []byte, batch Batch, epoch *EpochID, signingKey ed25519.PublicKey) ([SignatureSize]byte, error) {
	seal, err := ParseSealObject(raw)
	if err != nil {
		return [SignatureSize]byte{}, err
	}
	if seal.HeaderHash != batch.HeaderHash {
		return [SignatureSize]byte{}, ErrHeaderHash
	}
	if err := VerifyReceipt(signingKey, seal.Receipt[:], batch.ID, batch.HeaderHash); err != nil {
		return [SignatureSize]byte{}, err
	}
	if epoch != nil && seal.Epoch != *epoch {
		return [SignatureSize]byte{}, ErrEpoch
	}
	return seal.Receipt, nil
}

// CheckBatchObject checks the receipt in a batch object about the batch, as
// ReadAnswer gave its members: a read of a running job, or the reply to a
// create. It names the batch's id (ErrBatchID), says sealed is true
// (ErrNotSealed), and its seal object, written again in its one spelling,
// passes CheckSealObject. It returns the receipt.
func CheckBatchObject(document map[string]json.RawMessage, batch Batch, signingKey ed25519.PublicKey) ([SignatureSize]byte, error) {
	return checkBatchObject(document, batch, nil, signingKey)
}

// CheckBatchObjectForEpoch checks a batch object's receipt as CheckBatchObject
// does, and also requires the seal object's epoch label to match epoch.
func CheckBatchObjectForEpoch(document map[string]json.RawMessage, batch Batch, epoch EpochID, signingKey ed25519.PublicKey) ([SignatureSize]byte, error) {
	return checkBatchObject(document, batch, &epoch, signingKey)
}

func checkBatchObject(document map[string]json.RawMessage, batch Batch, epoch *EpochID, signingKey ed25519.PublicKey) ([SignatureSize]byte, error) {
	seal, err := SealOfBatchObject(document, batch.ID)
	if err != nil {
		return [SignatureSize]byte{}, err
	}
	return checkSealObject(seal, batch, epoch, signingKey)
}

// CheckHandedOn checks an answer that hands a stored receipt on, as a client
// receives it, its size checked before it is parsed: it names the batch's id
// (ErrBatchID), it says sealed is true (ErrNotSealed), and its seal object,
// written again in its one spelling, passes CheckSealObject. It returns the
// receipt. One that somebody put in storage fails that check.
func CheckHandedOn(body []byte, batch Batch, signingKey ed25519.PublicKey) ([SignatureSize]byte, error) {
	document, err := readAnswer(body, MaxHandedOnBytes)
	if err != nil {
		return [SignatureSize]byte{}, err
	}
	return CheckBatchObject(document, batch, signingKey)
}

// CheckCreateReply checks a 200 or 202 reply to a create, as a client
// receives it: the batch object with its seal object, or a stored receipt
// handed on ({"id":..,"sealed":true,"seal":{..}}). Its size is checked before
// it is parsed: at most MaxCreateReplyBytes, and an answer without a status,
// which is a handed-on receipt, at most MaxHandedOnBytes. It returns the
// receipt that verified. A reply without a receipt that verifies is not an
// acceptance, whatever its status code says.
func CheckCreateReply(body []byte, batch Batch, signingKey ed25519.PublicKey) ([SignatureSize]byte, error) {
	return checkCreateReply(body, batch, nil, signingKey)
}

// CheckCreateReplyForEpoch checks a create reply's receipt as CheckCreateReply
// does, and also requires the seal object's epoch label to match epoch.
func CheckCreateReplyForEpoch(body []byte, batch Batch, epoch EpochID, signingKey ed25519.PublicKey) ([SignatureSize]byte, error) {
	return checkCreateReply(body, batch, &epoch, signingKey)
}

func checkCreateReply(body []byte, batch Batch, epoch *EpochID, signingKey ed25519.PublicKey) ([SignatureSize]byte, error) {
	document, err := readAnswer(body, MaxCreateReplyBytes)
	if err != nil {
		return [SignatureSize]byte{}, err
	}
	if _, hasStatus := document["status"]; !hasStatus && len(body) > MaxHandedOnBytes {
		return [SignatureSize]byte{}, ErrTooLarge
	}
	return checkBatchObject(document, batch, epoch, signingKey)
}

// CheckRefusal checks a signed refusal in its one spelling (RefusalFromAnswer
// gives it from a 409's body): it names the batch, and its signature verifies
// for the batch id, the header hash and its reason. It returns the reason. A
// refusal says that one instance holding the epoch refused this body; it
// says nothing about whether the batch exists.
func CheckRefusal(raw []byte, batch Batch, signingKey ed25519.PublicKey) (string, error) {
	refusal, err := ParseRefusal(raw)
	if err != nil {
		return "", err
	}
	if refusal.BatchID != batch.ID {
		return "", ErrBatchID
	}
	if err := VerifyRefusal(signingKey, refusal, batch.HeaderHash); err != nil {
		return "", err
	}
	return refusal.Reason, nil
}

// OpenValidationDetail checks and opens a validation error's sealed detail in
// its one spelling (DetailFromAnswer gives it from a 400's body). It is shown
// only when its enc has the result suite's length (ErrEncLength, before
// anything else), its signature verifies for the batch, it opens under the
// result key with the batch's DetailInfo, and its plaintext keeps the
// plaintext's rules; a plaintext that breaks one is ErrDetailPlaintext.
func OpenValidationDetail(raw []byte, batch Batch, resultKey hpke.PrivateKey, signingKey ed25519.PublicKey) (DetailPlaintext, error) {
	detail, err := ParseDetail(raw)
	if err != nil {
		return DetailPlaintext{}, err
	}
	if size, _ := EncSize(batch.Header.ResultSuite); len(detail.Enc) != size {
		return DetailPlaintext{}, ErrEncLength
	}
	if err := VerifyDetail(signingKey, detail, batch.ID, batch.HeaderHash); err != nil {
		return DetailPlaintext{}, err
	}
	info, err := DetailInfo(batch.ID, batch.HeaderHash)
	if err != nil {
		return DetailPlaintext{}, err
	}
	plaintext, err := openSingle(batch.Header.ResultSuite, resultKey, detail.Enc, info, detail.Ciphertext)
	if err != nil {
		return DetailPlaintext{}, err
	}
	shown, err := ParseDetailPlaintext(plaintext, batch.Header.Count)
	if err != nil {
		return DetailPlaintext{}, ErrDetailPlaintext
	}
	return shown, nil
}

// CheckError is the refusal of a finished job's answers by one of the
// client's checks: Check is the check's number, 1 to 4; Index is the index
// of the answer it is about (for check 2's refusal of an answer's spelling,
// the answer's position), or -1 when it is about the set or the summary; Err
// is the reason.
type CheckError struct {
	Check int
	Index int64
	Err   error
}

func (e *CheckError) Error() string {
	text := "sealedfmt: check " + strconv.Itoa(e.Check) + " refused"
	if e.Index >= 0 {
		text += " the answer at " + strconv.FormatInt(e.Index, 10)
	}
	return text + ": " + e.Err.Error()
}

// Unwrap gives the reason.
func (e *CheckError) Unwrap() error { return e.Err }

func refuse(check int, index int64, err error) error {
	return &CheckError{Check: check, Index: index, Err: err}
}

// PlacedAnswer is an answer that check 2 has placed at its index, with the
// run that counts there, and whose signature check 3 has verified.
type PlacedAnswer struct {
	Answer Answer
	Run    string
}

// OpenedAnswer is one answer of a finished job after the client's checks.
type OpenedAnswer struct {
	Index     int64
	Run       string
	Plaintext []byte
}

// CheckedSet is a finished job after the client's checks 1 to 3: its summary,
// and every answer in index order, none of them opened yet.
type CheckedSet struct {
	Summary Summary
	Answers []PlacedAnswer
}

// CheckSummary makes the client's check 1 of a finished job on its summary,
// in its one spelling: its batch_id, header_hash and epoch are the client's,
// and its count is the header's; then its signature with the epoch's
// result-signing key; for a Pool job, its kept names every index from 0 to
// count minus 1 exactly once. It returns the summary and the run that counts
// for each index (none for a managed job). A summary that verifies proves
// that the batch was accepted, and that it has ended.
func CheckSummary(summary []byte, batch Batch, epoch EpochID, signingKey ed25519.PublicKey) (Summary, []string, error) {
	// The batch is the client's own, as NewBatch reads it; one whose header
	// is not of its form, its count among it, is not checked against.
	if !batch.Header.valid() {
		return Summary{}, nil, ErrValue
	}
	count := batch.Header.Count
	s, err := ParseSummary(summary)
	if err != nil {
		return Summary{}, nil, refuse(1, -1, err)
	}
	switch {
	case s.BatchID != batch.ID:
		return Summary{}, nil, refuse(1, -1, ErrBatchID)
	case s.HeaderHash != batch.HeaderHash:
		return Summary{}, nil, refuse(1, -1, ErrHeaderHash)
	case s.Epoch != epoch:
		return Summary{}, nil, refuse(1, -1, ErrEpoch)
	case s.Count != count:
		return Summary{}, nil, refuse(1, -1, ErrCount)
	}
	if err := VerifySummary(signingKey, summary, batch.ID); err != nil {
		return Summary{}, nil, refuse(1, -1, err)
	}
	runs := make([]string, count)
	if batch.Header.Pool != nil {
		if runs, err = KeptRuns(s.Kept, count); err != nil {
			return Summary{}, nil, refuse(1, -1, err)
		}
	}
	return s, runs, nil
}

// CheckAnswers makes the client's checks 1 to 3 of a finished job, in order,
// on the summary and the answers in their one spellings (FinishedParts gives
// them from a read's answer), and opens nothing:
//
//  1. The summary: its batch_id, header_hash and epoch are the client's, and
//     its count is the header's; then its signature with the epoch's
//     result-signing key. For a Pool job its kept names every index from 0
//     to count minus 1 exactly once.
//  2. There is exactly one answer for every index from 0 to count minus 1,
//     in whatever order they come.
//  3. Each answer's run is the one that counts for its index (for a Pool job
//     the one the summary's kept names, for a managed job none), its enc has
//     the result suite's length, and its signature, which binds the batch id,
//     the header hash, the index, the count and the run, verifies.
//
// It returns the summary and the answers in index order; OpenPlacedAnswer
// makes check 4 on each.
func CheckAnswers(summary []byte, answers [][]byte, batch Batch, epoch EpochID, signingKey ed25519.PublicKey) (CheckedSet, error) {
	s, runs, err := CheckSummary(summary, batch, epoch, signingKey)
	if err != nil {
		return CheckedSet{}, err
	}
	count := batch.Header.Count

	parsed := make([]Answer, 0, len(answers))
	for position, raw := range answers {
		a, err := ParseReturnedAnswer(raw)
		if err != nil {
			return CheckedSet{}, refuse(2, int64(position), err)
		}
		parsed = append(parsed, a)
	}
	// Check 2 is the one place where an answer's index is used to look
	// anything up, and only once it is known to be below count (the reader
	// reads it from 0) and not seen before. The checks after it go by what
	// it placed.
	if int64(len(parsed)) != count {
		return CheckedSet{}, refuse(2, -1, ErrAnswerSet)
	}
	seen := make([]bool, count)
	placed := make([]PlacedAnswer, 0, count)
	for _, a := range parsed {
		if a.Index >= count || seen[a.Index] {
			return CheckedSet{}, refuse(2, -1, ErrAnswerSet)
		}
		seen[a.Index] = true
		placed = append(placed, PlacedAnswer{Answer: a, Run: runs[a.Index]})
	}

	encSize, _ := EncSize(batch.Header.ResultSuite)
	for _, p := range placed {
		a := p.Answer
		if a.Run != p.Run {
			return CheckedSet{}, refuse(3, a.Index, ErrRun)
		}
		if len(a.Enc) != encSize {
			return CheckedSet{}, refuse(3, a.Index, ErrEncLength)
		}
		if err := VerifyAnswer(signingKey, a, batch.ID, batch.HeaderHash, count, p.Run); err != nil {
			return CheckedSet{}, refuse(3, a.Index, ErrSignature)
		}
	}

	slices.SortFunc(placed, func(x, y PlacedAnswer) int {
		switch {
		case x.Answer.Index < y.Answer.Index:
			return -1
		case x.Answer.Index > y.Answer.Index:
			return 1
		default:
			return 0
		}
	})
	return CheckedSet{Summary: s, Answers: placed}, nil
}

// OpenPlacedAnswer makes the client's check 4 on one answer that checks 1 to
// 3 (or CheckPartialAnswers) placed: it opens under the result key's private
// half with the info of its place. An answer that does not open is check 4's
// refusal, at its index.
func OpenPlacedAnswer(p PlacedAnswer, batch Batch, resultKey hpke.PrivateKey) ([]byte, error) {
	plaintext, err := OpenAnswer(batch.Header.ResultSuite, resultKey, p.Answer, batch.ID, batch.HeaderHash, batch.Header.Count, p.Run)
	if err != nil {
		return nil, refuse(4, p.Answer.Index, ErrOpen)
	}
	return plaintext, nil
}

// CheckFinished makes the client's four checks of a finished job: checks 1
// to 3 over the whole set (CheckAnswers), and only then check 4 on each
// answer. It returns the answers in index order. A client that has done this
// holds the complete set of answers that an enclave holding the epoch
// produced for exactly its batch.
func CheckFinished(summary []byte, answers [][]byte, batch Batch, epoch EpochID, resultKey hpke.PrivateKey, signingKey ed25519.PublicKey) ([]OpenedAnswer, error) {
	set, err := CheckAnswers(summary, answers, batch, epoch, signingKey)
	if err != nil {
		return nil, err
	}
	opened := make([]OpenedAnswer, 0, len(set.Answers))
	for _, p := range set.Answers {
		plaintext, err := OpenPlacedAnswer(p, batch, resultKey)
		if err != nil {
			return nil, err
		}
		opened = append(opened, OpenedAnswer{Index: p.Answer.Index, Run: p.Run, Plaintext: plaintext})
	}
	return opened, nil
}

// CheckPartialAnswer checks one answer in its stored spelling, without a
// final summary. Its signature must bind its own run and the job's batch id,
// header hash and count.
func CheckPartialAnswer(raw []byte, batch Batch, signingKey ed25519.PublicKey) (PlacedAnswer, error) {
	if !batch.Header.valid() {
		return PlacedAnswer{}, ErrValue
	}
	a, err := ParseReturnedAnswer(raw)
	if err != nil {
		return PlacedAnswer{}, refuse(2, -1, ErrSpelling)
	}
	if a.Index >= batch.Header.Count {
		return PlacedAnswer{}, refuse(2, a.Index, ErrAnswerSet)
	}
	if (a.Run == "") == (batch.Header.Pool != nil) {
		return PlacedAnswer{}, refuse(3, a.Index, ErrRun)
	}
	if size, _ := EncSize(batch.Header.ResultSuite); len(a.Enc) != size {
		return PlacedAnswer{}, refuse(3, a.Index, ErrEncLength)
	}
	if err := VerifyAnswer(signingKey, a, batch.ID, batch.HeaderHash, batch.Header.Count, a.Run); err != nil {
		return PlacedAnswer{}, refuse(3, a.Index, err)
	}
	return PlacedAnswer{Answer: a, Run: a.Run}, nil
}

// CheckPartialAnswers checks the answers of a job that was given up before
// it ended, each on its own: there is no summary, so for a Pool job each
// answer's own run is the one its signature must bind, and of several for an
// index the first that verifies is taken. An answer is left out when it is
// not in its one spelling, when its index is not below the count, when its
// run is not of the job's kind (a Pool job's answers name a run, a managed
// job's do not), when its enc does not have the result suite's length, and
// when it does not verify. It returns the answers that are left, in index
// order: never the whole job, as nothing says what is missing.
func CheckPartialAnswers(answers [][]byte, batch Batch, signingKey ed25519.PublicKey) []PlacedAnswer {
	if !batch.Header.valid() {
		return nil
	}
	chosen := map[int64]PlacedAnswer{}
	for _, raw := range answers {
		p, err := CheckPartialAnswer(raw, batch, signingKey)
		if err != nil {
			continue
		}
		if _, taken := chosen[p.Answer.Index]; !taken {
			chosen[p.Answer.Index] = p
		}
	}
	out := make([]PlacedAnswer, 0, len(chosen))
	for _, p := range chosen {
		out = append(out, p)
	}
	slices.SortFunc(out, func(x, y PlacedAnswer) int {
		switch {
		case x.Answer.Index < y.Answer.Index:
			return -1
		case x.Answer.Index > y.Answer.Index:
			return 1
		default:
			return 0
		}
	})
	return out
}
