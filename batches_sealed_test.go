//go:build go1.26

package trustedrouter

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Lore-Hex/trusted-router-go/internal/sealedfmt"
)

// The sealed batch client against a stand-in gateway on loopback: every row of
// step 4's tables of what the client does when the gateway says no, the rules
// for a client, and the job file as the flows keep it.

func asSealedError(t *testing.T, err error) *SealedBatchError {
	t.Helper()
	var sealedErr *SealedBatchError
	if !errors.As(err, &sealedErr) {
		t.Fatalf("%v (%T) is not a SealedBatchError", err, err)
	}
	return sealedErr
}

func readJob(t *testing.T, path string) jobFile {
	t.Helper()
	job, err := readJobFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return job
}

func bodyPathOf(path string) string { return filepath.Join(filepath.Dir(path), bodyFileName(path)) }

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func mustCreate(t *testing.T, w *world, path string) *SealedBatchJob {
	t.Helper()
	job, err := w.create(path)
	if err != nil {
		t.Fatal(err)
	}
	return job
}

// collect runs a results iteration to its end.
func collect(seq func(func(SealedBatchResult, error) bool)) ([]SealedBatchResult, error) {
	var out []SealedBatchResult
	for result, err := range seq {
		if err != nil {
			return out, err
		}
		out = append(out, result)
	}
	return out, nil
}

// uncertain makes a create that stays uncertain: no answer, every time.
func (w *world) uncertain(t *testing.T, req SealedBatchRequest) {
	t.Helper()
	for range 40 {
		w.s.queue(&w.s.creates, noAnswer)
	}
	req.Timeout = 5 * time.Second
	_, err := w.batches().Create(context.Background(), req)
	if e := asSealedError(t, err); e.Outcome != SealedOutcomeUncertain {
		t.Fatalf("the create is %s", e.Outcome)
	}
	w.s.mu.Lock()
	w.s.creates = nil
	w.s.mu.Unlock()
}

func TestSealedCreateWritesTheJobAndItsBodyBeforeItSends(t *testing.T) {
	w := newWorld(t)
	path := w.path("orders.sealed.json")
	var seenBody []byte
	w.s.onCreate = func(body []byte) {
		job := readJob(t, path)
		if job.State != SealedStateSealed || job.Body != "orders.sealed.body" {
			t.Errorf("before the create, the job is %s with the body %q", job.State, job.Body)
		}
		stored, err := os.ReadFile(bodyPathOf(path))
		if err != nil || !bytes.Equal(stored, body) {
			t.Errorf("the bytes sent are not the stored body: %v", err)
		}
		if runtime.GOOS != "windows" {
			for _, p := range []string{path, bodyPathOf(path)} {
				if info, err := os.Stat(p); err != nil || info.Mode().Perm() != 0o600 {
					t.Errorf("%s: %v %v", filepath.Base(p), info.Mode(), err)
				}
			}
		}
		seenBody = body
	}
	job := mustCreate(t, w, path)
	if seenBody == nil {
		t.Fatal("no create was sent")
	}
	saved := readJob(t, path)
	if saved.State != SealedStateAccepted || saved.Body != "" || len(saved.Receipt) != 64 {
		t.Errorf("after the create, the job is %s, body %q, receipt of %d bytes", saved.State, saved.Body, len(saved.Receipt))
	}
	if fileExists(bodyPathOf(path)) {
		t.Error("the stored body was not removed")
	}
	if w.s.job(job.ID) == nil || job.ID != saved.BatchID || job.JobFile != path {
		t.Errorf("the job is %+v", job)
	}
	if job.Suite != sealedfmt.SuiteXWing || job.ResultSuite != sealedfmt.SuiteXWing {
		t.Errorf("sealed with %s, the result key %s; X-Wing is here", job.Suite, job.ResultSuite)
	}
	if !slices.Equal(saved.CustomIDs, []string{"a", "b", "c"}) || saved.ResultKey.Seed == nil || saved.Endpoint != "/v1/chat/completions" {
		t.Errorf("the job file holds %+v", saved)
	}
	// What the stand-in opened is what was asked: the item of today's create.
	opened := w.s.job(job.ID).requests
	if string(opened[1]) != `{"custom_id":"b","body":{"messages":[{"content":"two <&>","role":"user"}]}}` {
		t.Errorf("request 1 opened as %s", opened[1])
	}
	if string(opened[2]) != `{"custom_id":"c","body":{"messages":[{"role":"user","content":"three"}]}}` {
		t.Errorf("request 2 opened as %s", opened[2])
	}
	if w.checker.checks != 1 {
		t.Errorf("the sealing key was checked %d times", w.checker.checks)
	}
}

func TestSealedResultsAreCheckedThenOpenedInRequestOrder(t *testing.T) {
	w := newWorld(t)
	path := w.path("r.sealed.json")
	job := mustCreate(t, w, path)
	status, err := job.Refresh(context.Background(), nil)
	if err != nil || status.Ended || !status.ReceiptVerified || status.Status != "in_progress" || status.RequestCounts["total"] != float64(3) {
		t.Fatalf("a running job: %+v %v", status, err)
	}
	if _, err := collect(job.Results(context.Background(), nil)); asSealedError(t, err).Outcome != SealedOutcomeNotFinished {
		t.Fatalf("results of a running job: %v", err)
	}
	w.s.end(w.s.job(job.ID))
	status, err = job.Refresh(context.Background(), nil)
	if err != nil || !status.Ended || status.Summary == nil || status.Summary.Count != 3 || status.Status != "completed" {
		t.Fatalf("an ended job: %+v %v", status, err)
	}
	results, err := collect(job.Results(context.Background(), nil))
	if err != nil || len(results) != 3 {
		t.Fatalf("%d results: %v", len(results), err)
	}
	for i, r := range results {
		want := testRequests[i].CustomID
		if r.Index != int64(i) || r.CustomID != want || r.Error != nil || r.Partial || r.Run != "" {
			t.Errorf("result %d: %+v", i, r)
		}
		if !bytes.Contains(r.Response, []byte(`"echo"`)) || !bytes.Contains(r.Plaintext, []byte(want)) {
			t.Errorf("result %d response %s", i, r.Response)
		}
	}
	// Reading again from the job file alone, in another process.
	again, err := w.batches().Open(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if results, err := collect(again.Results(context.Background(), nil)); err != nil || len(results) != 3 {
		t.Fatalf("results in another process: %v", err)
	}
}

func TestSealedPoolBatchBindsItsTermsAndReadsItsKeptRuns(t *testing.T) {
	w := newWorld(t)
	path := w.path("pool.sealed.json")
	req := w.request(path)
	req.Model = "trustedrouter/professional"
	req.Pool = &BatchPoolTerms{MaxPrice: "150%", FinishWithin: "2d"}
	job, err := w.batches().Create(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(job.ID, "batch_pool_") {
		t.Fatalf("a Pool batch's id %s", job.ID)
	}
	held := w.s.job(job.ID)
	if p := held.batch.Header.Pool; p == nil || *p != (sealedfmt.PoolTerms{MaxPrice: "150%", FinishWithin: "2d", OnDeadline: "spot", MinPrivacy: "confidential"}) {
		t.Errorf("the header binds %+v", held.batch.Header.Pool)
	}
	if !bytes.Contains(w.s.posts()[0], []byte(`,"pool":{"max_price":"150%","finish_within":"2d"},"requests":[`)) {
		t.Error("the pool object is not sent as given")
	}
	w.s.poolRun = "1801101300000001-12"
	w.s.end(held)
	results, err := collect(job.Results(context.Background(), nil))
	if err != nil || len(results) != 3 || results[2].Run != "1801101300000001-12" {
		t.Fatalf("Pool results: %+v %v", results, err)
	}
	// An answer of another run than kept names fails check 3.
	other := "1801101300000001-13"
	answers := []json.RawMessage{w.s.answer(held, 0, answerOptions{}), w.s.answer(held, 1, answerOptions{run: &other}), w.s.answer(held, 2, answerOptions{})}
	w.s.queue(&w.s.reads, answerWith(http.StatusOK, w.s.finishedRead(held, answers, nil)))
	_, err = collect(job.Results(context.Background(), nil))
	if e := asSealedError(t, err); e.Kind != SealedErrorCheck || e.Check != 3 || e.Reason != "answer_run" || e.Index != 1 {
		t.Errorf("an answer of another run: %+v", e)
	}
}

func TestOpenLoadsAJobFileWithoutTheNetwork(t *testing.T) {
	w := newWorld(t)
	path := w.path("o.sealed.json")
	created := mustCreate(t, w, path)
	before := len(w.s.requests())
	job, err := w.batches().Open(path, nil)
	if err != nil || job.ID != created.ID || job.Suite != created.Suite {
		t.Fatalf("open: %+v %v", job, err)
	}
	if state, err := job.State(); err != nil || state != SealedStateAccepted {
		t.Errorf("state %s %v", state, err)
	}
	if len(w.s.requests()) != before {
		t.Error("open made a call")
	}
	if _, err := w.batches().Open(w.path("missing.json"), nil); asSealedError(t, err).Reason != "job_file_missing" {
		t.Errorf("a missing job file: %v", err)
	}
}

func TestTodayTheGatewayDoesNotTakeSealedBatches(t *testing.T) {
	w := newWorld(t)
	path := w.path("t.sealed.json")
	w.s.queue(&w.s.creates, answerUnknownFieldSeal)
	_, err := w.create(path)
	e := asSealedError(t, err)
	if e.Kind != SealedErrorCreate || e.Outcome != SealedOutcomeNotTaken || e.StatusCode != 400 || e.JobFile != path {
		t.Fatalf("%+v", e)
	}
	if !strings.Contains(e.Error(), "does not take sealed batches from this account") || !strings.Contains(e.Error(), "can be removed") {
		t.Errorf("the message says %q", e.Error())
	}
	if readJob(t, path).State != SealedStateSealed || !fileExists(bodyPathOf(path)) || len(w.s.posts()) != 1 {
		t.Error("the job file and the body are not kept as they are, or the body was sent again")
	}
}

func TestAfterALostAnswerAnUnknownFieldAnswerSaysTheBatchMayExist(t *testing.T) {
	w := newWorld(t)
	path := w.path("l.sealed.json")
	w.s.queue(&w.s.creates, noAnswer, answerUnknownFieldSeal)
	_, err := w.create(path)
	if e := asSealedError(t, err); e.Outcome != SealedOutcomeUncertain ||
		!strings.Contains(e.Error(), "does not take sealed batches from this account") || !strings.Contains(e.Error(), "may have taken it") {
		t.Fatalf("%+v", e)
	}
	if posts := w.s.posts(); len(posts) != 2 || !bytes.Equal(posts[0], posts[1]) {
		t.Error("the same body was not sent twice")
	}
}

func TestAnUncertainCreateIsSentAgainByteForByte(t *testing.T) {
	w := newWorld(t)
	path := w.path("u.sealed.json")
	wrongReceipt := func(w2 http.ResponseWriter, r *http.Request, body []byte) {
		job := w.s.openCreate(body, ownerOf(r))
		out, _ := json.Marshal(map[string]any{"id": job.batch.ID, "status": "validating", "sealed": true, "seal": w.s.sealObject(job, w.s.epochs["other-epoch"])})
		writeJSON(w2, http.StatusAccepted, out)
	}
	w.s.queue(&w.s.creates,
		answerWith(http.StatusServiceUnavailable, errorBody("sealing_key_unavailable", nil), "Retry-After", "5"),
		noAnswer,
		answerWith(http.StatusInternalServerError, errorBody("internal_error", nil)),
		answerWith(http.StatusConflict, errorBody("sealing_key_unknown", nil)),
		answerWith(http.StatusAccepted, []byte(`{"id":"x","status":"validating"}`)),
		wrongReceipt,
		answerWith(http.StatusTooManyRequests, errorBody("rate_limit_exceeded", nil)),
	)
	job := mustCreate(t, w, path)
	posts := w.s.posts()
	if len(posts) != 8 {
		t.Fatalf("%d creates were sent", len(posts))
	}
	for i, body := range posts {
		if !bytes.Equal(body, posts[0]) {
			t.Errorf("create %d is not the stored body", i)
		}
	}
	if readJob(t, path).State != SealedStateAccepted || len(w.s.jobs) != 1 || w.s.job(job.ID) == nil {
		t.Error("the batch is not one and accepted")
	}
	pauses := w.clock.slept()
	if len(pauses) != 7 || pauses[0] != 5*time.Second || pauses[1] != 2*time.Second || pauses[2] != 4*time.Second {
		t.Errorf("the pauses were %v: Retry-After is a floor under the client's own", pauses)
	}
	if w.checker.checks != 1 {
		t.Errorf("the sealing key was checked %d times; nothing is sealed again", w.checker.checks)
	}
}

func TestRetryAfterIsAFloorAndNeverTakesThePauseAway(t *testing.T) {
	w := newWorld(t)
	w.s.queue(&w.s.creates,
		answerWith(http.StatusServiceUnavailable, errorBody("sealing_key_unavailable", nil), "Retry-After", "0"),
		answerWith(http.StatusServiceUnavailable, errorBody("sealing_key_unavailable", nil), "Retry-After", "1000"),
		answerWith(http.StatusServiceUnavailable, errorBody("sealing_key_unavailable", nil), "Retry-After", "nan"),
	)
	mustCreate(t, w, w.path("f.sealed.json"))
	if pauses := w.clock.slept(); !slices.Equal(pauses, []time.Duration{time.Second, 60 * time.Second, 4 * time.Second}) {
		t.Errorf("the pauses were %v", pauses)
	}
}

func TestACreateThatStaysUncertainSaysTheBatchMayExist(t *testing.T) {
	w := newWorld(t)
	path := w.path("s.sealed.json")
	for range 20 {
		w.s.queue(&w.s.creates, answerWith(http.StatusBadGateway, []byte("upstream")))
	}
	req := w.request(path)
	req.Timeout = 30 * time.Second
	_, err := w.batches().Create(context.Background(), req)
	e := asSealedError(t, err)
	if e.Outcome != SealedOutcomeUncertain || e.StatusCode != 502 || !strings.Contains(e.Error(), "may exist") || !strings.Contains(e.Error(), "Resend") {
		t.Fatalf("%+v", e)
	}
	if readJob(t, path).State != SealedStateSealed || !fileExists(bodyPathOf(path)) {
		t.Error("the job file and the stored body are not kept")
	}
	total := time.Duration(0)
	for _, pause := range w.clock.slept() {
		total += pause
	}
	if total > 30*time.Second {
		t.Errorf("paused %v in 30 seconds allowed", total)
	}
}

func TestAReceiptThatDoesNotVerifyIsNotAnAcceptance(t *testing.T) {
	for name, answer := range map[string]func(w *world) standInAnswer{
		"signed by another epoch": func(w *world) standInAnswer {
			return func(rw http.ResponseWriter, r *http.Request, body []byte) {
				job := w.s.openCreate(body, ownerOf(r))
				out, _ := json.Marshal(map[string]any{"id": job.batch.ID, "status": "validating", "sealed": true, "seal": w.s.sealObject(job, w.s.epochs["other-epoch"])})
				writeJSON(rw, http.StatusAccepted, out)
			}
		},
		"handed on, of another batch": func(w *world) standInAnswer {
			return func(rw http.ResponseWriter, r *http.Request, body []byte) {
				job := w.s.openCreate(body, ownerOf(r))
				out, _ := json.Marshal(map[string]any{"id": "batch_" + strings.Repeat("ab", 16), "sealed": true, "seal": w.s.sealObject(job, nil)})
				writeJSON(rw, http.StatusOK, out)
			}
		},
		"sealed false": func(w *world) standInAnswer {
			return func(rw http.ResponseWriter, r *http.Request, body []byte) {
				job := w.s.openCreate(body, ownerOf(r))
				out, _ := json.Marshal(map[string]any{"id": job.batch.ID, "sealed": false, "seal": w.s.sealObject(job, nil)})
				writeJSON(rw, http.StatusOK, out)
			}
		},
		"a receipt of another header": func(w *world) standInAnswer {
			return func(rw http.ResponseWriter, r *http.Request, body []byte) {
				job := w.s.openCreate(body, ownerOf(r))
				seal := strings.Replace(string(w.s.sealObject(job, nil)), `"header_hash":"`, `"header_hash":"0`, 1)
				seal = strings.Replace(seal, `"header_hash":"0`+hex.EncodeToString(job.batch.HeaderHash[:])[:63], `"header_hash":"0`+hex.EncodeToString(job.batch.HeaderHash[:])[1:], 1)
				out := []byte(`{"id":"` + job.batch.ID + `","sealed":true,"seal":` + seal + `}`)
				writeJSON(rw, http.StatusOK, out)
			}
		},
		"no seal object": func(w *world) standInAnswer {
			return func(rw http.ResponseWriter, r *http.Request, body []byte) {
				job := w.s.openCreate(body, ownerOf(r))
				writeJSON(rw, http.StatusAccepted, []byte(`{"id":"`+job.batch.ID+`","status":"validating","sealed":true}`))
			}
		},
		"valid signature with wrong epoch label (202)": func(w *world) standInAnswer {
			return func(rw http.ResponseWriter, r *http.Request, body []byte) {
				job := w.s.openCreate(body, ownerOf(r))
				seal := bytes.Replace(w.s.sealObject(job, nil), []byte(`"epoch":"`+job.epoch.id.String()+`"`), []byte(`"epoch":"`+w.s.epochs["other-epoch"].id.String()+`"`), 1)
				out := []byte(`{"id":"` + job.batch.ID + `","status":"validating","sealed":true,"seal":` + string(seal) + `}`)
				writeJSON(rw, http.StatusAccepted, out)
			}
		},
		"valid signature with wrong epoch label (200 handed on)": func(w *world) standInAnswer {
			return func(rw http.ResponseWriter, r *http.Request, body []byte) {
				job := w.s.openCreate(body, ownerOf(r))
				seal := bytes.Replace(w.s.sealObject(job, nil), []byte(`"epoch":"`+job.epoch.id.String()+`"`), []byte(`"epoch":"`+w.s.epochs["other-epoch"].id.String()+`"`), 1)
				out := []byte(`{"id":"` + job.batch.ID + `","sealed":true,"seal":` + string(seal) + `}`)
				writeJSON(rw, http.StatusOK, out)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			path := w.path("v.sealed.json")
			for range 10 {
				w.s.queue(&w.s.creates, answer(w))
			}
			req := w.request(path)
			req.Timeout = 3 * time.Second
			_, err := w.batches().Create(context.Background(), req)
			if e := asSealedError(t, err); e.Outcome != SealedOutcomeUncertain || e.Reason != "receipt_unverified" {
				t.Fatalf("%+v", e)
			}
			if readJob(t, path).State != SealedStateSealed {
				t.Error("the job is not still sealed")
			}
		})
	}
}

func TestAHandedOnReceiptThatVerifiesIsAnAcceptance(t *testing.T) {
	w := newWorld(t)
	path := w.path("h.sealed.json")
	w.s.queue(&w.s.creates, func(rw http.ResponseWriter, r *http.Request, body []byte) {
		job := w.s.openCreate(body, ownerOf(r))
		out := []byte(`{"id":"` + job.batch.ID + `","sealed":true,"seal":` + string(w.s.sealObject(job, nil)) + `}`)
		writeJSON(rw, http.StatusOK, out)
	})
	mustCreate(t, w, path)
	if job := readJob(t, path); job.State != SealedStateAccepted || len(job.Receipt) != 64 {
		t.Errorf("the job is %s", job.State)
	}
}

func TestASignedRefusalStopsAndTheJobIsRefused(t *testing.T) {
	w := newWorld(t)
	path := w.path("x.sealed.json")
	w.s.queue(&w.s.creates, func(rw http.ResponseWriter, r *http.Request, body []byte) {
		created, _ := sealedfmt.ParseCreate(body)
		header, _ := created.Header(ownerOf(r))
		raw, _ := header.Encode()
		batch, _ := sealedfmt.NewBatch(raw, created.Seal.Enc)
		job := &standInJob{batch: batch, epoch: w.s.current}
		writeJSON(rw, http.StatusConflict, []byte(`{"error":{"code":"sealing_key_expired","refusal":`+string(w.s.refusal(job, "seal_window_closed", nil))+`}}`))
	})
	_, err := w.create(path)
	e := asSealedError(t, err)
	if e.Outcome != SealedOutcomeRefused || e.RefusalReason != "seal_window_closed" || e.StatusCode != 409 || !strings.Contains(e.Error(), "may exist all the same") {
		t.Fatalf("%+v", e)
	}
	job := readJob(t, path)
	if job.State != SealedStateRefused || job.Refusal == nil || !fileExists(bodyPathOf(path)) {
		t.Errorf("the job is %s", job.State)
	}
	if _, err := sealedfmt.ParseRefusal(job.Refusal); err != nil {
		t.Errorf("the job file's refusal is not in its one spelling: %v", err)
	}
	reads := 0
	for _, r := range w.s.requests() {
		if r.method == http.MethodGet && strings.HasPrefix(r.path, batchesPath) {
			reads++
		}
	}
	if len(w.s.posts()) != 1 || reads != 1 || w.checker.checks != 1 {
		t.Errorf("%d creates, %d reads, %d checks: it reads the id once and seals nothing again", len(w.s.posts()), reads, w.checker.checks)
	}
	// A later read that finds the batch makes the job accepted.
	w.s.openCreate(w.s.posts()[0], hexOwner(standInAPIKey))
	reopened, err := w.batches().Open(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if status, err := reopened.Refresh(context.Background(), nil); err != nil || status.State != SealedStateAccepted {
		t.Errorf("a refused job found later: %+v %v", status, err)
	}
}

func hexOwner(apiKey string) string {
	owner, _ := sealedOwner(apiKey)
	return owner
}

func TestOneInstanceAcceptsAnotherRefusesTheClientEndsWithOneBatch(t *testing.T) {
	w := newWorld(t)
	path := w.path("o2.sealed.json")
	w.s.queue(&w.s.creates, w.s.acceptButLose, func(rw http.ResponseWriter, r *http.Request, body []byte) {
		job := w.s.openCreate(body, ownerOf(r))
		writeJSON(rw, http.StatusConflict, []byte(`{"error":{"code":"sealing_key_expired","refusal":`+string(w.s.refusal(job, "seal_window_closed", nil))+`}}`))
	})
	job := mustCreate(t, w, path)
	if state, _ := job.State(); state != SealedStateAccepted || len(w.s.jobs) != 1 || len(w.s.posts()) != 2 {
		t.Errorf("state %s, %d batches, %d creates", state, len(w.s.jobs), len(w.s.posts()))
	}
}

func TestARefusalSignedByAnotherKeyIsUncertain(t *testing.T) {
	w := newWorld(t)
	path := w.path("k.sealed.json")
	for range 5 {
		w.s.queue(&w.s.creates, func(rw http.ResponseWriter, r *http.Request, body []byte) {
			created, _ := sealedfmt.ParseCreate(body)
			header, _ := created.Header(ownerOf(r))
			raw, _ := header.Encode()
			batch, _ := sealedfmt.NewBatch(raw, created.Seal.Enc)
			job := &standInJob{batch: batch, epoch: w.s.current}
			writeJSON(rw, http.StatusConflict, []byte(`{"error":{"code":"sealing_key_expired","refusal":`+string(w.s.refusal(job, "seal_window_closed", w.s.epochs["other-epoch"]))+`}}`))
		})
	}
	req := w.request(path)
	req.Timeout = 3 * time.Second
	_, err := w.batches().Create(context.Background(), req)
	if e := asSealedError(t, err); e.Outcome != SealedOutcomeUncertain || e.Reason != "refusal_unverified" {
		t.Fatalf("%+v", e)
	}
	if readJob(t, path).State != SealedStateSealed {
		t.Error("an unchecked refusal changed the job")
	}
}

func TestReceiptMustMatchTheSavedEpochLabel(t *testing.T) {
	replaceEpochLabel := func(t *testing.T, raw []byte, from, to sealedfmt.EpochID) []byte {
		t.Helper()
		out := bytes.Replace(raw, []byte(`"epoch":"`+from.String()+`"`), []byte(`"epoch":"`+to.String()+`"`), 1)
		if bytes.Equal(raw, out) {
			t.Fatal("epoch label not replaced")
		}
		return out
	}

	t.Run("create_reply_202_and_200", func(t *testing.T) {
		j := vectorJob(t)
		view, err := viewOf(j)
		if err != nil {
			t.Fatal(err)
		}
		epochs := loadStandInEpochs(t)
		other := epochs["other-epoch"]
		held := &standInJob{batch: view.batch, epoch: epochs["epoch"]}
		validSeal := (&standIn{}).sealObject(held, nil)
		wrongSeal := replaceEpochLabel(t, validSeal, view.epoch, other.id)
		// The lower-level signature primitive still verifies the signature itself.
		if _, err := sealedfmt.CheckSealObject(wrongSeal, view.batch, view.signingKey); err != nil {
			t.Fatalf("expected valid signature on wrong-epoch seal: %v", err)
		}
		for _, tc := range []struct {
			name   string
			status int
			body   []byte
		}{
			{"202 batch object", http.StatusAccepted, []byte(`{"id":"` + view.batch.ID + `","status":"validating","sealed":true,"seal":` + string(wrongSeal) + `}`)},
			{"200 handed on", http.StatusOK, []byte(`{"id":"` + view.batch.ID + `","sealed":true,"seal":` + string(wrongSeal) + `}`)},
		} {
			outcome := classifyCreate(&sealedReply{status: tc.status, body: tc.body}, view)
			if outcome.kind != outcomeUncertain || outcome.reason != "receipt_unverified" || !strings.Contains(outcome.detail, "(epoch)") {
				t.Fatalf("%s: got %+v", tc.name, outcome)
			}
		}
	})

	t.Run("refresh_running_read", func(t *testing.T) {
		w := newWorld(t)
		path := w.path("refresh-epoch.sealed.json")
		w.uncertain(t, w.request(path))
		held := w.s.openCreate(w.s.posts()[0], hexOwner(standInAPIKey))
		wrongRunning := replaceEpochLabel(t, w.s.runningRead(held, nil), held.epoch.id, w.s.epochs["other-epoch"].id)
		w.s.queue(&w.s.reads, answerWith(http.StatusOK, wrongRunning))
		job, err := w.batches().Open(path, nil)
		if err != nil {
			t.Fatal(err)
		}
		status, err := job.Refresh(context.Background(), nil)
		if err != nil {
			t.Fatalf("Refresh: %v", err)
		}
		if status.ReceiptVerified || status.ReceiptReason != "epoch" || status.State != SealedStateSealed {
			t.Fatalf("expected unverified epoch receipt, got %+v", status)
		}
		if !fileExists(bodyPathOf(path)) {
			t.Error("body file was removed despite wrong receipt epoch label")
		}
	})

	t.Run("evidence_resend_missing_body", func(t *testing.T) {
		w := newWorld(t)
		path := w.path("evidence-resend.sealed.json")
		w.uncertain(t, w.request(path))
		if err := os.Remove(bodyPathOf(path)); err != nil {
			t.Fatal(err)
		}
		held := w.s.openCreate(w.s.posts()[0], hexOwner(standInAPIKey))
		wrongRunning := replaceEpochLabel(t, w.s.runningRead(held, nil), held.epoch.id, w.s.epochs["other-epoch"].id)
		w.s.queue(&w.s.reads, answerWith(http.StatusOK, wrongRunning))
		_, err := w.batches().Resend(context.Background(), path, nil)
		if e := asSealedError(t, err); e.Outcome != SealedOutcomeUncertain || e.Reason != "body_missing" {
			t.Fatalf("expected body_missing on wrong receipt epoch label, got %+v", e)
		}
		if readJob(t, path).State != SealedStateSealed {
			t.Error("wrong receipt epoch label accepted the job")
		}
	})

	t.Run("evidence_after_signed_refusal", func(t *testing.T) {
		w := newWorld(t)
		path := w.path("evidence-refusal.sealed.json")
		w.s.queue(&w.s.creates, func(rw http.ResponseWriter, r *http.Request, body []byte) {
			held := w.s.openCreate(body, ownerOf(r))
			wrongRunning := replaceEpochLabel(t, w.s.runningRead(held, nil), held.epoch.id, w.s.epochs["other-epoch"].id)
			w.s.queue(&w.s.reads, answerWith(http.StatusOK, wrongRunning))
			out := []byte(`{"error":{"code":"sealing_key_expired","refusal":` + string(w.s.refusal(held, "seal_window_closed", nil)) + `}}`)
			writeJSON(rw, http.StatusConflict, out)
		})
		_, err := w.batches().Create(context.Background(), w.request(path))
		if e := asSealedError(t, err); e.Outcome != SealedOutcomeRefused {
			t.Fatalf("expected refusal when evidence receipt has wrong epoch label, got %+v", e)
		}
		if readJob(t, path).State != SealedStateRefused {
			t.Error("expected job to stay refused")
		}
	})

	t.Run("evidence_replaced_report", func(t *testing.T) {
		w := newWorld(t)
		first, second := w.path("rep-first.sealed.json"), w.path("rep-second.sealed.json")
		w.s.current = w.s.epochs["other-epoch"]
		w.uncertain(t, w.request(first))
		firstHeld := w.s.openCreate(w.s.posts()[0], hexOwner(standInAPIKey))
		w.s.current = w.s.epochs["epoch"]
		req := w.request(second)
		req.Replaces = first
		if _, err := w.batches().Create(context.Background(), req); err != nil {
			t.Fatal(err)
		}
		secondJob, err := w.batches().Open(second, nil)
		if err != nil {
			t.Fatal(err)
		}
		// Refresh reads the second job first, then calls replacedReport -> evidence on the first job.
		secondHeld := w.s.job(secondJob.ID)
		wrongFirstRunning := replaceEpochLabel(t, w.s.runningRead(firstHeld, nil), firstHeld.epoch.id, w.s.epochs["epoch"].id)
		w.s.queue(&w.s.reads, answerWith(http.StatusOK, w.s.runningRead(secondHeld, nil)), answerWith(http.StatusOK, wrongFirstRunning))
		status, err := secondJob.Refresh(context.Background(), nil)
		if err != nil {
			t.Fatalf("Refresh: %v", err)
		}
		if status.Replaced == nil || status.Replaced.Accepted {
			t.Fatalf("expected replaced batch not accepted on wrong receipt epoch label, got %+v", status.Replaced)
		}
	})

	t.Run("evidence_falls_through_when_receipt_epoch_wrong", func(t *testing.T) {
		w := newWorld(t)
		path := w.path("evidence-fallthrough.sealed.json")
		job := mustCreate(t, w, path)
		held := w.s.job(job.ID)
		view, err := viewOf(readJob(t, path))
		if err != nil {
			t.Fatal(err)
		}
		wrongSeal := replaceEpochLabel(t, w.s.sealObject(held, nil), held.epoch.id, w.s.epochs["other-epoch"].id)
		// Receipt alone with wrong epoch label yields no evidence.
		onlyReceipt, err := sealedfmt.ReadAnswer([]byte(`{"id":"`+held.batch.ID+`","sealed":true,"seal":`+string(wrongSeal)+`}`), 0)
		if err != nil {
			t.Fatal(err)
		}
		if found := signedEvidence(onlyReceipt, view); found != nil {
			t.Fatalf("expected nil evidence for wrong-epoch receipt, got %+v", found)
		}
		// With a valid answer alongside a wrong-epoch receipt, evidence falls through to "answer".
		ans := w.s.answer(held, 0, answerOptions{})
		withAnswer, err := sealedfmt.ReadAnswer([]byte(`{"id":"`+held.batch.ID+`","sealed":true,"seal":`+string(wrongSeal)+`,"results":[`+string(ans)+`]}`), 0)
		if err != nil {
			t.Fatal(err)
		}
		if found := signedEvidence(withAnswer, view); found == nil || found.kind != "answer" {
			t.Fatalf("expected answer evidence fallback, got %+v", found)
		}
	})
}

func TestRefusalMustMatchTheSavedEpochAndSignature(t *testing.T) {
	j := vectorJob(t)
	view, err := viewOf(j)
	if err != nil {
		t.Fatal(err)
	}
	epochs := loadStandInEpochs(t)
	other := epochs["other-epoch"]
	held := &standInJob{batch: view.batch, epoch: epochs["epoch"]}
	refusal := (&standIn{}).refusal(held, "seal_window_closed", nil)
	for name, raw := range map[string][]byte{
		"wrong epoch":     bytes.Replace(refusal, []byte(j.Epoch.ID), []byte(other.id.String()), 1),
		"wrong signature": (&standIn{}).refusal(held, "seal_window_closed", other),
	} {
		t.Run(name, func(t *testing.T) {
			body := []byte(`{"error":{"code":"sealing_key_expired","refusal":` + string(raw) + `}}`)
			outcome := classifyCreate(&sealedReply{status: http.StatusConflict, body: body}, view)
			if outcome.kind != outcomeUncertain || outcome.reason != "refusal_unverified" {
				t.Fatal("unexpected refusal outcome")
			}
			_, err := decodeJobFile(encodeJobFile(j.refused(raw)))
			if asSealedError(t, err).Reason != "job_file_refusal" {
				t.Fatalf("unexpected saved refusal outcome: %v", err)
			}
		})
	}
}

func TestAValidationErrorIsShownOnlyWhenItVerifiesAndOpens(t *testing.T) {
	plaintext := []byte(`{"index":1,"rule":"duplicate_custom_id","message":"custom_id \"b\" is used twice"}`)
	rejectWith := func(w *world, make func(job *standInJob) json.RawMessage) standInAnswer {
		return func(rw http.ResponseWriter, r *http.Request, body []byte) {
			job := w.s.openCreate(body, ownerOf(r))
			writeJSON(rw, http.StatusBadRequest, []byte(`{"error":{"code":"sealed_request_rejected","detail":`+string(make(job))+`}}`))
		}
	}
	w := newWorld(t)
	path := w.path("d.sealed.json")
	w.s.queue(&w.s.creates, rejectWith(w, func(job *standInJob) json.RawMessage { return w.s.detail(job, plaintext, nil, nil) }))
	_, err := w.create(path)
	e := asSealedError(t, err)
	if e.Outcome != SealedOutcomeRejected || e.Index != 1 || e.Rule != "duplicate_custom_id" || e.DetailMessage != `custom_id "b" is used twice` {
		t.Fatalf("%+v", e)
	}
	if len(w.s.posts()) != 1 || readJob(t, path).State != SealedStateSealed {
		t.Error("a rejected create was sent again, or changed the job")
	}

	for name, make := range map[string]func(w *world, job *standInJob) json.RawMessage{
		"of another batch": func(w *world, job *standInJob) json.RawMessage {
			other := *job
			other.batch.ID = "batch_" + strings.Repeat("cd", 16)
			return w.s.detail(job, plaintext, &other, nil)
		},
		"a changed byte": func(w *world, job *standInJob) json.RawMessage {
			raw := w.s.detail(job, plaintext, nil, nil)
			at := bytes.Index(raw, []byte(`"ciphertext":"`)) + len(`"ciphertext":"`)
			changed := bytes.Clone(raw)
			if changed[at] == 'A' {
				changed[at] = 'B'
			} else {
				changed[at] = 'A'
			}
			return changed
		},
		"without its sig": func(w *world, job *standInJob) json.RawMessage {
			raw := string(w.s.detail(job, plaintext, nil, nil))
			return json.RawMessage(raw[:strings.Index(raw, `,"sig":`)] + "}")
		},
		"an enc of the other suite's length": func(w *world, job *standInJob) json.RawMessage {
			return w.s.detail(job, plaintext, nil, make([]byte, 32))
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			path := w.path("d.sealed.json")
			w.s.queue(&w.s.creates, rejectWith(w, func(job *standInJob) json.RawMessage { return make(w, job) }))
			_, err := w.create(path)
			if e := asSealedError(t, err); e.Outcome != SealedOutcomeUnchecked || e.Rule != "" || e.Index != -1 || strings.Contains(e.Error(), "custom_id") {
				t.Fatalf("%+v", e)
			}
			if len(w.s.posts()) != 1 {
				t.Error("sent again")
			}
		})
	}
}

func checkReadWindowOrLoss(t *testing.T, code, message string) {
	t.Helper()
	lower := strings.ToLower(message)
	if strings.Contains(lower, "partial") || strings.Contains(lower, "delet") || strings.Contains(lower, "7 days") {
		t.Errorf("obsolete guidance for %s", code)
	}
	want := []string{"Keep the job file"}
	switch code {
	case "batch_expired":
		want = append(want, "28-day read window from ended_at", "no longer serves")
	case "sealing_key_lost":
		want = append(want, "owner", "contact support with the batch ID", "refund of all charges", "new job file", "will not resubmit automatically")
	default:
		t.Fatalf("unexpected error code %s", code)
	}
	for _, part := range want {
		if !strings.Contains(message, part) {
			t.Errorf("%s guidance missing %q", code, part)
		}
	}
}

func TestAnswersAfterWhichSendingAgainWouldNotHelp(t *testing.T) {
	for _, c := range []struct {
		status  int
		code    string
		outcome string
		hint    string
	}{
		{400, "sealed_request_invalid", SealedOutcomeStopped, "would not help"},
		{400, "bad_request", SealedOutcomeStopped, "would not help"},
		{409, "batch_id_conflict", SealedOutcomeStopped, "would not help"},
		{410, "batch_deleted", SealedOutcomeGone, "would not help"},
		{410, "sealing_key_lost", SealedOutcomeGone, "would not help"},
		{410, "batch_expired", SealedOutcomeGone, "would not help"},
		{401, "unauthorized", SealedOutcomeStopped, "Resend sends the same bytes again"},
		{403, "forbidden", SealedOutcomeStopped, "Resend sends the same bytes again"},
		{404, "not_found", SealedOutcomeStopped, "Resend sends the same bytes again"},
		{413, "batch_too_large", SealedOutcomeStopped, "Resend sends the same bytes again"},
		{413, "request_body_too_large", SealedOutcomeStopped, "Resend sends the same bytes again"},
	} {
		t.Run(fmt.Sprintf("%d %s", c.status, c.code), func(t *testing.T) {
			w := newWorld(t)
			path := w.path("n.sealed.json")
			w.s.queue(&w.s.creates, answerWith(c.status, errorBody(c.code, nil)))
			_, err := w.create(path)
			e := asSealedError(t, err)
			if e.Outcome != c.outcome || e.Reason != c.code || e.StatusCode != c.status || !strings.Contains(e.Error(), c.hint) || !strings.Contains(e.Error(), "proves nothing") {
				t.Fatalf("%+v", e)
			}
			posts := w.s.posts()
			if len(posts) != 1 || w.checker.checks != 1 || readJob(t, path).State != SealedStateSealed {
				t.Fatal("the body was sent again, sealed again, or the job changed")
			}
			if c.code == "sealing_key_lost" || c.code == "batch_expired" {
				checkReadWindowOrLoss(t, c.code, e.Error())
				if body, err := os.ReadFile(bodyPathOf(path)); err != nil || !bytes.Equal(body, posts[0]) {
					t.Fatal("the stored body changed")
				}
			}
		})
	}
}

func TestALaterProcessSendsTheStoredBodyAgain(t *testing.T) {
	w := newWorld(t)
	path := w.path("later.sealed.json")
	w.uncertain(t, w.request(path))
	stored, err := os.ReadFile(bodyPathOf(path))
	if err != nil {
		t.Fatal(err)
	}
	sentBefore := len(w.s.posts())
	job, err := w.batches().Resend(context.Background(), path, nil)
	if err != nil {
		t.Fatal(err)
	}
	posts := w.s.posts()
	if len(posts) != sentBefore+1 || !bytes.Equal(posts[len(posts)-1], stored) {
		t.Error("the bytes sent again are not the stored body's")
	}
	if state, _ := job.State(); state != SealedStateAccepted || w.checker.checks != 1 {
		t.Errorf("state %s after %d checks", state, w.checker.checks)
	}
	// An accepted job is returned as it is; nothing is sent.
	if _, err := w.batches().Resend(context.Background(), path, nil); err != nil || len(w.s.posts()) != sentBefore+1 {
		t.Errorf("an accepted job sent again: %v", err)
	}
}

func TestWithTheBodyGoneTheClientReadsTheIDAndDoesNotSeal(t *testing.T) {
	w := newWorld(t)
	path := w.path("gone.sealed.json")
	w.uncertain(t, w.request(path))
	if err := os.Remove(bodyPathOf(path)); err != nil {
		t.Fatal(err)
	}
	sent := len(w.s.posts())
	_, err := w.batches().Resend(context.Background(), path, nil)
	if e := asSealedError(t, err); e.Outcome != SealedOutcomeUncertain || e.Reason != "body_missing" || !strings.Contains(e.Error(), "may exist") {
		t.Fatalf("%+v", e)
	}
	// A read signed by another epoch proves nothing.
	w.s.openCreate(w.s.posts()[0], hexOwner(standInAPIKey))
	id := readJob(t, path).BatchID
	w.s.queue(&w.s.reads, answerWith(http.StatusOK, w.s.runningRead(w.s.job(id), w.s.epochs["other-epoch"])))
	if _, err := w.batches().Resend(context.Background(), path, nil); asSealedError(t, err).Reason != "body_missing" {
		t.Fatalf("a read signed by another epoch: %v", err)
	}
	// A read that finds the batch with its receipt makes the job accepted.
	job, err := w.batches().Resend(context.Background(), path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if state, _ := job.State(); state != SealedStateAccepted || len(w.s.posts()) != sent || w.checker.checks != 1 {
		t.Errorf("state %s, %d creates sent since, %d checks", state, len(w.s.posts())-sent, w.checker.checks)
	}
}

func TestAStoredBodyOfAnotherBatchIsNotSent(t *testing.T) {
	w := newWorld(t)
	first, second := w.path("one.sealed.json"), w.path("two.sealed.json")
	w.uncertain(t, w.request(first))
	w.uncertain(t, w.request(second))
	other, err := os.ReadFile(bodyPathOf(second))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(bodyPathOf(first), other, 0o600); err != nil {
		t.Fatal(err)
	}
	sent := len(w.s.posts())
	if _, err := w.batches().Resend(context.Background(), first, nil); asSealedError(t, err).Reason != "body_mismatch" {
		t.Fatalf("another batch's body: %v", err)
	}
	if err := os.WriteFile(bodyPathOf(first), []byte(`{"endpoint":"x"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := w.batches().Resend(context.Background(), first, nil); asSealedError(t, err).Reason != "body_invalid" {
		t.Fatalf("a body that is no create: %v", err)
	}
	// With another API key, the stored body is not sent: the gateway takes it
	// from its owner only.
	r := w.runtime("tr-another-key")
	if _, err := (&Batches{client: r.client, runtime: r}).Resend(context.Background(), second, nil); asSealedError(t, err).Reason != "owner_mismatch" {
		t.Fatalf("another API key: %v", err)
	}
	if len(w.s.posts()) != sent {
		t.Error("a body was sent")
	}
}

func TestAJobFileIsNeverReplaced(t *testing.T) {
	w := newWorld(t)
	path := w.path("taken.sealed.json")
	if err := os.WriteFile(path, []byte("mine"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := w.create(path); asSealedError(t, err).Reason != "job_file_exists" {
		t.Fatalf("a job file that is there: %v", err)
	}
	if raw, _ := os.ReadFile(path); string(raw) != "mine" {
		t.Error("the file was replaced")
	}
	other := w.path("other.sealed.json")
	if err := os.WriteFile(bodyPathOf(other), []byte("mine"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := w.create(other); asSealedError(t, err).Reason != "job_file_exists" {
		t.Fatalf("a body file that is there: %v", err)
	}
	if len(w.s.requests()) != 0 || w.checker.checks != 0 {
		t.Error("something was fetched or sent")
	}
	// A job file that appears while the create seals is not replaced, and
	// nothing is sent.
	appearing := w.path("appearing.sealed.json")
	w.s.onCreate = func([]byte) { t.Error("a create was sent") }
	w.checker.s.mu.Lock()
	w.checker.s.envelope = []byte(`{"document":"stand-in"}`)
	w.checker.s.mu.Unlock()
	r := w.runtime(standInAPIKey)
	r.checker = &appearingChecker{standInChecker: w.checker, path: appearing}
	_, err := (&Batches{client: r.client, runtime: r}).Create(context.Background(), w.request(appearing))
	if asSealedError(t, err).Reason != "job_file_exists" {
		t.Fatalf("a job file that appears meanwhile: %v", err)
	}
	if raw, _ := os.ReadFile(appearing); string(raw) != "theirs" || fileExists(bodyPathOf(appearing)) {
		t.Error("the file that appeared was replaced, or the body was left")
	}
}

// appearingChecker writes a file at path while the create is under way.
type appearingChecker struct {
	*standInChecker
	path string
}

func (c *appearingChecker) check(ctx context.Context, envelope []byte, now time.Time, suites []string) (checkedSealingKey, error) {
	if err := os.WriteFile(c.path, []byte("theirs"), 0o600); err != nil {
		return checkedSealingKey{}, err
	}
	return c.standInChecker.check(ctx, envelope, now, suites)
}

func TestAnAcceptedJobCannotBeReplaced(t *testing.T) {
	w := newWorld(t)
	first, second := w.path("first.sealed.json"), w.path("second.sealed.json")
	mustCreate(t, w, first)
	before := len(w.s.requests())
	req := w.request(second)
	req.Replaces = first
	_, err := w.batches().Create(context.Background(), req)
	if e := asSealedError(t, err); e.Reason != "already_accepted" || e.JobFile != first || len(w.s.requests()) != before || fileExists(second) || fileExists(bodyPathOf(second)) {
		t.Fatal("the accepted job was not refused before writing or sending")
	}
}

func TestSealingAgainNamesTheJobItReplacesAndKeepsLooking(t *testing.T) {
	w := newWorld(t)
	first, second := w.path("first.sealed.json"), w.path("second.sealed.json")
	w.s.current = w.s.epochs["other-epoch"]
	w.uncertain(t, w.request(first))
	firstJob := readJob(t, first)
	w.s.current = w.s.epochs["epoch"]
	req := w.request(second)
	req.Replaces = first
	job, err := w.batches().Create(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	saved := readJob(t, second)
	if r := saved.Replaces; r == nil || r.BatchID != firstJob.BatchID || r.EpochID != w.s.epochs["other-epoch"].id.String() ||
		r.EpochID == saved.Epoch.ID || r.JobFile != first || job.ID == firstJob.BatchID {
		t.Fatalf("replaces is %+v", saved.Replaces)
	}
	if w.checker.checks != 2 {
		t.Errorf("the sealing key was got and checked %d times; sealing again is a new create", w.checker.checks)
	}
	// Nothing of the first batch: the report says so.
	opened, err := w.batches().Open(second, nil)
	if err != nil {
		t.Fatal(err)
	}
	status, err := opened.Refresh(context.Background(), nil)
	if err != nil || status.Replaced == nil || status.Replaced.Accepted || status.Replaced.BatchID != firstJob.BatchID {
		t.Fatalf("%+v %v", status, err)
	}
	// The first batch turns out to exist; a later process given the new job
	// file alone finds it, checked with the first job's own key.
	w.s.openCreate(w.s.posts()[0], hexOwner(standInAPIKey))
	status, err = opened.Refresh(context.Background(), nil)
	if err != nil || status.Replaced == nil || !status.Replaced.Accepted || status.Replaced.Evidence != "receipt" || !status.Replaced.JobFileFound {
		t.Fatalf("%+v %v", status.Replaced, err)
	}
	if readJob(t, first).State != SealedStateSealed {
		t.Error("the first job's file was changed")
	}
	// An answer that says the first batch exists and holds nothing that
	// verifies under its key is not believed.
	old := w.s.job(firstJob.BatchID)
	w.s.queue(&w.s.reads, answerWith(http.StatusOK, w.s.runningRead(w.s.job(job.ID), nil)),
		answerWith(http.StatusOK, w.s.runningRead(old, w.s.epochs["epoch"])))
	status, err = opened.Refresh(context.Background(), nil)
	if err != nil || status.Replaced == nil || status.Replaced.Accepted {
		t.Fatalf("a read of the first batch signed by the new epoch: %+v %v", status.Replaced, err)
	}
	if err := os.Rename(first, w.path("moved.json")); err != nil {
		t.Fatal(err)
	}
	status, err = opened.Refresh(context.Background(), nil)
	if err != nil || !status.Replaced.Accepted || status.Replaced.JobFileFound {
		t.Fatalf("a moved job file: %+v %v", status.Replaced, err)
	}
}

func TestTheFirstFoundAndTheNewOneUncertain(t *testing.T) {
	w := newWorld(t)
	first, second := w.path("first.sealed.json"), w.path("second.sealed.json")
	w.uncertain(t, w.request(first))
	req := w.request(second)
	req.Replaces = first
	w.uncertain(t, req)
	w.s.openCreate(w.s.posts()[0], hexOwner(standInAPIKey))
	job, err := w.batches().Open(second, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = job.Refresh(context.Background(), nil)
	e := asSealedError(t, err)
	if e.Outcome != SealedOutcomeNotFound || e.ProofOfAcceptance || e.Replaced == nil || !e.Replaced.Accepted {
		t.Fatalf("%+v", e)
	}
	if !strings.Contains(e.Error(), "was accepted after all") || !strings.Contains(e.Error(), "still sealed") || !strings.Contains(e.Error(), first) {
		t.Errorf("the message says %q", e.Error())
	}
	if readJob(t, second).State != SealedStateSealed {
		t.Error("the new job's state changed without its own evidence")
	}
	if err := os.Remove(first); err != nil {
		t.Fatal(err)
	}
	if _, err := job.Refresh(context.Background(), nil); !strings.Contains(asSealedError(t, err).Error(), "cannot be found") {
		t.Errorf("without the first job file: %v", err)
	}
}

func TestGoneCodesRequireHTTP410(t *testing.T) {
	for _, status := range []int{http.StatusBadRequest, http.StatusNotFound} {
		for _, code := range []string{"batch_expired", "sealing_key_lost", "batch_deleted"} {
			t.Run(fmt.Sprintf("%d %s", status, code), func(t *testing.T) {
				checkMessage := func(e *SealedBatchError) {
					t.Helper()
					if e.StatusCode != status {
						t.Fatalf("got HTTP %d, want %d", e.StatusCode, status)
					}
					for _, text := range []string{"410", "read window", "was deleted", "refund", "contact support", "new batch", "Resend", "PartialResults"} {
						if strings.Contains(e.Error(), text) {
							t.Errorf("unexpected %q in mismatched response", text)
						}
					}
				}

				w := newWorld(t)
				path := w.path("unconfirmed.sealed.json")
				w.s.queue(&w.s.creates, answerWith(status, errorBody(code, nil)))
				_, err := w.create(path)
				failure := asSealedError(t, err)
				checkMessage(failure)
				if failure.Reason != code || failure.Outcome != SealedOutcomeStopped || readJob(t, path).State != SealedStateSealed {
					t.Fatal("mismatched create changed the outcome or the job")
				}
				posts := w.s.posts()
				if len(posts) != 1 {
					t.Fatal("mismatched create was resubmitted")
				}
				checkBody := func() {
					t.Helper()
					if body, err := os.ReadFile(bodyPathOf(path)); err != nil || !bytes.Equal(body, posts[0]) {
						t.Fatal("the stored body changed")
					}
				}
				checkBody()
				unconfirmed, err := w.batches().Open(path, nil)
				if err != nil {
					t.Fatal(err)
				}
				accepted := mustCreate(t, w, w.path("accepted.sealed.json"))
				for _, job := range []*SealedBatchJob{unconfirmed, accepted} {
					saved, err := os.ReadFile(job.JobFile)
					if err != nil {
						t.Fatal(err)
					}
					w.s.queue(&w.s.reads, answerWith(status, errorBody(code, nil)))
					_, err = job.Refresh(context.Background(), nil)
					e := asSealedError(t, err)
					checkMessage(e)
					if status == http.StatusNotFound {
						if e.Outcome != SealedOutcomeNotFound || e.Reason != "not_found" || e.ProofOfAcceptance != (job == accepted) {
							t.Fatal("mismatched 404 lost the job's acceptance state")
						}
					} else if e.Outcome != SealedOutcomeStopped || e.Reason != code {
						t.Fatal("mismatched 400 changed the read outcome")
					}
					if data, err := os.ReadFile(job.JobFile); err != nil || !bytes.Equal(data, saved) || len(w.s.posts()) != 2 {
						t.Fatal("the read changed the job file or resubmitted the batch")
					}
				}
				checkBody()
			})
		}
	}
}

func TestReadsThatTheGatewayAnswersNo(t *testing.T) {
	w := newWorld(t)
	path := w.path("no.sealed.json")
	job := mustCreate(t, w, path)
	saved, readErr := os.ReadFile(path)
	if readErr != nil {
		t.Fatal(readErr)
	}
	for _, c := range []struct {
		status  int
		code    string
		outcome string
	}{
		{410, "batch_deleted", SealedOutcomeDeleted},
		{410, "batch_expired", SealedOutcomeExpired},
		{410, "sealing_key_lost", SealedOutcomeKeyLost},
		{400, "sealed_header_required", SealedOutcomeStopped},
	} {
		w.s.queue(&w.s.reads, answerWith(c.status, errorBody(c.code, nil)))
		_, err := job.Refresh(context.Background(), nil)
		e := asSealedError(t, err)
		if e.Outcome != c.outcome || e.StatusCode != c.status || e.Reason != c.code {
			t.Errorf("%s: %+v", c.code, e)
		}
		if c.code == "sealing_key_lost" || c.code == "batch_expired" {
			checkReadWindowOrLoss(t, c.code, e.Error())
			if data, err := os.ReadFile(path); err != nil || !bytes.Equal(data, saved) || len(w.s.posts()) != 1 {
				t.Fatal("the read changed the job file or resubmitted the batch")
			}
		}
	}
	// A 404 for a job the job file proves accepted says so; for one it does
	// not, it proves nothing.
	w.s.queue(&w.s.reads, answerWith(404, errorBody("not_found", nil)))
	if e := asSealedError(t, func() error { _, err := job.Refresh(context.Background(), nil); return err }()); !e.ProofOfAcceptance || e.Outcome != SealedOutcomeNotFound {
		t.Errorf("an accepted job: %+v", e)
	}
	uncertainPath := w.path("u.sealed.json")
	w.uncertain(t, w.request(uncertainPath))
	uncertain, err := w.batches().Open(uncertainPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	if e := asSealedError(t, func() error { _, err := uncertain.Refresh(context.Background(), nil); return err }()); e.ProofOfAcceptance || !strings.Contains(e.Error(), "proves nothing") {
		t.Errorf("a sealed job: %+v", e)
	}
	// 503 is read again, Retry-After as a floor, within the time allowed.
	before := len(w.clock.slept())
	w.s.queue(&w.s.reads, answerWith(503, errorBody("batch_format_newer", nil), "Retry-After", "2"), answerWith(503, errorBody("sealing_key_unavailable", nil)))
	if status, err := job.Refresh(context.Background(), nil); err != nil || !status.ReceiptVerified {
		t.Errorf("after two 503s: %+v %v", status, err)
	}
	if pauses := w.clock.slept()[before:]; !slices.Equal(pauses, []time.Duration{2 * time.Second, 2 * time.Second}) {
		t.Errorf("the pauses were %v", pauses)
	}
	for range 20 {
		w.s.queue(&w.s.reads, answerWith(503, errorBody("sealing_key_unavailable", nil)))
	}
	if _, err := job.Refresh(context.Background(), &SealedReadOptions{Timeout: 5 * time.Second}); asSealedError(t, err).Outcome != SealedOutcomeUnavailable {
		t.Errorf("a read that stays unavailable: %v", err)
	}
}

func TestTheCodesAndStatusesThatAnErrorCanName(t *testing.T) {
	// The batch routes' own codes, and the gateway's general ones.
	codes := strings.Fields(`
		bad_request batch_creates_closed batch_deleted batch_expired batch_format_newer batch_format_old
		batch_id_conflict batch_not_finished batch_state_invalid batch_too_large invalid_api_key not_found
		pool_rule_refused pool_unavailable result_key_unusable sealed_header_required sealed_model_unavailable
		sealed_pool_unavailable sealed_request_invalid sealed_request_rejected sealing_key_expired
		sealing_key_lost sealing_key_unavailable sealing_key_unknown unsupported_endpoint batch_route_unavailable

		auth_cached_reject auth_rate_limited insufficient_scope batch_unavailable control_plane_unavailable forbidden internal_error invalid_json invalid_request
		rate_limit_exceeded request_body_too_large request_failed request_headers_too_large request_read_failed
		service_unavailable unauthorized upstream_error upstream_timeout`)
	for _, code := range codes {
		reply := &sealedReply{status: 418, body: errorBody(code, nil)}
		if got := reply.code(maxSealedAnswerBytes); got != code || describe(reply) != "418 "+code {
			t.Errorf("%s is told as %q: %s", code, got, describe(reply))
		}
	}
	statuses := strings.Fields("validating in_progress finalizing completed failed expired cancelling cancelled")
	for _, status := range statuses {
		if got := namedStatus(status); got != status {
			t.Errorf("%s is told as %q", status, got)
		}
	}
	if len(sealedCodes) != len(codes) || len(sealedStatuses) != len(statuses) {
		t.Errorf("%d codes and %d statuses can be named", len(sealedCodes), len(sealedStatuses))
	}

	// Any other code is one fixed word. An answer without a code has none.
	const other = "418 with a code that this SDK does not name"
	for _, c := range []struct{ body, code, says string }{
		{`{"error":{"code":"words-of-the-answer"}}`, "unknown_code", other},
		{`{"error":{"code":"Bad_request"}}`, "unknown_code", other},
		{`{"error":{"code":"unknown_code"}}`, "unknown_code", other},
		{`{"error":{"code":""}}`, "unknown_code", other},
		{`{"error":{"code":null}}`, "", "418"},
		{`{"error":{"code":7}}`, "", "418"},
		{`{"error":"bad_request"}`, "", "418"},
		{`bad_request`, "", "418"},
	} {
		reply := &sealedReply{status: 418, body: []byte(c.body)}
		if got := reply.code(maxSealedAnswerBytes); got != c.code || describe(reply) != c.says {
			t.Errorf("%s is told as %q: %s", c.body, got, describe(reply))
		}
	}
	for _, status := range []string{"words-of-the-answer", "In_progress", ""} {
		if got := namedStatus(status); got != "unknown" {
			t.Errorf("the status %q is told as %q", status, got)
		}
	}
}

func TestWordsThatOnlyAnAnswerSaysGetIntoNoError(t *testing.T) {
	// Nobody signs the code of an answer or the status of a batch that has not
	// ended. These words have the form of both, and the SDK knows neither.
	const words = "words-of-the-answer"
	check := func(t *testing.T, err error, outcome, reason, says string) {
		t.Helper()
		e := asSealedError(t, err)
		if e.Outcome != outcome || e.Reason != reason || !strings.Contains(e.Error(), says) {
			t.Errorf("not %s, %s, %q: %+v", outcome, reason, says, e)
		}
		for _, text := range []string{e.Reason, e.Error(), fmt.Sprintf("%+v", err), fmt.Sprintf("%+v", *e)} {
			if strings.Contains(text, words) {
				t.Errorf("the error says %q", text)
			}
		}
	}
	told := func(status int) string { return fmt.Sprintf("%d with a code that this SDK does not name", status) }
	ctx := context.Background()

	// Where the outcome is not known, the same body goes again until the time is
	// over.
	for _, c := range []struct {
		status          int
		body            []byte
		outcome, reason string
		says            string
		sent            int
	}{
		{400, errorBody(words, nil), SealedOutcomeStopped, "unknown_code", told(400), 1},
		{403, errorBody(words, nil), SealedOutcomeStopped, "unknown_code", told(403), 1},
		{410, errorBody(words, nil), SealedOutcomeGone, "unknown_code", told(410), 1},
		{429, errorBody(words, nil), SealedOutcomeUncertain, "unknown_code", told(429), 3},
		{503, errorBody(words, nil), SealedOutcomeUncertain, "unknown_code", told(503), 3},
		// A conflict with a code that the SDK does not know stops the create, also
		// with one that does not have the form of a code. One without any does not.
		{409, errorBody(words, nil), SealedOutcomeStopped, "unknown_code", told(409), 1},
		{409, errorBody("words of the answer", nil), SealedOutcomeStopped, "unknown_code", told(409), 1},
		{409, []byte(`{"error":{"message":"` + words + `"}}`), SealedOutcomeUncertain, "conflict", "the last answer was 409, ", 3},
	} {
		t.Run(fmt.Sprintf("a create, %d, %s", c.status, c.outcome), func(t *testing.T) {
			w := newWorld(t)
			answer := answerWith(c.status, c.body)
			w.s.queue(&w.s.creates, answer, answer, answer)
			req := w.request(w.path("a.sealed.json"))
			req.Timeout = 5 * time.Second
			_, err := w.batches().Create(ctx, req)
			check(t, err, c.outcome, c.reason, c.says)
			if sent := len(w.s.posts()); sent != c.sent {
				t.Errorf("the body was sent %d times", sent)
			}
		})
	}

	w := newWorld(t)
	job := mustCreate(t, w, w.path("b.sealed.json"))
	soon := &SealedReadOptions{Timeout: 5 * time.Second}
	for _, c := range []struct {
		name    string
		answers *[]standInAnswer
		call    func() error
	}{
		{"Refresh", &w.s.reads, func() error { _, err := job.Refresh(ctx, soon); return err }},
		{"Wait", &w.s.reads, func() error { _, err := job.Wait(ctx, soon.Timeout); return err }},
		{"Results", &w.s.reads, func() error { _, err := collect(job.Results(ctx, soon)); return err }},
		{"Delete", &w.s.deletes, func() error { return job.Delete(ctx, soon) }},
	} {
		t.Run(c.name, func(t *testing.T) {
			final, busy := answerWith(500, errorBody(words, nil)), answerWith(503, errorBody(words, nil))
			w.s.queue(c.answers, final)
			check(t, c.call(), SealedOutcomeStopped, "unknown_code", told(500))
			w.s.queue(c.answers, busy, busy, busy)
			check(t, c.call(), SealedOutcomeUnavailable, "unavailable", told(503))
		})
	}

	t.Run("a status", func(t *testing.T) {
		// One that the SDK knows is told.
		_, err := job.Wait(ctx, time.Second)
		check(t, err, SealedOutcomeTimeout, "timeout", "(its status was in_progress)")

		read := bytes.Replace(w.s.runningRead(w.s.job(job.ID), nil), []byte(`"in_progress"`), []byte(`"`+words+`"`), 1)
		w.s.queue(&w.s.reads, answerWith(200, read), answerWith(200, read), answerWith(200, read))
		_, err = job.Wait(ctx, time.Second)
		check(t, err, SealedOutcomeTimeout, "timeout", "(its status was unknown)")
		_, err = collect(job.Results(ctx, nil))
		check(t, err, SealedOutcomeNotFinished, "not_finished", `(its status is "unknown")`)
		// The field that says that it is not signed shows it.
		if status, err := job.Refresh(ctx, nil); err != nil || status.Status != words {
			t.Errorf("%+v %v", status, err)
		}
	})
}

func TestAReadOfARunningJobAcceptsAnUncertainCreate(t *testing.T) {
	w := newWorld(t)
	path := w.path("run.sealed.json")
	w.s.queue(&w.s.creates, w.s.acceptButLose)
	for range 5 {
		w.s.queue(&w.s.creates, noAnswer)
	}
	req := w.request(path)
	req.Timeout = 3 * time.Second
	if _, err := w.batches().Create(context.Background(), req); asSealedError(t, err).Outcome != SealedOutcomeUncertain {
		t.Fatalf("%v", err)
	}
	w.s.mu.Lock()
	w.s.creates = nil
	w.s.mu.Unlock()
	job, err := w.batches().Open(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	status, err := job.Refresh(context.Background(), nil)
	if err != nil || !status.ReceiptVerified || status.State != SealedStateAccepted {
		t.Fatalf("%+v %v", status, err)
	}
	saved := readJob(t, path)
	if len(saved.Receipt) != 64 || fileExists(bodyPathOf(path)) {
		t.Error("the receipt was not kept, or the body not removed")
	}
	// A running read whose receipt does not verify changes nothing.
	other := w.path("other.sealed.json")
	w.uncertain(t, w.request(other))
	w.s.openCreate(w.s.posts()[len(w.s.posts())-1], hexOwner(standInAPIKey))
	w.s.queue(&w.s.reads, answerWith(http.StatusOK, w.s.runningRead(w.s.job(readJob(t, other).BatchID), w.s.epochs["other-epoch"])))
	otherJob, _ := w.batches().Open(other, nil)
	if status, err := otherJob.Refresh(context.Background(), nil); err != nil || status.ReceiptVerified || status.State != SealedStateSealed {
		t.Errorf("a receipt signed by another epoch: %+v %v", status, err)
	}
}

func TestWaitPollsUntilTheJobEndsAndGivesUpInTime(t *testing.T) {
	w := newWorld(t)
	path := w.path("wait.sealed.json")
	job := mustCreate(t, w, path)
	held := w.s.job(job.ID)
	running := w.s.runningRead(held, nil)
	w.s.queue(&w.s.reads, answerWith(200, running), answerWith(200, running, "Retry-After", "10"),
		func(rw http.ResponseWriter, r *http.Request, b []byte) {
			w.s.end(held)
			writeJSON(rw, 200, w.s.finishedRead(held, nil, nil))
		})
	before := len(w.clock.slept())
	status, err := job.Wait(context.Background(), time.Hour)
	if err != nil || !status.Ended || status.Summary.Completed != 3 {
		t.Fatalf("%+v %v", status, err)
	}
	if pauses := w.clock.slept()[before:]; !slices.Equal(pauses, []time.Duration{2 * time.Second, 10 * time.Second}) {
		t.Errorf("the pauses were %v", pauses)
	}
	second := w.path("wait2.sealed.json")
	job2 := mustCreate(t, w, second)
	if _, err := job2.Wait(context.Background(), 5*time.Second); asSealedError(t, err).Outcome != SealedOutcomeTimeout {
		t.Errorf("a job that does not end: %v", err)
	}
	if _, err := job2.Wait(context.Background(), 0); asSealedError(t, err).Reason != "invalid_timeout" {
		t.Errorf("no time to wait: %v", err)
	}
}

func TestResultsYieldNothingFromASetThatFailsACheck(t *testing.T) {
	w := newWorld(t)
	path := w.path("checks.sealed.json")
	job := mustCreate(t, w, path)
	held := w.s.job(job.ID)
	other := w.s.epochs["other-epoch"]
	answers := func() []json.RawMessage {
		return []json.RawMessage{w.s.answer(held, 0, answerOptions{}), w.s.answer(held, 1, answerOptions{}), w.s.answer(held, 2, answerOptions{})}
	}
	anotherKey, err := hpke.MLKEM768X25519().GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		read   func() []byte
		check  int
		reason string
		index  int64
	}{
		"a summary signed by another epoch": {func() []byte { return w.s.finishedRead(held, nil, w.s.summary(held, other, nil)) }, 1, "summary_signature", -1},
		"a summary of another count": {func() []byte {
			return w.s.finishedRead(held, nil, w.s.summary(held, nil, func(s *sealedfmt.Summary) { s.Count = 2 }))
		}, 1, "summary_count", -1},
		"a set without one answer": {func() []byte { return w.s.finishedRead(held, answers()[:2], nil) }, 2, "answer_set", -1},
		"an answer twice": {func() []byte {
			a := answers()
			return w.s.finishedRead(held, []json.RawMessage{a[0], a[1], a[1]}, nil)
		}, 2, "answer_set", -1},
		"an answer signed by another epoch": {func() []byte {
			a := answers()
			a[2] = w.s.answer(held, 2, answerOptions{signer: other})
			return w.s.finishedRead(held, a, nil)
		}, 3, "answer_signature", 2},
		"an answer sealed to another key": {func() []byte {
			a := answers()
			a[1] = w.s.answer(held, 1, answerOptions{sealTo: anotherKey.PublicKey().Bytes()})
			return w.s.finishedRead(held, a, nil)
		}, 4, "answer_open", 1},
	} {
		t.Run(name, func(t *testing.T) {
			w.s.queue(&w.s.reads, answerWith(http.StatusOK, c.read()))
			results, err := collect(job.Results(context.Background(), nil))
			e := asSealedError(t, err)
			if e.Kind != SealedErrorCheck || e.Check != c.check || e.Reason != c.reason || e.Index != c.index {
				t.Fatalf("%+v", e)
			}
			// Checks 1 to 3 hold back the whole set; check 4 ends the
			// iteration at the answer that does not open.
			if want := 0; c.check == 4 {
				want = int(c.index)
				if len(results) != want {
					t.Errorf("%d results before the answer that does not open", len(results))
				}
			} else if len(results) != want {
				t.Errorf("%d results from a set that fails check %d", len(results), c.check)
			}
		})
	}
}

// Where Results refuses a finished read, what the read proves by itself is
// recorded all the same: the summary, or one answer that verifies, says that
// the job was accepted, and then it is not to be replaced.
func TestAReadThatResultsRefusesCanProveTheAcceptance(t *testing.T) {
	for _, test := range []struct {
		name     string
		read     func(*standIn, *standInJob) []byte
		check    int
		reason   string
		accepted bool
	}{
		{"an answer is missing", func(s *standIn, held *standInJob) []byte {
			return s.finishedRead(held, []json.RawMessage{s.answer(held, 0, answerOptions{}), s.answer(held, 1, answerOptions{})}, nil)
		}, 2, "answer_set", true},
		{"an answer is not in its form", func(s *standIn, held *standInJob) []byte {
			return s.finishedRead(held, []json.RawMessage{json.RawMessage(`{}`)}, nil)
		}, 0, "invalid_fields", true},
		{"only the answers verify", func(s *standIn, held *standInJob) []byte {
			return s.finishedRead(held, nil, s.summary(held, s.epochs["other-epoch"], nil))
		}, 1, "summary_signature", true},
		{"nothing verifies", func(s *standIn, held *standInJob) []byte {
			return s.finishedRead(held, []json.RawMessage{}, s.summary(held, s.epochs["other-epoch"], nil))
		}, 1, "summary_signature", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			w := newWorld(t)
			path := w.path("lost.sealed.json")
			w.uncertain(t, w.request(path))
			held := w.s.openCreate(w.s.posts()[0], hexOwner(standInAPIKey))
			before, body := recoveryBytes(t, path), recoveryBytes(t, bodyPathOf(path))
			job, err := w.batches().Open(path, nil)
			if err != nil {
				t.Fatal(err)
			}
			w.s.queue(&w.s.reads, answerWith(http.StatusOK, test.read(w.s, held)))
			results, err := collect(job.Results(context.Background(), nil))
			if e := asSealedError(t, err); len(results) != 0 || e.Kind != SealedErrorCheck || e.Check != test.check || e.Reason != test.reason {
				t.Fatalf("%d results, and %+v", len(results), e)
			}
			if !test.accepted {
				assertUnchanged(t, path, before)
				assertUnchanged(t, bodyPathOf(path), body)
				return
			}
			if state := readJob(t, path).State; state != SealedStateAccepted || fileExists(bodyPathOf(path)) {
				t.Errorf("the job is %s, and its body is still there: %v", state, fileExists(bodyPathOf(path)))
			}
			again := w.request(w.path("again.sealed.json"))
			again.Replaces = path
			if _, err := w.batches().Create(context.Background(), again); asSealedError(t, err).Reason != "already_accepted" {
				t.Errorf("a job that was accepted was replaced: %v", err)
			}
		})
	}
}

func TestPartialResultsAreVerifiedAndNeverTheWhole(t *testing.T) {
	w := newWorld(t)
	path := w.path("partial.sealed.json")
	w.uncertain(t, w.request(path))
	w.s.openCreate(w.s.posts()[0], hexOwner(standInAPIKey))
	held := w.s.job(readJob(t, path).BatchID)
	other := w.s.epochs["other-epoch"]
	// An answer the epoch signed for index 5 of a batch of 9 (this one has 3),
	// and one of a managed job that names a run.
	beyond := w.s.answer(held, 0, answerOptions{count: 9})
	beyond = bytes.Replace(beyond, []byte(`"index":0`), []byte(`"index":5`), 1)
	withRun := bytes.Replace(w.s.answer(held, 0, answerOptions{}), []byte(`"run":""`), []byte(`"run":"9-1"`), 1)
	answers := []json.RawMessage{
		w.s.answer(held, 2, answerOptions{}),
		w.s.answer(held, 0, answerOptions{signer: other}),
		withRun,
		beyond,
		json.RawMessage(`{"index":"1"}`),
		w.s.answer(held, 0, answerOptions{}),
	}
	read, _ := json.Marshal(map[string]any{"id": held.batch.ID, "sealed": true, "partial": true, "results": answers})
	w.s.queue(&w.s.reads, answerWith(http.StatusOK, read))
	job, err := w.batches().Open(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	var results []SealedBatchResult
	var reports []*SealedBatchError
	for result, err := range job.PartialResults(context.Background(), nil) {
		if err != nil {
			reports = append(reports, asSealedError(t, err))
			continue
		}
		if len(reports) != 0 {
			t.Error("a partial result arrived after an error")
		}
		results = append(results, result)
	}
	if len(results) != 2 || results[0].Index != 0 || results[1].Index != 2 || !results[0].Partial || results[0].CustomID != "a" {
		t.Fatalf("%+v", results)
	}
	if len(reports) != 4 {
		t.Fatalf("reported %d of 4 invalid answers", len(reports))
	}
	for i, want := range []struct {
		index  int64
		check  int
		reason string
	}{
		{0, 3, "answer_signature"}, {0, 3, "answer_run"}, {5, 2, "answer_index"}, {-1, 2, "answer_spelling"},
	} {
		e := reports[i]
		if e.Kind != SealedErrorCheck || e.PartialPosition == nil || *e.PartialPosition != i+1 || e.Index != want.index || e.Check != want.check || e.Reason != want.reason {
			t.Errorf("report %d: %+v", i, e)
		}
	}
	var query string
	for _, r := range w.s.requests() {
		if r.method == http.MethodGet && strings.HasPrefix(r.path, batchesPath+"/") {
			query = r.query
		}
	}
	if query != "partial=1" {
		t.Errorf("the partial read asked %q", query)
	}
	if readJob(t, path).State != SealedStateAccepted {
		t.Error("an answer that verified did not make the job accepted")
	}
	wrongID := bytes.Replace(read, []byte(held.batch.ID), []byte("other"), 1)
	w.s.queue(&w.s.reads, answerWith(http.StatusOK, wrongID))
	if _, err := collect(job.PartialResults(context.Background(), nil)); asSealedError(t, err).Reason != "batch_id" {
		t.Errorf("a partial read of another batch: %v", err)
	}
	missingFlag := bytes.Replace(read, []byte(`"partial":true,`), nil, 1)
	w.s.queue(&w.s.reads, answerWith(http.StatusOK, missingFlag))
	if _, err := collect(job.PartialResults(context.Background(), nil)); asSealedError(t, err).Reason != "not_the_answer" {
		t.Errorf("a read without the partial flag: %v", err)
	}
	// The whole job is never given as partial, and a partial read is never
	// given by Results.
	w.s.end(held)
	if _, err := collect(job.PartialResults(context.Background(), nil)); asSealedError(t, err).Outcome != SealedOutcomeNotPartial {
		t.Errorf("a finished job's partial results: %v", err)
	}
	notSealed, _ := json.Marshal(map[string]any{"id": held.batch.ID, "results": answers})
	w.s.queue(&w.s.reads, answerWith(http.StatusOK, notSealed))
	if _, err := collect(job.PartialResults(context.Background(), nil)); asSealedError(t, err).Reason != "not_sealed" {
		t.Errorf("a partial read that is not sealed: %v", err)
	}
	w.s.queue(&w.s.reads, answerWith(http.StatusOK, read))
	if _, err := collect(job.Results(context.Background(), nil)); asSealedError(t, err).Outcome != SealedOutcomeNotFinished {
		t.Errorf("Results of a partial read: %v", err)
	}
}

func TestSealedDelete(t *testing.T) {
	w := newWorld(t)
	path := w.path("del.sealed.json")
	job := mustCreate(t, w, path)
	w.s.end(w.s.job(job.ID))
	if err := job.Delete(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if !w.s.job(job.ID).deleted || !fileExists(path) {
		t.Error("not deleted, or the job file went")
	}
	if _, err := job.Refresh(context.Background(), nil); asSealedError(t, err).Outcome != SealedOutcomeDeleted {
		t.Errorf("a read after the delete: %v", err)
	}
	for _, c := range []struct {
		status  int
		code    string
		outcome string
	}{
		{404, "not_found", SealedOutcomeNotDeleted},
		{409, "batch_format_old", SealedOutcomeFormatOld},
		{409, "batch_not_finished", SealedOutcomeNotFinished},
		{400, "bad_request", SealedOutcomeStopped},
	} {
		w.s.queue(&w.s.deletes, answerWith(c.status, errorBody(c.code, nil)))
		if e := asSealedError(t, job.Delete(context.Background(), nil)); e.Outcome != c.outcome || e.StatusCode != c.status {
			t.Errorf("%s: %+v", c.code, e)
		}
	}
	w.s.queue(&w.s.deletes, answerWith(503, errorBody("batch_unavailable", nil)), answerWith(200, []byte(`{"deleted":true}`)))
	if err := job.Delete(context.Background(), nil); err != nil {
		t.Errorf("a delete after a 503: %v", err)
	}
	var deletes []seenRequest
	for _, r := range w.s.requests() {
		if r.method == http.MethodDelete {
			deletes = append(deletes, r)
		}
	}
	if len(deletes) == 0 || deletes[0].header.Get("TR-Sealed-Header") == "" || deletes[0].header.Get("TR-Sealed-Enc") == "" {
		t.Error("a delete without its two headers")
	}
}

func TestAcceptanceProvenByAnAnswerAlone(t *testing.T) {
	w := newWorld(t)
	path := w.path("alone.sealed.json")
	w.uncertain(t, w.request(path))
	w.s.openCreate(w.s.posts()[0], hexOwner(standInAPIKey))
	held := w.s.job(readJob(t, path).BatchID)
	if err := os.Remove(bodyPathOf(path)); err != nil {
		t.Fatal(err)
	}
	// A finished read in which nothing verifies, neither its summary nor
	// an answer, proves nothing.
	other := w.s.epochs["other-epoch"]
	forged := []json.RawMessage{w.s.answer(held, 0, answerOptions{signer: other}), w.s.answer(held, 1, answerOptions{signer: other}), w.s.answer(held, 2, answerOptions{signer: other})}
	w.s.queue(&w.s.reads, answerWith(http.StatusOK, w.s.finishedRead(held, forged, w.s.summary(held, other, nil))))
	if _, err := w.batches().Resend(context.Background(), path, nil); asSealedError(t, err).Reason != "body_missing" {
		t.Fatalf("a finished read in which nothing verifies: %v", err)
	}
	// A finished read whose summary does not verify, with an answer that does.
	read := w.s.finishedRead(held, nil, w.s.summary(held, other, nil))
	w.s.queue(&w.s.reads, answerWith(http.StatusOK, read))
	job, err := w.batches().Resend(context.Background(), path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if saved := readJob(t, path); saved.State != SealedStateAccepted || saved.Receipt != nil {
		t.Errorf("the job is %s", saved.State)
	}
	_ = job
}

func TestSizesAreCheckedBeforeAnAnswerIsParsed(t *testing.T) {
	w := newWorld(t)
	// A 400 over its limit is refused unread.
	path := w.path("big400.sealed.json")
	w.s.queue(&w.s.creates, answerWith(http.StatusBadRequest, append([]byte(`{"error":{"code":"sealed_request_rejected","detail":`), bytes.Repeat([]byte(" "), sealedfmt.MaxRejectedAnswerBytes)...)))
	_, err := w.create(path)
	if e := asSealedError(t, err); e.Outcome != SealedOutcomeStopped || e.Reason != "too_large" {
		t.Errorf("a 400 over its limit: %+v", e)
	}
	// A reply to a create over 64 KiB says nothing.
	path = w.path("big202.sealed.json")
	w.s.queue(&w.s.creates, func(rw http.ResponseWriter, r *http.Request, body []byte) {
		job := w.s.openCreate(body, ownerOf(r))
		out, _ := json.Marshal(map[string]any{"id": job.batch.ID, "status": "validating", "sealed": true,
			"seal": w.s.sealObject(job, nil), "padding": strings.Repeat("x", 70<<10)})
		writeJSON(rw, http.StatusAccepted, out)
	})
	for range 5 {
		w.s.queue(&w.s.creates, noAnswer)
	}
	req := w.request(path)
	req.Timeout = 3 * time.Second
	_, err = w.batches().Create(context.Background(), req)
	if e := asSealedError(t, err); e.Outcome != SealedOutcomeUncertain {
		t.Errorf("a reply over 64 KiB: %+v", e)
	}
	// A 409 body over 4 KiB is no refusal that verifies.
	path = w.path("big409.sealed.json")
	w.s.mu.Lock()
	w.s.creates = nil
	w.s.mu.Unlock()
	w.s.queue(&w.s.creates, func(rw http.ResponseWriter, r *http.Request, body []byte) {
		job := w.s.openCreate(body, ownerOf(r))
		refusal := string(w.s.refusal(job, "seal_window_closed", nil))
		writeJSON(rw, http.StatusConflict, []byte(`{"error":{"code":"sealing_key_expired","refusal":`+refusal+`},"x":"`+strings.Repeat("y", 4096)+`"}`))
	})
	sent := len(w.s.posts())
	if _, err = w.create(path); err != nil {
		t.Fatalf("after a 409 over its limit, the same body again: %v", err)
	}
	if len(w.s.posts()) != sent+2 || readJob(t, path).Refusal != nil {
		t.Errorf("a 409 over its limit was taken as a refusal, or the body was not sent again")
	}
}

func TestAReceiptAnotherProcessWroteIsNeverMovedBack(t *testing.T) {
	w := newWorld(t)
	path := w.path("race.sealed.json")
	// While this process's create waits on a refusal, another process got
	// the receipt and wrote the job file accepted.
	w.s.queue(&w.s.creates, func(rw http.ResponseWriter, r *http.Request, body []byte) {
		job := w.s.openCreate(body, ownerOf(r))
		current := readJob(t, path)
		message, _ := sealedfmt.ReceiptMessage(job.batch.ID, job.batch.HeaderHash)
		if err := saveJob(path, current.accepted(job.epoch.sign(message))); err != nil {
			t.Error(err)
		}
		writeJSON(rw, http.StatusConflict, []byte(`{"error":{"code":"sealing_key_expired","refusal":`+string(w.s.refusal(job, "seal_window_closed", nil))+`}}`))
	})
	w.s.queue(&w.s.reads, answerWith(404, errorBody("not_found", nil)))
	job, err := w.create(path)
	if err != nil {
		t.Fatalf("a job another process accepted: %v", err)
	}
	if saved := readJob(t, path); saved.State != SealedStateAccepted || len(saved.Receipt) != 64 {
		t.Errorf("the job is %s", saved.State)
	}
	_ = job
	// Acceptance keeps a receipt another process wrote.
	saved := readJob(t, path)
	r := w.runtime(standInAPIKey)
	again, err := r.accept(path, saved, bytes.Repeat([]byte{9}, 64))
	if err != nil || !bytes.Equal(again.Receipt, saved.Receipt) {
		t.Errorf("the receipt was replaced: %v", err)
	}
}

func TestAJobFileThatNowHoldsAnotherBatchIsNotWritten(t *testing.T) {
	w := newWorld(t)
	first, second := w.path("p.sealed.json"), w.path("q.sealed.json")
	w.uncertain(t, w.request(first))
	w.uncertain(t, w.request(second))
	r := w.runtime(standInAPIKey)
	firstJob := readJob(t, first)
	raw, _ := os.ReadFile(second)
	if err := os.WriteFile(first, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := r.accept(first, firstJob, nil); asSealedError(t, err).Reason != "job_file_changed" {
		t.Errorf("a job file that now holds another batch: %v", err)
	}
	if after, _ := os.ReadFile(first); !bytes.Equal(after, raw) {
		t.Error("it was written")
	}
}

func TestWithoutASigstoreVerifierNothingIsFetchedSealedOrSent(t *testing.T) {
	w := newWorld(t)
	path := w.path("prod.sealed.json")
	client := w.s.client(t, standInAPIKey)
	_, err := client.Batches().Create(context.Background(), w.request(path))
	e := asSealedError(t, err)
	if e.Kind != SealedErrorSealingKey || e.Step != 4 || e.Reason != "sigstore_missing" {
		t.Fatalf("%+v", e)
	}
	for _, word := range []string{"check 4", "Sigstore", `import _ "github.com/Lore-Hex/trusted-router-go/sealed"`, "Nothing was sealed", "CreateUnsealed"} {
		if !strings.Contains(e.Error(), word) {
			t.Errorf("the message does not say %q: %s", word, e.Error())
		}
	}
	if len(w.s.requests()) != 0 || fileExists(path) || fileExists(bodyPathOf(path)) {
		t.Error("something was fetched, written or sent")
	}
	// No option, environment variable or host setting makes it seal: the
	// production checker is the only one the public API takes, and every
	// client has the same one.
	t.Setenv("TRUSTEDROUTER_SEALED_INSECURE", "1")
	t.Setenv("TRUSTEDROUTER_SKIP_CHECKS", "1")
	if _, err := client.Batches().Create(context.Background(), w.request(path)); asSealedError(t, err).Step != 4 {
		t.Errorf("with the environment set: %v", err)
	}
	if b := client.Batches(); b.runtime != nil || b.sealedRuntime().checker != (productionChecker{productionTrust}) {
		t.Error("the public API's checker is not production's")
	}
}

func TestASealingKeyThatCannotBeFetched(t *testing.T) {
	w := newWorld(t)
	path := w.path("nokey.sealed.json")
	w.s.server.Config.Handler = http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/sealing-key" {
			writeJSON(rw, http.StatusServiceUnavailable, errorBody("sealing_key_unavailable", nil))
			return
		}
		t.Errorf("a request to %s", r.URL.Path)
	})
	_, err := w.create(path)
	if e := asSealedError(t, err); e.Kind != SealedErrorSealingKey || e.Step != 1 || !strings.Contains(e.Error(), "503") {
		t.Fatalf("%+v", e)
	}
	if fileExists(path) || fileExists(bodyPathOf(path)) || w.checker.checks != 0 {
		t.Error("something was checked or written")
	}
}

func TestThePrivateHalfIsInTheJobFileAndNowhereElse(t *testing.T) {
	w := newWorld(t)
	path := w.path("secret-free.sealed.json")
	w.s.queue(&w.s.creates, answerWith(503, errorBody("service_unavailable", nil)))
	job := mustCreate(t, w, path)
	w.s.end(w.s.job(job.ID))
	if _, err := collect(job.Results(context.Background(), nil)); err != nil {
		t.Fatal(err)
	}
	saved := readJob(t, path)
	seed := saved.ResultKey.Seed[:]
	private, _, err := sealedfmt.DeriveResultKey(saved.ResultKey.Suite, seed)
	if err != nil {
		t.Fatal(err)
	}
	privateBytes, err := private.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	forms := [][]byte{seed, []byte(base64.StdEncoding.EncodeToString(seed)), []byte(hex.EncodeToString(seed)),
		privateBytes, []byte(base64.StdEncoding.EncodeToString(privateBytes)), []byte(hex.EncodeToString(privateBytes))}
	raw, _ := os.ReadFile(path)
	if !bytes.Contains(raw, forms[1]) {
		t.Fatal("the seed is not in the job file")
	}
	for _, r := range w.s.requests() {
		headers, _ := json.Marshal(r.header)
		for _, form := range forms {
			if bytes.Contains(r.body, form) || bytes.Contains(headers, form) || strings.Contains(r.query, string(form)) {
				t.Errorf("a %s %s holds the private half", r.method, r.path)
			}
		}
	}
	printed := []string{fmt.Sprintf("%v %+v %#v %s %x", saved, saved, saved, saved.ResultKey.Seed, saved.ResultKey.Seed),
		fmt.Sprintf("%v %+v %#v", job, job, *job)}
	for _, text := range printed {
		for _, form := range forms[1:] {
			if strings.Contains(text, string(form)) {
				t.Errorf("printing the job shows the private half")
			}
		}
	}
	// Errors hold none of it either.
	for _, check := range []func() error{
		func() error { _, err := w.create(path); return err },
		func() error {
			w.s.queue(&w.s.reads, answerWith(410, errorBody("batch_expired", nil)))
			_, err := job.Refresh(context.Background(), nil)
			return err
		},
	} {
		err := check()
		text := fmt.Sprintf("%v %+v", err, err)
		for _, form := range forms[1:] {
			if strings.Contains(text, string(form)) {
				t.Errorf("an error holds the private half")
			}
		}
	}
}

func TestABodyTooLargeSaysHowManyRequestsFit(t *testing.T) {
	w := newWorld(t)
	path := w.path("large.sealed.json")
	big := strings.Repeat("x", 3<<20)
	req := w.request(path)
	req.Requests = []BatchRequest{{CustomID: "1", Body: map[string]any{"t": big}}, {CustomID: "2", Body: map[string]any{"t": big}}, {CustomID: "3", Body: map[string]any{"t": big}}}
	_, err := w.batches().Create(context.Background(), req)
	e := asSealedError(t, err)
	if e.Reason != "create_too_large" || e.Index != 2 || !strings.Contains(e.Error(), "10 MiB") || !strings.Contains(e.Error(), "the first 2 of the 3 requests fit") {
		t.Fatalf("%+v", e)
	}
	if fileExists(path) || fileExists(bodyPathOf(path)) || len(w.s.posts()) != 0 {
		t.Error("something was written or sent")
	}
	entries, _ := os.ReadDir(w.dir)
	if len(entries) != 0 {
		t.Errorf("%d files were left", len(entries))
	}
}

func TestRequestsAndAPIKeysThatCannotBeSealed(t *testing.T) {
	w := newWorld(t)
	for name, requests := range map[string][]BatchRequest{
		"none":                       nil,
		"a body that is no object":   {{CustomID: "a", Body: []any{1}}},
		"no body":                    {{CustomID: "a"}},
		"a body that is not JSON":    {{CustomID: "a", Body: func() {}}},
		"a custom_id that is no UTF": {{CustomID: "\xff", Body: map[string]any{}}},
		"a later body of no object":  {{CustomID: "a", Body: map[string]any{}}, {CustomID: "b", Body: 1}},
		"a later body of no JSON":    {{CustomID: "a", Body: map[string]any{}}, {CustomID: "b", Body: func() {}}},
	} {
		req := w.request(w.path("bad.sealed.json"))
		req.Requests = requests
		if _, err := w.batches().Create(context.Background(), req); asSealedError(t, err).Reason != "invalid_request" {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, change := range map[string]func(*SealedBatchRequest){
		"an endpoint with a quotation mark": func(r *SealedBatchRequest) { r.Endpoint = `/v1/"chat"` },
		"no model":                          func(r *SealedBatchRequest) { r.Model = "" },
		"a model of 1025 bytes":             func(r *SealedBatchRequest) { r.Model = strings.Repeat("m", 1025) },
		"Pool terms without a price":        func(r *SealedBatchRequest) { r.Pool = &BatchPoolTerms{FinishWithin: "1d"} },
		"no job file":                       func(r *SealedBatchRequest) { r.JobFile = "" },
	} {
		req := w.request(w.path("bad.sealed.json"))
		change(&req)
		if _, err := w.batches().Create(context.Background(), req); err == nil {
			t.Errorf("%s: sealed", name)
		}
	}
	for name, key := range map[string]string{"empty": "", "a space": "tr key", "a new line": "tr-key\n", "not ASCII": "tr-ké"} {
		r := w.runtime(key)
		if _, err := (&Batches{client: r.client, runtime: r}).Create(context.Background(), w.request(w.path("k.sealed.json"))); asSealedError(t, err).Kind != SealedErrorRequest {
			t.Errorf("an API key that is %s: %v", name, err)
		}
	}
	if len(w.s.requests()) != 0 {
		t.Error("something was sent")
	}
}

func TestAResultKeyKeptElsewhere(t *testing.T) {
	w := newWorld(t)
	path := w.path("ext.sealed.json")
	exchanger, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	held, err := hpke.NewDHKEMPrivateKey(exchanger)
	if err != nil {
		t.Fatal(err)
	}
	key, err := NewExternalResultKey("hsm:slot-1", held)
	if err != nil {
		t.Fatal(err)
	}
	req := w.request(path)
	req.ResultKey = key
	job, err := w.batches().Create(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	saved := readJob(t, path)
	if saved.ResultKey.Seed != nil || saved.ResultKey.External != "hsm:slot-1" || saved.ResultKey.Suite != sealedfmt.SuiteX25519 || job.ResultSuite != sealedfmt.SuiteX25519 {
		t.Fatalf("the job file's result key is %+v", saved.ResultKey)
	}
	raw, _ := os.ReadFile(path)
	if bytes.Contains(raw, []byte("private_seed")) {
		t.Error("the job file holds a seed")
	}
	w.s.end(w.s.job(job.ID))
	if results, err := collect(job.Results(context.Background(), nil)); err != nil || len(results) != 3 {
		t.Fatalf("results with the key: %v", err)
	}
	// Without the key, or with another, nothing is opened.
	without, err := w.batches().Open(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := collect(without.Results(context.Background(), nil)); asSealedError(t, err).Reason != "result_key_missing" {
		t.Errorf("without the key: %v", err)
	}
	otherHeld, _ := hpke.DHKEM(ecdh.X25519()).GenerateKey()
	otherKey, _ := NewExternalResultKey("hsm:slot-2", otherHeld)
	if _, err := w.batches().Open(path, &SealedOpenOptions{ResultKey: otherKey}); asSealedError(t, err).Reason != "result_key_mismatch" {
		t.Errorf("another key: %v", err)
	}
	withKey, err := w.batches().Open(path, &SealedOpenOptions{ResultKey: key})
	if err != nil {
		t.Fatal(err)
	}
	if results, err := collect(withKey.Results(context.Background(), nil)); err != nil || len(results) != 3 {
		t.Errorf("results in another process with the key: %v", err)
	}
	if _, err := NewExternalResultKey("", held); err == nil {
		t.Error("a key without a name")
	}
	if _, err := NewExternalResultKey("x", nil); err == nil {
		t.Error("no key")
	}
	// A key held elsewhere whose public key is the all-zero X25519 key: its
	// suite cannot seal to it.
	smallOrder, err := hpke.NewDHKEMPrivateKey(zeroPublicKey{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewExternalResultKey("x", smallOrder); asSealedError(t, err).Reason != "result_key_unusable" {
		t.Errorf("a key its suite cannot seal to: %v", err)
	}
}

// zeroPublicKey is a key exchanger, as a hardware key may be one, whose
// public key is the all-zero X25519 key.
type zeroPublicKey struct{}

func (zeroPublicKey) PublicKey() *ecdh.PublicKey {
	key, _ := ecdh.X25519().NewPublicKey(make([]byte, 32))
	return key
}

func (zeroPublicKey) Curve() ecdh.Curve { return ecdh.X25519() }

func (zeroPublicKey) ECDH(*ecdh.PublicKey) ([]byte, error) { return nil, errors.New("no exchange") }

func TestTheWorkspaceRidesEveryBatchRequest(t *testing.T) {
	w := newWorld(t)
	retries, telemetry := 0, false
	client, err := NewClient(Options{APIKey: standInAPIKey, BaseURL: w.s.server.URL + "/v1", MaxRetries: &retries, Telemetry: &telemetry, WorkspaceID: "ws_1"})
	if err != nil {
		t.Fatal(err)
	}
	r := &sealedRuntime{client: client, checker: w.checker, now: w.clock.time, sleep: w.clock.sleep}
	job, err := (&Batches{client: client, runtime: r}).Create(context.Background(), w.request(w.path("ws.sealed.json")))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := job.Refresh(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	for _, seen := range w.s.requests() {
		if seen.path == "/sealing-key" {
			if seen.header.Get("x-trustedrouter-workspace") != "" || seen.header.Get("Authorization") != "" {
				t.Error("the sealing key was fetched with a credential")
			}
			continue
		}
		if seen.header.Get("x-trustedrouter-workspace") != "ws_1" || seen.header.Get("Authorization") != "Bearer "+standInAPIKey {
			t.Errorf("%s %s without the workspace or the key", seen.method, seen.path)
		}
	}
}

func TestCreateHoldsOneAnswerOfTheRequestsInMemoryAtATime(t *testing.T) {
	// The body is written to its file as it is sealed, and the requests'
	// plaintexts are cleared once sealed: what is sent is read back from the
	// stored body.
	w := newWorld(t)
	path := w.path("mem.sealed.json")
	var sent []byte
	w.s.onCreate = func(body []byte) { sent = body }
	mustCreate(t, w, path)
	held := w.s.job(readJob(t, path).BatchID)
	if len(held.requests) != 3 || !bytes.HasPrefix(sent, []byte(`{"endpoint":"/v1/chat/completions","model":"vendor/model-1","seal":{"v":1,"suite":"`+sealedfmt.SuiteXWing)) {
		t.Errorf("the body sent is %.80s", sent)
	}
}

// cancelingChecker stops the caller's create once the final decision to seal
// has passed: the job file and the body are written, and the first send never
// leaves.
type cancelingChecker struct {
	*standInChecker
	cancel context.CancelFunc
}

func (c *cancelingChecker) decide(ctx context.Context, key checkedSealingKey, now func() time.Time, seal func() error) error {
	defer c.cancel()
	return c.standInChecker.decide(ctx, key, now, seal)
}

func TestACreateStoppedBeforeItsFirstSendIsSentAgainFromItsBody(t *testing.T) {
	w := newWorld(t)
	path := w.path("stopped.sealed.json")
	ctx, cancel := context.WithCancel(context.Background())
	r := w.runtime(standInAPIKey)
	r.checker = &cancelingChecker{standInChecker: w.checker, cancel: cancel}
	_, err := (&Batches{client: r.client, runtime: r}).Create(ctx, w.request(path))
	if e := asSealedError(t, err); e.Outcome != SealedOutcomeUncertain || e.Reason != "canceled" || !errors.Is(err, context.Canceled) {
		t.Fatalf("%+v", e)
	}
	if len(w.s.posts()) != 0 || readJob(t, path).State != SealedStateSealed {
		t.Fatal("a create left, or the job file is not kept")
	}
	stored, err := os.ReadFile(bodyPathOf(path))
	if err != nil {
		t.Fatal(err)
	}
	// A new process on the same job file sends the stored bytes, and never
	// seals.
	job, err := w.batches().Resend(context.Background(), path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if posts := w.s.posts(); len(posts) != 1 || !bytes.Equal(posts[0], stored) || w.checker.checks != 1 {
		t.Errorf("%d creates sent, %d checks", len(posts), w.checker.checks)
	}
	if state, _ := job.State(); state != SealedStateAccepted {
		t.Errorf("the job is %s", state)
	}
}

func TestARequestTheSDKDoesNotSendStopsTheFlowAtOnce(t *testing.T) {
	// The transport engine's gate for private inference wants a verified
	// connection for a private model; without one, nothing leaves, and the
	// create stops at once instead of trying again until its time is up.
	w := newWorld(t)
	path := w.path("private.sealed.json")
	req := w.request(path)
	req.Model = E2EModel
	_, err := w.batches().Create(context.Background(), req)
	e := asSealedError(t, err)
	var attestation *AttestationVerificationError
	if e.Reason != "not_sent" || !errors.As(err, &attestation) || len(w.s.posts()) != 0 || len(w.clock.slept()) != 0 {
		t.Fatalf("%+v after %d creates and %d pauses", e, len(w.s.posts()), len(w.clock.slept()))
	}
	if readJob(t, path).State != SealedStateSealed || !fileExists(bodyPathOf(path)) {
		t.Error("the job file and the body are not kept")
	}
}

func TestEveryBatchRequestIsSentOnceAndTheFlowDecides(t *testing.T) {
	// A client with the SDK's own retries: the flow still sees each answer
	// itself and pauses by its own clock, Retry-After as a floor; the
	// transport engine does not try again on its own.
	w := newWorld(t)
	client, err := NewClient(Options{APIKey: standInAPIKey, BaseURL: w.s.server.URL + "/v1"})
	if err != nil {
		t.Fatal(err)
	}
	r := &sealedRuntime{client: client, checker: w.checker, now: w.clock.time, sleep: w.clock.sleep}
	path := w.path("once.sealed.json")
	job, err := (&Batches{client: client, runtime: r}).Create(context.Background(), w.request(path))
	if err != nil {
		t.Fatal(err)
	}
	before := len(w.s.requests())
	w.s.queue(&w.s.reads, answerWith(503, errorBody("sealing_key_unavailable", nil), "Retry-After", "3"))
	if _, err := job.Refresh(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if reads := len(w.s.requests()) - before; reads != 2 {
		t.Errorf("%d reads for one 503 and one answer", reads)
	}
	if pauses := w.clock.slept(); !slices.Equal(pauses, []time.Duration{3 * time.Second}) {
		t.Errorf("the flow paused %v", pauses)
	}
}

func TestPartialReadReportsAnOpeningFailureAndKeepsChecking(t *testing.T) {
	w := newWorld(t)
	path := w.path("partial-open.sealed.json")
	job := mustCreate(t, w, path)
	held := w.s.job(job.ID)
	another, err := hpke.MLKEM768X25519().GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	entries := []json.RawMessage{
		w.s.answer(held, 0, answerOptions{sealTo: another.PublicKey().Bytes()}),
		w.s.answer(held, 1, answerOptions{}),
		w.s.answer(held, 0, answerOptions{}),
		w.s.answer(held, 1, answerOptions{signer: w.s.epochs["other-epoch"]}),
	}
	raw, err := json.Marshal(map[string]any{"sealed": true, "partial": true, "id": job.ID, "results": entries})
	if err != nil {
		t.Fatal(err)
	}
	w.s.queue(&w.s.reads, answerWith(http.StatusOK, raw))
	var results []int64
	var reports []*SealedBatchError
	for result, err := range job.PartialResults(context.Background(), nil) {
		if err != nil {
			reports = append(reports, asSealedError(t, err))
		} else {
			results = append(results, result.Index)
		}
	}
	if !slices.Equal(results, []int64{0, 1}) || len(reports) != 2 {
		t.Fatalf("got indices %v and %d reports", results, len(reports))
	}
	for i, want := range []struct {
		position, check int
		reason          string
	}{{0, 4, "answer_open"}, {3, 3, "answer_signature"}} {
		got := reports[i]
		if got.PartialPosition == nil || *got.PartialPosition != want.position || got.Check != want.check || got.Reason != want.reason {
			t.Errorf("report %d is %+v", i, got)
		}
	}
}
