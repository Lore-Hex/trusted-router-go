//go:build go1.26

package trustedrouter

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/Lore-Hex/trusted-router-go/internal/sealedfmt"
)

func recoveryBytes(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func assertUnchanged(t *testing.T, path string, want []byte) {
	t.Helper()
	if !bytes.Equal(recoveryBytes(t, path), want) {
		t.Errorf("changed %s", filepath.Base(path))
	}
}

func TestJobBodyNameIsDerivedBeforeRecovery(t *testing.T) {
	w := newWorld(t)
	path, sibling := w.path("orders.json"), w.path("sibling")
	w.uncertain(t, w.request(path))
	w.s.openCreate(w.s.posts()[0], hexOwner(standInAPIKey))
	j := readJob(t, path)
	if err := os.WriteFile(sibling, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	before := len(w.s.requests())
	for _, name := range []string{filepath.Base(path), filepath.Base(sibling)} {
		j.Body = name
		raw := encodeJobFile(j)
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
		job, err := w.batches().Open(path, nil)
		if err == nil {
			_, err = job.Refresh(context.Background(), nil)
		}
		if asSealedError(t, err).Reason != "job_file_invalid" {
			t.Fatalf("accepted %q", name)
		}
		assertUnchanged(t, path, raw)
		assertUnchanged(t, sibling, []byte("keep"))
	}
	if len(w.s.requests()) != before {
		t.Fatal("invalid companion caused a request")
	}
}

func TestRecoveryLeavesAnotherJobsCompanionAlone(t *testing.T) {
	w := newWorld(t)
	first, second := w.path("orders"), w.path("orders.json")
	w.uncertain(t, w.request(first))
	w.s.openCreate(w.s.posts()[0], hexOwner(standInAPIKey))
	if err := os.Remove(bodyPathOf(first)); err != nil {
		t.Fatal(err)
	}
	w.uncertain(t, w.request(second))
	other := recoveryBytes(t, bodyPathOf(second))
	otherJob := recoveryBytes(t, second)
	job, err := w.batches().Open(first, nil)
	if err != nil {
		t.Fatal(err)
	}
	status, err := job.Refresh(context.Background(), nil)
	if err != nil || status.State != SealedStateAccepted {
		t.Fatalf("first job: %v", err)
	}
	assertUnchanged(t, second, otherJob)
	assertUnchanged(t, bodyPathOf(second), other)
}

func TestCompanionChangeBetweenReadAndCleanup(t *testing.T) {
	for _, sameFile := range []bool{true, false} {
		w := newWorld(t)
		path := w.path("orders.json")
		w.uncertain(t, w.request(path))
		body, info, err := verifiedBody(path, readJob(t, path))
		if err != nil {
			t.Fatal(err)
		}
		name := bodyPathOf(path)
		want := []byte("survives")
		if !sameFile {
			if err := os.Rename(name, w.path("previous")); err != nil {
				t.Fatal(err)
			}
			want = body
		}
		if err := os.WriteFile(name, want, 0600); err != nil {
			t.Fatal(err)
		}
		removeVerifiedCompanion(name, info, sha256.Sum256(body))
		assertUnchanged(t, name, want)
	}
}

func TestCompanionMustBeRegular(t *testing.T) {
	w := newWorld(t)
	path := w.path("orders.json")
	w.uncertain(t, w.request(path))
	name, target := bodyPathOf(path), w.path("other")
	if err := os.Rename(name, target); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" {
		if err := os.Mkdir(name, 0700); err != nil {
			t.Fatal(err)
		}
	} else if err := os.Symlink(target, name); err != nil {
		t.Fatal(err)
	}
	out := recoveryBytes(t, target)
	before := len(w.s.requests())
	_, err := w.batches().Resend(context.Background(), path, nil)
	if asSealedError(t, err).Reason != "body_unreadable" || len(w.s.requests()) != before {
		t.Fatal("followed a symbolic link")
	}
	w.s.openCreate(w.s.posts()[0], hexOwner(standInAPIKey))
	job, err := w.batches().Open(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := job.Refresh(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	if info, err := os.Lstat(name); err != nil || info.Mode().IsRegular() {
		t.Fatal("removed a symlink")
	}
	assertUnchanged(t, target, out)
}

func handleErrors(job *SealedBatchJob) map[string]func() error {
	ctx := context.Background()
	full, part := job.Results(ctx, nil), job.PartialResults(ctx, nil)
	return map[string]func() error{
		"refresh": func() error { _, err := job.Refresh(ctx, nil); return err },
		"wait":    func() error { _, err := job.Wait(ctx, time.Second); return err },
		"results": func() error { _, err := collect(full); return err },
		"partial": func() error { _, err := collect(part); return err },
		"delete":  func() error { return job.Delete(ctx, nil) },
	}
}

func TestAnOpenedHandleNeverChangesBatches(t *testing.T) {
	w := newWorld(t)
	a, b := w.path("a.json"), w.path("b.json")
	job := mustCreate(t, w, a)
	mustCreate(t, w, b)
	checks := handleErrors(job)
	checks["state"] = func() error { _, err := job.State(); return err }
	original, moved := recoveryBytes(t, a), w.path("moved.json")
	other := recoveryBytes(t, b)
	if err := os.Rename(a, moved); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(b, a); err != nil {
		t.Fatal(err)
	}
	before := len(w.s.requests())
	for name, call := range checks {
		t.Run(name, func(t *testing.T) {
			if err := call(); asSealedError(t, err).Reason != "job_file_changed" {
				t.Fatal(err)
			}
		})
	}
	if before != len(w.s.requests()) {
		t.Fatal("sent a request for a different job")
	}
	assertUnchanged(t, moved, original)
	assertUnchanged(t, a, other)
}

func TestEveryWaitPollChecksTheOpenedID(t *testing.T) {
	w := newWorld(t)
	a, b := w.path("a.json"), w.path("b.json")
	job := mustCreate(t, w, a)
	mustCreate(t, w, b)
	raw := recoveryBytes(t, b)
	before := len(w.s.requests())
	job.runtime.sleep = func(context.Context, time.Duration) error { return os.WriteFile(a, raw, 0600) }
	_, err := job.Wait(context.Background(), time.Minute)
	if asSealedError(t, err).Reason != "job_file_changed" || len(w.s.requests()) != before+1 {
		t.Fatalf("wait followed another batch: %v", err)
	}
}

func TestEveryAuthenticatedJobRequestChecksTheAPIKey(t *testing.T) {
	w := newWorld(t)
	path := w.path("orders.json")
	mustCreate(t, w, path)
	before := len(w.s.requests())
	r := w.runtime(standInAPIKey + " ")
	job, err := (&Batches{client: r.client, runtime: r}).Open(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := job.State(); err != nil {
		t.Fatal(err)
	}
	for name, call := range handleErrors(job) {
		t.Run(name, func(t *testing.T) {
			if err := call(); asSealedError(t, err).Reason != "api_key_invalid" {
				t.Fatal(err)
			}
		})
	}
	if before != len(w.s.requests()) || len(w.clock.slept()) != 0 {
		t.Fatal("sent or retried a request with invalid API key spelling")
	}
}

func TestPrivateResendKeepsBothFilesAndSendsNothing(t *testing.T) {
	w := newWorld(t)
	path := w.path("private.json")
	req := w.request(path)
	req.Model = E2EModel
	_, err := w.batches().Create(context.Background(), req)
	if asSealedError(t, err).Reason != "not_sent" {
		t.Fatal(err)
	}
	original, body := recoveryBytes(t, path), recoveryBytes(t, bodyPathOf(path))
	before := len(w.s.requests())
	_, err = w.batches().Resend(context.Background(), path, nil)
	if asSealedError(t, err).Reason != "not_sent" || len(w.s.requests()) != before || len(w.s.posts()) != 0 || len(w.clock.slept()) != 0 {
		t.Fatalf("unexpected resend: %v", err)
	}
	assertUnchanged(t, path, original)
	assertUnchanged(t, bodyPathOf(path), body)
}

func TestRecoveryChecksIndependentEvidence(t *testing.T) {
	for _, kind := range []string{"summary", "answer"} {
		t.Run(kind, func(t *testing.T) {
			w := newWorld(t)
			path := w.path("lost.json")
			w.uncertain(t, w.request(path))
			held := w.s.openCreate(w.s.posts()[0], hexOwner(standInAPIKey))
			job, err := w.batches().Open(path, nil)
			if err != nil {
				t.Fatal(err)
			}
			var body []byte
			if kind == "summary" {
				body = w.s.finishedRead(held, []json.RawMessage{json.RawMessage(`{}`)}, nil)
			} else {
				body = w.s.finishedRead(held, []json.RawMessage{json.RawMessage(`{}`), w.s.answer(held, 0, answerOptions{})}, json.RawMessage(`{}`))
			}
			view, err := viewOf(readJob(t, path))
			if err != nil {
				t.Fatal(err)
			}
			got := evidenceIn(&sealedReply{status: 200, body: body}, view)
			if got == nil || got.kind != kind {
				t.Fatal("lost independent acceptance")
			}
			w.s.queue(&w.s.reads, answerWith(200, body), answerWith(200, body))
			if err := os.Remove(bodyPathOf(path)); err != nil {
				t.Fatal(err)
			}
			if _, err := w.batches().Resend(context.Background(), path, nil); err != nil {
				t.Fatal(err)
			}
			if readJob(t, path).State != SealedStateAccepted {
				t.Fatal("signed evidence lost")
			}
			if out, err := collect(job.Results(context.Background(), nil)); err == nil || len(out) != 0 {
				t.Fatal("accepted an incomplete result")
			}
		})
	}
}

func previousFixture(t *testing.T) (*world, *SealedBatchJob, *standInJob) {
	t.Helper()
	w := newWorld(t)
	old := w.path("previous.json")
	w.uncertain(t, w.request(old))
	held := w.s.openCreate(w.s.posts()[0], hexOwner(standInAPIKey))
	req := w.request(w.path("current.json"))
	req.Replaces = old
	job, err := w.batches().Create(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	return w, job, held
}

func TestPreviousAcceptanceSurvivesWaitExits(t *testing.T) {
	for _, outcome := range []string{"timeout", "canceled", "later success", "invalid summary"} {
		t.Run(outcome, func(t *testing.T) {
			w, job, old := previousFixture(t)
			current := w.s.job(job.ID)
			timeout := time.Minute
			first := w.s.runningRead(current, nil)
			if outcome == "invalid summary" {
				first = w.s.finishedRead(current, nil, w.s.summary(current, w.s.epochs["other-epoch"], nil))
			}
			w.s.queue(&w.s.reads, answerWith(200, first), answerWith(200, w.s.runningRead(old, nil)),
				answerWith(200, w.s.finishedRead(current, nil, nil)), answerWith(404, errorBody("not_found", nil)))
			if outcome == "timeout" {
				timeout = time.Second
			}
			if outcome == "canceled" {
				job.runtime.sleep = func(context.Context, time.Duration) error { return context.Canceled }
			}
			if err := os.WriteFile(w.path("previous.json"), recoveryBytes(t, job.JobFile), 0600); err != nil {
				t.Fatal(err)
			}
			status, err := job.Wait(context.Background(), timeout)
			var report *ReplacedBatch
			if outcome == "later success" {
				if err != nil || !status.Ended {
					t.Fatalf("unexpected final status: %v", err)
				}
				report = status.Replaced
			} else {
				e := asSealedError(t, err)
				if e.JobFile != job.JobFile || e.JobState != SealedStateAccepted {
					t.Fatal("new job state was lost")
				}
				if outcome == "invalid summary" && e.Check != 1 || outcome != "invalid summary" && e.Reason != outcome {
					t.Errorf("wrong reason: %v", err)
				}
				report = e.Replaced
			}
			if report == nil || !report.Accepted || report.BatchID != old.batch.ID || report.JobFileFound || report.JobFile != w.path("previous.json") || report.Evidence != "receipt" {
				t.Fatalf("previous job: %+v", report)
			}
		})
	}
}

func TestReceiptFailureAndConflictingStatus(t *testing.T) {
	w := newWorld(t)
	job := mustCreate(t, w, w.path("orders.json"))
	w.s.queue(&w.s.reads, answerWith(200, w.s.runningRead(w.s.job(job.ID), w.s.epochs["other-epoch"])),
		answerWith(200, []byte(`{"status":"newline\nstatus","sealed":true}`)),
		answerWith(404, errorBody("batch_deleted", nil)))
	no, err := job.Refresh(context.Background(), nil)
	if err != nil || no.ReceiptVerified || no.ReceiptReason != "signature" {
		t.Fatalf("invalid receipt: %+v %v", no, err)
	}
	none, err := job.Refresh(context.Background(), nil)
	if err != nil || none.ReceiptVerified || none.ReceiptReason != "" || none.Status != "" {
		t.Fatalf("unexpected status: %+v %v", none, err)
	}
	_, err = job.Refresh(context.Background(), nil)
	if e := asSealedError(t, err); e.Outcome != SealedOutcomeNotFound || !e.ProofOfAcceptance {
		t.Fatalf("conflicting 404: %+v", e)
	}
	for _, code := range []string{"new\nline", strings.Repeat("a", 129)} {
		if got := describe(&sealedReply{status: 400, body: errorBody(code, nil)}); got != "400 with a code that this SDK does not name" {
			t.Errorf("unchecked code in message: %q", got)
		}
	}
}

type readUntilDone struct{ ctx context.Context }

func (r readUntilDone) Read(_ []byte) (int, error) { <-r.ctx.Done(); return 0, r.ctx.Err() }
func (r readUntilDone) Close() error               { return nil }

func TestJobBudgetsIncludeNetworkAndBodies(t *testing.T) {
	for _, mode := range []string{"wait", "body", "read", "partial", "delete", "resend", "replacement", "missing body"} {
		t.Run(mode, func(t *testing.T) {
			w, job, _ := previousFixture(t)
			r := job.runtime
			path := w.path("send.json")
			if mode == "resend" || mode == "missing body" {
				w.uncertain(t, w.request(path))
				if mode == "missing body" {
					if err := os.Remove(bodyPathOf(path)); err != nil {
						t.Fatal(err)
					}
				}
			}
			var first []byte
			if mode == "replacement" {
				first = w.s.runningRead(w.s.job(job.ID), nil)
			}
			var calls int
			transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
				calls++
				if mode == "replacement" && calls == 1 {
					time.Sleep(20 * time.Millisecond) // The probe shares the original deadline.
					return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(first)), Header: make(http.Header)}, nil
				}
				if mode == "body" {
					return &http.Response{StatusCode: 200, Body: readUntilDone{req.Context()}, Header: make(http.Header)}, nil
				}
				<-req.Context().Done()
				return nil, req.Context().Err()
			})
			r.client.httpClient = &http.Client{Transport: transport}
			r.client.timeout = nil
			// Use the SDK's real context timers with a clock that advances
			// when the transport or its response body waits for cancellation.
			// File validation and signature checks must not consume the budget
			// before the blocked request has even started on a busy builder.
			synctest.Test(t, func(t *testing.T) {
				started := time.Now()
				parent, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel()
				timeout := 80 * time.Millisecond
				opts := &SealedReadOptions{Timeout: timeout}
				var err error
				switch mode {
				case "wait", "body":
					_, err = job.Wait(parent, timeout)
				case "read", "replacement":
					_, err = job.Refresh(parent, opts)
				case "partial":
					_, err = collect(job.PartialResults(parent, opts))
				case "delete":
					err = job.Delete(parent, opts)
				default:
					_, err = (&Batches{client: r.client, runtime: r}).Resend(parent, path, &SealedSendOptions{Timeout: timeout})
				}
				if calls == 0 || parent.Err() != nil {
					t.Fatal("flow budget did not stop the transport")
				}
				if mode == "replacement" {
					if calls != 2 || err != nil {
						t.Fatalf("replacement probe: %d calls, %v", calls, err)
					}
				} else if err == nil {
					t.Fatal("unexpected success")
				}
				if (mode == "wait" || mode == "body") && (!errors.Is(err, context.DeadlineExceeded) || asSealedError(t, err).Outcome != SealedOutcomeTimeout) {
					t.Fatalf("wait: %v", err)
				}
				if elapsed := time.Since(started); elapsed != timeout {
					t.Fatalf("transport stopped after %s, want %s", elapsed, timeout)
				}
			})
		})
	}
}

type countBodyCalls struct {
	calls *int
	size  int
}

func (m countBodyCalls) MarshalJSON() ([]byte, error) {
	*m.calls++
	return []byte(`{"t":"` + strings.Repeat("x", m.size) + `"}`), nil
}

func TestSealingStopsAtFirstOversizedItem(t *testing.T) {
	w := newWorld(t)
	path := w.path("bounded.json")
	req := w.request(path)
	var calls [4]int
	req.Requests = nil
	for i := range calls {
		req.Requests = append(req.Requests, BatchRequest{CustomID: "item", Body: countBodyCalls{&calls[i], 3 << 20}})
	}
	_, err := w.batches().Create(context.Background(), req)
	if e := asSealedError(t, err); e.Reason != "create_too_large" || e.Index != 2 || calls != [4]int{1, 1, 1, 0} || len(w.s.posts()) != 0 || fileExists(path) || fileExists(bodyPathOf(path)) {
		t.Fatalf("calls %v: %v", calls, err)
	}
}

func TestCommittedReceiptWinsOverLaterRefusal(t *testing.T) {
	w := newWorld(t)
	path := w.path("orders.json")
	w.uncertain(t, w.request(path))
	captured := readJob(t, path)
	held := w.s.openCreate(w.s.posts()[0], hexOwner(standInAPIKey))
	job, err := w.batches().Open(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := job.Refresh(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	before := recoveryBytes(t, path)
	raw := w.s.refusal(held, "seal_window_closed", nil)
	current, err := recordRefusal(path, captured, raw)
	if err != nil || current.State != SealedStateAccepted || len(current.Receipt) != sealedfmt.SignatureSize {
		t.Fatalf("lost receipt: %v", err)
	}
	assertUnchanged(t, path, before)
}

func TestConcurrentJobUpdatesRefuseWhileLocked(t *testing.T) {
	w := newWorld(t)
	path := w.path("orders.json")
	w.uncertain(t, w.request(path))
	original, body := recoveryBytes(t, path), recoveryBytes(t, bodyPathOf(path))
	j := readJob(t, path)
	held := w.s.openCreate(w.s.posts()[0], hexOwner(standInAPIKey))
	raw := w.s.refusal(held, "seal_window_closed", nil)
	unlock, err := lockJobDirectory(path)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	if _, err := w.batches().sealedRuntime().accept(path, j, nil); asSealedError(t, err).Reason != "job_file_busy" {
		t.Fatalf("accept: %v", err)
	}
	if _, err := recordRefusal(path, j, raw); asSealedError(t, err).Reason != "job_file_busy" {
		t.Fatalf("refuse: %v", err)
	}
	assertUnchanged(t, path, original)
	assertUnchanged(t, bodyPathOf(path), body)
}

func TestEarlierParentDeadlineKeepsThePreviousReason(t *testing.T) {
	w := newWorld(t)
	path := w.path("orders.json")
	w.uncertain(t, w.request(path))
	job, err := w.batches().Open(path, nil)
	if err != nil {
		t.Fatal(err)
	}
	var calls int
	transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		calls++
		if calls == 1 {
			body := strings.NewReader(`{"error":{"code":"batch_format_newer"}}`)
			return &http.Response{StatusCode: 503, Body: io.NopCloser(body), Header: make(http.Header)}, nil
		}
		<-req.Context().Done()
		return nil, req.Context().Err()
	})
	job.runtime.client.httpClient = &http.Client{Transport: transport}
	job.runtime.client.timeout = nil
	parent, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	_, err = job.Wait(parent, 10*time.Second)
	e := asSealedError(t, err)
	if calls != 2 || !errors.Is(err, context.DeadlineExceeded) || e.Outcome != SealedOutcomeTimeout || e.Reason != "batch_format_newer" {
		t.Fatalf("got %d calls, %v", calls, err)
	}
}

func TestOriginalReplacementSurvivesFileChanges(t *testing.T) {
	for _, mode := range []string{"refresh", "later poll", "later name"} {
		t.Run(mode, func(t *testing.T) {
			w, job, old := previousFixture(t)
			now := w.s.job(job.ID)
			original := readJob(t, job.JobFile)
			if mode == "refresh" {
				original.State, original.Receipt, original.Body = SealedStateSealed, nil, bodyFileName(job.JobFile)
				if err := saveJob(job.JobFile, original); err != nil {
					t.Fatal(err)
				}
			}
			before := recoveryBytes(t, w.path("previous.json"))
			change := func() {
				restored := original
				if mode == "later name" {
					r := *restored.Replaces
					r.JobFile = w.path("another.json")
					restored.Replaces = &r
				} else {
					restored.Replaces = nil
				}
				if err := saveJob(job.JobFile, restored); err != nil {
					t.Fatal(err)
				}
			}
			calls := 0
			transport := roundTripFunc(func(req *http.Request) (*http.Response, error) {
				calls++
				code := 200
				var raw []byte
				switch calls {
				case 1:
					if mode == "refresh" {
						change()
					}
					raw = w.s.runningRead(now, nil)
				case 2:
					raw = w.s.runningRead(old, nil)
				case 3:
					raw = w.s.finishedRead(now, nil, nil)
				default:
					code = 404
					raw = errorBody("not_found", nil)
				}
				return &http.Response{StatusCode: code, Body: io.NopCloser(bytes.NewReader(raw)), Header: make(http.Header)}, nil
			})
			job.runtime.client.httpClient = &http.Client{Transport: transport}
			var status *SealedBatchStatus
			var err error
			if mode == "refresh" {
				status, err = job.Refresh(context.Background(), nil)
			} else {
				job.runtime.sleep = func(context.Context, time.Duration) error { change(); return nil }
				status, err = job.Wait(context.Background(), time.Minute)
			}
			if err != nil || status.State != SealedStateAccepted || status.Replaced == nil || !status.Replaced.Accepted ||
				status.Replaced.BatchID != old.batch.ID || status.Replaced.JobFile != w.path("previous.json") ||
				!status.Replaced.JobFileFound || status.Replaced.Evidence != "receipt" {
				t.Fatalf("lost original replacement: %+v, %v", status, err)
			}
			if mode == "refresh" && len(readJob(t, job.JobFile).Receipt) != sealedfmt.SignatureSize {
				t.Fatal("missing receipt after refresh")
			}
			assertUnchanged(t, w.path("previous.json"), before)
		})
	}
}

func TestRefusalProbeExpiryKeepsSignedReason(t *testing.T) {
	w := newWorld(t)
	path := w.path("test.json")
	w.uncertain(t, w.request(path))
	original, body := recoveryBytes(t, path), recoveryBytes(t, bodyPathOf(path))
	held := w.s.openCreate(body, hexOwner(standInAPIKey))
	refusal := string(w.s.refusal(held, "seal_window_closed", nil))
	reply := `{"error":{"code":"sealing_key_expired","refusal":` + refusal + `}}`
	calls := 0
	b := w.batches()
	b.client.httpClient = &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		calls++
		if calls == 1 {
			time.Sleep(50 * time.Millisecond) // Only the remaining budget belongs to the probe.
			return &http.Response{StatusCode: 409, Body: io.NopCloser(strings.NewReader(reply)), Header: make(http.Header)}, nil
		}
		return &http.Response{StatusCode: 200, Body: readUntilDone{req.Context()}, Header: make(http.Header)}, nil
	})}
	synctest.Test(t, func(t *testing.T) {
		const timeout = 150 * time.Millisecond
		parent, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		started := time.Now()
		_, err := b.Resend(parent, path, &SealedSendOptions{Timeout: timeout})
		e := asSealedError(t, err)
		if calls != 2 || !errors.Is(err, context.DeadlineExceeded) || e.Outcome != SealedOutcomeUncertain || e.StatusCode != 409 || e.Reason != "seal_window_closed" || e.RefusalReason != "seal_window_closed" {
			t.Fatalf("got %d calls: %+v", calls, e)
		}
		if elapsed := time.Since(started); elapsed != timeout || parent.Err() != nil {
			t.Fatalf("refusal probe stopped after %s, want %s with its parent still active", elapsed, timeout)
		}
	})
	assertUnchanged(t, path, original)
	assertUnchanged(t, bodyPathOf(path), body)
}
