//go:build go1.26

package trustedrouter

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/hpke"
	"encoding/json"
	stdfmt "fmt"
	"net/http"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Lore-Hex/trusted-router-go/internal/sealedfmt"
)

// Sealed Pool orders, as a caller meets them: what the client's errors say of
// an order, how it is followed to its end, and the README's example. The jobs
// that the gateway's own code made are in the tests of the shared vectors.

// poolOrder is a request for a sealed Pool order, with terms that the gateway
// takes.
func (w *world) poolOrder(jobFile string) SealedBatchRequest {
	req := w.request(jobFile)
	req.Model = "professional"
	req.Pool = &BatchPoolTerms{MaxPrice: "85%", FinishWithin: "4h", OnDeadline: "cancel"}
	return req
}

// poolRefusals is what the gateway says of a sealed create's pool that it does
// not take, by the param of its answer.
var poolRefusals = map[string]string{
	"pool":               "a sealed create cannot carry a pool block",
	"pool.finish_within": `a sealed pool batch takes a pool.finish_within of 60 seconds to 3 days, and not "instant"`,
	"pool.on_deadline":   `a sealed pool batch needs pool.on_deadline "cancel": left out it means "spot", which is not available`,
	"pool.min_privacy":   `a sealed pool batch takes only "confidential" as pool.min_privacy`,
}

// refusesPool is the gateway's answer, byte for byte, to a sealed create whose
// pool it does not take: param says which term, or "pool" for any.
func refusesPool(param string) standInAnswer {
	body, _ := json.Marshal(map[string]any{"error": map[string]any{
		"code": "sealed_pool_unavailable", "message": poolRefusals[param], "param": param, "source": "router", "type": "invalid_request_error",
	}})
	return answerWith(http.StatusBadRequest, body)
}

// lost makes the order of req with a create that stays uncertain: the gateway
// takes it, and no answer arrives.
func (w *world) lost(t *testing.T, req SealedBatchRequest) {
	t.Helper()
	w.s.queue(&w.s.creates, w.s.acceptButLose)
	w.uncertain(t, req)
}

// refreshed reads the job of a file in a later process.
func (w *world) refreshed(path string) (*SealedBatchStatus, error) {
	job, err := w.batches().Open(path, nil)
	if err != nil {
		return nil, err
	}
	return job.Refresh(context.Background(), nil)
}

// sameBody reports whether every create had one and the same body, which is
// the stored one.
func (w *world) sameBody(t *testing.T, path string) bool {
	t.Helper()
	stored, err := os.ReadFile(bodyPathOf(path))
	if err != nil {
		t.Fatal(err)
	}
	return !slices.ContainsFunc(w.s.posts(), func(post []byte) bool { return !bytes.Equal(post, stored) })
}

const orderIsSealed = "The model and the terms are part of what was sealed: to change one, create a new batch with a new job file."

func TestAPoolTermThatTheGatewayDoesNotTakeIsNamed(t *testing.T) {
	const finishWithin = `A sealed Pool order takes a FinishWithin from 60 seconds to three days, as a whole number with s, m, h or d ("4h", say), and not "instant". `
	badRequest := func(param string) standInAnswer {
		return answerWith(http.StatusBadRequest, errorBody("bad_request", param))
	}
	for _, c := range []struct {
		name   string
		change func(*BatchPoolTerms)
		sent   string
		answer standInAnswer
		code   string
		param  string
		says   string
	}{
		{"too long", func(p *BatchPoolTerms) { p.FinishWithin = "4d" }, `{"max_price":"85%","finish_within":"4d","on_deadline":"cancel"}`,
			refusesPool("pool.finish_within"), "sealed_pool_unavailable", "pool.finish_within", finishWithin},
		{"too short", func(p *BatchPoolTerms) { p.FinishWithin = "30s" }, `{"max_price":"85%","finish_within":"30s","on_deadline":"cancel"}`,
			badRequest("pool.finish_within"), "bad_request", "pool.finish_within", finishWithin},
		{"no OnDeadline", func(p *BatchPoolTerms) { p.OnDeadline = "" }, `{"max_price":"85%","finish_within":"4h"}`,
			refusesPool("pool.on_deadline"), "sealed_pool_unavailable", "pool.on_deadline",
			`A sealed Pool order needs OnDeadline "cancel". Left empty, it means "spot", which a sealed order cannot have. `},
		{"open", func(p *BatchPoolTerms) { p.MinPrivacy = "open" }, `{"max_price":"85%","finish_within":"4h","on_deadline":"cancel","min_privacy":"open"}`,
			refusesPool("pool.min_privacy"), "sealed_pool_unavailable", "pool.min_privacy",
			`A sealed Pool order takes "confidential" as MinPrivacy, or none. `},
		{"no percentage", func(p *BatchPoolTerms) { p.MaxPrice = "85" }, `{"max_price":"85","finish_within":"4h","on_deadline":"cancel"}`,
			badRequest("pool.max_price"), "bad_request", "pool.max_price",
			`A Pool order takes as MaxPrice a percentage from "0.01%" to "10000%", with at most two decimal places ("85%", say). `},
	} {
		t.Run(c.name, func(t *testing.T) {
			w := newWorld(t)
			path := w.path("a.sealed.json")
			req := w.poolOrder(path)
			c.change(req.Pool)
			w.s.queue(&w.s.creates, c.answer)
			_, err := w.batches().Create(context.Background(), req)
			e := asSealedError(t, err)
			if e.Kind != SealedErrorCreate || e.Outcome != SealedOutcomeStopped || e.Reason != c.code || e.Param != c.param || e.StatusCode != 400 || e.JobFile != path {
				t.Fatalf("%+v", e)
			}
			// Which term it was, what a sealed order may say there, and what to
			// do. The gateway's own words are not signed, and are not in it.
			if !strings.Contains(e.Error(), "the gateway said no (400 "+c.code+", param "+c.param+"); sending the same body again would not help, "+
				"and the SDK does not seal again by itself. "+c.says+orderIsSealed+" The answer is not signed") {
				t.Errorf("the message says %q", e.Error())
			}
			for _, words := range poolRefusals {
				if strings.Contains(e.Error(), words) {
					t.Error("the message has the gateway's own words")
				}
			}
			// The terms went as they were given: the SDK adds none. Both files
			// stay as they are.
			if posts := w.s.posts(); len(posts) != 1 || !bytes.Contains(posts[0], []byte(`,"pool":`+c.sent+`,"requests":[`)) || len(w.clock.slept()) != 0 {
				t.Error("the terms were not sent once, as they were given")
			}
			if readJob(t, path).State != SealedStateSealed || !w.sameBody(t, path) {
				t.Error("the job file or the stored body changed")
			}
			// A new batch with a new job file, as the message says, is taken.
			job, err := w.batches().Create(context.Background(), w.poolOrder(w.path("b.sealed.json")))
			if err != nil {
				t.Fatal(err)
			}
			if p := w.s.job(job.ID).batch.Header.Pool; p == nil || *p != (sealedfmt.PoolTerms{MaxPrice: "85%", FinishWithin: "4h", OnDeadline: "cancel", MinPrivacy: "confidential"}) {
				t.Errorf("the new order binds %+v", p)
			}
		})
	}
}

func TestWhateverAnErrorNamesHasItsRule(t *testing.T) {
	// The model and each term. "pool" is the block, or whether such orders are
	// taken at all.
	params, terms := []string{"model"}, reflect.TypeFor[BatchPoolTerms]()
	for i := range terms.NumField() {
		name, _, _ := strings.Cut(terms.Field(i).Tag.Get("json"), ",")
		params = append(params, "pool."+name)
	}
	if len(params) != 5 {
		t.Fatalf("the terms are %q", params)
	}
	for _, param := range params {
		if rule, named := sealedPoolTakes(param); !named || !strings.HasSuffix(rule, ". ") {
			t.Errorf("%s has the rule %q", param, rule)
		}
	}
	if rule, named := sealedPoolTakes("pool"); !named || rule != "" {
		t.Errorf("pool has the rule %q", rule)
	}
}

func TestAnAnswerIsSaidToBeAboutWhatTheCallerGaveAlone(t *testing.T) {
	const unnamed = "words-of-the-answer"
	w, files := newWorld(t), 0
	refused := func(code string, param any, change func(*SealedBatchRequest)) *SealedBatchError {
		t.Helper()
		files++
		req := w.poolOrder(w.path(stdfmt.Sprint(files, ".sealed.json")))
		if change != nil {
			change(&req)
		}
		body, err := json.Marshal(map[string]any{"error": map[string]any{"code": code, "message": unnamed, "param": param}})
		if err != nil {
			t.Fatal(err)
		}
		w.s.queue(&w.s.creates, answerWith(http.StatusBadRequest, body))
		_, err = w.batches().Create(context.Background(), req)
		e, reason := asSealedError(t, err), code
		if code == unnamed {
			reason = "unknown_code"
		}
		if e.Outcome != SealedOutcomeStopped || e.Reason != reason || strings.Contains(stdfmt.Sprintf("%+v", *e), unnamed) {
			t.Errorf("%s about %v: %+v", code, param, e)
		}
		return e
	}
	managed := func(r *SealedBatchRequest) { r.Pool = nil }
	says := func(e *SealedBatchError, param, detail string, without ...string) {
		t.Helper()
		if e.Param != param || !strings.Contains(e.Error(), "the gateway said no ("+detail+"); ") {
			t.Errorf("not %s, of %q: %+v", detail, param, e)
		}
		for _, words := range without {
			if strings.Contains(e.Error(), words) {
				t.Errorf("%s says %q: %q", detail, words, e.Error())
			}
		}
	}
	// A model that is no grade, as a managed batch has: the error says what a
	// Pool order takes.
	model := refused("bad_request", "model", func(r *SealedBatchRequest) { r.Model = "vendor/model-1" })
	says(model, "model", "400 bad_request, param model")
	if !strings.Contains(model.Error(), `A Pool order takes a grade as its Model: "advanced", "professional" or "efficient", with or without "trustedrouter/" in front. `+orderIsSealed) {
		t.Errorf("the message says %q", model.Error())
	}
	// The same answer about a managed batch says nothing of grades or terms, and
	// the switch for Pool orders nothing of when they are taken.
	says(refused("bad_request", "model", managed), "model", "400 bad_request, param model", "grade", "terms")
	says(refused("sealed_pool_unavailable", "pool.on_deadline", managed), "pool.on_deadline", "400 sealed_pool_unavailable, param pool.on_deadline", "OnDeadline", "terms")
	says(refused("sealed_pool_unavailable", "pool", managed), "pool", "400 sealed_pool_unavailable, param pool", "Pool orders", "terms")
	// The form of the pool: whether such orders are taken is another matter.
	says(refused("bad_request", "pool", nil), "pool", "400 bad_request, param pool", "Pool orders", "terms")
	// Nothing else that an answer names is repeated.
	for _, param := range []any{unnamed, "pool." + unnamed, "pool.", "seal.suite", "", nil, 7, []string{"pool"}, map[string]string{"pool": "pool"}} {
		says(refused("sealed_pool_unavailable", param, nil), "", "400 sealed_pool_unavailable", "param", "terms")
	}
	// Nor is a code that the SDK does not know. What the answer is about is said
	// all the same.
	says(refused(unnamed, "pool.max_price", nil), "pool.max_price", "400 with a code that this SDK does not name, param pool.max_price")
}

func TestAPoolWithoutItsFormIsRefusedBeforeAnythingIsSealedOrSent(t *testing.T) {
	for name, terms := range map[string]BatchPoolTerms{
		"no MaxPrice":      {FinishWithin: "4h", OnDeadline: "cancel"},
		"no FinishWithin":  {MaxPrice: "85%", OnDeadline: "cancel"},
		"a quotation mark": {MaxPrice: `85"%`, FinishWithin: "4h", OnDeadline: "cancel"},
		"129 bytes":        {MaxPrice: "85%", FinishWithin: strings.Repeat("9", 128) + "h", OnDeadline: "cancel"},
		"not ASCII":        {MaxPrice: "85%", FinishWithin: "4h", OnDeadline: "cancel", MinPrivacy: "confid\u00e9"},
	} {
		w := newWorld(t)
		req := w.poolOrder(w.path("a.sealed.json"))
		req.Pool = &terms
		_, err := w.batches().Create(context.Background(), req)
		if e := asSealedError(t, err); e.Kind != SealedErrorRequest || e.Reason != "invalid_pool" || !strings.Contains(e.Error(), "the Pool terms need") {
			t.Errorf("%s: %+v", name, e)
		}
		left, err := os.ReadDir(w.dir)
		if err != nil || len(left) != 0 || len(w.s.requests()) != 0 {
			t.Errorf("%s: %d files and %d requests, %v", name, len(left), len(w.s.requests()), err)
		}
	}
}

func TestAPoolOrderThatIsNotTakenNowCanBeSentLater(t *testing.T) {
	w := newWorld(t)
	path := w.path("a.sealed.json")
	w.s.queue(&w.s.creates, refusesPool("pool"))
	_, err := w.batches().Create(context.Background(), w.poolOrder(path))
	e := asSealedError(t, err)
	if e.Kind != SealedErrorCreate || e.Outcome != SealedOutcomeStopped || e.Reason != "sealed_pool_unavailable" || e.Param != "pool" || e.StatusCode != 400 || e.JobFile != path {
		t.Fatalf("%+v", e)
	}
	for _, words := range []string{
		"the gateway takes no sealed Pool orders from this account now (400 sealed_pool_unavailable, param pool). ",
		// It speaks of this call alone, which cannot see what else sent the body.
		"It did not take this sending of the body, ",
		"(another call with this job file, or a RoundTripper of your HTTP client that sends a request again), an order may exist: " +
			"Open and Refresh the job first, once no other call is working on its job file. The job file and the stored body are kept. ",
		"As long as no acceptance is known, Resend can send the same bytes again once the gateway takes sealed Pool orders. ",
		"proves nothing about the batch",
	} {
		if !strings.Contains(e.Error(), words) {
			t.Errorf("the message does not say %q: %q", words, e.Error())
		}
	}
	if readJob(t, path).State != SealedStateSealed || len(w.s.posts()) != 1 || !w.sameBody(t, path) {
		t.Error("the body was sent again, or the files changed")
	}
	// Once the gateway takes them, the same bytes go again, as the message says.
	if _, err := w.batches().Resend(context.Background(), path, nil); err != nil {
		t.Fatal(err)
	}
	if posts := w.s.posts(); readJob(t, path).State != SealedStateAccepted || len(posts) != 2 || !bytes.Equal(posts[0], posts[1]) || fileExists(bodyPathOf(path)) {
		t.Error("the stored body was not sent and accepted")
	}
}

func TestAPoolOrderThatMayHaveBeenTakenBeforeIsNotDenied(t *testing.T) {
	// A gateway that stops taking sealed Pool orders goes on with those it has,
	// and refuses a repeated create of one of them like a new one.
	for _, sentBy := range []string{"this call", "another call"} {
		for _, found := range []string{"running", "expired"} {
			t.Run(sentBy+", "+found, func(t *testing.T) {
				w := newWorld(t)
				path := w.path("a.sealed.json")
				var err error
				if sentBy == "this call" {
					w.s.queue(&w.s.creates, w.s.acceptButLose, refusesPool("pool"))
					_, err = w.batches().Create(context.Background(), w.poolOrder(path))
				} else {
					w.lost(t, w.poolOrder(path))
					w.s.queue(&w.s.creates, refusesPool("pool"))
					_, err = w.batches().Resend(context.Background(), path, nil)
				}
				e := asSealedError(t, err)
				if e.Kind != SealedErrorCreate || e.Outcome != SealedOutcomeUncertain || e.Reason != "sealed_pool_unavailable" || e.Param != "pool" || e.StatusCode != 400 || e.JobFile != path {
					t.Fatalf("%+v", e)
				}
				// What became of that sending is for a read, which is let in all
				// the same. The message promises nothing: the order may have
				// ended long ago.
				if !strings.Contains(e.Error(), "an instance of the gateway takes no sealed Pool orders from this account now (400 sealed_pool_unavailable, param pool). "+
					"This body may have been sent before, and an earlier sending may have been accepted: "+
					"Open and Refresh the job first, once no other call is working on its job file. The batch may exist") ||
					!strings.Contains(e.Error(), "then a second batch may run and be charged beside the first") {
					t.Errorf("the message says %q", e.Error())
				}
				for _, words := range []string{"would not help", "goes on", "can be read"} {
					if strings.Contains(e.Error(), words) {
						t.Errorf("the message says %q", words)
					}
				}
				if readJob(t, path).State != SealedStateSealed || len(w.s.posts()) < 2 || !w.sameBody(t, path) {
					t.Error("the same body was not sent again, or the files changed")
				}
				if found == "expired" {
					// The time for reading is over. Nothing that the epoch signed
					// came back, so both files stay as they are.
					w.s.queue(&w.s.reads, answerWith(http.StatusGone, errorBody("batch_expired", nil)))
					_, err := w.refreshed(path)
					if e := asSealedError(t, err); e.Kind != SealedErrorRead || e.Outcome != SealedOutcomeExpired || e.StatusCode != 410 {
						t.Errorf("%+v", e)
					}
					if readJob(t, path).State != SealedStateSealed || !w.sameBody(t, path) {
						t.Error("the files changed")
					}
					return
				}
				status, err := w.refreshed(path)
				if err != nil || status.Status != "in_progress" || status.State != SealedStateAccepted || !status.ReceiptVerified {
					t.Fatalf("%+v %v", status, err)
				}
				if readJob(t, path).Receipt == nil || fileExists(bodyPathOf(path)) {
					t.Error("the acceptance is not recorded")
				}
			})
		}
	}
}

func TestAPoolOrderThatAnotherCallMayHaveMadeMeanwhileIsNotDenied(t *testing.T) {
	// While a create's one POST is under way, another call sends the same body
	// from the job file, and the order is taken. The first call then meets an
	// instance that takes no such orders. What it can know is what the other one
	// recorded in the job file.
	for _, c := range []struct {
		state, another, outcome string
		answers                 func(*standIn) []standInAnswer
	}{
		// An acceptance settles it: the first call returns the job.
		{SealedStateAccepted, "", "", func(*standIn) []standInAnswer { return nil }},
		// A refusal shows that the body was sent before. The answer to the
		// sending that made the order was lost, another instance refused the
		// next one, and the read after that showed nothing signed.
		{SealedStateRefused, SealedOutcomeRefused, SealedOutcomeUncertain, func(s *standIn) []standInAnswer {
			return []standInAnswer{s.acceptButLose, func(rw http.ResponseWriter, r *http.Request, body []byte) {
				refusal := s.refusal(s.openCreate(body, ownerOf(r)), "seal_window_closed", nil)
				s.queue(&s.reads, answerWith(http.StatusServiceUnavailable, errorBody("sealing_key_unavailable", nil)))
				writeJSON(rw, http.StatusConflict, []byte(`{"error":{"code":"sealing_key_expired","refusal":`+string(refusal)+`}}`))
			}}
		}},
		// A file in which nothing was recorded shows nothing, and the message
		// says so.
		{SealedStateSealed, SealedOutcomeUncertain, SealedOutcomeStopped, func(s *standIn) []standInAnswer {
			return []standInAnswer{s.acceptButLose, noAnswer, noAnswer}
		}},
	} {
		t.Run(c.state, func(t *testing.T) {
			w, ctx := newWorld(t), context.Background()
			path, another := w.path("a.sealed.json"), make(chan error, 1)
			w.s.queue(&w.s.creates, func(rw http.ResponseWriter, r *http.Request, body []byte) {
				w.s.queue(&w.s.creates, c.answers(w.s)...)
				_, err := w.batches().Resend(ctx, path, &SealedSendOptions{Timeout: 5 * time.Second})
				another <- err
				refusesPool("pool")(rw, r, body)
			})
			job, err := w.batches().Create(ctx, w.poolOrder(path))
			select {
			case sent := <-another:
				if c.another == "" && sent != nil || c.another != "" && asSealedError(t, sent).Outcome != c.another {
					t.Fatalf("the other call: %v", sent)
				}
			default:
				t.Fatalf("the create was not sent: %v", err)
			}
			saved := readJob(t, path)
			if saved.State != c.state {
				t.Errorf("the job file says %s", saved.State)
			}
			if c.outcome == "" {
				if err != nil || saved.Receipt == nil || fileExists(bodyPathOf(path)) || len(w.s.posts()) != 2 {
					t.Fatalf("%d creates were sent: %v", len(w.s.posts()), err)
				}
				if state, err := job.State(); err != nil || state != SealedStateAccepted || job.ID != saved.BatchID {
					t.Errorf("the job that came back is %q, %s: %v", job.ID, state, err)
				}
			} else {
				e := asSealedError(t, err)
				if e.Outcome != c.outcome || e.Reason != "sealed_pool_unavailable" || e.Param != "pool" ||
					strings.Contains(e.Error(), "This body may have been sent before") != (c.outcome == SealedOutcomeUncertain) ||
					!strings.Contains(e.Error(), "Open and Refresh the job first") || !strings.Contains(e.Error(), "may exist") {
					t.Errorf("%+v", e)
				}
				if !w.sameBody(t, path) {
					t.Error("another body was sent, or the stored one changed")
				}
			}
			status, err := w.refreshed(path)
			if err != nil || status.Status != "in_progress" || status.State != SealedStateAccepted || !status.ReceiptVerified {
				t.Errorf("%+v %v", status, err)
			}
		})
	}
}

func TestARefusedTermDoesNotHideAnAcceptanceRecordedMeanwhile(t *testing.T) {
	// The answer to the first sending is lost, and the order is taken. While the
	// stored body is sent again, another process reads the order and records its
	// acceptance, and then this sending is refused for the model or a term. A new
	// batch, which the error would ask for, could be a second one.
	for param, refuses := range map[string]standInAnswer{
		"model":            answerWith(http.StatusBadRequest, errorBody("bad_request", "model")),
		"pool.on_deadline": refusesPool("pool.on_deadline"),
	} {
		t.Run(param, func(t *testing.T) {
			w := newWorld(t)
			path := w.path("a.sealed.json")
			w.lost(t, w.poolOrder(path))
			sent := len(w.s.posts())
			w.s.queue(&w.s.creates, func(rw http.ResponseWriter, r *http.Request, body []byte) {
				if status, err := w.refreshed(path); err != nil || !status.ReceiptVerified {
					t.Errorf("the other process: %+v %v", status, err)
				}
				refuses(rw, r, body)
			})
			job, err := w.batches().Resend(context.Background(), path, nil)
			if err != nil {
				t.Fatal(err)
			}
			state, err := job.State()
			if saved := readJob(t, path); err != nil || state != SealedStateAccepted || job.ID != saved.BatchID || saved.Receipt == nil {
				t.Errorf("the job that came back is %q, %s: %v", job.ID, state, err)
			}
			if len(w.s.posts()) != sent+1 {
				t.Errorf("%d creates were sent", len(w.s.posts())-sent)
			}
		})
	}
}

func TestTheRequestThatAPoolOrderMayNotContainIsNamedWithTheResultKey(t *testing.T) {
	w, ctx := newWorld(t), context.Background()
	path := w.path("a.sealed.json")
	held, err := hpke.DHKEM(ecdh.X25519()).GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	key, err := NewExternalResultKey("hsm:slot-1", held)
	if err != nil {
		t.Fatal(err)
	}
	req := w.poolOrder(path)
	req.ResultKey = key
	w.uncertain(t, req)
	rejects := func(rw http.ResponseWriter, r *http.Request, body []byte) {
		detail := w.s.detail(w.s.openCreate(body, ownerOf(r)), []byte(`{"index":1,"rule":"pool_request","message":"why"}`), nil, nil)
		out, _ := json.Marshal(map[string]any{"error": map[string]any{"code": "sealed_request_rejected", "detail": detail}})
		writeJSON(rw, http.StatusBadRequest, out)
	}
	// The stored body, sent again: the detail opens only for a caller that
	// passes the key that the job file does not hold.
	w.s.queue(&w.s.creates, rejects, rejects)
	_, err = w.batches().Resend(ctx, path, nil)
	if e := asSealedError(t, err); e.Outcome != SealedOutcomeUnchecked || !strings.Contains(e.Error(), "(result_key_missing)") {
		t.Errorf("without the key: %+v", e)
	}
	_, err = w.batches().Resend(ctx, path, &SealedSendOptions{ResultKey: key})
	if e := asSealedError(t, err); e.Outcome != SealedOutcomeRejected || e.Index != 1 || e.Rule != "pool_request" || e.DetailMessage != "why" {
		t.Errorf("with the key: %+v", e)
	}
}

func TestWithTheBodyGoneARefreshSaysWhatTheGatewayAnswers(t *testing.T) {
	// Without the stored body a create reads the batch, and takes only what the
	// epoch signed. That the time for reading is over is no such thing.
	w := newWorld(t)
	path := w.path("a.sealed.json")
	w.lost(t, w.poolOrder(path))
	if err := os.Remove(bodyPathOf(path)); err != nil {
		t.Fatal(err)
	}
	sent := len(w.s.posts())
	expired := answerWith(http.StatusGone, errorBody("batch_expired", nil))
	w.s.queue(&w.s.reads, expired, expired)
	_, err := w.batches().Resend(context.Background(), path, nil)
	if e := asSealedError(t, err); e.Outcome != SealedOutcomeUncertain || e.Reason != "body_missing" ||
		!strings.Contains(e.Error(), "may exist all the same: Open and Refresh the job to see what the gateway says of it") {
		t.Errorf("%+v", e)
	}
	_, err = w.refreshed(path)
	if e := asSealedError(t, err); e.Outcome != SealedOutcomeExpired || !strings.Contains(e.Error(), "The 25-day read window") {
		t.Errorf("%+v", e)
	}
	if readJob(t, path).State != SealedStateSealed || len(w.s.posts()) != sent {
		t.Error("the job changed, or something was sent")
	}
}

// poolRead is what the gateway answers about a Pool order that has not ended.
func (w *world) poolRead(job *standInJob, status string) []byte {
	w.t.Helper()
	header := job.batch.Header
	out, err := json.Marshal(map[string]any{
		"id": job.batch.ID, "object": "batch", "endpoint": header.Endpoint, "model": header.Model,
		"completion_window": header.Pool.FinishWithin, "status": status, "created_at": standInNow, "finalized_at": nil,
		"request_counts": map[string]any{"total": header.Count, "completed": 0, "failed": 0},
		"usage":          nil, "results": nil, "error": nil,
		"pool": map[string]any{"max_price": header.Pool.MaxPrice, "finish_within": header.Pool.FinishWithin, "on_deadline": header.Pool.OnDeadline,
			"min_privacy": header.Pool.MinPrivacy, "order_id": "order_" + strings.Repeat("0", 32)},
		"sealed": true, "seal": w.s.sealObject(job, nil),
	})
	if err != nil {
		w.t.Fatal(err)
	}
	return out
}

func TestARepeatedCreateOfAPoolOrderIsAnsweredWithTheOrderAsItIs(t *testing.T) {
	// A new order is answered 202, and one that is there 200, however far it is.
	for _, status := range []string{"validating", "in_progress", "failed"} {
		t.Run(status, func(t *testing.T) {
			w := newWorld(t)
			path := w.path("a.sealed.json")
			w.s.queue(&w.s.creates, w.s.acceptButLose, func(rw http.ResponseWriter, r *http.Request, body []byte) {
				writeJSON(rw, http.StatusOK, w.poolRead(w.s.openCreate(body, ownerOf(r)), status))
			})
			job, err := w.batches().Create(context.Background(), w.poolOrder(path))
			if err != nil {
				t.Fatal(err)
			}
			saved, posts := readJob(t, path), w.s.posts()
			if saved.BatchID != job.ID || saved.State != SealedStateAccepted || saved.Receipt == nil || fileExists(bodyPathOf(path)) {
				t.Errorf("the job file says %s", saved.State)
			}
			if len(posts) != 2 || !bytes.Equal(posts[0], posts[1]) {
				t.Error("the same body was not sent twice")
			}
		})
	}
}

func TestAPoolOrderIsFollowedToEachOfItsEnds(t *testing.T) {
	for _, c := range []struct {
		end    string
		kept   []sealedfmt.Kept
		runs   []string
		errors map[int]string
		cost   int64
	}{
		// Two runs; one more run, and a request that none of them had; and an
		// order that was refused, when nothing runs.
		{"completed", []sealedfmt.Kept{{Run: "8-1", Items: "0,2"}, {Run: "9-1", Items: "1"}}, []string{"8-1", "9-1", "8-1"}, nil, 120},
		{"expired", []sealedfmt.Kept{{Run: "8-1", Items: "0"}, {Run: "9-1", Items: "1"}, {Run: "11-2", Items: "2"}}, []string{"8-1", "9-1", "11-2"},
			map[int]string{2: "batch_item_not_run"}, 80},
		{"failed", []sealedfmt.Kept{{Run: "8-1", Items: "0-2"}}, []string{"8-1", "8-1", "8-1"},
			map[int]string{0: "pool_insufficient_balance", 1: "pool_insufficient_balance", 2: "pool_insufficient_balance"}, 0},
	} {
		t.Run(c.end, func(t *testing.T) {
			w, ctx, failed := newWorld(t), context.Background(), int64(len(c.errors))
			job, err := w.batches().Create(ctx, w.poolOrder(w.path("a.sealed.json")))
			if err != nil {
				t.Fatal(err)
			}
			order := w.s.job(job.ID)
			says := func(status string) standInAnswer { return answerWith(http.StatusOK, w.poolRead(order, status)) }
			why := func(i int) string { return `{"code":"` + c.errors[i] + `","message":"why"}` }
			var answers []json.RawMessage
			for i, run := range c.runs {
				options := answerOptions{run: &run}
				if c.errors[i] != "" {
					options.plaintext = []byte(`{"custom_id":"` + testRequests[i].CustomID + `","response":null,"error":` + why(i) + `}`)
				}
				answers = append(answers, w.s.answer(order, i, options))
			}
			usage := sealedfmt.Usage{PromptTokens: c.cost / 4, CompletionTokens: c.cost / 8, CostMicrodollars: c.cost}
			ended := answerWith(http.StatusOK, w.s.finishedRead(order, answers, w.s.summary(order, nil, func(s *sealedfmt.Summary) {
				s.Status, s.Completed, s.Failed, s.Usage, s.Kept = c.end, 3-failed, failed, usage, c.kept
			})))

			// Its order is being placed, it runs, and it is being finished: each
			// is a status of a job that goes on.
			running := []string{"validating", "in_progress", "finalizing"}
			for _, status := range running {
				w.s.queue(&w.s.reads, says(status), says(status))
				now, err := job.Refresh(ctx, nil)
				if err != nil || now.Status != status || now.Ended || now.Summary != nil || !now.ReceiptVerified {
					t.Errorf("%s: %+v %v", status, now, err)
				}
				_, err = collect(job.Results(ctx, nil))
				if e := asSealedError(t, err); e.Outcome != SealedOutcomeNotFinished || !strings.Contains(e.Error(), status) {
					t.Errorf("%s: %+v", status, e)
				}
			}

			// Wait goes on past all three, and returns whichever end the summary
			// says.
			w.s.queue(&w.s.reads, says(running[0]), says(running[1]), says(running[2]), ended)
			done, err := job.Wait(ctx, 30*time.Hour)
			if err != nil || !done.Ended || done.Status != c.end || done.State != SealedStateAccepted || len(w.clock.slept()) != 3 {
				t.Fatalf("%+v %v", done, err)
			}
			if s := done.Summary; s.Status != c.end || s.Count != 3 || s.Completed != 3-failed || s.Failed != failed || s.Usage.CostMicrodollars != c.cost {
				t.Errorf("the summary is %+v", *s)
			}

			// What became of each request is in its answer, whichever run gave
			// it.
			w.s.queue(&w.s.reads, ended)
			results, err := collect(job.Results(ctx, nil))
			if err != nil || len(results) != 3 {
				t.Fatalf("%d results: %v", len(results), err)
			}
			for i, r := range results {
				if r.Index != int64(i) || r.CustomID != testRequests[i].CustomID || r.Run != c.runs[i] {
					t.Errorf("result %d: %+v", i, r)
				}
				if c.errors[i] != "" && (r.Response != nil || string(r.Error) != why(i)) ||
					c.errors[i] == "" && (r.Error != nil || !bytes.Contains(r.Response, []byte(`"status_code":200`))) {
					t.Errorf("result %d: %s %s", i, r.Response, r.Error)
				}
			}
		})
	}
}

func TestAClosedReadWindowIsToldByTheKindOfBatch(t *testing.T) {
	closed := answerWith(http.StatusGone, errorBody("batch_expired", nil))
	for _, c := range []struct {
		kind, days string
		order      func(*world, string) SealedBatchRequest
	}{
		{"managed", "28", (*world).request},
		{"pool", "25", (*world).poolOrder},
	} {
		t.Run(c.kind, func(t *testing.T) {
			w, ctx := newWorld(t), context.Background()
			job, err := w.batches().Create(ctx, c.order(w, w.path("a.sealed.json")))
			if err != nil {
				t.Fatal(err)
			}
			w.s.queue(&w.s.reads, closed, closed, closed)
			_, refreshed := job.Refresh(ctx, nil)
			_, waited := job.Wait(ctx, time.Minute)
			_, read := collect(job.Results(ctx, nil))
			w.s.queue(&w.s.creates, closed)
			_, created := w.batches().Create(ctx, c.order(w, w.path("b.sealed.json")))
			for _, got := range []struct {
				err     error
				outcome string
			}{{refreshed, SealedOutcomeExpired}, {waited, SealedOutcomeExpired}, {read, SealedOutcomeExpired}, {created, SealedOutcomeGone}} {
				e := asSealedError(t, got.err)
				if e.Outcome != got.outcome || e.Reason != "batch_expired" || e.StatusCode != http.StatusGone {
					t.Errorf("%+v", e)
				}
				if !strings.Contains(e.Error(), "The "+c.days+"-day read window from ended_at has closed") || strings.Count(e.Error(), "-day") != 1 {
					t.Errorf("the message says %q", e.Error())
				}
			}
		})
	}
}

// readmeClient stands for the README's client, and printer for the fmt that
// its examples print with.
type (
	readmeClient struct{ batches *Batches }
	printer      struct{ strings.Builder }
)

func (c readmeClient) Batches() *Batches { return c.batches }

func (p *printer) Println(args ...any) { stdfmt.Fprintln(p, args...) }

// readmePoolOrder is the README's example of a sealed Pool order, as it stands
// there but for the package's name.
func readmePoolOrder(ctx context.Context, client readmeClient, fmt *printer) {
	job, err := client.Batches().Create(ctx, SealedBatchRequest{
		Endpoint: "/v1/chat/completions", // or /v1/responses, or /v1/messages
		Model:    "professional",         // the grade: advanced, professional or efficient
		Pool:     &BatchPoolTerms{MaxPrice: "85%", FinishWithin: "4h", OnDeadline: "cancel"},
		Requests: []BatchRequest{{CustomID: "a", Body: map[string]any{
			"messages": []map[string]any{{"role": "user", "content": "hi"}}, "max_tokens": 512}}},
		JobFile: "summary.sealed.json",
	})
	if err != nil {
		panic(err)
	}
	ended, err := job.Wait(ctx, 30*time.Hour) // it runs for at most 4 + 25 hours
	if err != nil {
		panic(err)
	}
	fmt.Println(ended.Status, ended.Summary.Usage.CostMicrodollars)
	for result, err := range job.Results(ctx, nil) { // each has a Response or an Error
		if err != nil {
			panic(err)
		}
		fmt.Println(result.CustomID, string(result.Response), string(result.Error))
	}
}

func TestTheREADMEsPoolOrderCanBeRunAsItStands(t *testing.T) {
	part := func(name, start, end string) string {
		text, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		_, after, _ := strings.Cut(string(text), start)
		found, _, ok := strings.Cut(after, end)
		if !ok {
			t.Fatalf("%s has no example", name)
		}
		return found
	}
	section := part("README.md", "\n### Sealed Pool orders\n", "\n### ")
	_, shown, _ := strings.Cut(section, "\n```go\n")
	shown, _, _ = strings.Cut(shown, "```\n")
	run := part("batches_pool_test.go", "\nfunc readmePoolOrder(ctx context.Context, client readmeClient, fmt *printer) {\n", "\n}\n") + "\n"
	if strings.ReplaceAll(shown, "trustedrouter.", "") != strings.ReplaceAll(strings.TrimPrefix(run, "\t"), "\n\t", "\n") {
		t.Fatal("the README's example is not the one that this test runs")
	}

	w := newWorld(t)
	w.s.queue(&w.s.reads, func(rw http.ResponseWriter, r *http.Request, _ []byte) {
		// As late as such an order can still run: 25 hours after its 4 hours.
		_ = w.clock.sleep(r.Context(), 29*time.Hour)
		order := w.s.job(strings.TrimPrefix(r.URL.Path, batchesPath+"/"))
		w.s.end(order)
		writeJSON(rw, http.StatusOK, w.s.runningRead(order, nil))
	})
	t.Chdir(w.dir)
	var printed printer
	readmePoolOrder(context.Background(), readmeClient{w.batches()}, &printed)
	if posts := w.s.posts(); len(posts) != 1 || !bytes.Contains(posts[0], []byte(`"model":"professional","seal":`)) ||
		!bytes.Contains(posts[0], []byte(`,"pool":{"max_price":"85%","finish_within":"4h","on_deadline":"cancel"},"requests":[`)) {
		t.Error("the create does not have the example's terms")
	}
	lines := strings.Split(printed.String(), "\n")
	if len(lines) != 3 || lines[0] != "completed 30" || !strings.HasPrefix(lines[1], `a {"body":`) || !strings.HasSuffix(lines[1], "} ") {
		t.Errorf("the example printed %q", lines)
	}
	if readJob(t, "summary.sealed.json").State != SealedStateAccepted {
		t.Error("the example's job is not accepted")
	}
}
