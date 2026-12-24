//go:build go1.26

package trustedrouter

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Lore-Hex/trusted-router-go/internal/sealedfmt"
)

// A stand-in gateway for the sealed batch client's tests, on loopback, with
// no network beyond it. It is made from the shared vectors' two test epochs:
// it opens a sealed create with the epoch's private key, as the enclave does,
// and signs receipts, refusals, validation details, answers and summaries with
// the epoch's result-signing key. Tests script what it answers, one answer at
// a time, to play an instance without the epoch, a stand-in with the
// gateway's TLS key, a lost answer, and so on.

const (
	standInAPIKey = "tr-test-standin-key"
	standInNow    = 1_801_100_000
	vectorsDir    = "testdata/sealed-batches"
)

// standInEpoch is one of epochs.json's test epochs with its keys.
type standInEpoch struct {
	name         string
	id           sealedfmt.EpochID
	createdAt    int64
	sealNotAfter int64
	openNotAfter int64
	private      map[string]hpke.PrivateKey
	public       map[string][]byte
	keyIDs       map[string]string
	signing      ed25519.PrivateKey
}

func (e *standInEpoch) sign(message []byte) []byte { return ed25519.Sign(e.signing, message) }

func (e *standInEpoch) signingPublic() ed25519.PublicKey {
	return e.signing.Public().(ed25519.PublicKey)
}

// document is the public part of a stand-in epoch kept in the job file.
func (e *standInEpoch) document() []byte {
	var keys []map[string]any
	for _, suite := range []string{sealedfmt.SuiteX25519, sealedfmt.SuiteXWing} {
		if public, ok := e.public[suite]; ok {
			keys = append(keys, map[string]any{"suite": suite, "public_key": public, "key_id": e.keyIDs[suite]})
		}
	}
	doc, err := json.Marshal(map[string]any{
		"v": 1, "as_of": standInNow,
		"custody_list": map[string]any{"issued_at": standInNow, "sha256": strings.Repeat("0", 64)},
		"epochs": []map[string]any{{
			"epoch_id": e.id.String(), "created_at": e.createdAt, "seal_not_after": e.sealNotAfter, "open_not_after": e.openNotAfter,
			"result_signing_key": map[string]any{"alg": "Ed25519", "public_key": e.signingPublic()}, "keys": keys,
		}},
	})
	if err != nil {
		panic(err)
	}
	return doc
}

// checked is the sealing key a checker hands out for the epoch: its key of
// the first of suites it has.
func (e *standInEpoch) checked(suites []string) checkedSealingKey {
	for _, suite := range suites {
		if public, ok := e.public[suite]; ok {
			return checkedSealingKey{
				EpochID: e.id.String(), SealNotAfter: e.sealNotAfter, OpenNotAfter: e.openNotAfter,
				ResultSigningKey: e.signingPublic(), Suite: suite, KeyID: e.keyIDs[suite], PublicKey: public,
				Evidence: keyEvidence{Document: e.document(), Att: "header.claims.signature",
					CustodyList: []byte(`{"schema":"tr.custody-accepted/1"}`), CustodyBundle: []byte("{}")},
			}
		}
	}
	panic("no key of the suites")
}

func loadStandInEpochs(t *testing.T) map[string]*standInEpoch {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(vectorsDir, "epochs.json"))
	if err != nil {
		t.Fatal(err)
	}
	var file struct {
		Epochs map[string]struct {
			Record struct {
				EpochID      string `json:"epoch_id"`
				CreatedAt    int64  `json:"created_at"`
				SealNotAfter int64  `json:"seal_not_after"`
				OpenNotAfter int64  `json:"open_not_after"`
			} `json:"record"`
			Suites map[string]struct {
				PrivateHex string `json:"private_hex"`
				PublicB64  string `json:"public_b64"`
				ID         string `json:"id"`
			} `json:"suites"`
			ResultSigning struct {
				SeedHex string `json:"seed_hex"`
			} `json:"result_signing"`
		} `json:"epochs"`
	}
	if err := json.Unmarshal(raw, &file); err != nil {
		t.Fatal(err)
	}
	out := map[string]*standInEpoch{}
	for name, v := range file.Epochs {
		id, ok := sealedfmt.ParseEpochID(v.Record.EpochID)
		if !ok {
			t.Fatalf("epoch id %q", v.Record.EpochID)
		}
		e := &standInEpoch{name: name, id: id, createdAt: v.Record.CreatedAt, sealNotAfter: v.Record.SealNotAfter,
			openNotAfter: v.Record.OpenNotAfter, private: map[string]hpke.PrivateKey{}, public: map[string][]byte{},
			keyIDs: map[string]string{}}
		for suite, k := range v.Suites {
			private := mustHex(t, k.PrivateHex)
			var key hpke.PrivateKey
			if suite == sealedfmt.SuiteX25519 {
				key, err = hpke.DHKEM(ecdh.X25519()).NewPrivateKey(private)
			} else {
				key, err = hpke.MLKEM768X25519().NewPrivateKey(private)
			}
			if err != nil {
				t.Fatal(err)
			}
			e.private[suite] = key
			e.public[suite], _ = base64.StdEncoding.DecodeString(k.PublicB64)
			e.keyIDs[suite] = k.ID
		}
		e.signing = ed25519.NewKeyFromSeed(mustHex(t, v.ResultSigning.SeedHex))
		out[name] = e
	}
	return out
}

func mustHex(t *testing.T, text string) []byte {
	t.Helper()
	raw, err := hex.DecodeString(text)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// standInJob is a batch the stand-in holds: its header and enc, the requests
// it opened, the epoch it was sealed to.
type standInJob struct {
	batch    sealedfmt.Batch
	requests [][]byte
	epoch    *standInEpoch
	ended    bool
	deleted  bool
}

// seenRequest is a request the stand-in received.
type seenRequest struct {
	method string
	path   string
	query  string
	header http.Header
	body   []byte
}

// standInAnswer answers one request in place of the stand-in's own answer.
type standInAnswer func(w http.ResponseWriter, r *http.Request, body []byte)

type standIn struct {
	t        *testing.T
	mu       sync.Mutex
	epochs   map[string]*standInEpoch
	current  *standInEpoch
	envelope []byte
	jobs     map[string]*standInJob
	seen     []seenRequest
	creates  []standInAnswer
	reads    []standInAnswer
	deletes  []standInAnswer
	onKey    func()
	onCreate func(body []byte)
	poolRun  string
	server   *httptest.Server
}

func newStandIn(t *testing.T) *standIn {
	t.Helper()
	s := &standIn{t: t, epochs: loadStandInEpochs(t), envelope: []byte(`{"document":"stand-in"}`), jobs: map[string]*standInJob{}, poolRun: "9-1"}
	s.current = s.epochs["epoch"]
	s.server = httptest.NewServer(http.HandlerFunc(s.handle))
	t.Cleanup(s.server.Close)
	return s
}

// client is a client of the stand-in, with no retries of its own and no
// telemetry.
func (s *standIn) client(t *testing.T, apiKey string) *Client {
	t.Helper()
	retries, telemetry := 0, false
	c, err := NewClient(Options{APIKey: apiKey, BaseURL: s.server.URL + "/v1", MaxRetries: &retries, Telemetry: &telemetry})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// fakeClock is the flows' clock and pause: a pause moves the clock, and is
// recorded.
type fakeClock struct {
	mu     sync.Mutex
	now    time.Time
	pauses []time.Duration
}

func (c *fakeClock) time() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) sleep(ctx context.Context, d time.Duration) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.pauses = append(c.pauses, d)
	c.now = c.now.Add(d)
	return ctx.Err()
}

func (c *fakeClock) slept() []time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]time.Duration(nil), c.pauses...)
}

// standInChecker hands out the stand-in's current epoch, for the tests of what
// comes after the checks. The checks have their own tests.
type standInChecker struct {
	s      *standIn
	mu     sync.Mutex
	checks int
}

func (c *standInChecker) ready() error { return nil }

func (c *standInChecker) check(_ context.Context, envelope []byte, _ time.Time, suites []string) (checkedSealingKey, error) {
	if !bytes.Equal(envelope, c.s.envelope) {
		c.s.t.Errorf("the checker was given %q", envelope)
	}
	c.mu.Lock()
	c.checks++
	c.mu.Unlock()
	c.s.mu.Lock()
	defer c.s.mu.Unlock()
	return c.s.current.checked(suites), nil
}

func (c *standInChecker) decide(_ context.Context, _ checkedSealingKey, _ func() time.Time, seal func() error) error {
	return seal()
}

// world is a test's stand-in, its clock and its checker, and the runtime of
// the sealed flows over them.
type world struct {
	t       *testing.T
	s       *standIn
	clock   *fakeClock
	checker *standInChecker
	dir     string
}

func newWorld(t *testing.T) *world {
	t.Helper()
	s := newStandIn(t)
	return &world{t: t, s: s, clock: &fakeClock{now: time.Unix(standInNow, 0)}, checker: &standInChecker{s: s}, dir: t.TempDir()}
}

// runtime is a fresh process's view of the world: a new client of the
// stand-in with apiKey.
func (w *world) runtime(apiKey string) *sealedRuntime {
	return &sealedRuntime{client: w.s.client(w.t, apiKey), checker: w.checker, now: w.clock.time, sleep: w.clock.sleep}
}

// batches is the batch API of a fresh process.
func (w *world) batches() *Batches {
	r := w.runtime(standInAPIKey)
	return &Batches{client: r.client, runtime: r}
}

func (w *world) path(name string) string { return filepath.Join(w.dir, name) }

// testRequests are the requests the tests seal.
var testRequests = []BatchRequest{
	{CustomID: "a", Body: map[string]any{"messages": []any{map[string]any{"role": "user", "content": "one"}}}},
	{CustomID: "b", Body: map[string]any{"messages": []any{map[string]any{"role": "user", "content": "two <&>"}}}},
	{CustomID: "c", Body: json.RawMessage(`{"messages":[{"role":"user","content":"three"}]}`)},
}

func (w *world) request(jobFile string) SealedBatchRequest {
	return SealedBatchRequest{Endpoint: "/v1/chat/completions", Model: "vendor/model-1", Requests: testRequests, JobFile: jobFile}
}

func (w *world) create(jobFile string) (*SealedBatchJob, error) {
	return w.batches().Create(context.Background(), w.request(jobFile))
}

// posts are the bodies of every create the stand-in received.
func (s *standIn) posts() [][]byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out [][]byte
	for _, r := range s.seen {
		if r.method == http.MethodPost {
			out = append(out, r.body)
		}
	}
	return out
}

func (s *standIn) requests() []seenRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]seenRequest(nil), s.seen...)
}

func (s *standIn) queue(list *[]standInAnswer, answers ...standInAnswer) {
	s.mu.Lock()
	defer s.mu.Unlock()
	*list = append(*list, answers...)
}

func (s *standIn) job(id string) *standInJob {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.jobs[id]
}

// --- what the enclave does -----------------------------------------------------

func ownerOf(r *http.Request) string {
	sum := sha256.Sum256([]byte(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")))
	return hex.EncodeToString(sum[:])
}

// openCreate opens a sealed create as the enclave does: it reads the body,
// builds the header for the caller, opens the requests in order, and keeps
// the job under its id.
func (s *standIn) openCreate(body []byte, owner string) *standInJob {
	s.t.Helper()
	created, err := sealedfmt.ParseCreate(body)
	if err != nil {
		s.t.Fatalf("the stand-in cannot read the create: %v", err)
	}
	header, err := created.Header(owner)
	if err != nil {
		s.t.Fatal(err)
	}
	raw, err := header.Encode()
	if err != nil {
		s.t.Fatal(err)
	}
	var epoch *standInEpoch
	for _, e := range s.epochs {
		if e.keyIDs[created.Seal.Suite] == created.Seal.KeyID {
			epoch = e
		}
	}
	if epoch == nil {
		s.t.Fatal("the create names no epoch's key")
	}
	recipient, err := hpke.NewRecipient(created.Seal.Enc, epoch.private[created.Seal.Suite], hpke.HKDFSHA256(), hpke.AES256GCM(), raw)
	if err != nil {
		s.t.Fatal(err)
	}
	opened := make([][]byte, 0, len(created.Requests))
	for i, ciphertext := range created.Requests {
		aad, _ := sealedfmt.ItemAAD(int64(i))
		plaintext, err := recipient.Open(aad, ciphertext)
		if err != nil {
			s.t.Fatalf("request %d does not open: %v", i, err)
		}
		opened = append(opened, plaintext)
	}
	batch, err := sealedfmt.NewBatch(raw, created.Seal.Enc)
	if err != nil {
		s.t.Fatal(err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if job, ok := s.jobs[batch.ID]; ok {
		return job
	}
	job := &standInJob{batch: batch, requests: opened, epoch: epoch}
	s.jobs[batch.ID] = job
	return job
}

// sealObject is the seal object of an answer about job, its receipt signed by
// signer (the job's epoch when nil).
func (s *standIn) sealObject(job *standInJob, signer *standInEpoch) json.RawMessage {
	if signer == nil {
		signer = job.epoch
	}
	message, _ := sealedfmt.ReceiptMessage(job.batch.ID, job.batch.HeaderHash)
	var receipt [sealedfmt.SignatureSize]byte
	copy(receipt[:], signer.sign(message))
	raw, _ := sealedfmt.SealObject{Epoch: job.epoch.id, HeaderHash: job.batch.HeaderHash, Receipt: receipt}.Encode()
	return raw
}

// refusal is a signed refusal of job's body.
func (s *standIn) refusal(job *standInJob, reason string, signer *standInEpoch) json.RawMessage {
	if signer == nil {
		signer = job.epoch
	}
	message, _ := sealedfmt.RefusalMessage(job.batch.ID, job.batch.HeaderHash, reason)
	var sig [sealedfmt.SignatureSize]byte
	copy(sig[:], signer.sign(message))
	raw, _ := sealedfmt.Refusal{BatchID: job.batch.ID, Epoch: job.epoch.id, Reason: reason, Sig: sig}.Encode()
	return raw
}

// sealTo seals one single-shot message to a result key.
func sealTo(t *testing.T, suite string, public, info, plaintext []byte) ([]byte, []byte) {
	t.Helper()
	kem := hpke.DHKEM(ecdh.X25519())
	if suite == sealedfmt.SuiteXWing {
		kem = hpke.MLKEM768X25519()
	}
	key, err := kem.NewPublicKey(public)
	if err != nil {
		t.Fatal(err)
	}
	enc, sender, err := hpke.NewSender(key, hpke.HKDFSHA256(), hpke.AES256GCM(), info)
	if err != nil {
		t.Fatal(err)
	}
	ciphertext, err := sender.Seal(nil, plaintext)
	if err != nil {
		t.Fatal(err)
	}
	return enc, ciphertext
}

// detail is a validation error's sealed detail for job, of plaintext; for
// another batch's info and signature when forBatch is given, and with other
// bytes in place of the enc, signed over all the same, when encInPlace is.
func (s *standIn) detail(job *standInJob, plaintext []byte, forBatch *standInJob, encInPlace []byte) json.RawMessage {
	target := job
	if forBatch != nil {
		target = forBatch
	}
	info, _ := sealedfmt.DetailInfo(target.batch.ID, target.batch.HeaderHash)
	enc, ciphertext := sealTo(s.t, job.batch.Header.ResultSuite, job.batch.Header.ResultKey, info, plaintext)
	if encInPlace != nil {
		enc = encInPlace
	}
	message, _ := sealedfmt.DetailSignatureInput(target.batch.ID, target.batch.HeaderHash, enc, ciphertext)
	var sig [sealedfmt.SignatureSize]byte
	copy(sig[:], job.epoch.sign(message))
	raw, err := sealedfmt.Detail{Enc: enc, Ciphertext: ciphertext, Sig: sig}.Encode()
	if err != nil {
		s.t.Fatal(err)
	}
	return raw
}

// plaintext is the answer of request index of job: today's result object,
// echoing the request's body.
func (s *standIn) plaintext(job *standInJob, index int) []byte {
	var request struct {
		CustomID string          `json:"custom_id"`
		Body     json.RawMessage `json:"body"`
	}
	if err := json.Unmarshal(job.requests[index], &request); err != nil {
		s.t.Fatal(err)
	}
	out, _ := json.Marshal(map[string]any{
		"custom_id": request.CustomID,
		"response":  map[string]any{"status_code": 200, "body": map[string]any{"echo": request.Body}},
		"error":     nil,
	})
	return out
}

func (s *standIn) runOf(job *standInJob) string {
	if job.batch.Header.Pool != nil {
		return s.poolRun
	}
	return ""
}

// answerOptions make an answer no enclave makes.
type answerOptions struct {
	signer     *standInEpoch
	run        *string
	plaintext  []byte
	encInPlace []byte
	sealTo     []byte
	count      int64
}

// answer is the answer of index of job as returned, sealed to its result key
// and signed.
func (s *standIn) answer(job *standInJob, index int, o answerOptions) json.RawMessage {
	signer := o.signer
	if signer == nil {
		signer = job.epoch
	}
	run := s.runOf(job)
	if o.run != nil {
		run = *o.run
	}
	count := job.batch.Header.Count
	if o.count != 0 {
		count = o.count
	}
	plaintext := o.plaintext
	if plaintext == nil {
		plaintext = s.plaintext(job, index)
	}
	public := job.batch.Header.ResultKey
	if o.sealTo != nil {
		public = o.sealTo
	}
	info, err := sealedfmt.AnswerInfo(job.batch.ID, job.batch.HeaderHash, int64(index), count, run)
	if err != nil {
		s.t.Fatal(err)
	}
	enc, ciphertext := sealTo(s.t, job.batch.Header.ResultSuite, public, info, plaintext)
	if o.encInPlace != nil {
		enc = o.encInPlace
	}
	message, err := sealedfmt.AnswerSignatureInput(job.batch.ID, job.batch.HeaderHash, int64(index), count, run, enc, ciphertext)
	if err != nil {
		s.t.Fatal(err)
	}
	var sig [sealedfmt.SignatureSize]byte
	copy(sig[:], signer.sign(message))
	raw, err := sealedfmt.Answer{Index: int64(index), Run: run, Enc: enc, Ciphertext: ciphertext, Sig: sig}.EncodeReturned()
	if err != nil {
		s.t.Fatal(err)
	}
	return raw
}

// summary is job's final summary, signed by signer (the job's epoch when nil),
// with change made to it before it is signed.
func (s *standIn) summary(job *standInJob, signer *standInEpoch, change func(*sealedfmt.Summary)) json.RawMessage {
	if signer == nil {
		signer = job.epoch
	}
	count := job.batch.Header.Count
	summary := sealedfmt.Summary{
		BatchID: job.batch.ID, HeaderHash: job.batch.HeaderHash, Epoch: job.epoch.id, Status: "completed",
		Count: count, Completed: count, CreatedAt: standInNow, FinalizedAt: standInNow + 600, EndedAt: standInNow + 600,
		Usage: sealedfmt.Usage{PromptTokens: 10, CompletionTokens: 20, CostMicrodollars: 30},
	}
	if job.batch.Header.Pool != nil {
		items := "0"
		if count > 1 {
			items = "0-" + strconv.FormatInt(count-1, 10)
		}
		summary.Kept = []sealedfmt.Kept{{Run: s.poolRun, Items: items}}
	}
	if change != nil {
		change(&summary)
	}
	placeholder, err := summary.Encode()
	if err != nil {
		s.t.Fatal(err)
	}
	message, err := sealedfmt.SummarySignatureInput(job.batch.ID, placeholder)
	if err != nil {
		s.t.Fatal(err)
	}
	copy(summary.Sig[:], signer.sign(message))
	stored, err := summary.Encode()
	if err != nil {
		s.t.Fatal(err)
	}
	return stored
}

// finishedRead is a read of job once it has ended: its summary and answers.
func (s *standIn) finishedRead(job *standInJob, answers []json.RawMessage, summary json.RawMessage) []byte {
	if answers == nil {
		for i := range job.batch.Header.Count {
			answers = append(answers, s.answer(job, int(i), answerOptions{}))
		}
	}
	if summary == nil {
		summary = s.summary(job, nil, nil)
	}
	out, err := json.Marshal(map[string]any{
		"id": job.batch.ID, "object": "batch", "status": "completed", "sealed": true,
		"final": summary, "results": answers,
	})
	if err != nil {
		s.t.Fatal(err)
	}
	return out
}

// runningRead is a read of job while it runs, with its receipt.
func (s *standIn) runningRead(job *standInJob, signer *standInEpoch) []byte {
	out, _ := json.Marshal(map[string]any{
		"id": job.batch.ID, "object": "batch", "status": "in_progress", "sealed": true,
		"request_counts": map[string]any{"total": job.batch.Header.Count, "completed": 0, "failed": 0},
		"seal":           s.sealObject(job, signer),
	})
	return out
}

// --- the answers ------------------------------------------------------------------

func writeJSON(w http.ResponseWriter, status int, body []byte, headers ...string) {
	w.Header().Set("Content-Type", "application/json")
	for i := 0; i+1 < len(headers); i += 2 {
		w.Header().Set(headers[i], headers[i+1])
	}
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

// errorBody is the gateway's error answer for code.
func errorBody(code string, param any) []byte {
	out, _ := json.Marshal(map[string]any{"error": map[string]any{
		"message": code, "type": "invalid_request_error", "param": param, "code": code, "source": "router",
	}})
	return out
}

// answerWith answers with a fixed status and body.
func answerWith(status int, body []byte, headers ...string) standInAnswer {
	return func(w http.ResponseWriter, _ *http.Request, _ []byte) { writeJSON(w, status, body, headers...) }
}

// noAnswer drops the connection without an answer.
func noAnswer(w http.ResponseWriter, _ *http.Request, _ []byte) {
	conn, _, err := w.(http.Hijacker).Hijack()
	if err == nil {
		_ = conn.Close()
	}
}

// answerUnknownFieldSeal is today's answer, byte for byte, to a create that carries
// a seal block.
func answerUnknownFieldSeal(w http.ResponseWriter, _ *http.Request, _ []byte) {
	writeJSON(w, http.StatusBadRequest, []byte(`{"error":{"code":"bad_request","message":"unknown field \"seal\"","param":"seal","source":"router","type":"invalid_request_error"}}`))
}

// acceptButLose stores the create and drops the answer: the client never
// learns that it was accepted.
func (s *standIn) acceptButLose(w http.ResponseWriter, r *http.Request, body []byte) {
	s.openCreate(body, ownerOf(r))
	noAnswer(w, r, body)
}

func (s *standIn) accept(w http.ResponseWriter, r *http.Request, body []byte) {
	job := s.openCreate(body, ownerOf(r))
	out, _ := json.Marshal(map[string]any{
		"id": job.batch.ID, "object": "batch", "status": "validating", "sealed": true, "seal": s.sealObject(job, nil),
	})
	writeJSON(w, http.StatusAccepted, out)
}

// jobFor is the job a read or a delete names with its two headers, when they
// hash to its id and the caller is its owner.
func (s *standIn) jobFor(r *http.Request, id string) *standInJob {
	header, enc := r.Header.Get("TR-Sealed-Header"), r.Header.Get("TR-Sealed-Enc")
	if header == "" || enc == "" {
		return nil
	}
	batch, err := sealedfmt.BatchFromReadHeaders(header, enc)
	if err != nil || batch.ID != id || batch.Header.Owner != ownerOf(r) {
		return nil
	}
	return s.job(id)
}

func (s *standIn) handle(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		s.t.Errorf("the stand-in could not read a request: %v", err)
	}
	s.mu.Lock()
	s.seen = append(s.seen, seenRequest{method: r.Method, path: r.URL.Path, query: r.URL.RawQuery, header: r.Header.Clone(), body: body})
	s.mu.Unlock()
	pop := func(list *[]standInAnswer) standInAnswer {
		s.mu.Lock()
		defer s.mu.Unlock()
		if len(*list) == 0 {
			return nil
		}
		answer := (*list)[0]
		*list = (*list)[1:]
		return answer
	}
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/sealing-key":
		if r.Header.Get("Authorization") != "" {
			s.t.Error("the sealing key was fetched with a credential")
		}
		if s.onKey != nil {
			s.onKey()
		}
		writeJSON(w, http.StatusOK, s.envelope)
	case r.Method == http.MethodPost && r.URL.Path == batchesPath:
		if s.onCreate != nil {
			s.onCreate(body)
		}
		if answer := pop(&s.creates); answer != nil {
			answer(w, r, body)
			return
		}
		s.accept(w, r, body)
	case strings.HasPrefix(r.URL.Path, batchesPath+"/"):
		id := strings.TrimPrefix(r.URL.Path, batchesPath+"/")
		list := &s.reads
		if r.Method == http.MethodDelete {
			list = &s.deletes
		}
		if answer := pop(list); answer != nil {
			answer(w, r, body)
			return
		}
		job := s.jobFor(r, id)
		switch {
		case job == nil:
			writeJSON(w, http.StatusNotFound, errorBody("not_found", nil))
		case r.Method == http.MethodDelete:
			s.mu.Lock()
			job.deleted = true
			s.mu.Unlock()
			out, _ := json.Marshal(map[string]any{"id": id, "deleted": true})
			writeJSON(w, http.StatusOK, out)
		case job.deleted:
			writeJSON(w, http.StatusGone, errorBody("batch_deleted", nil))
		case job.ended:
			writeJSON(w, http.StatusOK, s.finishedRead(job, nil, nil))
		default:
			writeJSON(w, http.StatusOK, s.runningRead(job, nil))
		}
	default:
		writeJSON(w, http.StatusNotFound, errorBody("unknown_route", nil))
	}
}

// end makes job's read the finished read from now on.
func (s *standIn) end(job *standInJob) {
	s.mu.Lock()
	defer s.mu.Unlock()
	job.ended = true
}
