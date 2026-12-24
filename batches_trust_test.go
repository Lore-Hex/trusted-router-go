//go:build go1.26

package trustedrouter

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Lore-Hex/trusted-router-go/internal/sealedtrust"
	"github.com/Lore-Hex/trusted-router-go/internal/sigstorelink"
)

// The production checker in the sealed flows, over the shared vectors of the
// sealing key's checks: whole answers with their evidence, one case for each
// rule. Its own rules, its transport and its history are tested in
// internal/sealedtrust, and Sigstore's part in the module sealed/.

type keyDocumentCase struct {
	Variant string `json:"variant"`
	Answer  string `json:"answer_json"`
	List    string `json:"custody_list_json"`
	Bundle  string `json:"custody_bundle_json"`
	Expect  struct {
		Accepted   bool   `json:"accepted"`
		Check      int    `json:"check"`
		Rule       string `json:"rule"`
		Reason     string `json:"reason"`
		Epoch      string `json:"epoch_id"`
		Digest     string `json:"image_digest"`
		Issued     int64  `json:"list_issued_at"`
		Integrated int64  `json:"integrated_time"`
	} `json:"expect"`
}

type keyDocumentVectors struct {
	Set    string `json:"set"`
	About  string `json:"about"`
	Now    int64  `json:"now"`
	Policy struct {
		Audience     string   `json:"audience"`
		Kind         string   `json:"att_kind"`
		Issuer       string   `json:"issuer"`
		Project      string   `json:"project_number"`
		Account      string   `json:"service_account"`
		Models       []string `json:"hwmodels"`
		Schema       string   `json:"custody_list_schema"`
		Plane        string   `json:"custody_list_plane"`
		Signer       string   `json:"custody_signer_identity"`
		SignerIssuer string   `json:"custody_signer_issuer"`
		MediaType    string   `json:"bundle_media_type"`
		Margin       int64    `json:"seal_window_margin_seconds"`
	} `json:"policy"`
	JWKS  string `json:"jwks_json"`
	Root  string `json:"trusted_root_json"`
	Valid struct {
		Answer   string `json:"answer_json"`
		Document string `json:"document_json"`
		Binding  string `json:"binding_hex"`
		List     string `json:"custody_list_json"`
		Bundle   string `json:"custody_bundle_json"`
	} `json:"valid"`
	Cases []keyDocumentCase `json:"cases"`
}

func readKeyDocumentVectors(t *testing.T) keyDocumentVectors {
	t.Helper()
	var vectors keyDocumentVectors
	readBatchVector(t, "sealing-document.json", &vectors)
	if vectors.Set != "key document" || len(vectors.Cases) < 54 {
		t.Fatal("missing envelope cases")
	}
	return vectors
}

// evidence is a case's answer, list and bundle: what the case does not give
// is the valid one's.
func (v keyDocumentVectors) evidence(t *testing.T, variant string) (answer, list, bundle string) {
	t.Helper()
	for _, c := range v.Cases {
		if c.Variant == variant {
			return orWord(c.Answer, v.Valid.Answer), orWord(c.List, v.Valid.List), orWord(c.Bundle, v.Valid.Bundle)
		}
	}
	t.Fatalf("no case %s", variant)
	return "", "", ""
}

// recordedSigstore stands for the verifier of the module sealed/, which
// judges the same bundles for real. It has the vectors' word for each: a pair
// that a case does not break in the bundle was signed by the test Sigstore.
type recordedSigstore map[[sha256.Size]byte]bool

func pairKey(list, bundle []byte) [sha256.Size]byte {
	return sha256.Sum256(slices.Concat(list, []byte{0}, bundle))
}

func recordedVerdicts(t *testing.T, vectors keyDocumentVectors) recordedSigstore {
	t.Helper()
	recorded := recordedSigstore{}
	for _, c := range vectors.Cases {
		if !strings.HasPrefix(c.Expect.Rule, "bundle_") {
			_, list, bundle := vectors.evidence(t, c.Variant)
			recorded[pairKey([]byte(list), []byte(bundle))] = true
		}
	}
	return recorded
}

func (r recordedSigstore) Packaged() (sigstorelink.Root, error) { return r, nil }

func (r recordedSigstore) Refresh(context.Context, sigstorelink.Fetch) (sigstorelink.Root, error) {
	return r, nil
}

func (r recordedSigstore) Verify(list, bundle []byte, _, _ string) (int64, error) {
	if !r[pairKey(list, bundle)] {
		return 0, errors.New("not a pair the test Sigstore signed")
	}
	var signed struct {
		VerificationMaterial struct {
			TlogEntries []struct {
				IntegratedTime int64 `json:"integratedTime,string"`
			}
		}
	}
	if err := json.Unmarshal(bundle, &signed); err != nil {
		return 0, err
	}
	return signed.VerificationMaterial.TlogEntries[0].IntegratedTime, nil
}

const (
	primaryTrustHost = "https://trust.trustedrouter.com"
	mirrorTrustHost  = "https://trust.quill.lorehex.co"
	custodyListPath  = "/gcp/custody-accepted.json"
)

// trustNetwork answers the production checker's own fetches from memory. A
// page that is not there is a 404.
type trustNetwork struct {
	mu    sync.Mutex
	pages map[string]string
	seen  []*http.Request
	// onFetch, where set, runs before an answer.
	onFetch func(url string)
}

func (n *trustNetwork) RoundTrip(request *http.Request) (*http.Response, error) {
	n.mu.Lock()
	n.seen = append(n.seen, request)
	body, ok := n.pages[request.URL.String()]
	onFetch := n.onFetch
	n.mu.Unlock()
	if onFetch != nil {
		onFetch(request.URL.String())
	}
	if err := request.Context().Err(); err != nil {
		return nil, err
	}
	status := http.StatusOK
	if !ok {
		status = http.StatusNotFound
	}
	return &http.Response{StatusCode: status, Header: http.Header{}, Request: request,
		Body: io.NopCloser(strings.NewReader(body)), ContentLength: int64(len(body))}, nil
}

func (n *trustNetwork) fetches() []*http.Request {
	n.mu.Lock()
	defer n.mu.Unlock()
	return slices.Clone(n.seen)
}

func (n *trustNetwork) serve(host, list, bundle string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.pages[host+custodyListPath] = list
	n.pages[host+custodyListPath+".bundle"] = bundle
}

// trustedWorld is a world whose creates go through the production checker, on
// the vectors' valid evidence and at their clock.
type trustedWorld struct {
	*world
	vectors keyDocumentVectors
	network *trustNetwork
	runtime *sealedRuntime
}

func newTrustedWorld(t *testing.T) *trustedWorld {
	t.Helper()
	vectors := readKeyDocumentVectors(t)
	w := newWorld(t)
	w.clock.now = time.Unix(vectors.Now, 0)
	w.s.envelope = []byte(vectors.Valid.Answer)
	network := &trustNetwork{pages: map[string]string{sealedtrust.KeySetURL: vectors.JWKS}}
	network.serve(primaryTrustHost, vectors.Valid.List, vectors.Valid.Bundle)
	network.serve(mirrorTrustHost, vectors.Valid.List, vectors.Valid.Bundle)
	runtime := w.runtime(standInAPIKey)
	runtime.checker = productionChecker{sealedtrust.New(sealedtrust.Config{
		Source:    recordedVerdicts(t, vectors),
		Transport: func() (http.RoundTripper, error) { return network, nil },
	})}
	return &trustedWorld{world: w, vectors: vectors, network: network, runtime: runtime}
}

func (w *trustedWorld) create(ctx context.Context, path string) (*SealedBatchJob, error) {
	return (&Batches{client: w.runtime.client, runtime: w.runtime}).Create(ctx, w.request(path))
}

// keyFetches is how many times the sealing key was fetched.
func (w *trustedWorld) keyFetches() int {
	n := 0
	for _, request := range w.s.requests() {
		if request.path == sealingKeyPath {
			n++
		}
	}
	return n
}

// refused creates a batch that has to be refused by the sealing key's check
// step for reason, and checks that nothing was sealed, written or sent.
func (w *trustedWorld) refused(t *testing.T, ctx context.Context, step int, reason string) error {
	t.Helper()
	path := w.path("refused.sealed.json")
	_, err := w.create(ctx, path)
	e := asSealedError(t, err)
	if e.Kind != SealedErrorSealingKey || e.Step != step || e.Reason != reason {
		t.Fatalf("got %v, want check %d to refuse with %s", err, step, reason)
	}
	if fileExists(path) || fileExists(bodyPathOf(path)) || len(w.s.posts()) != 0 {
		t.Error("something was written or sent")
	}
	return err
}

// The reasons that the client words in another way than the vectors do.
var clientReasons = map[string]string{
	"envelope_unknown_field":         "invalid_envelope",
	"envelope_missing_field":         "invalid_envelope",
	"custody_list_signature_invalid": "custody_signature_invalid",
	"custody_list_unsorted_digests":  "invalid_custody_list",
	"seal_window_margin":             "seal_window",
}

func TestKeyDocumentVectors(t *testing.T) {
	vectors := readKeyDocumentVectors(t)
	j := sharedJob(t, "x25519_sealed")
	framed := binary.BigEndian.AppendUint32([]byte("trustedrouter-sealed-v1/sealing-key-document\x00"), uint32(len(vectors.Valid.Document)))
	sum := sha256.Sum256(append(framed, vectors.Valid.Document...))
	if !bytes.Equal(mustHex(t, vectors.Valid.Binding), sum[:]) || !json.Valid([]byte(vectors.JWKS)) || !json.Valid([]byte(vectors.Root)) {
		t.Fatal("incomplete document or incorrect binding")
	}
	if !bytes.Equal(j.KeyEvidence.Document, []byte(vectors.Valid.Document)) || !bytes.Equal(j.KeyEvidence.CustodyList, []byte(vectors.Valid.List)) ||
		!bytes.Equal(j.KeyEvidence.CustodyBundle, []byte(vectors.Valid.Bundle)) || j.KeyEvidence.Att != documentText(documentObject([]byte(vectors.Valid.Answer))["att"]) {
		t.Fatal("the job file holds different evidence")
	}
	for _, c := range vectors.Cases {
		t.Run(c.Variant, func(t *testing.T) {
			answer, list, bundle := vectors.evidence(t, c.Variant)
			if c.Expect.Rule == "document_form" {
				// The job file's reader checks the document's form too.
				changed := j
				raw, err := base64.StdEncoding.DecodeString(documentText(documentObject([]byte(answer))["document"]))
				if err != nil {
					t.Fatal(err)
				}
				changed.KeyEvidence.Document = raw
				if _, err = decodeJobFile(encodeJobFile(changed)); asSealedError(t, err).Reason != "job_file_epoch_mismatch" {
					t.Fatalf("unexpected document verdict: %v", err)
				}
			}
			w := newTrustedWorld(t)
			w.s.envelope = []byte(answer)
			w.network.serve(primaryTrustHost, list, bundle)
			w.network.serve(mirrorTrustHost, list, bundle)
			if !c.Expect.Accepted {
				reason := orWord(clientReasons[c.Expect.Reason], c.Expect.Reason)
				if c.Expect.Rule == "bundle_form" {
					reason = "invalid_custody_bundle"
				}
				w.refused(t, context.Background(), c.Expect.Check, reason)
				return
			}
			path := w.path("accepted.sealed.json")
			if _, err := w.create(context.Background(), path); err != nil {
				t.Fatal(err)
			}
			saved := readJob(t, path)
			if saved.Epoch.ID != c.Expect.Epoch || saved.State != SealedStateAccepted ||
				string(saved.KeyEvidence.CustodyList) != list || string(saved.KeyEvidence.CustodyBundle) != bundle ||
				saved.KeyEvidence.Att != documentText(documentObject([]byte(answer))["att"]) {
				t.Errorf("the job was sealed to epoch %s and is %s", saved.Epoch.ID, saved.State)
			}
		})
	}
}

// The evidence comes over the checker's own transport: with no credential of
// the caller's, from Google and the two trust hosts and nowhere else.
func TestTheTrustFetchesCarryNothingOfTheCaller(t *testing.T) {
	w := newTrustedWorld(t)
	w.runtime.client.headers["X-Mine"] = "a header of the caller's"
	if _, err := w.create(context.Background(), w.path("fetches.sealed.json")); err != nil {
		t.Fatal(err)
	}
	want := []string{
		sealedtrust.KeySetURL,
		primaryTrustHost + custodyListPath, primaryTrustHost + custodyListPath + ".bundle",
		mirrorTrustHost + custodyListPath, mirrorTrustHost + custodyListPath + ".bundle",
	}
	var got []string
	for _, request := range w.network.fetches() {
		got = append(got, request.URL.String())
		var names []string
		for name, values := range request.Header {
			names = append(names, name)
			if strings.Contains(strings.Join(values, " "), standInAPIKey) {
				t.Errorf("%s was sent the API key", request.URL.Host)
			}
		}
		slices.Sort(names)
		if !slices.Equal(names, []string{"Accept", "Accept-Encoding", "User-Agent"}) || request.Method != http.MethodGet {
			t.Errorf("%s %s has the headers %v", request.Method, request.URL, names)
		}
	}
	if !slices.Equal(got, want) {
		t.Errorf("fetched %v, want %v", got, want)
	}
}

// A base URL can hold a user and a password, which net/http sends where a
// request has no other credential. The GET of the sealing key does not send
// them, and the create goes to the same address as before.
func TestTheSealingKeyIsFetchedWithoutTheUserOfTheAddress(t *testing.T) {
	w := newTrustedWorld(t)
	w.runtime.client.baseURL = strings.Replace(w.runtime.client.baseURL, "://", "://user:placeholder@", 1)
	if _, err := w.create(context.Background(), w.path("user.sealed.json")); err != nil {
		t.Fatal(err)
	}
	for _, request := range w.s.requests() {
		want := "Bearer " + standInAPIKey
		if request.path == sealingKeyPath {
			want = ""
		}
		if got := request.header.Get("Authorization"); got != want {
			t.Errorf("%s %s was sent another authorization than %q", request.method, request.path, want)
		}
	}
	if w.keyFetches() != 1 || len(w.s.posts()) != 1 {
		t.Errorf("the key was fetched %d times, and %d creates were sent", w.keyFetches(), len(w.s.posts()))
	}
}

// A clock that the test sets: one time for each reading, and the last one
// from then on.
func scriptedClock(times ...int64) func() time.Time {
	var mu sync.Mutex
	return func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		now := times[0]
		if len(times) > 1 {
			times = times[1:]
		}
		return time.Unix(now, 0)
	}
}

// The caller's own code, which may wait, runs before the sealing key is
// fetched. None of it comes between the decision to seal and the last seal.
func TestTheRequestsAreSerializedBeforeTheKeyIsFetched(t *testing.T) {
	w := newTrustedWorld(t)
	serialized := 0
	body := callersBody(func() {
		serialized++
		if n := w.keyFetches(); n != 0 {
			t.Errorf("a request was serialized after %d fetches of the sealing key", n)
		}
	})
	request := w.request(w.path("order.sealed.json"))
	request.Requests = []BatchRequest{{CustomID: "a", Body: body}, {CustomID: "b", Body: body}, {CustomID: "c", Body: body}}
	if _, err := (&Batches{client: w.runtime.client, runtime: w.runtime}).Create(context.Background(), request); err != nil {
		t.Fatal(err)
	}
	if serialized != 3 || w.keyFetches() != 1 {
		t.Errorf("%d requests were serialized, and the sealing key was fetched %d times", serialized, w.keyFetches())
	}
}

// callersBody is a request's body with code of the caller's.
type callersBody func()

func (b callersBody) MarshalJSON() ([]byte, error) { b(); return []byte("{}"), nil }

// That code can change the caller's requests while they are serialized. The
// job file has the custom_id that each was sealed with.
func TestTheJobFileHasTheCustomIDsThatWereSealed(t *testing.T) {
	w := newTrustedWorld(t)
	path := w.path("ids.sealed.json")
	request := w.request(path)
	requests := []BatchRequest{{CustomID: "one", Body: map[string]any{}}, {CustomID: "two"}, {CustomID: "three", Body: map[string]any{}}}
	requests[1].Body = callersBody(func() {
		requests[0].CustomID, requests[1].CustomID, requests[2].CustomID = "changed", "changed", "changed in time"
	})
	request.Requests = requests
	if _, err := (&Batches{client: w.runtime.client, runtime: w.runtime}).Create(context.Background(), request); err != nil {
		t.Fatal(err)
	}
	job := readJob(t, path)
	var sealed []string
	for _, item := range w.s.job(job.BatchID).requests {
		sealed = append(sealed, documentText(documentObject(item)["custom_id"]))
	}
	if want := []string{"one", "two", "changed in time"}; !slices.Equal(sealed, want) || !slices.Equal(job.CustomIDs, want) {
		t.Errorf("sealed %q, and the job file has %q", sealed, job.CustomIDs)
	}
}

// watchedRandom is a program's own source of randomness. It reports each
// reading while watch is set.
type watchedRandom struct {
	io.Reader
	watch  atomic.Bool
	report func()
}

func (r *watchedRandom) Read(p []byte) (int, error) {
	if r.watch.Load() {
		r.report()
	}
	return r.Reader.Read(p)
}

// A program can put its own code in place of rand.Reader. It does not run
// either from the first fetch of the key's evidence until the batch is sent.
func TestNoRandomnessIsReadAfterTheKeyIsFetched(t *testing.T) {
	w := newTrustedWorld(t)
	before := rand.Reader
	defer func() { rand.Reader = before }()
	source := &watchedRandom{Reader: before, report: func() { t.Errorf("read at\n%s", debug.Stack()) }}
	rand.Reader = source
	w.network.onFetch = func(string) { source.watch.Store(true) }
	sent := false
	w.s.onCreate = func([]byte) { sent = source.watch.Swap(false) }
	if _, err := w.create(context.Background(), w.path("random.sealed.json")); err != nil {
		t.Fatal(err)
	}
	if !sent {
		t.Error("the source was not watched until the batch was sent")
	}
}

// What expires between a key's check and the decision is caught there, before
// anything is sealed: the key step then runs once more, from the GET.
func TestARefusedDecisionTakesFreshEvidenceOnce(t *testing.T) {
	expiring := func(w *trustedWorld) string {
		answer, _, _ := w.vectors.evidence(t, "token_expiring_one_second_after_now")
		return answer
	}
	t.Run("fresh evidence is sealed to", func(t *testing.T) {
		w := newTrustedWorld(t)
		w.s.envelope = []byte(expiring(w))
		// Checked at now, decided a second later. The gateway then has a
		// token that still holds.
		w.runtime.now = scriptedClock(w.vectors.Now, w.vectors.Now+1)
		w.network.onFetch = func(string) {
			w.s.mu.Lock()
			defer w.s.mu.Unlock()
			w.s.envelope = []byte(w.vectors.Valid.Answer)
		}
		path := w.path("again.sealed.json")
		if _, err := w.create(context.Background(), path); err != nil {
			t.Fatal(err)
		}
		if att := documentText(documentObject([]byte(w.vectors.Valid.Answer))["att"]); readJob(t, path).KeyEvidence.Att != att || w.keyFetches() != 2 {
			t.Errorf("the key was fetched %d times", w.keyFetches())
		}
	})
	t.Run("once only", func(t *testing.T) {
		w := newTrustedWorld(t)
		w.s.envelope = []byte(expiring(w))
		// Every check passes at now and every decision comes too late.
		w.runtime.now = scriptedClock(w.vectors.Now, w.vectors.Now+1, w.vectors.Now, w.vectors.Now+1)
		w.refused(t, context.Background(), 2, "token_expired")
		if w.keyFetches() != 2 {
			t.Errorf("the key was fetched %d times", w.keyFetches())
		}
	})
	t.Run("the last look comes after the encapsulation", func(t *testing.T) {
		w := newTrustedWorld(t)
		w.s.envelope = []byte(expiring(w))
		// The decision's first look passes and its second does not, twice.
		now := w.vectors.Now
		w.runtime.now = scriptedClock(now, now, now+1, now, now, now+1)
		w.refused(t, context.Background(), 2, "token_expired")
		if w.keyFetches() != 2 {
			t.Errorf("the key was fetched %d times", w.keyFetches())
		}
	})
	t.Run("a newer list that holds meanwhile", func(t *testing.T) {
		w := newTrustedWorld(t)
		// The mirror's list was issued 301 seconds ahead of the check's
		// clock, and 300 ahead of the decision's.
		_, list, bundle := w.vectors.evidence(t, "list_issued_301_seconds_ahead")
		w.network.serve(mirrorTrustHost, list, bundle)
		w.runtime.now = scriptedClock(w.vectors.Now, w.vectors.Now+1)
		path := w.path("newer.sealed.json")
		if _, err := w.create(context.Background(), path); err != nil {
			t.Fatal(err)
		}
		if string(readJob(t, path).KeyEvidence.CustodyList) != list || w.keyFetches() != 2 {
			t.Errorf("the job was sealed on another list after %d fetches of the key", w.keyFetches())
		}
	})
}

// scriptedChecker refuses the decisions with errs, one after the other, and
// passes once there is none left.
type scriptedChecker struct {
	*standInChecker
	errs   []error
	sealed int
}

func (c *scriptedChecker) decide(_ context.Context, _ checkedSealingKey, _ func() time.Time, seal func() error) error {
	if len(c.errs) > 0 {
		err := c.errs[0]
		c.errs = c.errs[1:]
		return err
	}
	c.sealed++
	return seal()
}

func TestOnlyADecisionThatFreshEvidenceCanChangeIsMadeAgain(t *testing.T) {
	refusal := func(step int, reason string) error { return sealingKeyError(step, reason, reason) }
	for _, test := range []struct {
		name   string
		errs   []error
		checks int
		reason string
	}{
		{"superseded once", []error{refusal(4, "custody_list_superseded")}, 2, ""},
		{"superseded twice", []error{refusal(4, "custody_list_superseded"), refusal(4, "sigstore_root_changed")}, 2, "sigstore_root_changed"},
		{"lists that disagree", []error{refusal(4, "custody_list_conflict")}, 1, "custody_list_conflict"},
		{"a key that cannot be sealed to", []error{refusal(3, "invalid_document")}, 1, "invalid_document"},
		{"another failure", []error{requestError("no_randomness", "none", -1, nil)}, 1, "no_randomness"},
	} {
		t.Run(test.name, func(t *testing.T) {
			w := newWorld(t)
			checker := &scriptedChecker{standInChecker: w.checker, errs: test.errs}
			r := w.runtime(standInAPIKey)
			r.checker = checker
			path := w.path("scripted.sealed.json")
			_, err := (&Batches{client: r.client, runtime: r}).Create(context.Background(), w.request(path))
			if w.checker.checks != test.checks {
				t.Errorf("the key was checked %d times, want %d", w.checker.checks, test.checks)
			}
			if test.reason == "" {
				if err != nil || checker.sealed != 1 {
					t.Errorf("sealed %d times: %v", checker.sealed, err)
				}
				return
			}
			if asSealedError(t, err).Reason != test.reason || checker.sealed != 0 || fileExists(path) || len(w.s.posts()) != 0 {
				t.Errorf("sealed %d times: %v", checker.sealed, err)
			}
		})
	}
}

// The caller's context ends the create in each of its waits before the seal,
// and nothing is sealed, written or sent.
func TestTheCallersContextEndsTheKeyStep(t *testing.T) {
	for _, test := range []struct {
		name string
		step int
		arm  func(*trustedWorld, context.CancelFunc)
	}{
		{"while the sealing key is fetched", 1, func(w *trustedWorld, cancel context.CancelFunc) {
			w.s.server.Config.Handler = http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
				cancel()
				<-r.Context().Done()
			})
		}},
		{"while the key set is fetched", 2, func(w *trustedWorld, cancel context.CancelFunc) {
			w.network.onFetch = func(url string) {
				if url == sealedtrust.KeySetURL {
					cancel()
				}
			}
		}},
		{"while a trust host is asked", 4, func(w *trustedWorld, cancel context.CancelFunc) {
			w.network.onFetch = func(url string) {
				if strings.HasPrefix(url, primaryTrustHost) {
					cancel()
				}
			}
		}},
		{"before the decision", 6, func(w *trustedWorld, cancel context.CancelFunc) {
			w.runtime.checker = &latelyCanceled{sealingKeyChecker: w.runtime.checker, cancel: cancel}
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			w := newTrustedWorld(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			test.arm(w, cancel)
			if err := w.refused(t, ctx, test.step, "canceled"); !errors.Is(err, context.Canceled) {
				t.Errorf("the error is not the context's: %v", err)
			}
		})
	}
	t.Run("the create's own time", func(t *testing.T) {
		w := newTrustedWorld(t)
		w.network.onFetch = func(string) { time.Sleep(60 * time.Millisecond) }
		request := w.request(w.path("late.sealed.json"))
		request.Timeout = 30 * time.Millisecond
		_, err := (&Batches{client: w.runtime.client, runtime: w.runtime}).Create(context.Background(), request)
		if e := asSealedError(t, err); e.Kind != SealedErrorSealingKey || e.Reason != "timeout" || !errors.Is(err, context.DeadlineExceeded) || len(w.s.posts()) != 0 {
			t.Fatalf("%+v", e)
		}
	})
}

// latelyCanceled ends the caller's context once the key has been checked.
type latelyCanceled struct {
	sealingKeyChecker
	cancel context.CancelFunc
}

func (c *latelyCanceled) decide(ctx context.Context, key checkedSealingKey, now func() time.Time, seal func() error) error {
	c.cancel()
	return c.sealingKeyChecker.decide(ctx, key, now, seal)
}

// One check of a process sees what the others accepted: two clients share one
// history.
func TestAnOlderListIsRefusedAfterANewerOne(t *testing.T) {
	w := newTrustedWorld(t)
	_, list, bundle := w.vectors.evidence(t, "list_issued_300_seconds_ahead")
	w.network.serve(primaryTrustHost, list, bundle)
	if _, err := w.create(context.Background(), w.path("first.sealed.json")); err != nil {
		t.Fatal(err)
	}
	sent := len(w.s.posts())
	w.network.serve(primaryTrustHost, w.vectors.Valid.List, w.vectors.Valid.Bundle)
	second := w.world.runtime(standInAPIKey)
	second.checker = w.runtime.checker
	path := w.path("second.sealed.json")
	_, err := (&Batches{client: second.client, runtime: second}).Create(context.Background(), w.request(path))
	if e := asSealedError(t, err); e.Step != 4 || e.Reason != "custody_list_rollback" || fileExists(path) || len(w.s.posts()) != sent {
		t.Fatalf("%+v", e)
	}
}

func TestTheChecksNameTheSDKsOwnAttestationSource(t *testing.T) {
	if sealedtrust.KeySetURL != GCPJWKSURI || sealedtrust.TokenIssuer != GCPIssuer {
		t.Error("the sealing key's token is checked with another key set or issuer than the gateway's attestation")
	}
}

// The answer of GET /sealing-key is read in the codings the request names, and
// refused past its limit as sent and as decoded.
func TestTheSealingKeysAnswerIsReadAsSent(t *testing.T) {
	w := newTrustedWorld(t)
	valid := w.vectors.Valid.Answer
	for _, test := range []struct {
		name, coding string
		status       int
		body         []byte
		reason       string
	}{
		{"as it is", "", 200, []byte(valid), ""},
		{"compressed", "gzip", 200, gzipped(t, []byte(valid)), ""},
		{"in another coding", "br", 200, []byte(valid), "invalid_envelope"},
		{"over its limit", "gzip", 200, gzipped(t, make([]byte, 1<<20+1)), "invalid_envelope"},
		{"a redirect", "", 302, nil, "sealing_key_unavailable"},
		{"an error that names a code", "", 503, errorBody("told_by_nobody_who_signs", nil), "sealing_key_unavailable"},
	} {
		t.Run(test.name, func(t *testing.T) {
			asked := ""
			w.s.server.Config.Handler = http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
				if r.URL.Path != sealingKeyPath || r.Header.Get("Authorization") != "" {
					t.Errorf("a request to %s", r.URL.Path)
				}
				asked = r.Header.Get("Accept-Encoding")
				if test.coding != "" {
					rw.Header().Set("Content-Encoding", test.coding)
				}
				if test.status == 302 {
					rw.Header().Set("Location", sealingKeyPath+"/elsewhere")
				}
				rw.WriteHeader(test.status)
				if _, err := rw.Write(test.body); err != nil {
					t.Log(err)
				}
			})
			answer, err := w.runtime.fetchSealingKey(context.Background())
			if asked != "identity, gzip, deflate" {
				t.Errorf("the request accepts %q", asked)
			}
			if test.reason == "" {
				if err != nil || string(answer) != valid {
					t.Fatalf("read %d bytes: %v", len(answer), err)
				}
				return
			}
			e := asSealedError(t, err)
			if e.Step != 1 || e.Reason != test.reason || strings.Contains(e.Error(), "told_by_nobody") {
				t.Fatalf("%+v", e)
			}
		})
	}
}

func gzipped(t *testing.T, raw []byte) []byte {
	t.Helper()
	var out bytes.Buffer
	w := gzip.NewWriter(&out)
	if _, err := w.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}
