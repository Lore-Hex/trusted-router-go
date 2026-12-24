//go:build go1.26

package sealedtrust

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/Lore-Hex/trusted-router-go/internal/sealedfmt"
	"github.com/Lore-Hex/trusted-router-go/internal/sigstorelink"
)

// The authorities of the tests: an issuer of attestation tokens in Google's
// place, and a signer of lists in Sigstore's. The second signs with one plain
// key and has none of Sigstore's rules, which the module sealed/ tests with
// Sigstore's own library.

const testNow = int64(1_801_100_000)

var testSuites = []string{sealedfmt.SuiteXWing, sealedfmt.SuiteX25519}

// tokenIssuer is the key that signs the tests' tokens, and otherIssuer one
// that no key set names.
var (
	tokenIssuer = sync.OnceValue(newRSAKey)
	otherIssuer = sync.OnceValue(newRSAKey)
	listSigner  = sync.OnceValue(func() ed25519.PrivateKey {
		return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
	})
)

func newRSAKey() *rsa.PrivateKey {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	return key
}

type object = map[string]any

func encode(value any) []byte {
	raw, err := json.Marshal(value)
	if err != nil {
		panic(err)
	}
	return raw
}

func segment(raw []byte) string { return base64.RawURLEncoding.EncodeToString(raw) }

func imageDigest(n int) string {
	return "sha256:" + hex.EncodeToString(binary.BigEndian.AppendUint64(make([]byte, 24), uint64(n)))
}

func jwk(kid string, key *rsa.PublicKey) object {
	return object{"kty": "RSA", "alg": "RS256", "use": "sig", "kid": kid,
		"n": segment(key.N.Bytes()), "e": segment([]byte{1, 0, 1})}
}

// signedPair is a trust host's list with its bundle.
type signedPair struct{ list, bundle []byte }

// sign makes the bundle of a list in the form of a Sigstore bundle, with
// logTime as the log's time.
func sign(list []byte, logTime int64) signedPair {
	signature := ed25519.Sign(listSigner(), signedText(list, logTime, custodySigner, custodyIssuer))
	digest := sha256.Sum256(list)
	return signedPair{list: list, bundle: encode(object{
		"mediaType": bundleMediaType,
		"verificationMaterial": object{
			"certificate": object{"rawBytes": "AA=="},
			"tlogEntries": []any{logEntry(logTime)},
		},
		"messageSignature": object{
			"messageDigest": object{"algorithm": "SHA2_256", "digest": digest[:]},
			"signature":     signature,
		},
	})}
}

func logEntry(logTime int64) object {
	return object{
		"integratedTime":   strconv.FormatInt(logTime, 10),
		"inclusionPromise": object{"signedEntryTimestamp": "AA=="},
	}
}

func signedText(list []byte, logTime int64, signer, issuer string) []byte {
	digest := sha256.Sum256(list)
	return slices.Concat(digest[:], binary.BigEndian.AppendUint64(nil, uint64(logTime)), []byte(signer+"\x00"+issuer))
}

// listOf is a custody list issued at issuedAt that lives for a day, with the
// digests of the images it accepts.
func listOf(issuedAt int64, digests ...string) object {
	return object{"schema": custodySchema, "plane": custodyPlane, "issued_at": issuedAt, "expires_at": issuedAt + 86400, "image_digests": digests}
}

// listRoot verifies what sign signs.
type listRoot struct{}

func (listRoot) Verify(artifact, bundle []byte, signer, issuer string) (int64, error) {
	var signed struct {
		VerificationMaterial struct {
			TlogEntries []struct {
				IntegratedTime json.Number `json:"integratedTime"`
			} `json:"tlogEntries"`
		} `json:"verificationMaterial"`
		MessageSignature struct {
			Signature []byte `json:"signature"`
		} `json:"messageSignature"`
	}
	if err := json.Unmarshal(bundle, &signed); err != nil {
		return 0, err
	}
	logTime, err := signed.VerificationMaterial.TlogEntries[0].IntegratedTime.Int64()
	if err != nil {
		return 0, err
	}
	if !ed25519.Verify(listSigner().Public().(ed25519.PublicKey), signedText(artifact, logTime, signer, issuer), signed.MessageSignature.Signature) {
		return 0, errors.New("the signature does not verify")
	}
	return logTime, nil
}

// refusingRoot is a root that no list verifies under, as one is that is older
// than the keys it would need.
type refusingRoot struct{}

func (refusingRoot) Verify([]byte, []byte, string, string) (int64, error) {
	return 0, errors.New("no such certificate authority: " + unspeakable)
}

// unspeakable is in every error that the checker must not pass on.
const unspeakable = "text of a library or of the network"

// rootSource is a sigstorelink.Source that a test sets.
type rootSource struct {
	mu                    sync.Mutex
	packaged, next        sigstorelink.Root
	refreshes, packagings int
	onRefresh             func(context.Context, sigstorelink.Fetch)
}

func (s *rootSource) Packaged() (sigstorelink.Root, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.packagings++
	if s.packaged == nil {
		return nil, errors.New(unspeakable)
	}
	return s.packaged, nil
}

func (s *rootSource) Refresh(ctx context.Context, fetch sigstorelink.Fetch) (sigstorelink.Root, error) {
	s.mu.Lock()
	s.refreshes++
	onRefresh := s.onRefresh
	s.mu.Unlock()
	if onRefresh != nil {
		onRefresh(ctx, fetch)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.next == nil {
		return nil, errors.New(unspeakable)
	}
	return s.next, nil
}

func (s *rootSource) set(packaged, next sigstorelink.Root) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.packaged, s.next = packaged, next
}

func (s *rootSource) refreshed() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.refreshes
}

// network answers the checker's fetches from memory.
type network struct {
	mu    sync.Mutex
	pages map[string][]byte
	seen  []string
	// onFetch, where set, runs before an answer.
	onFetch func(*http.Request)
}

func (n *network) RoundTrip(request *http.Request) (*http.Response, error) {
	url := request.URL.String()
	n.mu.Lock()
	n.seen = append(n.seen, url)
	body, ok := n.pages[url]
	onFetch := n.onFetch
	n.mu.Unlock()
	if onFetch != nil {
		onFetch(request)
	}
	if err := request.Context().Err(); err != nil {
		return nil, err
	}
	if !ok {
		return nil, errors.New(unspeakable)
	}
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Request: request,
		Body: io.NopCloser(bytes.NewReader(body)), ContentLength: int64(len(body))}, nil
}

func over(transport http.RoundTripper) func() (http.RoundTripper, error) {
	return func() (http.RoundTripper, error) { return transport, nil }
}

// serve puts pair on a trust host; an empty pair takes the host away.
func (n *network) serve(host string, pair signedPair) {
	n.mu.Lock()
	defer n.mu.Unlock()
	delete(n.pages, host+listPath)
	delete(n.pages, host+bundlePath)
	if pair.list != nil {
		n.pages[host+listPath] = pair.list
	}
	if pair.bundle != nil {
		n.pages[host+bundlePath] = pair.bundle
	}
}

func (n *network) fetched() []string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return slices.Clone(n.seen)
}

// evidence is one whole set of evidence, as values that a test changes before
// they are signed. As newEvidence returns it, every check passes.
type evidence struct {
	now      int64
	keys     []any
	signer   *rsa.PrivateKey
	header   object
	claims   object
	document object
	list     object
	logTime  int64

	// The hooks change what the values above became: the text of the header,
	// the claims, the document and the list before it is signed or bound,
	// and then the token, the answer and the bundle.
	headerText, claimsText, documentText, listText func([]byte) []byte

	token  func(string) string
	answer func(object)
	raw    func([]byte) []byte
	bundle func([]byte) []byte
}

func changed(hook func([]byte) []byte, raw []byte) []byte {
	if hook == nil {
		return raw
	}
	return hook(raw)
}

func newEvidence() *evidence {
	issuedAt := testNow - 3600
	epoch := func(id byte, preferred bool) object {
		var keys []any
		for _, suite := range []string{sealedfmt.SuiteX25519, sealedfmt.SuiteXWing} {
			size, _ := sealedfmt.PublicKeySize(suite)
			public := bytes.Repeat([]byte{id}, size)
			keyID, err := sealedfmt.KeyID(suite, public)
			if err != nil {
				panic(err)
			}
			keys = append(keys, object{"key_id": keyID, "suite": suite, "public_key": public})
		}
		epoch := object{
			"epoch_id":   hex.EncodeToString(bytes.Repeat([]byte{id}, 16)),
			"created_at": testNow - 1000, "seal_not_after": testNow + 5000, "open_not_after": testNow + 9000,
			"rule": "release-list-v1", "genesis_digest": imageDigest(1), "genesis_list_issued_at": issuedAt - 60,
			"keys":               keys,
			"result_signing_key": object{"alg": "Ed25519", "public_key": bytes.Repeat([]byte{id}, 32)},
		}
		if preferred {
			epoch["preferred"] = true
		}
		return epoch
	}
	return &evidence{
		now:    testNow,
		signer: tokenIssuer(),
		keys:   []any{jwk("other", &otherIssuer().PublicKey), jwk("current", &tokenIssuer().PublicKey)},
		header: object{"alg": "RS256", "kid": "current", "typ": "JWT"},
		claims: object{
			"iss": TokenIssuer, "aud": tokenAudience, "iat": testNow - 60, "exp": testNow + 3540, "nbf": testNow - 60,
			"swname": "CONFIDENTIAL_SPACE", "dbgstat": "disabled-since-boot", "hwmodel": "GCP_INTEL_TDX",
			"google_service_accounts": []any{tokenServiceAccount},
			"submods": object{
				"confidential_space": object{"support_attributes": []any{"LATEST", "STABLE", "USABLE"}},
				"gce":                object{"project_number": tokenProjectNumber, "instance_id": "1", "zone": "a-zone"},
				"container":          object{"image_digest": imageDigest(2)},
			},
		},
		// The document names an older list, so that a test can change the one
		// that is served.
		document: object{
			"v": 1, "as_of": testNow - 30,
			"custody_list": object{"issued_at": issuedAt - 60, "sha256": hex.EncodeToString(make([]byte, 32))},
			"epochs":       []any{epoch(2, true), epoch(3, false)},
		},
		list:    listOf(issuedAt, imageDigest(1), imageDigest(2)),
		logTime: issuedAt + 30,
	}
}

// at returns the object that path leads to: a name for a member, and a number
// for an item of a list.
func at(value any, path ...any) object {
	for _, step := range path {
		switch step := step.(type) {
		case string:
			value = value.(object)[step]
		case int:
			value = value.([]any)[step]
		}
	}
	return value.(object)
}

// missing, as a value, takes a member away.
var missing = struct{ missing bool }{true}

// put sets the member of value that path leads to.
func put(value object, to any, path ...any) {
	parent, name := at(value, path[:len(path)-1]...), path[len(path)-1].(string)
	if to == any(missing) {
		delete(parent, name)
		return
	}
	parent[name] = to
}

// An edit changes one thing about the evidence.
type edit func(*evidence)

func claim(to any, path ...any) edit  { return func(e *evidence) { put(e.claims, to, path...) } }
func header(to any, name string) edit { return func(e *evidence) { put(e.header, to, name) } }
func inDocument(to any, path ...any) edit {
	return func(e *evidence) { put(e.document, to, path...) }
}
func inList(to any, name string) edit { return func(e *evidence) { put(e.list, to, name) } }

// inBundle changes the bundle after it was signed.
func inBundle(to any, path ...any) edit {
	return func(e *evidence) {
		e.bundle = func(raw []byte) []byte {
			var bundle object
			if err := json.Unmarshal(raw, &bundle); err != nil {
				panic(err)
			}
			put(bundle, to, path...)
			return encode(bundle)
		}
	}
}

// signedAnswer is the answer of GET /sealing-key.
func (e *evidence) signedAnswer() []byte {
	document := changed(e.documentText, encode(e.document))
	claims := maps.Clone(e.claims)
	if _, ok := claims["eat_nonce"]; !ok {
		binding, err := sealedfmt.DocumentBinding(document)
		if err != nil {
			panic(err)
		}
		claims["eat_nonce"] = hex.EncodeToString(binding[:])
	}
	signed := segment(changed(e.headerText, encode(e.header))) + "." + segment(changed(e.claimsText, encode(claims)))
	digest := sha256.Sum256([]byte(signed))
	signature, err := rsa.SignPKCS1v15(nil, e.signer, crypto.SHA256, digest[:])
	if err != nil {
		panic(err)
	}
	token := signed + "." + segment(signature)
	if e.token != nil {
		token = e.token(token)
	}
	answer := object{"document": document, "att": token, "att_kind": attestationKind}
	if e.answer != nil {
		e.answer(answer)
	}
	return changed(e.raw, encode(answer))
}

func (e *evidence) signedList() signedPair {
	pair := sign(changed(e.listText, encode(e.list)), e.logTime)
	pair.bundle = changed(e.bundle, pair.bundle)
	return pair
}

// bench is a Checker over the tests' authorities.
type bench struct {
	*Checker
	t       *testing.T
	source  *rootSource
	network *network
	clock   *wallClock
}

// wallClock is the clock that the root's age is measured with.
type wallClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *wallClock) time() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *wallClock) set(seconds int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = time.Unix(seconds, 0)
}

func newBench(t *testing.T) *bench {
	t.Helper()
	b := &bench{t: t, source: &rootSource{packaged: listRoot{}, next: listRoot{}},
		network: &network{pages: map[string][]byte{}}, clock: &wallClock{now: time.Unix(testNow, 0)}}
	b.Checker = New(Config{Source: b.source, Transport: over(b.network), Clock: b.clock.time})
	return b
}

// serve puts the evidence's key set and its list on the network, the list on
// both trust hosts, and returns the answer of GET /sealing-key.
func (b *bench) serve(e *evidence) []byte {
	b.network.mu.Lock()
	b.network.pages[KeySetURL] = encode(object{"keys": e.keys})
	b.network.mu.Unlock()
	pair := e.signedList()
	b.network.serve(trustHosts[0], pair)
	b.network.serve(trustHosts[1], pair)
	return e.signedAnswer()
}

func (b *bench) checkAt(answer []byte, now int64) (*Key, error) {
	return b.Check(context.Background(), answer, time.Unix(now, 0), testSuites)
}

// passed is a key that has to pass every check.
func (b *bench) passed(answer []byte, now int64) *Key {
	b.t.Helper()
	key, err := b.checkAt(answer, now)
	if err != nil {
		b.t.Fatal(err)
	}
	return key
}

// decideAt decides on key with the clock at now, and returns how often it
// sealed.
func (b *bench) decideAt(key *Key, now int64) (sealed int, err error) {
	err = b.Decide(context.Background(), key, func() time.Time { return time.Unix(now, 0) }, func() error { sealed++; return nil })
	return sealed, err
}

// wantRefusal checks that err is this refusal, and that it says nothing of an
// answer, of the network or of a library.
func wantRefusal(t *testing.T, err error, step int, reason string) *Refusal {
	t.Helper()
	var refusal *Refusal
	if !errors.As(err, &refusal) {
		t.Fatalf("got %v, want check %d to refuse with %s", err, step, reason)
	}
	if refusal.Step != step || refusal.Reason != reason {
		t.Fatalf("got %v, want check %d to refuse with %s", err, step, reason)
	}
	if bytes.Contains([]byte(refusal.Error()), []byte(unspeakable)) || refusal.Err != nil && !errors.Is(refusal.Err, context.Canceled) && !errors.Is(refusal.Err, context.DeadlineExceeded) {
		t.Fatalf("the refusal passes on an error: %v", refusal)
	}
	return refusal
}
