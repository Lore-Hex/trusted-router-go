//go:build go1.26

package sealedtrust

import (
	"context"
	"encoding/json"
	"net/http"
	"sync"
	"time"

	"github.com/Lore-Hex/trusted-router-go/internal/sigstorelink"
)

// trustHosts serve the custody list and its bundle, the primary first. The
// two are independent of the API and of each other, and neither vouches for a
// list: each list is checked with the bundle of the same host.
var trustHosts = [2]string{"https://trust.trustedrouter.com", "https://trust.quill.lorehex.co"}

const (
	listPath   = "/gcp/custody-accepted.json"
	bundlePath = listPath + ".bundle"

	// rootMaxAge is how long a refreshed root of Sigstore is used, and
	// refreshRetry how long after a refresh that failed the next is made: a
	// first one that fails must not leave every list refused for half a day.
	rootMaxAge   = 12 * time.Hour
	refreshRetry = 10 * time.Minute

	// refreshPatience is the time of one whole refresh, of several fetches.
	refreshPatience = 30 * time.Second
)

const missingVerifier = `this program was built without the module that verifies Sigstore bundles. ` +
	`Import it for its effect in the program that seals: import _ "github.com/Lore-Hex/trusted-router-go/sealed". ` +
	`CreateUnsealed makes an unsealed batch`

// Config is what a test changes about a Checker. A program uses the zero
// Config.
type Config struct {
	// Source has the roots of Sigstore; nil is the one the program was
	// linked with, if any.
	Source sigstorelink.Source
	// Transport makes the transport of the fetches, at the first check; nil
	// makes the package's own.
	Transport func() (http.RoundTripper, error)
	// Clock is the wall clock that a root's age is measured with; nil is
	// time.Now.
	Clock func() time.Time
	// FetchPatience is the time of one fetch in all; 0 is 10 seconds.
	FetchPatience time.Duration
	// RefreshPatience is the time of one whole refresh of the root; 0 is 30
	// seconds.
	RefreshPatience time.Duration
}

// A Checker makes all six checks, on evidence it fetches for itself. It keeps
// the newest custody list it accepted for as long as it lives and never takes
// an older one, so a process has one Checker. It is safe for concurrent use.
type Checker struct {
	config Config

	// starting guards started: the start of the fetcher, which the first
	// check makes and all of them wait for. It is nil again after one that
	// failed.
	starting sync.Mutex
	started  *start

	// refreshing is held, by the one value it has room for, by the check
	// that looks whether the root is due for a refresh and makes it. The
	// others wait for it, each no longer than its own context allows.
	refreshing chan struct{}
	// attempt is the last refresh, under refreshing.
	attempt *attempt

	// history guards what is below, and is held only while nothing can wait:
	// no fetch, no file, no code of the caller's.
	history sync.Mutex
	root    *rootInUse
	newest  *custodyList
}

// A start is the making of the fetcher, which reads the system's certificate
// authorities. Those are files, and a file can keep its reader waiting.
type start struct {
	done    chan struct{} // Closed once the rest is set.
	fetcher *fetcher
	err     error
}

// attempt is when a refresh ended, by the wall clock, and whether it failed.
type attempt struct {
	ended  time.Time
	failed bool
}

// rootInUse is the root of Sigstore that lists are verified under: whether it
// is the one packaged with the verifier, its generation (one more at each root
// put in use), and whether the last attempt to refresh it failed.
type rootInUse struct {
	sigstorelink.Root
	packaged      bool
	generation    int
	refreshFailed bool
}

// note is what a refusal adds when a signature did not verify under this root
// and it is a fallback: the packaged root, or a refreshed one kept after a
// refresh that failed. It names no cause.
func (r rootInUse) note() string {
	switch {
	case r.packaged && r.refreshFailed:
		return ". The Sigstore root could not be updated: the packaged Sigstore root may be outdated"
	case r.packaged:
		return ". The packaged Sigstore root may be outdated"
	case r.refreshFailed:
		return ". The Sigstore root could not be updated: the root in use may be outdated"
	}
	return ""
}

// New returns a Checker that has seen no list yet.
func New(config Config) *Checker {
	if config.Transport == nil {
		config.Transport = newTransport
	}
	if config.Clock == nil {
		config.Clock = time.Now
	}
	if config.FetchPatience == 0 {
		config.FetchPatience = fetchPatience
	}
	if config.RefreshPatience == 0 {
		config.RefreshPatience = refreshPatience
	}
	return &Checker{config: config, refreshing: make(chan struct{}, 1)}
}

func (c *Checker) source() sigstorelink.Source {
	if c.config.Source != nil {
		return c.config.Source
	}
	return sigstorelink.Registered()
}

// Ready refuses (check 4, sigstore_missing) where the program was built
// without a verifier of Sigstore bundles. It fetches nothing.
func (c *Checker) Ready() error {
	if c.source() == nil {
		return refuse(4, "sigstore_missing", missingVerifier)
	}
	return nil
}

// Evidence is what a check verified, as it was sent.
type Evidence struct {
	Document      []byte
	Token         string
	CustodyList   []byte
	CustodyBundle []byte
}

// A Key is a sealing key that passed every check.
type Key struct {
	Epoch     Epoch
	Suite     string
	ID        string
	PublicKey []byte
	Evidence  Evidence

	fresh *freshness
}

// freshness is what a check selected that time can change, for the final
// decision to seal: the token's times, the list that was chosen, the
// generation of the root it was verified under, and every list of the check
// that verified and passed the rules no clock changes, whether or not its
// times let it be chosen then. The decision chooses among them again.
type freshness struct {
	by       *Checker
	token    tokenTimes
	chosen   *custodyList
	root     int
	standing []*custodyList
}

// Check makes the six checks on answer, a decoded answer of GET /sealing-key,
// at now by the client's clock, and takes of the preferred epoch's keys the
// one of the first of suites that it has. It returns as soon as ctx ends.
//
// A key that passed is sealed to through Decide only.
func (c *Checker) Check(ctx context.Context, answer []byte, now time.Time, suites []string) (*Key, error) {
	if err := c.Ready(); err != nil {
		return nil, err
	}
	// Check 1, before any evidence is fetched.
	parsed, err := readEnvelope(answer)
	if err != nil {
		return nil, err
	}
	fetcher, err := c.ownFetcher(ctx)
	if err != nil {
		return nil, err
	}
	keys, err := fetchKeySet(ctx, fetcher)
	if err != nil {
		return nil, err
	}
	lists, err := fetchLists(ctx, fetcher)
	if err != nil {
		return nil, err
	}
	if err := c.haveRoot(ctx, fetcher); err != nil {
		return nil, err
	}
	key, err := c.judge(parsed, keys, lists, now.Unix(), suites)
	if err != nil {
		return nil, err
	}
	if ctx.Err() != nil {
		return nil, stopped(ctx, 6)
	}
	return key, nil
}

// judge makes checks 2 to 6 on evidence that was fetched.
func (c *Checker) judge(parsed envelope, keys []json.RawMessage, lists []signedList, now int64, suites []string) (*Key, error) {
	if now < 0 || now > maxSafeInteger {
		return nil, refuse(4, "invalid_clock", "the client's time must be an integer from 0 to 2^53")
	}
	claims, err := checkToken(parsed.token, keys, now)
	if err != nil {
		return nil, err
	}
	document, err := boundDocument(parsed.document, claims.nonce)
	if err != nil {
		return nil, err
	}
	root := c.currentRoot()
	selected, err := c.selectList(root, lists, document, now)
	if err != nil {
		return nil, err
	}
	// A newer list that verified supersedes an older one even when the image
	// is no longer in it or the epoch can no longer be sealed to.
	if err := c.accept(selected.list, root); err != nil {
		return nil, err
	}
	if err := selected.list.checkImage(claims.imageDigest); err != nil {
		return nil, err
	}
	epoch, key, err := document.sealingKey(now, suites)
	if err != nil {
		return nil, err
	}
	return &Key{
		Epoch: epoch, Suite: key.suite, ID: key.id, PublicKey: key.public,
		Evidence: Evidence{
			Document: parsed.document, Token: parsed.token,
			CustodyList: selected.from.raw, CustodyBundle: selected.from.bundle,
		},
		fresh: &freshness{by: c, token: claims.times, chosen: selected.list, root: root.generation, standing: selected.standing},
	}, nil
}

// ownFetcher returns the fetcher of the evidence, once the one start that all
// checks share has made it. Each waits for that no longer than its own context
// allows. After a start that failed the next check makes another.
func (c *Checker) ownFetcher(ctx context.Context) (*fetcher, error) {
	c.starting.Lock()
	started := c.started
	if started == nil {
		started = &start{done: make(chan struct{})}
		c.started = started
		go c.makeFetcher(started)
	}
	c.starting.Unlock()
	select {
	case <-started.done:
	case <-ctx.Done():
	}
	if ctx.Err() != nil {
		return nil, stopped(ctx, 2)
	}
	return started.fetcher, started.err
}

func (c *Checker) makeFetcher(started *start) {
	defer close(started.done)
	transport, err := c.config.Transport()
	if err != nil {
		started.err = refuse(2, "trust_client_unavailable", "the client for the trust fetches could not be made: this system's own certificate authorities were not found, and those that SSL_CERT_FILE or SSL_CERT_DIR name are not used")
		c.starting.Lock()
		c.started = nil
		c.starting.Unlock()
		return
	}
	started.fetcher = newFetcher(transport, c.config.FetchPatience)
}

// fetchKeySet fetches check 2's evidence.
func fetchKeySet(ctx context.Context, fetcher *fetcher) ([]json.RawMessage, error) {
	raw, err := fetcher.evidence(ctx, KeySetURL, maxKeySetBytes)
	if ctx.Err() != nil {
		return nil, stopped(ctx, 2)
	}
	if err != nil {
		return nil, keySetForm.refuse("the attestation key set could not be fetched")
	}
	return readKeySet(raw)
}

// fetchLists fetches check 4's evidence: the list and the bundle of each
// trust host. A host that does not give both supplies nothing.
func fetchLists(ctx context.Context, fetcher *fetcher) ([]signedList, error) {
	var lists []signedList
	for _, host := range trustHosts {
		raw, err := fetcher.evidence(ctx, host+listPath, maxListBytes)
		if err == nil {
			var bundle []byte
			if bundle, err = fetcher.evidence(ctx, host+bundlePath, maxBundleBytes); err == nil {
				lists = append(lists, signedList{raw: raw, bundle: bundle})
			}
		}
		if ctx.Err() != nil {
			return nil, stopped(ctx, 4)
		}
	}
	return lists, nil
}

// haveRoot puts a root of Sigstore in use: a refreshed one where a refresh is
// due, and otherwise, or where it fails, the one in use, which is the
// packaged one until a refresh has succeeded.
func (c *Checker) haveRoot(ctx context.Context, fetcher *fetcher) error {
	select {
	case c.refreshing <- struct{}{}:
		defer func() { <-c.refreshing }()
	case <-ctx.Done():
	}
	if ctx.Err() != nil {
		return stopped(ctx, 4)
	}
	if !c.refreshDue() {
		c.history.Lock()
		defer c.history.Unlock()
		return c.haveAnyRoot(c.attempt.failed)
	}
	refreshCtx, cancel := context.WithTimeout(ctx, c.config.RefreshPatience)
	defer cancel()
	root, err := c.source().Refresh(refreshCtx, fetcher.get)
	ended := c.config.Clock().Round(0) // By the wall clock, which goes on while the machine sleeps.
	c.history.Lock()
	defer c.history.Unlock()
	// Whether it came in time is judged by one look, in the hold that writes
	// what came of it, because the wait for the history can outlast either
	// context. The refresh's own is read first: it ends with the caller's, and
	// that is no failure.
	late, left := refreshCtx.Err() != nil, ctx.Err() != nil
	if left {
		// Nothing failed, and what came of it is not used: the refresh stays
		// due.
		return stopped(ctx, 4)
	}
	// One that ran out of its own time has failed, whatever it returned.
	failed := late || err != nil || root == nil
	c.attempt = &attempt{ended: ended, failed: failed}
	if failed {
		return c.haveAnyRoot(true)
	}
	next := &rootInUse{Root: root}
	if c.root != nil {
		next.generation = c.root.generation + 1
	}
	c.root = next
	return nil
}

// haveAnyRoot keeps the root in use, or puts the packaged one in use where
// there is none yet. refreshFailed is whether the last refresh failed. The
// caller holds the history.
func (c *Checker) haveAnyRoot(refreshFailed bool) error {
	if c.root != nil {
		kept := *c.root
		kept.refreshFailed = refreshFailed
		c.root = &kept
		return nil
	}
	root, err := c.source().Packaged()
	if err != nil || root == nil {
		return refuse(4, "sigstore_root_unavailable", "the packaged Sigstore root could not be loaded")
	}
	c.root = &rootInUse{Root: root, packaged: true, refreshFailed: refreshFailed}
	return nil
}

// refreshDue reports whether the root is due for a refresh: none was tried
// yet, or the clock has gone back since the last, or enough time has passed.
func (c *Checker) refreshDue() bool {
	if c.attempt == nil {
		return true
	}
	elapsed := c.config.Clock().Round(0).Sub(c.attempt.ended)
	if elapsed < 0 {
		return true
	}
	if c.attempt.failed {
		return elapsed >= refreshRetry
	}
	return elapsed >= rootMaxAge
}

// currentRoot returns the root in use. haveRoot has put one in use.
func (c *Checker) currentRoot() rootInUse {
	c.history.Lock()
	defer c.history.Unlock()
	return *c.root
}
