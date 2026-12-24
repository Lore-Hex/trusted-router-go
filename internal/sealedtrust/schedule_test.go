//go:build go1.26

package sealedtrust

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Lore-Hex/trusted-router-go/internal/sigstorelink"
)

// The tests of which root of Sigstore is in use, and of when it is refreshed.

func TestWithoutAVerifierNothingIsFetched(t *testing.T) {
	if sigstorelink.Registered() != nil {
		t.Fatal("this package's tests link no verifier in")
	}
	network := &network{}
	checker := New(Config{Transport: over(network)})
	refusal := wantRefusal(t, checker.Ready(), 4, "sigstore_missing")
	for _, word := range []string{`import _ "github.com/Lore-Hex/trusted-router-go/sealed"`, "CreateUnsealed"} {
		if !strings.Contains(refusal.Message, word) {
			t.Errorf("the refusal does not name %q: %s", word, refusal.Message)
		}
	}
	_, err := checker.Check(context.Background(), newEvidence().signedAnswer(), time.Unix(testNow, 0), testSuites)
	wantRefusal(t, err, 4, "sigstore_missing")
	if len(network.fetched()) != 0 {
		t.Error("evidence was fetched")
	}
}

func TestTheRootInUse(t *testing.T) {
	const (
		packagedNote  = ". The Sigstore root could not be updated: the packaged Sigstore root may be outdated"
		refreshedNote = ". The Sigstore root could not be updated: the root in use may be outdated"
	)
	good, bad := listRoot{}, refusingRoot{}
	for _, test := range []struct {
		name           string
		packaged, next sigstorelink.Root
		note           string // of a refusal, or "" for a check that passes
		refuses        bool
	}{
		{"a refreshed root is used", bad, good, "", false},
		{"without a refresh the packaged one is", good, nil, "", false},
		{"a refreshed root that verifies nothing", good, bad, "", true},
		{"a packaged root that verifies nothing", bad, nil, packagedNote, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			b := newBench(t)
			b.source.set(test.packaged, test.next)
			_, err := b.checkAt(b.serve(newEvidence()), testNow)
			if !test.refuses {
				if err != nil {
					t.Error(err)
				}
				return
			}
			refusal := wantRefusal(t, err, 4, "custody_signature_invalid")
			if refusal.Message != "the signed list could not be verified"+test.note {
				t.Errorf("the refusal says %q", refusal.Message)
			}
		})
	}

	t.Run("a refreshed root kept after a refresh that failed", func(t *testing.T) {
		b := newBench(t)
		answer := b.serve(newEvidence())
		b.passed(answer, testNow)
		b.hosts(signedPair{list: signedAt(testNow - 60).list, bundle: signedAt(testNow - 61).bundle}, signedPair{})
		if got := b.refuses(answer, testNow, 4, "custody_signature_invalid").Message; got != "the signed list could not be verified" {
			t.Errorf("a root that was refreshed is named as outdated: %q", got)
		}
		b.clock.set(testNow + 12*3600)
		b.source.set(good, nil)
		if got := b.refuses(answer, testNow, 4, "custody_signature_invalid").Message; !strings.HasSuffix(got, refreshedNote) {
			t.Errorf("the refusal says %q", got)
		}
		// Whatever refuses last, the note stays. Another failure than a
		// signature has none.
		b.hosts(signedPair{list: signedAt(testNow - 60).list, bundle: signedAt(testNow - 61).bundle}, sign([]byte("{}"), testNow))
		if got := b.refuses(answer, testNow, 4, "invalid_custody_list").Message; !strings.HasSuffix(got, refreshedNote) {
			t.Errorf("the refusal says %q", got)
		}
		b.hosts(sign([]byte("{}"), testNow), signedPair{})
		if got := b.refuses(answer, testNow, 4, "invalid_custody_list").Message; strings.Contains(got, "root") {
			t.Errorf("the refusal says %q", got)
		}
		b.hosts(signedPair{}, signedPair{})
		if got := b.refuses(answer, testNow, 4, "custody_list_unavailable").Message; strings.Contains(got, "root") {
			t.Errorf("the refusal says %q", got)
		}
		// A refresh that succeeds takes the note away.
		b.clock.set(testNow + 12*3600 + 600)
		b.source.set(good, good)
		b.hosts(signedPair{list: signedAt(testNow - 60).list, bundle: signedAt(testNow - 61).bundle}, signedPair{})
		if got := b.refuses(answer, testNow, 4, "custody_signature_invalid").Message; strings.Contains(got, "root") {
			t.Errorf("the refusal says %q", got)
		}
	})

	t.Run("neither root", func(t *testing.T) {
		b := newBench(t)
		b.source.set(nil, nil)
		answer := b.serve(newEvidence())
		for _, at := range []struct {
			now       int64
			refreshes int
		}{{1000, 1}, {1042, 1}, {1599, 1}, {1600, 2}} {
			b.clock.set(at.now)
			b.refuses(answer, testNow, 4, "sigstore_root_unavailable")
			if n := b.source.refreshed(); n != at.refreshes {
				t.Errorf("%d refreshes at %d, want %d", n, at.now, at.refreshes)
			}
		}
		// Either root is enough to go on.
		b.source.set(good, nil)
		b.passed(answer, testNow)
	})

	t.Run("the note is read as the refusal is made", func(t *testing.T) {
		b := newBench(t)
		b.passed(b.serve(newEvidence()), testNow)
		root := b.currentRoot()
		if note := b.noteOn(root); note != "" {
			t.Errorf("the note says %q", note)
		}
		b.clock.set(testNow + 12*3600)
		b.source.set(good, nil)
		b.passed(b.serve(newEvidence()), testNow)
		if note := b.noteOn(root); note != refreshedNote {
			t.Errorf("the note says %q", note)
		}
	})
}

func TestTheRootIsRefreshedOnItsSchedule(t *testing.T) {
	type step struct {
		at        int64
		next      sigstorelink.Root
		refreshes int
	}
	good := listRoot{}
	for _, test := range []struct {
		name  string
		steps []step
	}{
		{"half a day after one that succeeded", []step{{1000, good, 1}, {1000, good, 1}, {1000 + 12*3600 - 1, good, 1}, {1000 + 12*3600, good, 2}, {1000 + 24*3600 - 1, good, 2}}},
		{"10 minutes after one that failed", []step{{1000, nil, 1}, {1599, good, 1}, {1600, nil, 2}, {2199, good, 2}, {2200, good, 3}, {2800, good, 3}}},
		{"after the clock went back", []step{{1000, good, 1}, {999, good, 2}, {1000, good, 2}}},
	} {
		t.Run(test.name, func(t *testing.T) {
			b := newBench(t)
			answer := b.serve(newEvidence())
			for _, step := range test.steps {
				b.clock.set(step.at)
				b.source.set(good, step.next)
				b.passed(answer, testNow)
				if n := b.source.refreshed(); n != step.refreshes {
					t.Fatalf("%d refreshes at %d, want %d", n, step.at, step.refreshes)
				}
			}
		})
	}

	t.Run("counted from the end of a slow one", func(t *testing.T) {
		b := newBench(t)
		answer := b.serve(newEvidence())
		b.clock.set(1000)
		b.source.set(listRoot{}, nil)
		b.source.onRefresh = func(context.Context, sigstorelink.Fetch) { b.clock.set(1025) }
		b.passed(answer, testNow)
		b.source.onRefresh = nil
		for _, at := range []struct {
			now       int64
			refreshes int
		}{{1624, 1}, {1625, 2}} {
			b.clock.set(at.now)
			b.passed(answer, testNow)
			if n := b.source.refreshed(); n != at.refreshes {
				t.Errorf("%d refreshes at %d, want %d", n, at.now, at.refreshes)
			}
		}
	})

	t.Run("by the wall clock", func(t *testing.T) {
		b := newBench(t)
		b.config.Clock = time.Now
		b.passed(b.serve(newEvidence()), testNow)
		if ended := b.attempt.ended; ended != ended.Round(0) {
			t.Errorf("%v has a reading of the monotonic clock, which stands still while the machine sleeps", ended)
		}
	})
}

func TestARefreshHasItsOwnTransportAndTime(t *testing.T) {
	b := newBench(t)
	answer := b.serve(newEvidence())
	const page = "https://tuf-repo-cdn.sigstore.dev/timestamp.json"
	b.network.pages[page] = []byte("four")
	b.source.onRefresh = func(ctx context.Context, fetch sigstorelink.Fetch) {
		if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) > 30*time.Second {
			t.Errorf("the refresh may take until %v", deadline)
		}
		if status, body, err := fetch(ctx, page, 4); status != http.StatusOK || string(body) != "four" || err != nil {
			t.Errorf("the fetch returned %d, %q, %v", status, body, err)
		}
		if _, body, err := fetch(ctx, page, 3); body != nil || err == nil {
			t.Errorf("a body past its limit was returned: %q", body)
		}
		if _, _, err := fetch(ctx, strings.Replace(page, "https", "http", 1), 4); err == nil {
			t.Error("a page was fetched without TLS")
		}
	}
	b.passed(answer, testNow)
	seen := b.network.fetched()
	if n := len(seen); n != 7 || seen[5] != page || seen[6] != page {
		t.Errorf("the fetches were %v", seen)
	}
}

// A refresh whose caller left before it was over did not fail, and did not
// succeed either, whatever it returned: the next check makes it.
func TestARefreshThatItsCallerEndedStaysDue(t *testing.T) {
	for name, returned := range map[string]sigstorelink.Root{"with an error": nil, "with a root": listRoot{}} {
		t.Run(name, func(t *testing.T) {
			b := newBench(t)
			answer := b.serve(newEvidence())
			b.source.set(listRoot{}, returned)
			ctx, cancel := context.WithCancel(context.Background())
			b.source.onRefresh = func(context.Context, sigstorelink.Fetch) { cancel() }
			_, err := b.Check(ctx, answer, time.Unix(testNow, 0), testSuites)
			if wantRefusal(t, err, 4, "canceled"); !errors.Is(err, context.Canceled) {
				t.Errorf("got %v", err)
			}
			if b.root != nil || b.attempt != nil || b.newest != nil {
				t.Error("the ended check left something behind")
			}
			b.source.onRefresh = nil
			b.source.set(refusingRoot{}, listRoot{})
			b.passed(answer, testNow)
			if n := b.source.refreshed(); n != 2 {
				t.Errorf("%d refreshes", n)
			}
		})
	}
}

// A refresh that runs out of its own time has failed, whatever it returned:
// the check goes on without it, and the next refresh is due 10 minutes later.
func TestARefreshThatRunsOutOfItsOwnTimeHasFailed(t *testing.T) {
	for name, returned := range map[string]sigstorelink.Root{"with an error": nil, "with a root": refusingRoot{}} {
		t.Run(name, func(t *testing.T) {
			b := newBench(t)
			b.config.RefreshPatience = 20 * time.Millisecond
			answer := b.serve(newEvidence())
			b.source.set(listRoot{}, returned)
			b.source.onRefresh = func(ctx context.Context, _ sigstorelink.Fetch) { <-ctx.Done() }
			b.passed(answer, testNow)
			if !b.root.packaged || !b.root.refreshFailed {
				t.Errorf("the root in use is %+v", b.root)
			}
			b.source.onRefresh = nil
			b.source.set(refusingRoot{}, listRoot{})
			for _, at := range []struct {
				now       int64
				refreshes int
			}{{testNow + 599, 1}, {testNow + 600, 2}} {
				b.clock.set(at.now)
				b.passed(answer, testNow)
				if n := b.source.refreshed(); n != at.refreshes {
					t.Errorf("%d refreshes at %d, want %d", n, at.now, at.refreshes)
				}
			}
		})
	}
}

// Another check's decision can hold the history while a refresh ends. If the
// caller leaves before the refresh can be written down, or the refresh's own
// time is over, that is what counts, and not what the refresh returned.
func TestARefreshIsJudgedInTheHoldThatWritesIt(t *testing.T) {
	for name, leaves := range map[string]bool{"its caller left": true, "its own time is over": false} {
		t.Run(name, func(t *testing.T) {
			b := newBench(t)
			answer := b.serve(newEvidence())
			key := b.passed(answer, testNow)
			first, due := b.attempt, testNow+12*3600
			b.clock.set(due)

			held, goOn, decided := make(chan struct{}), make(chan struct{}), make(chan error, 1)
			go func() {
				decided <- b.Decide(context.Background(), key, func() time.Time { return time.Unix(testNow, 0) },
					func() error { close(held); <-goOn; return nil })
			}()
			<-held

			// The clock is read as the refresh has returned, before the wait
			// for the history.
			var refresh context.Context
			returned := make(chan struct{})
			isBack := sync.OnceFunc(func() { close(returned) })
			b.source.onRefresh = func(ctx context.Context, _ sigstorelink.Fetch) { refresh = ctx }
			b.config.Clock = func() time.Time {
				if refresh != nil {
					isBack()
				}
				return b.clock.time()
			}
			if !leaves {
				b.config.RefreshPatience = 200 * time.Millisecond
			}
			ctx, leave := context.WithCancel(context.Background())
			defer leave()
			checked := make(chan error, 1)
			go func() { _, err := b.Check(ctx, answer, time.Unix(testNow, 0), testSuites); checked <- err }()
			<-returned
			if leaves {
				leave()
			}
			<-refresh.Done()
			close(goOn)
			if err := <-decided; err != nil {
				t.Error(err)
			}
			err := <-checked
			b.source.onRefresh, b.config.Clock = nil, b.clock.time

			if b.root.generation != 0 {
				t.Error("the root that came too late was put in use")
			}
			again := due
			if leaves {
				if wantRefusal(t, err, 4, "canceled"); b.attempt != first || b.root.refreshFailed {
					t.Errorf("the refresh was written down: %+v", b.attempt)
				}
			} else {
				if err != nil || !b.attempt.failed || !b.root.refreshFailed {
					t.Errorf("the refresh did not count as one that failed: %+v, %v", b.attempt, err)
				}
				again = due + 600
				b.clock.set(again - 1)
				if b.passed(answer, testNow); b.source.refreshed() != 2 {
					t.Errorf("%d refreshes a second before the next is due", b.source.refreshed())
				}
			}
			b.clock.set(again)
			if b.passed(answer, testNow); b.source.refreshed() != 3 || b.root.generation != 1 {
				t.Errorf("%d refreshes, generation %d", b.source.refreshed(), b.root.generation)
			}
		})
	}
}

// leavingContext is the context of a caller that acts right after each look at
// it.
type leavingContext struct {
	context.Context
	looked func()
}

func (c leavingContext) Err() error {
	defer c.looked()
	return c.Context.Err()
}

// The refresh's own context ends with its caller's. A caller that leaves while
// the two are looked at does not make the refresh one that failed.
func TestACallerThatLeavesIsNoFailedRefresh(t *testing.T) {
	b := newBench(t)
	answer := b.serve(newEvidence())
	ctx, leave := context.WithCancel(context.Background())
	defer leave()
	var ended atomic.Bool
	b.source.onRefresh = func(context.Context, sigstorelink.Fetch) { ended.Store(true) }
	caller := leavingContext{ctx, func() {
		if ended.Load() {
			leave()
		}
	}}
	_, err := b.Check(caller, answer, time.Unix(testNow, 0), testSuites)
	if !errors.Is(err, context.Canceled) {
		t.Errorf("got %v", err)
	}
	if b.attempt != nil && b.attempt.failed || b.root != nil && b.root.refreshFailed {
		t.Errorf("the refresh failed: %+v, %+v", b.attempt, b.root)
	}
}

// A check waits for the refresh another one makes, and no longer than its own
// context allows.
func TestWaitingForAnotherChecksRefresh(t *testing.T) {
	b := newBench(t)
	answer := b.serve(newEvidence())
	started, goOn := make(chan struct{}), make(chan struct{})
	b.source.onRefresh = func(context.Context, sigstorelink.Fetch) {
		close(started)
		select {
		case <-goOn:
		case <-time.After(5 * time.Second):
			t.Error("the other check waited on after its context had ended")
		}
	}
	first := make(chan error, 1)
	go func() { _, err := b.checkAt(answer, testNow); first <- err }()
	<-started
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	b.network.onFetch = func(request *http.Request) {
		if request.URL.String() == trustHosts[1]+bundlePath { // The last one before the wait.
			time.AfterFunc(20*time.Millisecond, cancel)
		}
	}
	_, err := b.Check(ctx, answer, time.Unix(testNow, 0), testSuites)
	if wantRefusal(t, err, 4, "canceled"); !errors.Is(err, context.Canceled) {
		t.Errorf("got %v", err)
	}
	close(goOn)
	if err := <-first; err != nil {
		t.Error(err)
	}
	if n := b.source.refreshed(); n != 1 {
		t.Errorf("%d refreshes", n)
	}
}

func TestConcurrentFirstUseMakesOneRefresh(t *testing.T) {
	b := newBench(t)
	answer := b.serve(newEvidence())
	const checks = 8
	var ready, wait sync.WaitGroup
	ready.Add(checks)
	b.source.onRefresh = func(context.Context, sigstorelink.Fetch) { time.Sleep(20 * time.Millisecond) }
	keys := make([]*Key, checks)
	for i := range checks {
		wait.Go(func() {
			ready.Done()
			ready.Wait()
			key, err := b.checkAt(answer, testNow)
			if err != nil {
				t.Error(err)
			}
			keys[i] = key
		})
	}
	wait.Wait()
	if n := b.source.refreshed(); n != 1 || b.root.generation != 0 {
		t.Errorf("%d refreshes, generation %d", n, b.root.generation)
	}
	for _, key := range keys {
		if sealed, err := b.decideAt(key, testNow); sealed != 1 || err != nil {
			t.Errorf("sealed %d times: %v", sealed, err)
		}
	}
}

func TestACallersContextEndsEveryWaitOfACheck(t *testing.T) {
	for _, test := range []struct {
		url  string
		step int
	}{
		{KeySetURL, 2},
		{trustHosts[0] + listPath, 4},
		{trustHosts[0] + bundlePath, 4},
		{trustHosts[1] + listPath, 4},
		{trustHosts[1] + bundlePath, 4},
	} {
		b := newBench(t)
		answer := b.serve(newEvidence())
		ctx, cancel := context.WithCancel(context.Background())
		b.network.onFetch = func(request *http.Request) {
			if request.URL.String() == test.url {
				cancel()
				<-request.Context().Done()
			}
		}
		_, err := b.Check(ctx, answer, time.Unix(testNow, 0), testSuites)
		cancel()
		if wantRefusal(t, err, test.step, "canceled"); !errors.Is(err, context.Canceled) {
			t.Errorf("got %v", err)
		}
		if fetched := b.network.fetched(); fetched[len(fetched)-1] != test.url {
			t.Errorf("the check went on to %v", fetched)
		}
		if b.newest != nil || b.source.refreshed() != 0 {
			t.Error("the ended check left something behind")
		}
	}
	// A context that ended before the check sends nothing.
	b := newBench(t)
	answer := b.serve(newEvidence())
	ctx, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	_, err := b.Check(ctx, answer, time.Unix(testNow, 0), testSuites)
	wantRefusal(t, err, 2, "timeout")
	if len(b.network.fetched()) != 0 {
		t.Error("evidence was fetched")
	}
}

// A host that stalls is given up when its fetch's time is up, and the other
// is asked.
func TestAHostThatStallsIsGivenUp(t *testing.T) {
	for _, page := range []string{listPath, bundlePath} {
		b := newBench(t)
		b.config.FetchPatience = 250 * time.Millisecond
		answer := b.serve(newEvidence())
		b.network.onFetch = func(request *http.Request) {
			if request.URL.String() == trustHosts[0]+page {
				<-request.Context().Done()
			}
		}
		b.passed(answer, testNow)
		if fetched := b.network.fetched(); fetched[len(fetched)-1] != trustHosts[1]+bundlePath {
			t.Errorf("the fetches were %v", fetched)
		}
	}
}
