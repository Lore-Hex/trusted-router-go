//go:build go1.26

package sealedtrust

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// The tests of which list is chosen, of what a Checker remembers and of the
// final decision.

// signedAt is a list issued at issuedAt with the evidence's image in it,
// signed 30 seconds later.
func signedAt(issuedAt int64) signedPair {
	return sign(encode(listOf(issuedAt, imageDigest(1), imageDigest(2))), issuedAt+30)
}

// hosts puts one pair on each trust host.
func (b *bench) hosts(primary, mirror signedPair) {
	b.network.serve(trustHosts[0], primary)
	b.network.serve(trustHosts[1], mirror)
}

func (b *bench) uses(answer []byte, now int64, want signedPair) *Key {
	b.t.Helper()
	key := b.passed(answer, now)
	if !bytes.Equal(key.Evidence.CustodyList, want.list) || !bytes.Equal(key.Evidence.CustodyBundle, want.bundle) {
		b.t.Errorf("the check used the list %s", key.Evidence.CustodyList)
	}
	return key
}

func (b *bench) refuses(answer []byte, now int64, step int, reason string) *Refusal {
	b.t.Helper()
	_, err := b.checkAt(answer, now)
	return wantRefusal(b.t, err, step, reason)
}

func TestTheNewestListOfBothHostsIsUsed(t *testing.T) {
	older, newer := signedAt(testNow-3600), signedAt(testNow-60)
	for _, test := range []struct {
		name                  string
		primary, mirror, want signedPair
	}{
		{"the primary's", newer, older, newer},
		{"the mirror's", older, newer, newer},
		{"the primary's alone", older, signedPair{}, older},
		{"the mirror's alone", signedPair{}, older, older},
		{"the same on both", older, older, older},
		{"one whose signature does not verify beside one that holds", signedPair{list: newer.list, bundle: older.bundle}, older, older},
		{"one that is not in its form beside one that holds", older, sign([]byte("{}"), testNow), older},
	} {
		t.Run(test.name, func(t *testing.T) {
			b := newBench(t)
			answer := b.serve(newEvidence())
			b.hosts(test.primary, test.mirror)
			b.uses(answer, testNow, test.want)
		})
	}
}

// Each host's list is checked with that host's own bundle, and a list without
// its bundle is nothing.
func TestAListAndABundleOfTwoHostsAreNoPair(t *testing.T) {
	older, newer := signedAt(testNow-3600), signedAt(testNow-60)
	b := newBench(t)
	answer := b.serve(newEvidence())
	b.hosts(signedPair{list: older.list, bundle: newer.bundle}, signedPair{list: newer.list, bundle: older.bundle})
	b.refuses(answer, testNow, 4, "custody_signature_invalid")
	b.hosts(signedPair{list: older.list}, signedPair{bundle: older.bundle})
	b.refuses(answer, testNow, 4, "custody_list_unavailable")
	b.hosts(signedPair{}, signedPair{})
	b.refuses(answer, testNow, 4, "custody_list_unavailable")
	if b.newest != nil {
		t.Error("a list was accepted")
	}
	b.hosts(older, signedPair{})
	b.uses(answer, testNow, older)
}

func TestTwoListsOfOneTimeAreRefused(t *testing.T) {
	one := signedAt(testNow - 60)
	other := sign(append(bytes.Clone(one.list), '\n'), testNow)
	b := newBench(t)
	answer := b.serve(newEvidence())
	b.hosts(one, other)
	b.refuses(answer, testNow, 4, "custody_list_conflict")
	// The same bytes with another signature are one list.
	b.hosts(one, sign(one.list, testNow))
	b.uses(answer, testNow, one)
	// And against the list that was accepted.
	b.hosts(other, signedPair{})
	b.refuses(answer, testNow, 4, "custody_list_conflict")
	b.hosts(one, signedPair{})
	b.uses(answer, testNow, one)
}

func TestAnOlderListIsNeverTakenAgain(t *testing.T) {
	older, newer := signedAt(testNow-3600), signedAt(testNow-60)
	b := newBench(t)
	answer := b.serve(newEvidence())
	key := b.uses(answer, testNow, older)
	b.hosts(older, newer)
	b.uses(answer, testNow, newer)
	b.hosts(older, older)
	b.refuses(answer, testNow, 4, "custody_list_rollback")
	// The earlier check's key is refused too.
	sealed, err := b.decideAt(key, testNow)
	if wantRefusal(t, err, 4, "custody_list_superseded"); sealed != 0 {
		t.Error("the key was sealed to")
	}
}

// A list that no longer has the image supersedes the one that had it.
func TestAnImageTakenOffTheListStaysOff(t *testing.T) {
	b := newBench(t)
	answer := b.serve(newEvidence())
	without := sign(encode(listOf(testNow-60, imageDigest(1))), testNow)
	b.hosts(signedAt(testNow-3600), without)
	b.refuses(answer, testNow, 5, "image_digest_not_in_custody_list")
	b.hosts(signedAt(testNow-3600), signedPair{})
	b.refuses(answer, testNow, 4, "custody_list_rollback")
}

// What does not pass check 4, or comes with a document that the token does
// not vouch for, leaves no trace.
func TestAListThatWasNotAcceptedLeavesNoTrace(t *testing.T) {
	b, e := newBench(t), newEvidence()
	answer := b.serve(e)
	e.claims["eat_nonce"] = strings.Repeat("0", 64)
	unbound := b.serve(e)
	b.hosts(signedAt(testNow-60), signedPair{})
	b.refuses(unbound, testNow, 3, "document_binding_mismatch")
	b.hosts(sign(encode(listOf(testNow-60)), testNow), signedPair{})
	b.refuses(answer, testNow, 4, "invalid_custody_list")
	b.hosts(signedAt(testNow+301), signedPair{})
	b.refuses(answer, testNow, 4, "custody_list_future_clock")
	b.hosts(signedAt(testNow-3600), signedPair{})
	b.uses(answer, testNow, signedAt(testNow-3600))
}

// The refusal names the last thing that was wrong, as the mirror is asked
// last.
func TestWithoutAListThatHoldsTheLastRefusalIsNamed(t *testing.T) {
	b := newBench(t)
	answer := b.serve(newEvidence())
	ended := listOf(testNow-3600, imageDigest(2))
	ended["expires_at"] = testNow
	expired := sign(encode(ended), testNow-3600)
	malformed := sign([]byte("{}"), testNow)
	b.hosts(expired, malformed)
	b.refuses(answer, testNow, 4, "invalid_custody_list")
	b.hosts(malformed, expired)
	b.refuses(answer, testNow, 4, "custody_list_expired")
	// A host that gives nothing is not the reason while the other gave a
	// list.
	b.hosts(expired, signedPair{})
	b.refuses(answer, testNow, 4, "custody_list_expired")
}

func TestTheDecisionAppliesEachRuleOfTimeAgain(t *testing.T) {
	for _, test := range []struct {
		name   string
		edit   edit
		now    int64
		step   int
		reason string
	}{
		{"the token's end", claim(testNow+10, "exp"), testNow + 10, 2, "token_expired"},
		{"the token's age", claim(testNow-7200, "iat"), testNow + 1, 2, "token_too_old"},
		{"a clock that went back before the token", claim(testNow+60, "iat"), testNow - 1, 2, "token_from_future"},
		{"a clock that went back before the token holds", claim(testNow+60, "nbf"), testNow - 1, 2, "token_not_yet_valid"},
		{"the list's end", inList(testNow+10, "expires_at"), testNow + 10, 4, "custody_list_expired"},
		{"a clock that went back before the list", func(e *evidence) {
			e.list, e.logTime = listOf(testNow+300, imageDigest(2)), testNow+300
		}, testNow - 1, 4, "custody_list_future_clock"},
		{"the seal window", inDocument(testNow+70, "epochs", 0, "seal_not_after"), testNow + 10, 6, "seal_window"},
	} {
		t.Run(test.name, func(t *testing.T) {
			b, e := newBench(t), newEvidence()
			test.edit(e)
			key := b.passed(b.serve(e), testNow)
			// Before the seal: it is not started.
			sealed, err := b.decideAt(key, test.now)
			if wantRefusal(t, err, test.step, test.reason); sealed != 0 {
				t.Error("the seal was started")
			}
			// And after it, for a time that ran out meanwhile.
			now := testNow
			err = b.Decide(context.Background(), key, func() time.Time { return time.Unix(now, 0) }, func() error { now = test.now; return nil })
			wantRefusal(t, err, test.step, test.reason)
			if err := b.Decide(context.Background(), key, func() time.Time { return time.Unix(testNow, 0) }, func() error { return nil }); err != nil {
				t.Errorf("the key does not hold at its check's time: %v", err)
			}
		})
	}
}

func TestADecisionTakesOnlyItsOwnChecksKey(t *testing.T) {
	b, other := newBench(t), newBench(t)
	answer := b.serve(newEvidence())
	other.serve(newEvidence())
	key := b.passed(answer, testNow)
	other.passed(answer, testNow)
	for name, foreign := range map[string]*Key{"none": nil, "one made by hand": {Epoch: key.Epoch, ID: key.ID}, "another checker's": key} {
		sealed, err := other.decideAt(foreign, testNow)
		if wantRefusal(t, err, 4, "no_evidence"); sealed != 0 {
			t.Errorf("%s was sealed to", name)
		}
	}
	// What the seal returns is what the decision returns.
	failed := errors.New("the seal failed")
	if err := b.Decide(context.Background(), key, func() time.Time { return time.Unix(testNow, 0) }, func() error { return failed }); !errors.Is(err, failed) {
		t.Errorf("got %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := b.Decide(ctx, key, func() time.Time { return time.Unix(testNow, 0) }, func() error { t.Error("the seal was started"); return nil })
	if wantRefusal(t, err, 6, "canceled"); !errors.Is(err, context.Canceled) {
		t.Errorf("got %v", err)
	}
}

func TestARootPutInUseMeanwhileIsDecidedOn(t *testing.T) {
	b := newBench(t)
	answer := b.serve(newEvidence())
	key := b.passed(answer, testNow)
	b.clock.set(testNow + 12*3600)
	again := b.passed(answer, testNow)
	sealed, err := b.decideAt(key, testNow)
	if wantRefusal(t, err, 4, "sigstore_root_changed"); sealed != 0 || b.source.refreshed() != 2 {
		t.Errorf("sealed %d times after %d refreshes", sealed, b.source.refreshed())
	}
	if sealed, err := b.decideAt(again, testNow); sealed != 1 || err != nil {
		t.Errorf("sealed %d times: %v", sealed, err)
	}
}

// A list that was verified under a root that was replaced meanwhile is not
// remembered: the key it came with is refused, and the next check verifies the
// list anew.
func TestAListOfARootNoLongerInUseIsNotRemembered(t *testing.T) {
	b := newBench(t)
	answer := b.serve(newEvidence())
	b.source.set(replacedMeanwhile{b, answer}, replacedMeanwhile{b, answer})
	newer := signedAt(testNow - 60)
	b.hosts(newer, signedPair{})
	key := b.uses(answer, testNow, newer)
	if b.newest == nil || b.newest.issuedAt != testNow-3600 {
		t.Errorf("the history has the list %+v", b.newest)
	}
	_, err := b.decideAt(key, testNow)
	wantRefusal(t, err, 4, "sigstore_root_changed")
}

// replacedMeanwhile is a root under which another check puts a new root in use
// and accepts an older list, while the first check verifies its own.
type replacedMeanwhile struct {
	b      *bench
	answer []byte
}

func (r replacedMeanwhile) Verify(artifact, bundle []byte, signer, issuer string) (int64, error) {
	r.b.source.set(listRoot{}, listRoot{})
	r.b.clock.set(testNow + 12*3600)
	r.b.hosts(signedAt(testNow-3600), signedPair{})
	r.b.uses(r.answer, testNow, signedAt(testNow-3600))
	return listRoot{}.Verify(artifact, bundle, signer, issuer)
}

// A list that was issued a little too far ahead of the check's clock can hold
// at the decision. It is then the newest, and stays so.
func TestAListThatHoldsOnlyAtTheDecision(t *testing.T) {
	older, ahead := signedAt(testNow-3600), signedAt(testNow+301)
	setUp := func(t *testing.T) (*bench, []byte, *Key) {
		b := newBench(t)
		answer := b.serve(newEvidence())
		b.hosts(older, ahead)
		return b, answer, b.uses(answer, testNow, older)
	}
	t.Run("not yet", func(t *testing.T) {
		b, _, key := setUp(t)
		if sealed, err := b.decideAt(key, testNow); sealed != 1 || err != nil {
			t.Errorf("sealed %d times: %v", sealed, err)
		}
	})
	t.Run("then it is the one to seal on", func(t *testing.T) {
		b, answer, key := setUp(t)
		sealed, err := b.decideAt(key, testNow+1)
		if wantRefusal(t, err, 4, "custody_list_newer"); sealed != 0 {
			t.Error("the seal was started")
		}
		b.uses(answer, testNow+1, ahead)
	})
	t.Run("also once its host is gone", func(t *testing.T) {
		b, answer, key := setUp(t)
		_, err := b.decideAt(key, testNow+1)
		wantRefusal(t, err, 4, "custody_list_newer")
		b.hosts(older, signedPair{})
		b.refuses(answer, testNow+1, 4, "custody_list_rollback")
	})
	t.Run("after another check accepted one in between", func(t *testing.T) {
		b, answer, key := setUp(t)
		between := signedAt(testNow)
		b.hosts(between, signedPair{})
		b.uses(answer, testNow, between)
		_, err := b.decideAt(key, testNow+1)
		wantRefusal(t, err, 4, "custody_list_newer")
		b.refuses(answer, testNow+1, 4, "custody_list_rollback")
	})
	t.Run("after another check accepted it", func(t *testing.T) {
		b, answer, key := setUp(t)
		b.uses(answer, testNow+1, ahead)
		_, err := b.decideAt(key, testNow+1)
		wantRefusal(t, err, 4, "custody_list_superseded")
	})
	t.Run("after another check accepted a later one", func(t *testing.T) {
		b, answer, key := setUp(t)
		later := signedAt(testNow + 302)
		b.hosts(later, signedPair{})
		b.uses(answer, testNow+2, later)
		sealed, err := b.decideAt(key, testNow+2)
		if wantRefusal(t, err, 4, "custody_list_superseded"); sealed != 0 {
			t.Error("the seal was started")
		}
		// The history has not gone back to the one that was ahead.
		b.hosts(ahead, signedPair{})
		b.refuses(answer, testNow+2, 4, "custody_list_rollback")
	})
	t.Run("after another check accepted other bytes of its time", func(t *testing.T) {
		b, answer, key := setUp(t)
		b.hosts(sign(append(bytes.Clone(ahead.list), ' '), testNow+301), signedPair{})
		b.passed(answer, testNow+1)
		_, err := b.decideAt(key, testNow+1)
		wantRefusal(t, err, 4, "custody_list_conflict")
	})
	t.Run("one that does not stand is not taken", func(t *testing.T) {
		b := newBench(t)
		answer := b.serve(newEvidence())
		// Issued more than 5 minutes ahead of its log's time too.
		b.hosts(older, sign(encode(listOf(testNow+301, imageDigest(2))), testNow))
		key := b.uses(answer, testNow, older)
		if sealed, err := b.decideAt(key, testNow+1); sealed != 1 || err != nil {
			t.Errorf("sealed %d times: %v", sealed, err)
		}
	})
}

// A clock that went back can bring a list back that had ended at the check:
// here one of the same time as the list that was chosen, with other bytes.
func TestTheDecisionSeesListsThatDisagree(t *testing.T) {
	b := newBench(t)
	answer := b.serve(newEvidence())
	one := signedAt(testNow - 60)
	ended := listOf(testNow-60, imageDigest(2))
	ended["expires_at"] = testNow
	b.hosts(one, sign(encode(ended), testNow-30))
	key := b.uses(answer, testNow, one)
	sealed, err := b.decideAt(key, testNow-1)
	if wantRefusal(t, err, 4, "custody_list_conflict"); sealed != 0 {
		t.Error("the seal was started")
	}
	if sealed, err := b.decideAt(key, testNow); sealed != 1 || err != nil {
		t.Errorf("sealed %d times: %v", sealed, err)
	}
}

// The decision and the seal are one step for every other check of the
// process: none accepts a list between the two.
func TestNothingIsAcceptedBetweenTheDecisionAndTheSeal(t *testing.T) {
	b := newBench(t)
	answer := b.serve(newEvidence())
	key := b.passed(answer, testNow)
	newer := signedAt(testNow - 60)
	b.hosts(newer, newer)
	var accepted atomic.Bool
	started, done := make(chan struct{}), make(chan error, 1)
	err := b.Decide(context.Background(), key, func() time.Time { return time.Unix(testNow, 0) }, func() error {
		go func() {
			close(started)
			_, err := b.checkAt(answer, testNow)
			accepted.Store(true)
			done <- err
		}()
		<-started
		time.Sleep(20 * time.Millisecond)
		if accepted.Load() {
			t.Error("a check completed during the seal")
		}
		return nil
	})
	if err != nil {
		t.Errorf("the decision was refused: %v", err)
	}
	if err := <-done; err != nil {
		t.Errorf("the check was refused: %v", err)
	}
	_, err = b.decideAt(key, testNow)
	wantRefusal(t, err, 4, "custody_list_superseded")
}

// The history goes forward whatever the order in which concurrent checks end.
func TestConcurrentChecksShareOneHistory(t *testing.T) {
	b := newBench(t)
	answer := b.serve(newEvidence())
	pairs := []signedPair{signedAt(testNow - 3600), signedAt(testNow - 1800), signedAt(testNow - 60)}
	var wait sync.WaitGroup
	for i := range 24 {
		wait.Go(func() {
			b.network.serve(trustHosts[i%2], pairs[i%len(pairs)])
			key, err := b.checkAt(answer, testNow)
			if err != nil {
				// The hosts change while they are asked, so that a list and
				// a bundle may not match, or be older than one that was
				// accepted.
				if refusal, ok := asRefusal(err); !ok || refusal.Reason != "custody_list_rollback" && refusal.Reason != "custody_signature_invalid" {
					t.Errorf("got %v", err)
				}
				return
			}
			err = b.Decide(context.Background(), key, func() time.Time { return time.Unix(testNow, 0) }, func() error {
				// Under the decision's own hold of the history.
				if !b.newest.same(key.fresh.chosen) {
					t.Error("sealed on a list that is not the newest accepted")
				}
				return nil
			})
			if err != nil {
				wantRefusal(t, err, 4, "custody_list_superseded")
			}
		})
	}
	wait.Wait()
	b.hosts(pairs[2], pairs[2])
	b.uses(answer, testNow, pairs[2])
	if n := b.source.refreshed(); n != 1 {
		t.Errorf("%d refreshes", n)
	}
}
