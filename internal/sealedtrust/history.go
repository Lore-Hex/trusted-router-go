//go:build go1.26

package sealedtrust

import (
	"context"
	"time"
)

// selection is what check 4 selected: the list, the pair it came from, and
// every list that stands (custodyList.checkStanding).
type selection struct {
	list     *custodyList
	from     signedList
	standing []*custodyList
}

// selectList returns the newest list that verifies under root and passes
// every rule of check 4 at now. It also returns every list that verifies and
// passes the rules that no reading of the clock changes, whatever its times
// at now, for the final decision to choose among at its own reading of the
// clock.
func (c *Checker) selectList(root rootInUse, lists []signedList, d document, now int64) (selection, error) {
	var out selection
	failure := refuse(4, "custody_list_unavailable", "neither trust host returned a pair")
	unverified := false
	for _, pair := range lists {
		list, logTime, err := verifyList(root, pair)
		if err != nil {
			failure = err
			if refusal, ok := asRefusal(err); ok && refusal.Reason == "custody_signature_invalid" {
				unverified = true
			}
			continue
		}
		standing := list.checkStanding(logTime, d)
		if standing == nil {
			out.standing = append(out.standing, list)
		}
		if err := list.checkClock(now); err != nil {
			failure = err
			continue
		}
		if standing != nil {
			failure = standing
			continue
		}
		switch {
		case out.list == nil || list.issuedAt > out.list.issuedAt:
			out.list, out.from = list, pair
		case list.issuedAt == out.list.issuedAt && !list.same(out.list):
			return selection{}, refuse(4, "custody_list_conflict", "the mirrors disagree at one time")
		}
	}
	if out.list != nil {
		return out, nil
	}
	if refusal, ok := asRefusal(failure); ok && unverified {
		return selection{}, refuse(refusal.Step, refusal.Reason, refusal.Message+c.noteOn(root))
	}
	return selection{}, failure
}

// verifyList checks one trust host's list with that host's own bundle, under
// root, and returns the list and the log's time for its signature.
func verifyList(root rootInUse, pair signedList) (*custodyList, int64, error) {
	if len(pair.raw) == 0 || len(pair.raw) > maxListBytes {
		return nil, 0, listForm.refuse("the list must fit in 16 KiB")
	}
	stated, err := bundleLogTime(pair.bundle)
	if err != nil {
		return nil, 0, err
	}
	logTime, err := root.Verify(pair.raw, pair.bundle, custodySigner, custodyIssuer)
	if err != nil {
		return nil, 0, refuse(4, "custody_signature_invalid", "the signed list could not be verified")
	}
	// The time read here is the one whose promise Sigstore verified.
	if logTime != stated {
		return nil, 0, bundleForm.refuse("inconsistent signed log time")
	}
	list, err := readCustodyList(pair.raw)
	return list, logTime, err
}

// noteOn is what a refusal adds about root: from its latest record while it
// is still the root in use, so that a refresh that failed meanwhile is named.
func (c *Checker) noteOn(root rootInUse) string {
	c.history.Lock()
	defer c.history.Unlock()
	if c.root.generation == root.generation {
		return c.root.note()
	}
	return root.note()
}

// accept makes chosen the newest list this Checker accepted, and refuses it
// where a newer one, or another one of the same time, was accepted before.
// Under a root that is no longer in use nothing is accepted; Decide refuses
// the key then.
func (c *Checker) accept(chosen *custodyList, root rootInUse) error {
	c.history.Lock()
	defer c.history.Unlock()
	if known := c.newest; known != nil {
		if chosen.issuedAt < known.issuedAt {
			return refuse(4, "custody_list_rollback", "a newer list was accepted")
		}
		if chosen.issuedAt == known.issuedAt && !chosen.same(known) {
			return refuse(4, "custody_list_conflict", "the accepted list changed")
		}
	}
	if c.root.generation == root.generation {
		c.newest = chosen
	}
	return nil
}

// Decide makes the one final decision to seal with key, which Check returned,
// and then calls seal, under one hold of the list history.
//
// Under that hold the clock is read afresh, and every rule that time can
// change is applied again to the evidence the check selected, the newest of
// its lists included. The decision is refused too when a check that ran
// meanwhile accepted a newer list, or put another root of Sigstore in use.
// seal is called once the decision has passed: it is the start of the seal,
// the encapsulation to key, and must not wait (no file, no network, no code
// of the caller's), so that nothing that can wait comes between the last look
// at the evidence and the seal.
//
// Once seal has returned, the clock is read once more and the same rules are
// applied again. Where one no longer holds, the decision is refused and what
// seal made must be dropped unused.
func (c *Checker) Decide(ctx context.Context, key *Key, now func() time.Time, seal func() error) error {
	c.history.Lock()
	defer c.history.Unlock()
	if ctx.Err() != nil {
		return stopped(ctx, 6)
	}
	if key == nil || key.fresh == nil || key.fresh.by != c {
		return refuse(4, "no_evidence", "the key was not checked by this verifier")
	}
	if key.fresh.root != c.root.generation {
		return refuse(4, "sigstore_root_changed", "the Sigstore root changed while the key was checked")
	}
	if err := c.stillHolds(key, now().Unix()); err != nil {
		return err
	}
	if err := seal(); err != nil {
		return err
	}
	return c.stillHolds(key, now().Unix())
}

// stillHolds applies every rule that time can change to the evidence that
// key's check selected, at now: the newest list (check 4), the token's times
// (check 2), the list's times (check 4) and the epoch's seal window (check
// 6). The caller holds the history.
func (c *Checker) stillHolds(key *Key, now int64) error {
	if err := c.stillNewest(key.fresh, now); err != nil {
		return err
	}
	if err := key.fresh.token.check(now); err != nil {
		return err
	}
	if err := key.fresh.chosen.checkClock(now); err != nil {
		return err
	}
	return key.Epoch.checkSealWindow(now)
}

// stillNewest applies check 4's choice of the newest list again at now: among
// the lists of the check itself, and against the newest that any check has
// accepted. A list issued more than 5 minutes ahead of the check's clock was
// not chosen then, and can be within its times a moment later. The history
// then goes on to that list, under the same hold, even if the next check
// cannot reach its host.
func (c *Checker) stillNewest(fresh *freshness, now int64) error {
	for _, other := range fresh.standing {
		if other.same(fresh.chosen) || other.issuedAt < fresh.chosen.issuedAt || other.checkClock(now) != nil {
			continue
		}
		if other.issuedAt == fresh.chosen.issuedAt {
			return refuse(4, "custody_list_conflict", "the trust hosts' lists differ at one time")
		}
		// A check that was itself superseded can hold a list that is newer
		// than the one that superseded it. The history never goes back.
		if c.newest != nil && other.issuedAt == c.newest.issuedAt && !other.same(c.newest) {
			return refuse(4, "custody_list_conflict", "the accepted list changed")
		}
		if c.newest == nil || other.issuedAt > c.newest.issuedAt {
			c.newest = other
			return refuse(4, "custody_list_newer", "a newer custody list that verified is within its times at the decision")
		}
		break
	}
	if c.newest == nil || !c.newest.same(fresh.chosen) {
		return refuse(4, "custody_list_superseded", "a newer custody list was accepted during the check")
	}
	return nil
}
