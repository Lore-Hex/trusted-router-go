//go:build go1.26

package sealedtrust

import (
	"crypto/ed25519"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"

	"github.com/Lore-Hex/trusted-router-go/internal/sealedfmt"
)

// sealWindowSpareSeconds is how long before the end of an epoch's seal
// window a client no longer seals to it.
const sealWindowSpareSeconds = 60

var documentForm = rule{3, "invalid_document"}

// document is the sealing-key document that a token vouched for.
type document struct {
	custodyIssuedAt int64
	custodySHA256   [sealedfmt.HashSize]byte
	epochs          []epoch
}

// An Epoch is the epoch of a checked sealing key.
type Epoch struct {
	ID           string
	SealNotAfter int64
	OpenNotAfter int64
	// ResultSigningKey signs what the gateway says about a batch.
	ResultSigningKey ed25519.PublicKey
}

type epoch struct {
	Epoch
	preferred bool
	keys      []epochKey
}

type epochKey struct {
	id, suite string
	public    []byte
}

// boundDocument is check 3: nonce is the binding of raw's exact bytes, and
// raw is a sealing-key document.
func boundDocument(raw []byte, nonce [sealedfmt.HashSize]byte) (document, error) {
	binding, err := sealedfmt.DocumentBinding(raw)
	if err != nil || subtle.ConstantTimeCompare(binding[:], nonce[:]) != 1 {
		return document{}, refuse(3, "document_binding_mismatch", "the token's nonce is not the binding of the document")
	}
	return readDocument(raw)
}

// readDocument reads the published document. Members it does not know are
// left alone, as the document's readers do; a member given twice is refused.
func readDocument(raw []byte) (document, error) {
	object, err := documentForm.object(raw, maxAnswerBytes, "the sealing-key document")
	if err != nil {
		return document{}, err
	}
	if v, ok := asInteger(object["v"]); !ok || v != 1 {
		return document{}, documentForm.refuse("the document's v must be 1")
	}
	custody, ok := asObject(object["custody_list"])
	if !ok {
		return document{}, documentForm.refuse("custody_list must be an object")
	}
	var out document
	sha, _ := asText(custody["sha256"])
	if !lowerHex(sha, 2*len(out.custodySHA256)) {
		return document{}, documentForm.refuse("custody_list.sha256 must be 64 lowercase hex")
	}
	if _, err := hex.Decode(out.custodySHA256[:], []byte(sha)); err != nil {
		return document{}, documentForm.refuse("custody_list.sha256 must be 64 lowercase hex")
	}
	epochs, ok := asList(object["epochs"])
	if !ok {
		return document{}, documentForm.refuse("epochs must be a list")
	}
	if out.epochs, err = readEpochs(epochs); err != nil {
		return document{}, err
	}
	if _, err := documentForm.integer(object["as_of"], "as_of"); err != nil {
		return document{}, err
	}
	out.custodyIssuedAt, err = documentForm.integer(custody["issued_at"], "custody_list.issued_at")
	return out, err
}

// readEpochs reads the document's epochs: at most one is preferred, and none
// is named twice.
func readEpochs(list []json.RawMessage) ([]epoch, error) {
	epochs := make([]epoch, 0, len(list))
	named := make(map[string]bool, len(list))
	preferred := 0
	for _, raw := range list {
		one, err := readEpoch(raw)
		if err != nil {
			return nil, err
		}
		if one.preferred {
			preferred++
		}
		named[one.ID] = true
		epochs = append(epochs, one)
	}
	if preferred > 1 {
		return nil, documentForm.refuse("at most one epoch may be preferred")
	}
	if len(named) != len(epochs) {
		return nil, documentForm.refuse("an epoch is named twice")
	}
	return epochs, nil
}

func readEpoch(raw json.RawMessage) (epoch, error) {
	object, ok := asObject(raw)
	if !ok {
		return epoch{}, documentForm.refuse("an epoch must be an object")
	}
	var out epoch
	var err error
	if out.ID, err = documentID(object["epoch_id"], "epoch_id"); err != nil {
		return epoch{}, err
	}
	createdAt, err := documentForm.integer(object["created_at"], "created_at")
	if err != nil {
		return epoch{}, err
	}
	if out.SealNotAfter, err = documentForm.integer(object["seal_not_after"], "seal_not_after"); err != nil {
		return epoch{}, err
	}
	if out.OpenNotAfter, err = documentForm.integer(object["open_not_after"], "open_not_after"); err != nil {
		return epoch{}, err
	}
	if createdAt >= out.SealNotAfter || out.SealNotAfter >= out.OpenNotAfter {
		return epoch{}, documentForm.refuse("an epoch's times are out of order")
	}
	if out.keys, err = readEpochKeys(object["keys"]); err != nil {
		return epoch{}, err
	}
	if raw, ok := object["preferred"]; ok {
		if out.preferred, ok = asBoolean(raw); !ok {
			return epoch{}, documentForm.refuse("preferred must be true or false")
		}
	}
	if _, err := documentForm.text(object["rule"], "rule"); err != nil {
		return epoch{}, err
	}
	if _, err := documentForm.imageDigest(object["genesis_digest"], "genesis_digest"); err != nil {
		return epoch{}, err
	}
	if _, err := documentForm.integer(object["genesis_list_issued_at"], "genesis_list_issued_at"); err != nil {
		return epoch{}, err
	}
	out.ResultSigningKey, err = readSigningKey(object["result_signing_key"])
	return out, err
}

func readEpochKeys(raw json.RawMessage) ([]epochKey, error) {
	list, ok := asList(raw)
	if !ok || len(list) == 0 {
		return nil, documentForm.refuse("an epoch's keys must be a non-empty list")
	}
	keys := make([]epochKey, 0, len(list))
	for _, item := range list {
		object, ok := asObject(item)
		if !ok {
			return nil, documentForm.refuse("an epoch key must be an object")
		}
		var key epochKey
		var err error
		if key.id, err = documentID(object["key_id"], "key_id"); err != nil {
			return nil, err
		}
		if key.suite, err = documentForm.text(object["suite"], "suite"); err != nil {
			return nil, err
		}
		if key.public, err = documentForm.base64(object["public_key"], "public_key"); err != nil {
			return nil, err
		}
		keys = append(keys, key)
	}
	return keys, nil
}

func readSigningKey(raw json.RawMessage) (ed25519.PublicKey, error) {
	object, _ := asObject(raw)
	if !isText(object["alg"], "Ed25519") {
		return nil, documentForm.refuse("result_signing_key must be an Ed25519 key")
	}
	public, err := documentForm.base64(object["public_key"], "result_signing_key")
	if err != nil {
		return nil, err
	}
	if len(public) != ed25519.PublicKeySize {
		return nil, documentForm.refuse("result_signing_key must be 32 bytes")
	}
	return ed25519.PublicKey(public), nil
}

// documentID reads an id of the document: 32 lowercase hex digits.
func documentID(raw json.RawMessage, what string) (string, error) {
	id, _ := asText(raw)
	if !lowerHex(id, 32) {
		return "", documentForm.refuse(what + " must be 32 lowercase hex digits")
	}
	return id, nil
}

// checkSealWindow is check 6's rule on the clock.
func (e Epoch) checkSealWindow(now int64) error {
	if now+sealWindowSpareSeconds >= e.SealNotAfter {
		return refuse(6, "seal_window", "the preferred epoch's seal window ends within a minute")
	}
	return nil
}

// sealingKey is check 6: the preferred epoch inside its seal window, and of
// its keys the one of the first of suites that it has.
func (d document) sealingKey(now int64, suites []string) (Epoch, epochKey, error) {
	var chosen *epoch
	for i := range d.epochs {
		if d.epochs[i].preferred {
			chosen = &d.epochs[i]
		}
	}
	if chosen == nil {
		return Epoch{}, epochKey{}, refuse(6, "no_preferred_epoch", "the document names no preferred epoch")
	}
	if err := chosen.checkSealWindow(now); err != nil {
		return Epoch{}, epochKey{}, err
	}
	for _, suite := range suites {
		for _, key := range chosen.keys {
			if key.suite != suite {
				continue
			}
			// KeyID refuses a key of another length than the suite's.
			if id, err := sealedfmt.KeyID(suite, key.public); err != nil || id != key.id {
				return Epoch{}, epochKey{}, documentForm.refuse("an epoch key does not match its key id")
			}
			return chosen.Epoch, key, nil
		}
	}
	return Epoch{}, epochKey{}, refuse(6, "no_usable_suite", "the preferred epoch has no key of a suite this client has")
}
