//go:build go1.26

package trustedrouter

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"strings"

	"github.com/Lore-Hex/trusted-router-go/internal/sealedfmt"
)

// matchesDocument checks a job file against the exact document bytes saved
// when sealing. This offline consistency check cannot establish trust in a
// new document. Only the sealing key checker can do that.
func (j jobFile) matchesDocument(header sealedfmt.Header) bool {
	document, err := sealedfmt.StrictMembers(j.KeyEvidence.Document)
	if err != nil || string(document["v"]) != "1" {
		return false
	}
	list := documentObject(document["custody_list"])
	if !lowercaseHex(documentText(list["sha256"]), 64) ||
		documentTime(list["issued_at"]) < 0 || documentTime(document["as_of"]) < 0 {
		return false
	}
	var epochs []json.RawMessage
	if json.Unmarshal(document["epochs"], &epochs) != nil {
		return false
	}
	seen := map[string]bool{}
	preferred := false
	found := false
	for _, raw := range epochs {
		epoch := documentObject(raw)
		id := documentText(epoch["epoch_id"])
		if _, ok := sealedfmt.ParseEpochID(id); !ok || seen[id] {
			return false
		}
		seen[id] = true
		if flag, ok := epoch["preferred"]; ok {
			switch string(flag) {
			case "true":
				if preferred {
					return false
				}
				preferred = true
			case "false":
			default:
				return false
			}
		}
		created, seal, open := documentTime(epoch["created_at"]), documentTime(epoch["seal_not_after"]), documentTime(epoch["open_not_after"])
		if created < 0 || created >= seal || seal >= open {
			return false
		}
		signing := documentObject(epoch["result_signing_key"])
		signingKey, ok := sealedfmt.DecodeBase64(documentText(signing["public_key"]))
		if !ok || len(signingKey) != 32 || documentText(signing["alg"]) != "Ed25519" {
			return false
		}
		var keys []json.RawMessage
		if json.Unmarshal(epoch["keys"], &keys) != nil || len(keys) == 0 {
			return false
		}
		for _, entry := range keys {
			key := documentObject(entry)
			suite, keyID := documentText(key["suite"]), documentText(key["key_id"])
			public, ok := sealedfmt.DecodeBase64(documentText(key["public_key"]))
			if !ok || suite == "" || !lowercaseHex(keyID, 32) {
				return false
			}
			if _, known := sealedfmt.PublicKeySize(suite); !known {
				continue // A key that this client can neither use nor judge.
			}
			if own, err := sealedfmt.KeyID(suite, public); err != nil || own != keyID {
				return false
			}
			if id == j.Epoch.ID && suite == header.Suite && keyID == header.KeyID &&
				seal == j.Epoch.SealNotAfter && open == j.Epoch.OpenNotAfter && bytes.Equal(signingKey, j.Epoch.ResultSigningKey) {
				found = true
			}
		}
	}
	return found
}

// StrictMembers already checked the document and all nested objects for
// repeated names. Match names exactly and allow extra fields in the document.
func documentObject(raw json.RawMessage) map[string]json.RawMessage {
	var object map[string]json.RawMessage
	if json.Unmarshal(raw, &object) != nil {
		return nil
	}
	return object
}

func documentText(raw json.RawMessage) string {
	var value string
	if json.Unmarshal(raw, &value) != nil {
		return ""
	}
	return value
}

// lowercaseHex reports whether text is this many lowercase hex digits.
func lowercaseHex(text string, digits int) bool {
	_, err := hex.DecodeString(text)
	return err == nil && len(text) == digits && text == strings.ToLower(text)
}

// Document times are unsigned integers through 2^53. Return -1 for a
// missing member or a value of any other form.
func documentTime(raw json.RawMessage) int64 {
	value, err := strconv.ParseUint(string(raw), 10, 54)
	if err != nil || value > 1<<53 {
		return -1
	}
	return int64(value)
}
