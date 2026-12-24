//go:build go1.26

package sealedtrust

import (
	"bytes"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/Lore-Hex/trusted-router-go/internal/sealedfmt"
)

// maxSafeInteger is the largest integer that every JSON reader holds exactly.
const maxSafeInteger = 1 << 53

// members are the members of a JSON object, by their names as decoded. They
// are never read into a struct: encoding/json matches a struct's fields to
// names ignoring case, and a name has to be compared exactly.
type members = map[string]json.RawMessage

// A rule is the check and the reason with which the values of one message
// are refused.
type rule struct {
	step   int
	reason string
}

func (r rule) refuse(message string) error { return refuse(r.step, r.reason, message) }

// object reads raw as one JSON object of at most limit bytes, in valid UTF-8,
// in which no object gives a member twice, at any depth.
func (r rule) object(raw []byte, limit int, what string) (members, error) {
	if len(raw) > limit {
		return nil, r.refuse(fmt.Sprintf("%s exceeds %d bytes", what, limit))
	}
	object, err := sealedfmt.StrictMembers(raw)
	if err != nil {
		return nil, r.refuse(what + " is not one JSON object")
	}
	return object, nil
}

func (r rule) integer(raw json.RawMessage, what string) (int64, error) {
	value, ok := asInteger(raw)
	if !ok {
		return 0, r.refuse(what + " must be an integer from 0 to 2^53")
	}
	return value, nil
}

func (r rule) text(raw json.RawMessage, what string) (string, error) {
	value, ok := asText(raw)
	if !ok || value == "" {
		return "", r.refuse(what + " must be a non-empty string")
	}
	return value, nil
}

// base64 reads standard base64 in its one canonical spelling.
func (r rule) base64(raw json.RawMessage, what string) ([]byte, error) {
	value, ok := asText(raw)
	if !ok {
		return nil, r.refuse(what + " must be base64")
	}
	decoded, ok := sealedfmt.DecodeBase64(value)
	if !ok {
		return nil, r.refuse(what + " is not canonical base64")
	}
	return decoded, nil
}

func (r rule) imageDigest(raw json.RawMessage, what string) (string, error) {
	value, ok := asText(raw)
	digest, prefixed := strings.CutPrefix(value, "sha256:")
	if !ok || !prefixed || !lowerHex(digest, 64) {
		return "", r.refuse(what + " is not a sha256 image digest")
	}
	return value, nil
}

// exactly reports whether object has these members and no other.
func exactly(object members, names ...string) bool {
	return len(object) == len(names) && onlyOf(object, names...)
}

// onlyOf reports whether object has no member but these.
func onlyOf(object members, names ...string) bool {
	for name := range object {
		if !slices.Contains(names, name) {
			return false
		}
	}
	return true
}

// The readers of one value below take the raw text of a member, or nothing
// for a member that is missing, and report false for a value of another
// kind. The whole text around the value was read by rule.object: it is valid
// JSON, and no object in it gives a member twice.

func asObject(raw json.RawMessage) (members, bool) {
	if !startsWith(raw, '{') {
		return nil, false
	}
	var object members
	return object, json.Unmarshal(raw, &object) == nil
}

func asList(raw json.RawMessage) ([]json.RawMessage, bool) {
	if !startsWith(raw, '[') {
		return nil, false
	}
	var list []json.RawMessage
	return list, json.Unmarshal(raw, &list) == nil
}

func asText(raw json.RawMessage) (string, bool) {
	if !startsWith(raw, '"') {
		return "", false
	}
	var value string
	return value, json.Unmarshal(raw, &value) == nil
}

func asInteger(raw json.RawMessage) (int64, bool) {
	return parseInteger(string(bytes.TrimSpace(raw)))
}

// parseInteger reads an integer from 0 to 2^53, written with digits alone.
func parseInteger(digits string) (int64, bool) {
	for i := 0; i < len(digits); i++ {
		if digits[i] < '0' || digits[i] > '9' {
			return 0, false
		}
	}
	value, err := strconv.ParseInt(digits, 10, 64)
	return value, err == nil && value <= maxSafeInteger
}

func asBoolean(raw json.RawMessage) (value, ok bool) {
	switch string(bytes.TrimSpace(raw)) {
	case "true":
		return true, true
	case "false":
		return false, true
	}
	return false, false
}

// isText reports whether raw is the string want.
func isText(raw json.RawMessage, want string) bool {
	value, ok := asText(raw)
	return ok && value == want
}

// holdsText reports whether raw is a list that has the string want.
func holdsText(raw json.RawMessage, want string) bool {
	list, _ := asList(raw)
	for _, item := range list {
		if isText(item, want) {
			return true
		}
	}
	return false
}

func startsWith(raw json.RawMessage, c byte) bool {
	raw = bytes.TrimLeft(raw, " \t\r\n")
	return len(raw) > 0 && raw[0] == c
}

// lowerHex reports whether text is this many lowercase hex digits.
func lowerHex(text string, digits int) bool {
	if len(text) != digits {
		return false
	}
	for i := 0; i < len(text); i++ {
		if c := text[i]; (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}
