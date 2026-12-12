//go:build go1.26

package sealedfmt

import (
	"encoding/json"
	"unicode/utf8"
)

// The plaintext of a validation error's detail:
//
//	{"index":<i>,"rule":"duplicate_custom_id","message":".."}
//
// It is JSON in UTF-8 as a JSON parser reads it, not in one spelling. index
// is the position of the first request that is not valid; rule is a short
// word for the rule it broke, 1 to 64 of a-z, 0-9 and _; message is today's
// error text, cut at a character boundary to at most 4096 bytes and to a
// plaintext of at most 8 KiB. Both are for people to read: a client shows
// them and decides nothing by them.

// DetailPlaintext is what a validation error's detail says.
type DetailPlaintext struct {
	Index   int64
	Rule    string
	Message string
}

// maxRuleBytes bounds a rule's word.
const maxRuleBytes = 64

// validRule reports whether rule is 1 to 64 of the characters a to z, 0 to 9
// and the underscore.
func validRule(rule string) bool {
	if rule == "" || len(rule) > maxRuleBytes {
		return false
	}
	for i := 0; i < len(rule); i++ {
		c := rule[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' {
			return false
		}
	}
	return true
}

// ParseDetailPlaintext reads the plaintext of a validation error's detail for
// a batch of count requests, as a JSON parser reads it. Its bytes are checked
// to be valid UTF-8 first, and a byte order mark is refused. Member names are
// compared exactly, after JSON's escapes are read; of a member given twice
// the last counts; any other member is ignored. index is judged by its IEEE
// 754 binary64 value, and has to be a whole number from 0 to count minus 1
// (1.0 and 1e0 are 1, 1e-400 is 0; 1.5, 1e400, true and "1" are refused). An
// escape of a lone surrogate in message is read as U+FFFD and counts as its
// 3 bytes, as Go's JSON parser reads it.
func ParseDetailPlaintext(raw []byte, count int64) (DetailPlaintext, error) {
	if len(raw) > MaxDetailPlaintextBytes {
		return DetailPlaintext{}, ErrTooLarge
	}
	if !utf8.Valid(raw) {
		return DetailPlaintext{}, ErrNotUTF8
	}
	if len(raw) >= len(byteOrderMark) && string(raw[:len(byteOrderMark)]) == byteOrderMark {
		return DetailPlaintext{}, ErrByteOrderMark
	}
	if !json.Valid(raw) {
		return DetailPlaintext{}, ErrNotJSON
	}
	members, err := objectMembers(raw, false)
	if err != nil {
		return DetailPlaintext{}, ErrValue
	}
	rawIndex, hasIndex := members["index"]
	rawRule, hasRule := members["rule"]
	rawMessage, hasMessage := members["message"]
	if !hasIndex || !hasRule || !hasMessage {
		return DetailPlaintext{}, ErrFields
	}
	index, ok := binary64Integer(rawIndex)
	if !ok || index < 0 || index >= count {
		return DetailPlaintext{}, ErrValue
	}
	var rule, message string
	if rawRule[0] != '"' || json.Unmarshal(rawRule, &rule) != nil || !validRule(rule) {
		return DetailPlaintext{}, ErrValue
	}
	if rawMessage[0] != '"' || json.Unmarshal(rawMessage, &message) != nil || len(message) > MaxDetailMessageBytes {
		return DetailPlaintext{}, ErrValue
	}
	return DetailPlaintext{Index: index, Rule: rule, Message: message}, nil
}
