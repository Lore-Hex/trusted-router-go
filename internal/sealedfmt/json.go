//go:build go1.26

package sealedfmt

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"unicode/utf8"
)

// Reading JSON that is not in a one spelling: a create, the pool object in
// it, an answer of the API and a validation error's plaintext. These are read
// with encoding/json into maps of raw values, never into structs:
// encoding/json matches a struct's fields to member names ignoring case, and
// a name has to be compared exactly, after JSON's escapes are read.

// isWhiteSpace reports whether c is JSON's white space. A byte order mark is
// not.
func isWhiteSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r'
}

// startsWith reports whether the JSON value raw, after white space, starts
// with c.
func startsWith(raw []byte, c byte) bool {
	for _, b := range raw {
		if !isWhiteSpace(b) {
			return b == c
		}
	}
	return false
}

// objectMembers reads a JSON object: each member's name, as decoded, to the
// raw bytes of its value. With strict, a member given twice is refused with
// ErrDuplicate; without, the last counts, as stock JSON parsers read it.
// Anything but one JSON object is refused.
func objectMembers(raw []byte, strict bool) (map[string]json.RawMessage, error) {
	if !startsWith(raw, '{') {
		return nil, ErrValue
	}
	names, values, err := orderedMembers(raw)
	if err != nil {
		return nil, err
	}
	members := make(map[string]json.RawMessage, len(names))
	for i, name := range names {
		if _, seen := members[name]; seen && strict {
			return nil, ErrDuplicate
		}
		members[name] = values[i]
	}
	return members, nil
}

// orderedMembers reads a JSON object's members in their order: their names,
// as decoded, and the raw bytes of their values. A name given twice is
// listed twice.
func orderedMembers(raw []byte) (names []string, values []json.RawMessage, err error) {
	if !startsWith(raw, '{') {
		return nil, nil, ErrFields
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return nil, nil, ErrNotJSON
	}
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return nil, nil, ErrNotJSON
		}
		name, ok := token.(string)
		if !ok {
			return nil, nil, ErrNotJSON
		}
		var value json.RawMessage
		if err := decoder.Decode(&value); err != nil {
			return nil, nil, ErrNotJSON
		}
		names = append(names, name)
		values = append(values, value)
	}
	if token, err := decoder.Token(); err != nil || token != json.Delim('}') {
		return nil, nil, ErrNotJSON
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return nil, nil, ErrNotJSON
	}
	return names, values, nil
}

// checkNoDuplicates refuses, with ErrDuplicate, a JSON document in which any
// object gives a member twice, at any depth. The document is valid JSON.
func checkNoDuplicates(raw []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	// Each open object has the set of names seen in it; an open array has
	// nil. expectName tells whether the next string token is a member's
	// name, which it is at the start of an object and after each value in
	// one.
	var stack []map[string]bool
	expectName := false
	for {
		token, err := decoder.Token()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return ErrNotJSON
		}
		switch t := token.(type) {
		case json.Delim:
			switch t {
			case '{':
				stack = append(stack, map[string]bool{})
				expectName = true
			case '[':
				stack = append(stack, nil)
				expectName = false
			default:
				stack = stack[:len(stack)-1]
				expectName = len(stack) > 0 && stack[len(stack)-1] != nil
			}
			continue
		case string:
			if expectName {
				seen := stack[len(stack)-1]
				if seen[t] {
					return ErrDuplicate
				}
				seen[t] = true
				expectName = false
				continue
			}
		}
		// A value: in an object, the next token is a name again.
		expectName = len(stack) > 0 && stack[len(stack)-1] != nil
	}
}

// StrictMembers reads one JSON object, in valid UTF-8, in which no object
// gives a member twice at any depth, and returns its members by their names
// as decoded. The key document embedded in a sealed job file uses this
// rule. The job file around it uses the last of a repeated member.
func StrictMembers(raw []byte) (map[string]json.RawMessage, error) {
	if !utf8.Valid(raw) {
		return nil, ErrNotUTF8
	}
	if !json.Valid(raw) {
		return nil, ErrNotJSON
	}
	if err := checkNoDuplicates(raw); err != nil {
		return nil, err
	}
	return objectMembers(raw, true)
}
