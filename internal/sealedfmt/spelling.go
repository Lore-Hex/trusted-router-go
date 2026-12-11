//go:build go1.26

package sealedfmt

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"strconv"
)

// An object of this package is written as fixed text with values in between:
// {"v":1,"batch_id":" then the id then ","header_hash":" and so on, by the
// rules of Appendix B: the fields in a fixed order, no white space, integers
// in decimal with no sign and no leading zero, hex in lower case, base64 in
// the standard alphabet with padding, and every text made of printable ASCII
// characters other than the quotation mark and the backslash, so that no
// escape occurs. This file holds the two halves of that, as the gateway's
// format3 holds them for step 2's objects: the functions that append a value,
// and the reader that takes the same values back out and accepts no other
// spelling of them.

// textByte reports whether c may appear in a text value: a printable ASCII
// character other than the quotation mark and the backslash.
func textByte(c byte) bool {
	return c >= 0x20 && c <= 0x7e && c != '"' && c != '\\'
}

// validText reports whether s is a text of 1 to limit bytes.
func validText(s string, limit int) bool {
	return s != "" && validTextOrEmpty(s, limit)
}

// validTextOrEmpty reports whether s is a text of 0 to limit bytes.
func validTextOrEmpty(s string, limit int) bool {
	if len(s) > limit {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !textByte(s[i]) {
			return false
		}
	}
	return true
}

// validInteger reports whether v is a whole number from 0 to 2^53.
func validInteger(v int64) bool {
	return v >= 0 && v <= maxInteger
}

// lowerHex reports whether text is lowercase hex digits only.
func lowerHex(text []byte) bool {
	for _, c := range text {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// validHex reports whether s is exactly digits lowercase hex digits.
func validHex(s string, digits int) bool {
	return len(s) == digits && lowerHex([]byte(s))
}

// parseHex fills dst from exactly 2*len(dst) lowercase hex digits.
func parseHex(dst, text []byte) bool {
	if len(text) != hex.EncodedLen(len(dst)) || !lowerHex(text) {
		return false
	}
	_, err := hex.Decode(dst, text)
	return err == nil
}

// decodeBase64 returns the bytes that text spells in standard base64 with
// padding, and refuses any other spelling: a line break (which the standard
// decoder would skip), missing padding, padding bits that are not zero, and
// the empty text.
func decodeBase64(text []byte) ([]byte, bool) {
	if len(text) == 0 || len(text)%4 != 0 || bytes.IndexByte(text, '\n') >= 0 || bytes.IndexByte(text, '\r') >= 0 {
		return nil, false
	}
	decoded := make([]byte, base64.StdEncoding.DecodedLen(len(text)))
	n, err := base64.StdEncoding.Strict().Decode(decoded, text)
	if err != nil {
		return nil, false
	}
	return decoded[:n], true
}

// appendInteger appends v in decimal. The caller has checked validInteger.
func appendInteger(dst []byte, v int64) []byte {
	return strconv.AppendInt(dst, v, 10)
}

// appendHex appends raw as lowercase hex.
func appendHex(dst, raw []byte) []byte {
	return hex.AppendEncode(dst, raw)
}

// appendBase64 appends raw in standard base64 with padding.
func appendBase64(dst, raw []byte) []byte {
	return base64.StdEncoding.AppendEncode(dst, raw)
}

// appendBoolean appends true or false.
func appendBoolean(dst []byte, v bool) []byte {
	return strconv.AppendBool(dst, v)
}

// reader walks bytes against an object's one spelling, from left to right.
// The first mismatch sticks: after it every call does nothing and returns a
// zero value, and end reports false.
type reader struct {
	rest []byte
	bad  bool
}

func newReader(data []byte) *reader {
	return &reader{rest: data}
}

// literal takes exactly the bytes of s.
func (r *reader) literal(s string) {
	if r.bad {
		return
	}
	if len(r.rest) < len(s) || string(r.rest[:len(s)]) != s {
		r.bad = true
		return
	}
	r.rest = r.rest[len(s):]
}

// next reports whether the bytes that follow are s, and takes them if so.
func (r *reader) next(s string) bool {
	if r.bad || len(r.rest) < len(s) || string(r.rest[:len(s)]) != s {
		return false
	}
	r.rest = r.rest[len(s):]
	return true
}

// quoted takes the bytes up to the next quotation mark, which is left for
// the literal that follows. Every value of this package that is spelled
// between quotation marks is made of text bytes.
func (r *reader) quoted(limit int) []byte {
	if r.bad {
		return nil
	}
	end := bytes.IndexByte(r.rest, '"')
	if end < 0 || end > limit {
		r.bad = true
		return nil
	}
	value := r.rest[:end]
	for _, c := range value {
		if !textByte(c) {
			r.bad = true
			return nil
		}
	}
	r.rest = r.rest[end:]
	return value
}

// text takes a text of 1 to limit bytes.
func (r *reader) text(limit int) string {
	value := r.quoted(limit)
	if r.bad {
		return ""
	}
	if len(value) == 0 {
		r.bad = true
		return ""
	}
	return string(value)
}

// textOrEmpty takes a text of 0 to limit bytes.
func (r *reader) textOrEmpty(limit int) string {
	value := r.quoted(limit)
	if r.bad {
		return ""
	}
	return string(value)
}

// hex fills dst from exactly 2*len(dst) lowercase hex digits.
func (r *reader) hex(dst []byte) {
	value := r.quoted(hex.EncodedLen(len(dst)))
	if r.bad {
		return
	}
	if !parseHex(dst, value) {
		r.bad = true
	}
}

// base64 takes the one base64 spelling of 1 to limit bytes.
func (r *reader) base64(limit int) []byte {
	value := r.quoted(base64.StdEncoding.EncodedLen(limit))
	if r.bad {
		return nil
	}
	decoded, ok := decodeBase64(value)
	if !ok {
		r.bad = true
		return nil
	}
	return decoded
}

// fixedBase64 fills dst from the one base64 spelling of exactly len(dst)
// bytes.
func (r *reader) fixedBase64(dst []byte) {
	decoded := r.base64(len(dst))
	if r.bad {
		return
	}
	if len(decoded) != len(dst) {
		r.bad = true
		return
	}
	copy(dst, decoded)
}

// integer takes a whole number from 0 to 2^53 in decimal: digits only, and no
// leading zero on a number other than zero itself.
func (r *reader) integer() int64 {
	if r.bad {
		return 0
	}
	digits := 0
	for digits < len(r.rest) && r.rest[digits] >= '0' && r.rest[digits] <= '9' {
		digits++
	}
	if digits == 0 || digits > maxIntegerDigits || (digits > 1 && r.rest[0] == '0') {
		r.bad = true
		return 0
	}
	value, err := strconv.ParseInt(string(r.rest[:digits]), 10, 64)
	if err != nil || !validInteger(value) {
		r.bad = true
		return 0
	}
	r.rest = r.rest[digits:]
	return value
}

// boolean takes true or false, spelled so.
func (r *reader) boolean() bool {
	switch {
	case r.next("true"):
		return true
	case r.next("false"):
		return false
	default:
		r.bad = true
		return false
	}
}

// tail takes everything that is left except the last n bytes, and leaves
// those n bytes to be read next.
func (r *reader) tail(n int) []byte {
	if r.bad {
		return nil
	}
	if len(r.rest) < n {
		r.bad = true
		return nil
	}
	taken := r.rest[:len(r.rest)-n]
	r.rest = r.rest[len(r.rest)-n:]
	return taken
}

// end reports whether the walk met no mismatch and used every byte.
func (r *reader) end() bool {
	return !r.bad && len(r.rest) == 0
}

// DecodeBase64 returns the bytes that text spells in standard base64 with
// padding, in its one spelling, and false for any other text, the empty text
// among it.
func DecodeBase64(text string) ([]byte, bool) {
	return decodeBase64([]byte(text))
}

// ValidText reports whether s is a text of 1 to limit bytes: printable ASCII
// characters other than the quotation mark and the backslash, as every text
// of the header is.
func ValidText(s string, limit int) bool {
	return validText(s, limit)
}
