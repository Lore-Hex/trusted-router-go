//go:build go1.26

package sealedtrust

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"errors"
	"io"
	"strings"
	"testing"
	"testing/iotest"
)

func compressed(t *testing.T, coding string, raw []byte) []byte {
	t.Helper()
	var out bytes.Buffer
	var w io.WriteCloser = gzip.NewWriter(&out)
	if coding == "deflate" {
		w = zlib.NewWriter(&out)
	}
	if _, err := w.Write(raw); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func TestAnAnswerIsDecodedWithinItsLimits(t *testing.T) {
	const limit, sentLimit = 1 << 20, 2 << 20
	answer := []byte(`{"document":"","att":"","att_kind":""}`)
	full, over := bytes.Repeat([]byte{'a'}, limit), bytes.Repeat([]byte{'a'}, limit+1)
	gz, deflated := compressed(t, "gzip", answer), compressed(t, "deflate", answer)
	// An empty stored block, five bytes that decode to nothing, after the
	// stream's header of two.
	empty := []byte{0, 0, 0, 0xff, 0xff}
	padded := func(blocks int) []byte {
		return append(append(bytes.Clone(deflated[:2]), bytes.Repeat(empty, blocks)...), deflated[2:]...)
	}
	fits := (sentLimit - len(deflated)) / len(empty)
	const cut, wrong, much, muchSent = "the answer's compressed stream is cut short", "the answer does not decode",
		"the /sealing-key answer exceeds 1048576 bytes", "the /sealing-key answer exceeds 2097152 bytes as sent"
	for _, test := range []struct {
		name, coding string
		sent, want   []byte
		message      string
	}{
		{"as it is", "", answer, answer, ""},
		{"identity", " Identity ", answer, answer, ""},
		{"gzip", "gzip", gz, answer, ""},
		{"x-gzip", "X-Gzip", gz, answer, ""},
		{"deflate", "deflate", deflated, answer, ""},
		{"1 MiB as it is", "", full, full, ""},
		{"1 MiB compressed", "gzip", compressed(t, "gzip", full), full, ""},
		{"nearly 2 MiB as sent", "deflate", padded(fits), answer, ""},
		{"past 1 MiB as it is", "", over, nil, much},
		{"past 1 MiB in gzip", "gzip", compressed(t, "gzip", over), nil, much},
		{"past 1 MiB in deflate", "deflate", compressed(t, "deflate", over), nil, much},
		{"past 2 MiB as sent", "deflate", padded(fits + 1), nil, muchSent},
		{"cut short in the header", "gzip", gz[:5], nil, cut},
		{"cut short in the stream", "gzip", gz[:len(gz)-9], nil, cut},
		{"cut short in the checksum", "gzip", gz[:len(gz)-1], nil, cut},
		{"deflate cut short", "deflate", deflated[:len(deflated)-1], nil, cut},
		{"nothing", "gzip", nil, nil, cut},
		{"not gzip", "gzip", answer, nil, wrong},
		{"not deflate", "deflate", answer, nil, wrong},
		{"another checksum", "gzip", append(bytes.Clone(gz[:len(gz)-8]), 0, 0, 0, 0, 0, 0, 0, 0), nil, wrong},
		{"more after the stream", "gzip", append(bytes.Clone(gz), 'a'), nil, wrong},
		{"a second stream", "gzip", append(bytes.Clone(gz), gz...), nil, wrong},
		{"more after deflate", "deflate", append(bytes.Clone(deflated), 0), nil, wrong},
		{"a coding it does not read", "br", answer, nil, "the answer is in a content coding this client does not read"},
		{"two codings", "gzip, identity", gz, nil, "the answer is in a content coding this client does not read"},
	} {
		t.Run(test.name, func(t *testing.T) {
			for name, body := range map[string]io.Reader{"whole": bytes.NewReader(test.sent), "in pieces": iotest.HalfReader(bytes.NewReader(test.sent))} {
				got, err := ReadAnswer(body, test.coding)
				if test.message == "" {
					if err != nil || !bytes.Equal(got, test.want) {
						t.Errorf("%s: read %d bytes, %v", name, len(got), err)
					}
					continue
				}
				if refusal := wantRefusal(t, err, 1, "invalid_envelope"); refusal.Message != test.message || got != nil {
					t.Errorf("%s: read %d bytes, %v", name, len(got), err)
				}
			}
		})
	}
}

// An answer over its limit is refused as it streams, and a connection that
// breaks is told apart from an answer that is wrong.
func TestAnAnswerIsReadNoFurtherThanItHasTo(t *testing.T) {
	endless := &counted{}
	_, err := ReadAnswer(endless, "")
	if wantRefusal(t, err, 1, "invalid_envelope"); endless.read > 1<<20+8<<10 {
		t.Errorf("read %d bytes of an endless answer", endless.read)
	}
	broken := errors.New(unspeakable)
	gz := compressed(t, "gzip", []byte(strings.Repeat("a", 100)))
	for name, test := range map[string]struct {
		coding string
		sent   []byte
	}{"before it starts": {"gzip", nil}, "in the middle": {"gzip", gz[:15]}, "at the end": {"", []byte("{}")}, "after the stream": {"gzip", gz}} {
		if _, err := ReadAnswer(io.MultiReader(bytes.NewReader(test.sent), iotest.ErrReader(broken)), test.coding); err != ErrAnswerBrokeOff { //nolint:errorlint // The very error: one that wraps another would pass its text on.
			t.Errorf("%s: got %v", name, err)
		}
	}
}
